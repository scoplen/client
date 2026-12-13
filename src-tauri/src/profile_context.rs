// SPDX-License-Identifier: Apache-2.0
//! Request admission and profile replacement for the native desktop boundary.

use std::sync::{Arc, Condvar, Mutex};

use scoplen_client_core::{
    local_data::{LocalData, LocalDataError},
    personal_server::{PersonalSyncRuntime, RegistrationCancellation, RegistrationSetup},
    profiles::{AccountProfiles, ProfileLease},
    store::{Store, Subscription},
};
use serde::Serialize;
use specta::Type;
use tauri::Manager as _;
use tauri_specta::Event as _;

/// Captured profile opening supplied by the generation-bound frontend invoker.
pub const PROFILE_HEADER: &str = "x-scoplen-profile-generation";

#[derive(Clone, Debug, Serialize, Type)]
#[serde(rename_all = "camelCase")]
/// Safe selection metadata, without Device keys or local paths.
pub struct AccountProfileSummary {
    /// Device-local catalog identity.
    pub id: String,
    /// Canonical Personal deployment.
    pub origin: String,
    /// Account identity within the deployment.
    pub account_id: String,
    /// Current Device authentication and verified bootstrap were installed.
    pub ready: bool,
}

#[derive(Clone, Debug, Serialize, Type)]
#[serde(rename_all = "camelCase")]
/// Active namespace and available independent Account stores.
pub struct ProfileSnapshot {
    /// Fresh opening identity; reopening the same Account changes it.
    pub generation: String,
    /// Selected catalog identity, or None for Local or a retained root.
    pub selected: Option<String>,
    /// Public catalog entries.
    pub accounts: Vec<AccountProfileSummary>,
    /// An existing account-bearing root retains its original identity and data.
    pub retained_profile: bool,
}

#[derive(Clone, Debug, Serialize, Type, tauri_specta::Event)]
#[serde(rename_all = "camelCase")]
/// Published only after a replacement namespace becomes current.
pub struct ProfileChanged {
    /// Fresh selection state.
    pub snapshot: ProfileSnapshot,
}

#[derive(Default)]
struct State {
    catalog: Option<Arc<AccountProfiles>>,
    retained: Option<(String, Arc<Store>)>,
    subscription: Option<Subscription>,
    background_subscription: Option<tauri::async_runtime::JoinHandle<()>>,
    active: usize,
    switching: bool,
    registration: Option<(String, RegistrationCancellation, Arc<std::sync::atomic::AtomicBool>)>,
    registration_setup: Option<SelectedRegistrationSetup>,
    stopped_tickets: std::collections::VecDeque<String>,
}

#[derive(Default)]
/// Owns native request admission and account-operation cancellation.
pub struct NativeProfiles {
    state: Mutex<State>,
    drained: Condvar,
}

impl NativeProfiles {
    pub(crate) fn catalog(&self, app: &tauri::AppHandle) -> Result<Arc<AccountProfiles>, String> {
        let mut state = self.state.lock().map_err(|_| "profileUnavailable")?;
        if let Some(catalog) = &state.catalog {
            return Ok(catalog.clone());
        }
        if state.retained.is_some() {
            return Err("retainedProfile".into());
        }
        let local = app
            .state::<crate::local_data::LocalDataState>()
            .get()
            .map_err(|_| "profileUnavailable")?;
        let runtime = app.state::<Arc<PersonalSyncRuntime>>().inner().clone();
        let root = local.store().ok_or("profileUnavailable")?;
        let catalog = match AccountProfiles::new(local, runtime) {
            Ok(catalog) => Arc::new(catalog),
            Err(scoplen_client_core::profiles::AccountProfileError::ContextChanged) => {
                state.retained.get_or_insert_with(|| (uuid::Uuid::now_v7().to_string(), root));
                return Err("retainedProfile".into());
            }
            Err(_) => return Err("profileUnavailable".into()),
        };
        state.catalog = Some(catalog.clone());
        Ok(catalog)
    }

    pub(crate) fn snapshot(&self, app: &tauri::AppHandle) -> Result<ProfileSnapshot, String> {
        let catalog = match self.catalog(app) {
            Ok(catalog) => catalog,
            Err(error) if error == "retainedProfile" => {
                let state = self.state.lock().map_err(|_| "profileUnavailable")?;
                let (generation, _) = state.retained.as_ref().ok_or("profileUnavailable")?;
                return Ok(ProfileSnapshot {
                    generation: generation.clone(),
                    selected: None,
                    accounts: Vec::new(),
                    retained_profile: true,
                });
            }
            Err(error) => return Err(error),
        };
        let lease = catalog.current().map_err(|_| "profileChanged")?;
        let accounts = catalog
            .list()
            .map_err(|_| "profileUnavailable")?
            .into_iter()
            .map(|p| AccountProfileSummary {
                id: p.id.to_string(),
                origin: p.origin,
                account_id: p.account_id.to_string(),
                ready: p.ready,
            })
            .collect();
        Ok(ProfileSnapshot {
            generation: lease.generation().to_string(),
            selected: lease.account().map(|p| p.id.to_string()),
            accounts,
            retained_profile: false,
        })
    }

    fn capture(
        self: &Arc<Self>,
        app: &tauri::AppHandle,
        generation: &str,
    ) -> Result<ProfileRequest, String> {
        let catalog = match self.catalog(app) {
            Ok(catalog) => Some(catalog),
            Err(error) if error == "retainedProfile" => None,
            Err(error) => return Err(error),
        };
        let local = app
            .state::<crate::local_data::LocalDataState>()
            .get()
            .map_err(|_| "profileUnavailable")?;
        let mut state = self.state.lock().map_err(|_| "profileUnavailable")?;
        if state.switching {
            return Err("profileChanging".into());
        }
        let binding = if let Some(catalog) = catalog {
            let lease = catalog.current().map_err(|_| "profileChanged")?;
            if generation != lease.generation().to_string() {
                return Err("profileChanged".into());
            }
            Binding::Catalog { catalog, lease }
        } else {
            let (expected, store) = state.retained.as_ref().ok_or("profileUnavailable")?;
            if generation != expected {
                return Err("profileChanged".into());
            }
            let current = local.store().ok_or("profileChanged")?;
            if !Arc::ptr_eq(&current, store) {
                return Err("profileChanged".into());
            }
            Binding::Retained { store: store.clone(), generation: expected.clone() }
        };
        state.active = state.active.checked_add(1).ok_or("profileUnavailable")?;
        Ok(ProfileRequest { owner: self.clone(), binding, local })
    }

    pub(crate) fn begin_switch(
        self: &Arc<Self>,
        app: &tauri::AppHandle,
        generation: &str,
        keep_ticket: Option<&str>,
    ) -> Result<ProfileSwitch, String> {
        let catalog = self.catalog(app)?;
        let mut state = self.state.lock().map_err(|_| "profileUnavailable")?;
        if state.switching {
            return Err("profileChanging".into());
        }
        if catalog.current().map_err(|_| "profileChanged")?.generation().to_string() != generation {
            return Err("profileChanged".into());
        }
        state.switching = true;
        state.registration_setup = None;
        if let Some((ticket, cancellation, stopped)) = &state.registration
            && keep_ticket != Some(ticket.as_str())
        {
            stopped.store(true, std::sync::atomic::Ordering::Release);
            cancellation.cancel();
        }
        Ok(ProfileSwitch { owner: self.clone(), catalog })
    }

    pub(crate) fn wait_drained(&self) -> Result<(), String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        self.wait_drained_until(deadline)
    }

    fn wait_drained_until(&self, deadline: std::time::Instant) -> Result<(), String> {
        let mut state = self.state.lock().map_err(|_| "profileUnavailable")?;
        while state.active != 0 {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err("finishNativeDialog".into());
            }
            state =
                self.drained.wait_timeout(state, remaining).map_err(|_| "profileUnavailable")?.0;
        }
        Ok(())
    }

    // An update must never cancel an existing profile operation. Reuse the switch
    // fence to prevent new SSH, transfer and tunnel requests during installation.
    pub(crate) fn pause_for_update(&self) -> bool {
        let Ok(mut state) = self.state.lock() else { return false };
        if state.switching || state.active != 0 || state.registration.is_some() {
            return false;
        }
        state.switching = true;
        true
    }

    pub(crate) fn end_switch(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).switching = false;
    }

    pub(crate) fn cancel_operation(&self, ticket: Option<&str>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ticket) = ticket
            && ticket.len() <= 128
        {
            if state.stopped_tickets.len() == 256 {
                state.stopped_tickets.pop_front();
            }
            state.stopped_tickets.push_back(ticket.to_owned());
        }
        if let Some((current, cancellation, stopped)) = &state.registration
            && ticket.is_none_or(|ticket| current == ticket)
        {
            stopped.store(true, std::sync::atomic::Ordering::Release);
            cancellation.cancel();
            state.registration_setup = None;
        }
        if ticket.is_none() {
            state.registration_setup = None;
        }
    }

    pub(crate) fn clear_registration_setup(
        &self,
        generation: &str,
        operation_id: Option<uuid::Uuid>,
    ) -> Result<(), String> {
        let mut state = self.state.lock().map_err(|_| "profileUnavailable")?;
        if state
            .registration_setup
            .as_ref()
            .is_some_and(|setup| setup.matches(generation, operation_id))
        {
            state.registration_setup = None;
        }
        Ok(())
    }

    pub(crate) fn register_operation(
        self: &Arc<Self>,
        ticket: String,
    ) -> Result<RegistrationRun, String> {
        if ticket.is_empty() || ticket.len() > 128 {
            return Err("invalidInput".into());
        }
        let mut state = self.state.lock().map_err(|_| "profileUnavailable")?;
        if state.stopped_tickets.contains(&ticket) {
            return Err("cancelled".into());
        }
        if state.switching || state.registration.is_some() {
            return Err("busy".into());
        }
        let cancellation = RegistrationCancellation::default();
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        state.registration = Some((ticket.clone(), cancellation.clone(), stopped.clone()));
        Ok(RegistrationRun { owner: self.clone(), ticket, cancellation, stopped })
    }

    pub(crate) fn publish(&self, app: &tauri::AppHandle) -> Result<ProfileSnapshot, String> {
        let snapshot = self.snapshot(app)?;
        let store = if snapshot.retained_profile {
            app.state::<crate::local_data::LocalDataState>().store().ok_or("profileChanged")?
        } else {
            let catalog = self.catalog(app)?;
            let lease = catalog.current().map_err(|_| "profileChanged")?;
            catalog.with_current_store(&lease, Arc::clone).map_err(|_| "profileChanged")?
        };
        let generation = snapshot.generation.clone();
        let handle = app.clone();
        let subscription = store.subscribe(move |change| {
            let mut event = crate::events::StoreChanged::from(change);
            event.profile_generation = generation.clone();
            let _ = event.emit(&handle);
        });
        let mut state = self.state.lock().map_err(|_| "profileUnavailable")?;
        state.subscription = Some(subscription);
        if let Some(previous) = state.background_subscription.take() {
            previous.abort();
        }
        let mut status = app.state::<Arc<PersonalSyncRuntime>>().subscribe();
        let handle = app.clone();
        let generation = snapshot.generation.clone();
        state.background_subscription = Some(tauri::async_runtime::spawn(async move {
            while status.changed().await.is_ok() {
                let current = *status.borrow_and_update();
                let _ = crate::events::PersonalSyncChanged {
                    profile_generation: generation.clone(),
                    status: current,
                }
                .emit(&handle);
            }
        }));
        drop(state);
        let _ = ProfileChanged { snapshot: snapshot.clone() }.emit(app);
        Ok(snapshot)
    }
}

/// Tauri injects this value from a bound invocation header before scheduling an async command.
/// Its lifetime prevents publishing a replacement context while the command is still running.
pub struct ProfileRequest {
    pub(crate) owner: Arc<NativeProfiles>,
    binding: Binding,
    local: Arc<LocalData>,
}

enum Binding {
    Catalog { catalog: Arc<AccountProfiles>, lease: ProfileLease },
    Retained { store: Arc<Store>, generation: String },
}

impl ProfileRequest {
    pub(crate) fn account_context(&self) -> Result<(&AccountProfiles, &ProfileLease), String> {
        match &self.binding {
            Binding::Catalog { catalog, lease } => Ok((catalog, lease)),
            Binding::Retained { .. } => Err("retainedProfile".into()),
        }
    }
    pub(crate) fn store(&self) -> Option<Arc<Store>> {
        self.with_store(Arc::clone)
    }
    pub(crate) fn with_store<T>(&self, operation: impl FnOnce(&Arc<Store>) -> T) -> Option<T> {
        match &self.binding {
            Binding::Catalog { catalog, lease } => {
                catalog.with_current_store(lease, operation).ok()
            }
            Binding::Retained { store, .. } => self
                .local
                .with_store(|current| Arc::ptr_eq(current, store).then(|| operation(store)))
                .flatten(),
        }
    }
    pub(crate) fn get(&self) -> Result<Arc<LocalData>, LocalDataError> {
        if matches!(&self.binding, Binding::Catalog { lease, .. } if lease.account().is_some()) {
            return Err(LocalDataError::InvalidState);
        }
        Ok(self.local.clone())
    }
    pub(crate) fn generation(&self) -> String {
        match &self.binding {
            Binding::Catalog { lease, .. } => lease.generation().to_string(),
            Binding::Retained { generation, .. } => generation.clone(),
        }
    }
}

pub(crate) struct ProfileSwitch {
    owner: Arc<NativeProfiles>,
    pub(crate) catalog: Arc<AccountProfiles>,
}

impl Drop for ProfileSwitch {
    fn drop(&mut self) {
        self.owner.end_switch();
    }
}

impl Drop for ProfileRequest {
    fn drop(&mut self) {
        let mut state = self.owner.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active -= 1;
        self.owner.drained.notify_all();
    }
}

impl<'de> tauri::ipc::CommandArg<'de, tauri::Wry> for ProfileRequest {
    fn from_command(
        item: tauri::ipc::CommandItem<'de, tauri::Wry>,
    ) -> Result<Self, tauri::ipc::InvokeError> {
        let app = item.message.webview_ref().app_handle();
        let owner = app.state::<Arc<NativeProfiles>>().inner().clone();
        let generation = item
            .message
            .headers()
            .get(PROFILE_HEADER)
            .and_then(|value| value.to_str().ok())
            .ok_or("profileChanged")?;
        owner.capture(app, generation).map_err(Into::into)
    }
}

impl specta::function::FunctionArg for ProfileRequest {
    fn to_datatype(_: &mut specta::Types) -> Option<specta::datatype::DataType> {
        None
    }
}

pub(crate) struct RegistrationRun {
    owner: Arc<NativeProfiles>,
    ticket: String,
    pub(crate) cancellation: RegistrationCancellation,
    stopped: Arc<std::sync::atomic::AtomicBool>,
}

pub(crate) struct SelectedRegistrationSetup {
    pub(crate) generation: String,
    pub(crate) operation_id: Option<uuid::Uuid>,
    pub(crate) setup: RegistrationSetup,
    pub(crate) replace: bool,
}

impl SelectedRegistrationSetup {
    fn matches(&self, generation: &str, operation_id: Option<uuid::Uuid>) -> bool {
        self.generation == generation && self.operation_id == operation_id
    }
}

impl RegistrationRun {
    pub(crate) fn check(&self) -> Result<(), String> {
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            Err("cancelled".into())
        } else {
            Ok(())
        }
    }

    pub(crate) fn remember_setup(&self, setup: SelectedRegistrationSetup) -> Result<(), String> {
        let mut state = self.owner.state.lock().map_err(|_| "profileUnavailable")?;
        self.check()?;
        state.registration_setup = Some(setup);
        Ok(())
    }

    pub(crate) fn take_setup(
        &self,
        generation: &str,
        operation_id: Option<uuid::Uuid>,
    ) -> Result<Option<SelectedRegistrationSetup>, String> {
        let mut state = self.owner.state.lock().map_err(|_| "profileUnavailable")?;
        self.check()?;
        Ok(state.registration_setup.take_if(|setup| setup.matches(generation, operation_id)))
    }
}

impl Drop for RegistrationRun {
    fn drop(&mut self) {
        let mut state = self.owner.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.registration.as_ref().is_some_and(|(ticket, _, _)| ticket == &self.ticket) {
            state.registration = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_admission_excludes_work_without_cancelling_it() {
        let owner = Arc::new(NativeProfiles::default());
        let registration = owner.register_operation("signup".into()).unwrap();
        assert!(!owner.pause_for_update());
        assert!(registration.check().is_ok());
        drop(registration);
        owner.state.lock().unwrap().active = 1;
        assert!(!owner.pause_for_update());
        owner.state.lock().unwrap().active = 0;
        assert!(owner.pause_for_update());
        assert!(owner.register_operation("another".into()).is_err());
        owner.end_switch();
        assert!(owner.register_operation("another".into()).is_ok());
    }

    fn workspace_request(local: Arc<LocalData>, store: Arc<Store>) -> ProfileRequest {
        let owner = Arc::new(NativeProfiles::default());
        owner.state.lock().unwrap().active = 1;
        ProfileRequest {
            owner,
            binding: Binding::Retained { store, generation: uuid::Uuid::now_v7().to_string() },
            local,
        }
    }

    #[test]
    fn workspace_commands_save_restore_delete_and_reject_an_unbound_store() {
        use crate::workspaces::{
            workspaces_create, workspaces_delete, workspaces_list, workspaces_open,
        };
        use scoplen_client_core::inventory::{
            ForwardInput, ForwardKindInput, Inventory, NewHost, SignIn,
        };
        use scoplen_client_core::workspaces::{
            WorkspaceFilesInput, WorkspaceForwardInput, WorkspaceInput, WorkspaceIssue,
            WorkspaceSplitDirection, WorkspaceTabInput, WorkspaceTree, WorkspaceTreeInput,
        };

        let directory =
            std::env::temp_dir().join(format!("scoplen-workspace-native-{}", uuid::Uuid::now_v7()));
        tauri::async_runtime::block_on(async {
            let local = Arc::new(LocalData::start(&directory, None).unwrap());
            local.create("native workspace fixture").unwrap();
            let store = local.store().unwrap();
            let host = Inventory::new(store.clone())
                .add_host(NewHost {
                    name: Some("Native fixture".into()),
                    address: "host.example".into(),
                    port: Some(22),
                    username: "operator".into(),
                    sign_in: SignIn::KeyboardInteractive,
                })
                .unwrap();
            let leaf = WorkspaceTreeInput::Terminal {
                profile_id: host.logins[0].id.clone(),
                files: WorkspaceFilesInput::Closed,
            };
            let path = vec![b'.', b'/', 255, b'<', b'>'];
            let forward = Inventory::new(store.clone())
                .create_forward(ForwardInput {
                    name: "Native saved tunnel".into(),
                    kind: ForwardKindInput::Dynamic,
                    bind_address: "127.0.0.1".into(),
                    bind_port: 1080,
                    target_host: None,
                    target_port: None,
                    profile: None,
                })
                .unwrap();
            let selected = WorkspaceForwardInput {
                forward_id: forward.id.clone(),
                profile_id: host.logins[0].id.clone(),
            };
            let saved = workspaces_create(
                workspace_request(local.clone(), store.clone()),
                WorkspaceInput {
                    name: "Native split".into(),
                    tabs: vec![WorkspaceTabInput {
                        tree: WorkspaceTreeInput::Split {
                            direction: WorkspaceSplitDirection::Vertical,
                            first: Box::new(WorkspaceTreeInput::Terminal {
                                profile_id: host.logins[0].id.clone(),
                                files: WorkspaceFilesInput::Open { path: path.clone() },
                            }),
                            second: Box::new(leaf),
                        },
                        focused: 1,
                    }],
                    active: Some(0),
                    forwards: vec![selected.clone()],
                },
            )
            .await
            .unwrap();
            assert_eq!(
                workspaces_list(workspace_request(local.clone(), store.clone()))
                    .await
                    .unwrap()
                    .as_slice(),
                std::slice::from_ref(&saved)
            );
            let opened =
                workspaces_open(workspace_request(local.clone(), store.clone()), saved.id.clone())
                    .await
                    .unwrap();
            assert_eq!(opened.active, Some(0));
            assert_eq!(opened.forwards.len(), 1);
            assert_eq!(opened.forwards[0].forward_id, forward.id);
            assert_eq!(opened.forwards[0].profile_id, host.logins[0].id);
            let WorkspaceTree::Split { direction, first, second } = &opened.tabs[0].tree else {
                panic!("split missing")
            };
            assert_eq!(*direction, WorkspaceSplitDirection::Vertical);
            let WorkspaceTree::Terminal { terminal: first } = first.as_ref() else {
                panic!("first missing")
            };
            let WorkspaceTree::Terminal { terminal: second } = second.as_ref() else {
                panic!("second missing")
            };
            assert_ne!(first.session_id, second.session_id);
            assert_eq!(first.files.as_ref().unwrap().path, path);
            assert!(second.files.is_none());
            assert_eq!(opened.tabs[0].focused_session_id, second.session_id);
            let unbound = Arc::new(
                Store::open(
                    &directory.join("unbound.db"),
                    &scoplen_crypto::LocalDatabaseKey::new([3; 32]),
                )
                .unwrap(),
            );
            assert_eq!(
                workspaces_open(
                    workspace_request(local.clone(), unbound.clone()),
                    saved.id.clone()
                )
                .await,
                Err(WorkspaceIssue::Unavailable)
            );
            assert_eq!(
                workspaces_delete(workspace_request(local.clone(), unbound), saved.id.clone())
                    .await,
                Err(WorkspaceIssue::Unavailable)
            );
            let tunnel_only = workspaces_create(
                workspace_request(local.clone(), store.clone()),
                WorkspaceInput {
                    name: "Native tunnels only".into(),
                    tabs: vec![],
                    active: None,
                    forwards: vec![selected],
                },
            )
            .await
            .unwrap();
            let tunnels = workspaces_open(
                workspace_request(local.clone(), store.clone()),
                tunnel_only.id.clone(),
            )
            .await
            .unwrap();
            assert!(tunnels.tabs.is_empty());
            assert_eq!(tunnels.active, None);
            assert_eq!(tunnels.forwards.len(), 1);
            workspaces_delete(workspace_request(local.clone(), store.clone()), tunnel_only.id)
                .await
                .unwrap();
            workspaces_delete(workspace_request(local, store.clone()), saved.id).await.unwrap();
            assert!(store.recent_sessions(10).unwrap().is_empty());
        });
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn saved_and_temporary_tunnel_intents_use_only_the_bound_store() {
        use scoplen_client_core::forward_manager::{
            ForwardDefinition, ForwardManager, ForwardPhase, ForwardSource, ForwardStartIntent,
        };
        use scoplen_client_core::inventory::{
            ForwardInput, ForwardKindInput, Inventory, NewHost, SignIn,
        };

        let directory = tempfile::tempdir().unwrap();
        tauri::async_runtime::block_on(async {
            let local = Arc::new(LocalData::start(directory.path(), None).unwrap());
            local.create("native tunnel fixture").unwrap();
            let store = local.store().unwrap();
            let inventory = Inventory::new(store.clone());
            let host = inventory
                .add_host(NewHost {
                    name: Some("Native tunnel fixture".into()),
                    address: "host.example".into(),
                    port: Some(22),
                    username: "operator".into(),
                    sign_in: SignIn::KeyboardInteractive,
                })
                .unwrap();
            let forward = inventory
                .create_forward(ForwardInput {
                    name: "Saved native tunnel".into(),
                    kind: ForwardKindInput::Dynamic,
                    bind_address: "127.0.0.1".into(),
                    bind_port: 1080,
                    target_host: None,
                    target_port: None,
                    profile: None,
                })
                .unwrap();
            let intents = [
                ForwardStartIntent::Saved {
                    forward_id: forward.id.clone(),
                    profile_id: host.logins[0].id.clone(),
                },
                ForwardStartIntent::Temporary {
                    profile_id: host.logins[0].id.clone(),
                    definition: ForwardDefinition::Dynamic {
                        name: "Temporary native tunnel".into(),
                        bind_address: "127.0.0.1".into(),
                        bind_port: 1081,
                    },
                },
            ];
            let request = workspace_request(local.clone(), store.clone());
            let manager = ForwardManager::default();
            for intent in &intents {
                let run = request
                    .with_store(|store| manager.start(store.clone(), intent.clone(), |_| {}))
                    .unwrap()
                    .unwrap();
                assert_eq!(run.phase, ForwardPhase::Preparing);
                match intent {
                    ForwardStartIntent::Saved { forward_id, .. } => assert_eq!(
                        run.configuration.source(),
                        &ForwardSource::Saved { forward_id: forward_id.clone() }
                    ),
                    ForwardStartIntent::Temporary { .. } => {
                        assert_eq!(run.configuration.source(), &ForwardSource::Temporary)
                    }
                }
            }
            manager.stop_all().await.unwrap();
            assert_eq!(inventory.forwards_objects().unwrap().len(), 1);
            let unbound = Arc::new(
                Store::open(
                    &directory.path().join("unbound.db"),
                    &scoplen_crypto::LocalDatabaseKey::new([3; 32]),
                )
                .unwrap(),
            );
            let unbound_request = workspace_request(local, unbound.clone());
            for intent in intents {
                assert!(
                    unbound_request
                        .with_store(|store| manager.start(store.clone(), intent, |_| {}))
                        .is_none()
                );
            }
            assert!(manager.list(&unbound).unwrap().is_empty());
        });
    }

    #[test]
    fn stop_before_dispatch_and_unknown_stop_cannot_cancel_another_run() {
        let profiles = Arc::new(NativeProfiles::default());
        profiles.cancel_operation(Some("not-dispatched"));
        assert!(
            matches!(profiles.register_operation("not-dispatched".into()), Err(error) if error == "cancelled")
        );
        let current = profiles.register_operation("current".into()).unwrap();
        profiles.cancel_operation(Some("another"));
        current.check().unwrap();
        profiles.cancel_operation(Some("current"));
        assert_eq!(current.check().unwrap_err(), "cancelled");
        assert!(profiles.register_operation("parallel".into()).is_err());
        drop(current);
        profiles.register_operation("next".into()).unwrap().check().unwrap();
    }

    #[test]
    fn close_cancels_active_work_and_switching_rejects_new_work() {
        let profiles = Arc::new(NativeProfiles::default());
        let current = profiles.register_operation("current".into()).unwrap();
        profiles.cancel_operation(None);
        assert_eq!(current.check().unwrap_err(), "cancelled");
        drop(current);
        profiles.state.lock().unwrap().switching = true;
        assert!(
            matches!(profiles.register_operation("next".into()), Err(error) if error == "busy")
        );
        profiles.end_switch();
        profiles.register_operation("next".into()).unwrap().check().unwrap();
    }

    #[test]
    fn profile_drain_is_bounded_and_wakes_when_original_requests_finish() {
        let profiles = Arc::new(NativeProfiles::default());
        profiles.state.lock().unwrap().active = 1;
        assert_eq!(
            profiles.wait_drained_until(std::time::Instant::now()).unwrap_err(),
            "finishNativeDialog"
        );
        let worker = {
            let profiles = profiles.clone();
            std::thread::spawn(move || {
                let mut state = profiles.state.lock().unwrap();
                state.active = 0;
                profiles.drained.notify_all();
            })
        };
        profiles
            .wait_drained_until(std::time::Instant::now() + std::time::Duration::from_secs(1))
            .unwrap();
        worker.join().unwrap();
    }
}
