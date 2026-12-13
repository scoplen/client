// SPDX-License-Identifier: Apache-2.0

//! Typed inventory commands. The implementation stays in
//! `scoplen-client-core`; this module only supplies process state and IPC
//! adapters.

use crate::events::{SessionChangeKind, SessionChanged};
use crate::profile_context::ProfileRequest as LocalDataState;
use scoplen_client_core::inventory::{
    AccessProfileInput, AccessProfileSummary, AddHostError, Areas, CredentialInput,
    CredentialSummary, Deletion, DeletionStore, EditHost, EditHostError, Failure, ForwardInput,
    ForwardSummary, GroupError, GroupInput, GroupSummary, HostDetails, HostSource, HostSummary,
    Inventory, NewHost, ObjectEditError, OpenSshExportChoice, OpenSshExportError,
    OpenSshExportPreview, OpenSshExportResult, OpenSshImportChoice, OpenSshImportError,
    OpenSshImportPreview, OpenSshImportResult, QuickConnectError, QuickConnectTarget,
    RecentSession, RecentSessionKind, RecentSessionOutcome, ReconnectTarget, RouteInput,
    RouteSummary, SessionError, parse_quick_connect,
};
use tauri_specta::Event as _;

/// Read bounded local output explicitly; this command never starts SSH.
#[tauri::command]
#[specta::specta]
pub async fn session_saved_output(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    session_id: String,
) -> Result<
    scoplen_client_core::inventory::SavedTerminalOutput,
    scoplen_client_core::terminal_output::SavedOutputError,
> {
    local
        .with_store(|store| {
            Inventory::with_deletions(store.clone(), state.deletions(local.generation()))
                .saved_terminal_output(session_id)
        })
        .unwrap_or(Err(scoplen_client_core::terminal_output::SavedOutputError::Unavailable))
}

/// Process-local undo state shared by inventory command calls.
#[derive(Clone, Default)]
pub struct InventoryState {
    deletions: std::sync::Arc<std::sync::Mutex<(String, DeletionStore)>>,
}

impl InventoryState {
    fn deletions(&self, generation: String) -> DeletionStore {
        let mut state = self.deletions.lock().unwrap_or_else(|error| error.into_inner());
        if state.0 != generation {
            *state = (generation, DeletionStore::default());
        }
        state.1.clone()
    }
}

fn facade(local: &LocalDataState, state: &InventoryState) -> Result<Inventory, Failure> {
    let store = local
        .store()
        .ok_or_else(|| Failure::Failed { reference: "local data is locked".into() })?;
    Ok(Inventory::with_deletions(store, state.deletions(local.generation())))
}

async fn blocking<T>(
    operation: impl FnOnce() -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure>
where
    T: Send + 'static,
{
    tauri::async_runtime::spawn_blocking(operation)
        .await
        .map_err(|error| Failure::Failed { reference: error.to_string() })?
}

async fn blocking_add<T>(
    operation: impl FnOnce() -> Result<T, AddHostError> + Send + 'static,
) -> Result<T, AddHostError>
where
    T: Send + 'static,
{
    tauri::async_runtime::spawn_blocking(operation)
        .await
        .map_err(|error| AddHostError::Failed { reference: error.to_string() })?
}

async fn blocking_session<T>(
    operation: impl FnOnce() -> Result<T, SessionError> + Send + 'static,
) -> Result<T, SessionError>
where
    T: Send + 'static,
{
    tauri::async_runtime::spawn_blocking(operation)
        .await
        .map_err(|error| SessionError::Failed { reference: error.to_string() })?
}

/// Returns which inventory areas have content.
#[tauri::command]
#[specta::specta]
pub async fn inventory_areas(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
) -> Result<Areas, Failure> {
    let inventory = facade(&local, &state)?;
    blocking(move || inventory.areas()).await
}

/// Lists groups with live-host counts.
#[tauri::command]
#[specta::specta]
pub async fn inventory_groups(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
) -> Result<Vec<GroupSummary>, Failure> {
    let inventory = facade(&local, &state)?;
    blocking(move || inventory.groups()).await
}

/// Lists hosts from a source, filtered by the optional query.
#[tauri::command]
#[specta::specta]
pub async fn inventory_hosts(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    source: HostSource,
    query: String,
) -> Result<Vec<HostSummary>, Failure> {
    let inventory = facade(&local, &state)?;
    blocking(move || inventory.hosts(source, query)).await
}

/// Interpret literal quick connection fields without opening or saving a connection.
#[tauri::command]
#[specta::specta]
pub fn inventory_parse_quick_connect(
    _local: LocalDataState,
    text: String,
) -> Result<QuickConnectTarget, QuickConnectError> {
    parse_quick_connect(&text)
}

/// Lists the newest live entries in the device-local Recent session history.
#[tauri::command]
#[specta::specta]
pub async fn inventory_recent_sessions(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
) -> Result<Vec<RecentSession>, Failure> {
    let inventory = facade(&local, &state)?;
    blocking(move || inventory.recent_sessions()).await
}

/// Records that a real connection owner opened a device-local session.
#[tauri::command]
#[specta::specta]
pub async fn session_open(
    app: tauri::AppHandle,
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    profile_id: String,
    kind: RecentSessionKind,
) -> Result<RecentSession, SessionError> {
    let inventory = facade_session(&local, &state)?;
    let opened = blocking_session(move || inventory.open_session(profile_id, kind)).await?;
    let _ = SessionChanged {
        profile_generation: local.generation(),
        session_id: opened.id.clone(),
        change: SessionChangeKind::Opened,
    }
    .emit(&app);
    Ok(opened)
}

/// Records the outcome reported by a real connection owner.
#[tauri::command]
#[specta::specta]
pub async fn session_close(
    app: tauri::AppHandle,
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    session_id: String,
    outcome: RecentSessionOutcome,
) -> Result<(), SessionError> {
    let inventory = facade_session(&local, &state)?;
    let event_session_id = session_id.clone();
    blocking_session(move || inventory.close_session(session_id, outcome)).await?;
    let _ = SessionChanged {
        profile_generation: local.generation(),
        session_id: event_session_id,
        change: SessionChangeKind::Closed,
    }
    .emit(&app);
    Ok(())
}

/// Resolves an ended terminal session to its current login without opening a connection.
#[tauri::command]
#[specta::specta]
pub async fn session_reconnect(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    session_id: String,
) -> Result<ReconnectTarget, SessionError> {
    let inventory = facade_session(&local, &state)?;
    blocking_session(move || inventory.reconnect_session(session_id)).await
}

/// Forgets one ended session and its saved local scrollback.
#[tauri::command]
#[specta::specta]
pub async fn session_forget(
    app: tauri::AppHandle,
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    session_id: String,
) -> Result<(), SessionError> {
    let inventory = facade_session(&local, &state)?;
    blocking_session({
        let session_id = session_id.clone();
        move || inventory.forget_session(session_id)
    })
    .await?;
    let _ = SessionChanged {
        profile_generation: local.generation(),
        session_id,
        change: SessionChangeKind::Forgotten,
    }
    .emit(&app);
    Ok(())
}

fn facade_session(
    local: &LocalDataState,
    state: &InventoryState,
) -> Result<Inventory, SessionError> {
    let store = local
        .store()
        .ok_or_else(|| SessionError::Failed { reference: "local data is locked".into() })?;
    Ok(Inventory::with_deletions(store, state.deletions(local.generation())))
}

/// Reads one host and its logins.
#[tauri::command]
#[specta::specta]
pub async fn inventory_host(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
) -> Result<Option<HostDetails>, Failure> {
    let inventory = facade(&local, &state)?;
    blocking(move || inventory.host(id)).await
}

/// Creates a host, credential, and default login as one operation.
#[tauri::command]
#[specta::specta]
pub async fn inventory_add_host(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    host: NewHost,
) -> Result<HostDetails, AddHostError> {
    let vault = local
        .account_context()
        .ok()
        .and_then(|(_, lease)| lease.account())
        .map(|account| account.personal_vault_id);
    let store = local
        .store()
        .ok_or_else(|| AddHostError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    blocking_add(move || match vault {
        Some(vault) => inventory.add_personal_host(host, vault),
        None => inventory.add_host(host),
    })
    .await
}

/// Changes a host's favorite marker.
#[tauri::command]
#[specta::specta]
pub async fn inventory_set_favorite(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
    favorite: bool,
) -> Result<(), Failure> {
    let inventory = facade(&local, &state)?;
    blocking(move || inventory.set_favorite(id, favorite)).await
}

/// Updates host metadata, tags, and group memberships in one core operation.
#[tauri::command]
#[specta::specta]
pub async fn inventory_update_host(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
    host: EditHost,
) -> Result<HostDetails, EditHostError> {
    let store = local
        .store()
        .ok_or_else(|| EditHostError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.update_host(id, host))
        .await
        .map_err(|error| EditHostError::Failed { reference: error.to_string() })?
}

/// Creates a host group.
#[tauri::command]
#[specta::specta]
pub async fn inventory_create_group(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    group: GroupInput,
) -> Result<GroupSummary, GroupError> {
    let inventory = facade(&local, &state)
        .map_err(|error| GroupError::Failed { reference: error.to_string() })?;
    tauri::async_runtime::spawn_blocking(move || inventory.create_group(group))
        .await
        .map_err(|error| GroupError::Failed { reference: error.to_string() })?
}

/// Updates a host group name and parent.
#[tauri::command]
#[specta::specta]
pub async fn inventory_update_group(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
    group: GroupInput,
) -> Result<GroupSummary, GroupError> {
    let inventory = facade(&local, &state)
        .map_err(|error| GroupError::Failed { reference: error.to_string() })?;
    tauri::async_runtime::spawn_blocking(move || inventory.update_group(id, group))
        .await
        .map_err(|error| GroupError::Failed { reference: error.to_string() })?
}

/// Lists independent access profiles with redacted references.
#[tauri::command]
#[specta::specta]
pub async fn inventory_access_profiles(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
) -> Result<Vec<AccessProfileSummary>, ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.access_profiles())
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Lists saved tunnels that can be attached to an access profile.
#[tauri::command]
#[specta::specta]
pub async fn inventory_forwards(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
) -> Result<Vec<ForwardSummary>, ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.forwards_objects())
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Saves a Local TCP or Dynamic SOCKS definition without starting it.
#[tauri::command]
#[specta::specta]
pub async fn inventory_create_forward(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    forward: ForwardInput,
) -> Result<ForwardSummary, ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.create_forward(forward))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Replaces saved endpoints without changing a live run.
#[tauri::command]
#[specta::specta]
pub async fn inventory_update_forward(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
    forward: ForwardInput,
) -> Result<ForwardSummary, ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.update_forward(id, forward))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Removes an unreferenced saved definition, preserving a live run's snapshot.
#[tauri::command]
#[specta::specta]
pub async fn inventory_delete_forward(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
) -> Result<(), ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.delete_forward(id))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Creates an independent access profile.
#[tauri::command]
#[specta::specta]
pub async fn inventory_create_access_profile(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    profile: AccessProfileInput,
) -> Result<AccessProfileSummary, ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.create_access_profile(profile))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Replaces an independent access profile.
#[tauri::command]
#[specta::specta]
pub async fn inventory_update_access_profile(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
    profile: AccessProfileInput,
) -> Result<AccessProfileSummary, ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.update_access_profile(id, profile))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Deletes an independent access profile after reference checks.
#[tauri::command]
#[specta::specta]
pub async fn inventory_delete_access_profile(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
) -> Result<(), ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.delete_access_profile(id))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Restores the tombstoned host that leaves an access profile orphaned.
#[tauri::command]
#[specta::specta]
pub async fn inventory_restore_orphaned_host(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
) -> Result<(), ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.restore_orphaned_host(id))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Restores a tombstoned user-owned object that another live object references.
#[tauri::command]
#[specta::specta]
pub async fn inventory_restore_orphaned_object(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
) -> Result<(), ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.restore_orphaned_object(id))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Lists redacted independent credentials.
#[tauri::command]
#[specta::specta]
pub async fn inventory_credentials(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
) -> Result<Vec<CredentialSummary>, ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.credentials_objects())
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Creates a redacted independent credential.
#[tauri::command]
#[specta::specta]
pub async fn inventory_create_credential(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    credential: CredentialInput,
) -> Result<CredentialSummary, ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.create_credential(credential))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Replaces a redacted independent credential.
#[tauri::command]
#[specta::specta]
pub async fn inventory_update_credential(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
    credential: CredentialInput,
) -> Result<CredentialSummary, ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.update_credential(id, credential))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Deletes an independent credential after reference checks.
#[tauri::command]
#[specta::specta]
pub async fn inventory_delete_credential(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
) -> Result<(), ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.delete_credential(id))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Lists independent routes.
#[tauri::command]
#[specta::specta]
pub async fn inventory_routes(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
) -> Result<Vec<RouteSummary>, ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.routes_objects())
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Creates an independent route.
#[tauri::command]
#[specta::specta]
pub async fn inventory_create_route(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    route: RouteInput,
) -> Result<RouteSummary, ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.create_route(route))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Replaces an independent route.
#[tauri::command]
#[specta::specta]
pub async fn inventory_update_route(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
    route: RouteInput,
) -> Result<RouteSummary, ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.update_route(id, route))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Deletes an independent route after reference checks.
#[tauri::command]
#[specta::specta]
pub async fn inventory_delete_route(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
) -> Result<(), ObjectEditError> {
    let store = local
        .store()
        .ok_or_else(|| ObjectEditError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.delete_route(id))
        .await
        .map_err(|error| ObjectEditError::Failed { reference: error.to_string() })?
}

/// Tombstones a host and returns a short-lived undo token.
#[tauri::command]
#[specta::specta]
pub async fn inventory_delete_host(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    id: String,
) -> Result<Deletion, Failure> {
    let inventory = facade(&local, &state)?;
    blocking(move || inventory.delete_host(id)).await
}

/// Restores a deletion made by this running desktop process.
#[tauri::command]
#[specta::specta]
pub async fn inventory_undo_delete(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    token: String,
) -> Result<(), Failure> {
    let inventory = facade(&local, &state)?;
    blocking(move || inventory.undo_delete(token)).await
}

/// Reads an OpenSSH config and explicit identity choices without modifying
/// the source file or local store.
#[tauri::command]
#[specta::specta]
pub async fn inventory_preview_open_ssh_config(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    path: String,
    choices: Option<Vec<OpenSshImportChoice>>,
) -> Result<OpenSshImportPreview, OpenSshImportError> {
    let store = local
        .store()
        .ok_or_else(|| OpenSshImportError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || {
        inventory.preview_open_ssh_config_with_choices(path, choices.unwrap_or_default())
    })
    .await
    .map_err(|error| OpenSshImportError::Failed { reference: error.to_string() })?
}

/// Atomically creates or updates the reviewed source inventory.
#[tauri::command]
#[specta::specta]
pub async fn inventory_import_open_ssh_config(
    local: LocalDataState,
    state: tauri::State<'_, InventoryState>,
    preview: OpenSshImportPreview,
) -> Result<OpenSshImportResult, OpenSshImportError> {
    let store = local
        .store()
        .ok_or_else(|| OpenSshImportError::Failed { reference: "local data is locked".into() })?;
    let inventory = Inventory::with_deletions(store, state.deletions(local.generation()));
    tauri::async_runtime::spawn_blocking(move || inventory.import_open_ssh_config(preview))
        .await
        .map_err(|error| OpenSshImportError::Failed { reference: error.to_string() })?
}

/// Review all compatible saved Logins without exporting secrets or changing inventory.
#[tauri::command]
#[specta::specta]
pub async fn inventory_preview_open_ssh_export(
    local: LocalDataState,
    choices: Option<Vec<OpenSshExportChoice>>,
) -> Result<OpenSshExportPreview, OpenSshExportError> {
    tauri::async_runtime::spawn_blocking(move || {
        local
            .with_store(|store| {
                Inventory::new(store.clone()).preview_open_ssh_export(choices.unwrap_or_default())
            })
            .unwrap_or(Err(OpenSshExportError::ContextChanged))
    })
    .await
    .map_err(|_| OpenSshExportError::ContextChanged)?
}

/// Choose a parent folder and write the reviewed standard configuration to a fresh child.
#[tauri::command]
#[specta::specta]
pub async fn inventory_export_open_ssh_config(
    local: LocalDataState,
    app: tauri::AppHandle,
    preview: OpenSshExportPreview,
    locale: scoplen_client_core::locale::Locale,
) -> Result<Option<OpenSshExportResult>, OpenSshExportError> {
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt as _;
        let title = match locale {
            scoplen_client_core::locale::Locale::En => "Choose OpenSSH export parent folder",
            scoplen_client_core::locale::Locale::ZhHans => "选择 OpenSSH 导出的父文件夹",
        };
        if local.store().is_none() {
            return Err(OpenSshExportError::ContextChanged);
        }
        let Some(parent) = app.dialog().file().set_title(title).blocking_pick_folder() else {
            return Ok(None);
        };
        let parent = parent.into_path().map_err(|_| OpenSshExportError::InvalidSelection)?;
        local
            .with_store(|store| {
                Inventory::new(store.clone()).export_open_ssh_config(preview, parent).map(Some)
            })
            .unwrap_or(Err(OpenSshExportError::ContextChanged))
    })
    .await
    .map_err(|_| OpenSshExportError::ContextChanged)?
}

/// Opens the conventional `~/.ssh/config` import picker. Cancellation returns `null`.
#[tauri::command]
#[specta::specta]
pub async fn choose_open_ssh_config(
    _context: crate::profile_context::ProfileRequest,
    app: tauri::AppHandle,
) -> Result<Option<String>, Failure> {
    let path = tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt as _;
        app.dialog()
            .file()
            .set_title("Choose an OpenSSH configuration")
            .add_filter("OpenSSH config", &["", "conf"])
            .blocking_pick_file()
    })
    .await
    .map_err(|error| Failure::Failed { reference: error.to_string() })?;
    Ok(path.and_then(|path| path.into_path().ok()).map(|path| path.to_string_lossy().into_owned()))
}

/// Opens the native private-key file picker; `null` means cancellation.
#[tauri::command]
#[specta::specta]
pub async fn choose_key_file(
    _context: crate::profile_context::ProfileRequest,
    app: tauri::AppHandle,
) -> Result<Option<String>, Failure> {
    let path = tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt as _;
        app.dialog()
            .file()
            .set_title("Choose a private key")
            .add_filter("OpenSSH private key", &["", "key", "pem"])
            .blocking_pick_file()
    })
    .await
    .map_err(|error| Failure::Failed { reference: error.to_string() })?;
    Ok(path.and_then(|path| path.into_path().ok()).map(|path| path.to_string_lossy().into_owned()))
}
