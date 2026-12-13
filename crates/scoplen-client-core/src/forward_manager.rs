// SPDX-License-Identifier: Apache-2.0

//! Explicit TCP and SOCKS tunnels with Rust-owned preparation, listeners and peer lifetimes.

use std::{
    collections::BTreeMap,
    future::pending,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use scoplen_ssh::{ClientChannel, ClientError, SocksReply};
use serde::{Deserialize, Serialize};
use specta::Type;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
};
use uuid::Uuid;

use crate::{
    connection::{
        SshConnection,
        preparation::{
            PreparationContext, PreparationControl, PreparationEvent, PreparationPlan,
            PreparationResponse, prepare_resolved_connection, resolve_preparation_plan,
        },
    },
    repository::{AccessProfile, Forward, ForwardKind, Repository, Route, RouteChoice, RouteKind},
    store::Store,
};

mod attached;
mod incoming;
mod remote;
#[cfg(test)]
pub(crate) use remote::hold_resolution;
mod socks;

pub(crate) use attached::{AttachedForwardLease, AttachedForwardSelection, AttachedForwardState};
pub use attached::{ForwardAttachment, SessionForwardSnapshot};
pub(crate) use incoming::{IncomingForwardingService, IncomingForwardingState};

/// Maximum live tunnels, including preparation and shutdown.
pub const MAX_RUNNING_FORWARDS: usize = 16;
/// Maximum admitted peers, including negotiation, name resolution and connection attempts.
pub const MAX_FORWARD_PEERS: usize = 32;
/// Maximum retained completed tunnel snapshots.
pub const MAX_COMPLETED_FORWARDS: usize = 32;
const OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(35);
const PUBLISH_INTERVAL: Duration = Duration::from_millis(250);
const COPY_BUFFER: usize = 32 * 1024;

/// The inventory source of an independent run. Temporary runs have only their runtime id.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ForwardSource {
    /// An actual saved Forward.
    Saved {
        /// Saved definition identity.
        forward_id: String,
    },
    /// An unsaved definition retained only by this process-local run.
    Temporary,
}

/// Explicitly start a saved or unsaved tunnel through the same preparation and owner.
#[derive(Clone, Debug, Deserialize, Serialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ForwardStartIntent {
    /// Resolve the current saved definition.
    Saved {
        /// Saved Forward identity.
        forward_id: String,
        /// Explicitly selected current Login.
        profile_id: String,
    },
    /// Use the submitted definition without creating inventory.
    Temporary {
        /// Explicitly selected current Login.
        profile_id: String,
        /// Mode-specific endpoints captured for this run.
        definition: ForwardDefinition,
    },
}

/// Mode-specific unsaved configuration, with no persistent identity or default Login.
#[derive(Clone, Debug, Deserialize, Serialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
#[allow(missing_docs)]
pub enum ForwardDefinition {
    /// A local TCP listener reaching a remote TCP target.
    Local {
        name: String,
        bind_address: String,
        bind_port: u16,
        target_host: String,
        target_port: u16,
    },
    /// A requested remote TCP listener reaching a local TCP target.
    Remote {
        name: String,
        bind_address: String,
        bind_port: u16,
        target_host: String,
        target_port: u16,
    },
    /// An unauthenticated local SOCKS4/4a/5 CONNECT proxy.
    Dynamic { name: String, bind_address: String, bind_port: u16 },
}

/// Immutable endpoints selected for one explicit execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ForwardConfiguration {
    /// A fixed TCP destination reached through the selected Login.
    Local {
        /// Saved or temporary source of this run.
        source: ForwardSource,
        /// Display label captured at Start.
        name: String,
        /// Explicitly selected existing Login.
        profile_id: String,
        /// Login identity from the immutable preparation plan.
        login: PreparationContext,
        /// Exact IPv4 or IPv6 listening address captured at Start.
        bind_address: String,
        /// Exact nonzero local port captured at Start.
        bind_port: u16,
        /// Exact remote target, resolved by the SSH server.
        target_host: String,
        /// Exact nonzero remote target port.
        target_port: u16,
    },
    /// A requested remote TCP listener reaching one fixed destination on this client.
    Remote {
        /// Saved or temporary source of this run.
        source: ForwardSource,
        /// Display label captured at Start.
        name: String,
        /// Explicitly selected existing Login.
        profile_id: String,
        /// Login identity from the immutable preparation plan.
        login: PreparationContext,
        /// Exact requested remote IPv4 or IPv6 address; server policy controls actual scope.
        bind_address: String,
        /// Exact nonzero requested remote port.
        bind_port: u16,
        /// Exact local target, resolved by this client.
        target_host: String,
        /// Exact nonzero local target port.
        target_port: u16,
    },
    /// An unauthenticated SOCKS4/4a/5 CONNECT proxy through the selected Login.
    Dynamic {
        /// Saved or temporary source of this run.
        source: ForwardSource,
        /// Display label captured at Start.
        name: String,
        /// Explicitly selected existing Login.
        profile_id: String,
        /// Login identity from the immutable preparation plan.
        login: PreparationContext,
        /// Exact IPv4 or IPv6 listening address captured at Start.
        bind_address: String,
        /// Exact nonzero local port captured at Start.
        bind_port: u16,
    },
}

impl ForwardConfiguration {
    /// The saved definition or process-local temporary source of this execution.
    #[must_use]
    pub fn source(&self) -> &ForwardSource {
        match self {
            Self::Local { source, .. }
            | Self::Remote { source, .. }
            | Self::Dynamic { source, .. } => source,
        }
    }

    /// The fixed readable Login identity for this execution.
    #[must_use]
    pub fn login(&self) -> &PreparationContext {
        match self {
            Self::Local { login, .. }
            | Self::Remote { login, .. }
            | Self::Dynamic { login, .. } => login,
        }
    }

    fn bind(&self) -> (&str, u16) {
        match self {
            Self::Local { bind_address, bind_port, .. }
            | Self::Remote { bind_address, bind_port, .. }
            | Self::Dynamic { bind_address, bind_port, .. } => (bind_address, *bind_port),
        }
    }
}

/// State of an independent tunnel, never inferred from an open terminal.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum ForwardPhase {
    /// Resolving the saved Login and completing trust and authentication.
    Preparing,
    /// The local listener is active or the requested remote listener was acknowledged.
    Listening,
    /// New peers and prompt replies are fenced while owned resources settle.
    Stopping,
    /// Explicitly stopped and all owned resources released.
    Stopped,
    /// Execution ended with an issue; `last_issue` identifies unconfirmed remote cleanup.
    Failed,
}

impl ForwardPhase {
    fn live(self) -> bool {
        matches!(self, Self::Preparing | Self::Listening | Self::Stopping)
    }
}

/// Fixed failure categories; native errors and connection secrets are never exposed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Type, thiserror::Error)]
#[serde(rename_all = "camelCase")]
pub enum ForwardIssue {
    /// This definition cannot share a terminal's authenticated transport.
    #[error("this tunnel kind cannot run with the terminal; start it independently")]
    UnsupportedDefinition,
    /// Fields or identifiers are invalid for this tunnel mode.
    #[error("enter valid tunnel endpoints and select a Login")]
    InvalidConfiguration,
    /// The saved tunnel or selected Login no longer exists.
    #[error("the saved tunnel or Login is no longer available")]
    NotFound,
    /// That saved definition already owns a live execution.
    #[error("this tunnel is already running or stopping")]
    AlreadyRunning,
    /// Live execution capacity is reserved before any network operation.
    #[error("stop another tunnel before starting this one")]
    CapacityReached,
    /// Local storage, manager state or the asynchronous runtime is unavailable.
    #[error("tunnel management is unavailable")]
    Unavailable,
    /// A run, prompt or store identity has been replaced or completed.
    #[error("this tunnel action has expired")]
    Expired,
    /// Existing SSH preparation rejected the configuration, trust or authentication.
    #[error("SSH preparation failed; check the selected Login and connect again")]
    PreparationFailed,
    /// The listening endpoint could not be admitted or its listener failed.
    #[error("the listening endpoint is unavailable")]
    ListenFailed,
    /// The remote listener request was not acknowledged within its complete budget.
    #[error("the remote listener request timed out")]
    ListenTimedOut,
    /// The SSH event loop or transport ended.
    #[error("the SSH connection ended; start the tunnel again")]
    ConnectionLost,
    /// One admitted peer's target connection was refused.
    #[error("a target connection was refused")]
    TargetRejected,
    /// One admitted peer's complete target setup exhausted its budget.
    #[error("a target connection timed out")]
    TargetTimedOut,
    /// One peer sent an invalid or unsupported SOCKS negotiation.
    #[error("a SOCKS connection was rejected")]
    HandshakeRejected,
    /// One peer did not finish SOCKS negotiation within its complete budget.
    #[error("a SOCKS connection did not finish negotiation in time")]
    HandshakeTimedOut,
    /// A delivered reverse channel did not match this run's authorized TCP endpoint.
    #[error("an unexpected tunnel connection was rejected")]
    PeerRejected,
    /// An excess observed peer was closed before target admission.
    #[error("the tunnel has reached its connection limit")]
    PeerLimitReached,
    /// One peer failed while copying bytes; other peers remain independent.
    #[error("a tunnel connection ended before copying completed")]
    PeerIo,
    /// Owned shutdown could not be confirmed within its complete-chain budget.
    #[error("tunnel shutdown could not be confirmed")]
    ShutdownFailed,
}

/// Display-safe execution state. Full-width counters are decimal strings for JavaScript.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ForwardSnapshot {
    /// Fresh execution identity; an earlier run can never control a later one.
    pub run_id: String,
    /// Terminal transport owning this run; absent for an independent tunnel.
    pub attachment: Option<ForwardAttachment>,
    /// Immutable forwarding configuration captured at Start.
    pub configuration: ForwardConfiguration,
    /// Current Rust-owned phase.
    pub phase: ForwardPhase,
    /// Latest preparation state, including any current one-use prompt.
    pub preparation: Option<PreparationEvent>,
    /// Actual local bound socket; remote listener scope is not reported by SSH.
    pub bound_address: Option<String>,
    /// Negotiating, resolving, connecting and copying peers, bounded by `MAX_FORWARD_PEERS`.
    pub active_connections: u32,
    /// Application bytes successfully written toward SSH.
    pub uploaded_bytes: String,
    /// Application bytes successfully written from SSH to the local socket.
    pub downloaded_bytes: String,
    /// Observed peers rejected by endpoint policy, target admission, capacity or I/O failure.
    pub rejected_connections: String,
    /// Latest fixed issue category; no remote payload or native error text.
    pub last_issue: Option<ForwardIssue>,
    /// Strictly increasing per-run snapshot revision.
    pub revision: String,
}

type Observer = Arc<dyn Fn(ForwardSnapshot) + Send + Sync>;

struct State {
    snapshot: ForwardSnapshot,
    revision: u64,
}

struct Run {
    store: Weak<Store>,
    configuration: ForwardConfiguration,
    state: Mutex<State>,
    control: PreparationControl,
    stop: watch::Sender<bool>,
    finished: watch::Sender<bool>,
    active: AtomicU32,
    uploaded: AtomicU64,
    downloaded: AtomicU64,
    rejected: AtomicU64,
    peer_issue: Mutex<Option<ForwardIssue>>,
    observer: Mutex<Option<Observer>>,
    explicit_stops: Option<Arc<Mutex<std::collections::BTreeSet<Uuid>>>>,
}

impl Run {
    fn snapshot(&self) -> Result<ForwardSnapshot, ForwardIssue> {
        let state = self.state.lock().map_err(|_| ForwardIssue::Unavailable)?;
        Ok(state.snapshot.clone())
    }

    fn update(&self, change: impl FnOnce(&mut ForwardSnapshot)) {
        let snapshot = {
            let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let previous = state.snapshot.clone();
            if let Some(issue) =
                self.peer_issue.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
            {
                state.snapshot.last_issue = Some(issue);
            }
            change(&mut state.snapshot);
            state.snapshot.active_connections = self.active.load(Ordering::Acquire);
            state.snapshot.uploaded_bytes = self.uploaded.load(Ordering::Acquire).to_string();
            state.snapshot.downloaded_bytes = self.downloaded.load(Ordering::Acquire).to_string();
            state.snapshot.rejected_connections = self.rejected.load(Ordering::Acquire).to_string();
            if state.snapshot == previous {
                return;
            }
            state.revision = state.revision.saturating_add(1);
            state.snapshot.revision = state.revision.to_string();
            state.snapshot.clone()
        };
        let observer = {
            let mut observer =
                self.observer.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if snapshot.phase.live() { observer.clone() } else { observer.take() }
        };
        if let Some(observer) = observer {
            observer(snapshot);
        }
    }

    fn prepare(&self, event: PreparationEvent) {
        self.update(|snapshot| {
            if snapshot.phase == ForwardPhase::Preparing {
                snapshot.preparation = Some(event);
            }
        });
    }

    fn stop(&self) {
        self.update(|snapshot| {
            if snapshot.phase.live() {
                self.control.cancel();
                self.stop.send_replace(true);
                snapshot.phase = ForwardPhase::Stopping;
                snapshot.preparation = None;
            }
        });
    }

    fn peer_failed(&self, issue: ForwardIssue) {
        self.rejected.fetch_add(1, Ordering::AcqRel);
        *self.peer_issue.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(issue);
    }
}

/// Owns independent TCP and SOCKS runs when the observing interface detaches.
#[derive(Clone, Default)]
pub struct ForwardManager {
    registry: Arc<Mutex<Registry>>,
}

#[derive(Default)]
struct Registry {
    closed: bool,
    runs: BTreeMap<Uuid, Arc<Run>>,
}

impl ForwardManager {
    /// Validate and snapshot one definition, then spawn its independent owner.
    ///
    /// The observer is optional notification only: losing a renderer never stops a tunnel.
    /// `list` and `snapshot` retain pending preparation prompts for a new observer.
    pub fn start(
        &self,
        store: Arc<Store>,
        intent: ForwardStartIntent,
        emit: impl Fn(ForwardSnapshot) + Send + Sync + 'static,
    ) -> Result<ForwardSnapshot, ForwardIssue> {
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| ForwardIssue::Unavailable)?;
        let (configuration, plan) = start_configuration(&store, intent)?;
        let (run, snapshot) = self.register(&store, configuration, None, None, Arc::new(emit))?;
        let manager = self.clone();
        runtime.spawn(async move {
            let result = execute(&run, store, plan).await;
            manager.complete(&run, result);
        });
        Ok(snapshot)
    }

    fn register(
        &self,
        store: &Arc<Store>,
        configuration: ForwardConfiguration,
        attachment: Option<ForwardAttachment>,
        explicit_stops: Option<Arc<Mutex<std::collections::BTreeSet<Uuid>>>>,
        emit: Observer,
    ) -> Result<(Arc<Run>, ForwardSnapshot), ForwardIssue> {
        let mut registry = self.registry.lock().map_err(|_| ForwardIssue::Unavailable)?;
        if registry.closed {
            return Err(ForwardIssue::Unavailable);
        }
        for run in registry.runs.values() {
            let snapshot = run.snapshot()?;
            if snapshot.phase.live()
                && matches!(configuration.source(), ForwardSource::Saved { .. })
                && snapshot.configuration.source() == configuration.source()
            {
                return Err(ForwardIssue::AlreadyRunning);
            }
        }
        if registry.runs.values().filter(|run| run.snapshot().is_ok_and(|s| s.phase.live())).count()
            >= MAX_RUNNING_FORWARDS
        {
            return Err(ForwardIssue::CapacityReached);
        }
        let id = Uuid::now_v7();
        let snapshot = ForwardSnapshot {
            run_id: id.to_string(),
            attachment,
            configuration: configuration.clone(),
            phase: ForwardPhase::Preparing,
            preparation: None,
            bound_address: None,
            active_connections: 0,
            uploaded_bytes: "0".into(),
            downloaded_bytes: "0".into(),
            rejected_connections: "0".into(),
            last_issue: None,
            revision: "1".into(),
        };
        let (stop, _) = watch::channel(false);
        let (finished, _) = watch::channel(false);
        let run = Arc::new(Run {
            store: Arc::downgrade(store),
            configuration,
            state: Mutex::new(State { snapshot: snapshot.clone(), revision: 1 }),
            control: PreparationControl::default(),
            stop,
            finished,
            active: AtomicU32::new(0),
            uploaded: AtomicU64::new(0),
            downloaded: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            peer_issue: Mutex::new(None),
            observer: Mutex::new(Some(emit)),
            explicit_stops,
        });
        registry.runs.insert(id, run.clone());
        Ok((run, snapshot))
    }

    fn complete(&self, run: &Run, result: Result<(), ForwardIssue>) {
        run.update(|snapshot| {
            snapshot.preparation = None;
            snapshot.bound_address = None;
            match result {
                Ok(()) => snapshot.phase = ForwardPhase::Stopped,
                Err(issue) => {
                    snapshot.phase = ForwardPhase::Failed;
                    snapshot.last_issue = Some(issue);
                }
            }
        });
        self.prune_completed();
        run.finished.send_replace(true);
    }

    /// Check all stores, including tunnels still releasing their listeners.
    pub fn idle_for_update(&self) -> bool {
        self.registry
            .lock()
            .is_ok_and(|registry| registry.runs.values().all(|run| *run.finished.borrow()))
    }

    /// Read retained snapshots belonging to this exact open store.
    pub fn list(&self, store: &Arc<Store>) -> Result<Vec<ForwardSnapshot>, ForwardIssue> {
        self.registry
            .lock()
            .map_err(|_| ForwardIssue::Unavailable)?
            .runs
            .values()
            .filter(|run| run.store.ptr_eq(&Arc::downgrade(store)))
            .map(|run| run.snapshot())
            .collect()
    }

    /// Read one exact execution without exposing state from another open store.
    pub fn snapshot(
        &self,
        store: &Arc<Store>,
        run_id: &str,
    ) -> Result<ForwardSnapshot, ForwardIssue> {
        self.run(store, run_id)?.snapshot()
    }

    /// Reply to the existing trust, key-passphrase or Interactive preparation protocol.
    pub fn respond(
        &self,
        store: &Arc<Store>,
        run_id: &str,
        prompt_id: &str,
        response: PreparationResponse,
    ) -> Result<(), ForwardIssue> {
        let run = self.run(store, run_id)?;
        let state = run.state.lock().map_err(|_| ForwardIssue::Unavailable)?;
        if state.snapshot.phase != ForwardPhase::Preparing || *run.stop.borrow() {
            return Err(ForwardIssue::Expired);
        }
        run.control.respond(prompt_id, response).map_err(|_| ForwardIssue::Expired)
    }

    /// Fence new peers and replies, then settle this run's owned resources.
    /// Completion is reported by the retained `Stopped` or `Failed` snapshot.
    pub fn stop(&self, store: &Arc<Store>, run_id: &str) -> Result<(), ForwardIssue> {
        let run = self.run(store, run_id)?;
        let snapshot = run.snapshot()?;
        if snapshot.attachment.is_some() && !snapshot.phase.live() {
            return Err(ForwardIssue::Expired);
        }
        if let Some(stopped) = &run.explicit_stops
            && let ForwardSource::Saved { forward_id } = run.configuration.source()
        {
            stopped.lock().map_err(|_| ForwardIssue::Unavailable)?.insert(
                Uuid::parse_str(forward_id).map_err(|_| ForwardIssue::InvalidConfiguration)?,
            );
        }
        run.stop();
        Ok(())
    }

    /// Permanently fence registration before application exit, even if state is poisoned.
    /// Returns an error after cancellation when the registry was already unavailable.
    pub fn shutdown(&self) -> Result<(), ForwardIssue> {
        let (mut registry, poisoned) = match self.registry.lock() {
            Ok(registry) => (registry, false),
            Err(error) => (error.into_inner(), true),
        };
        registry.closed = true;
        if poisoned {
            for run in registry.runs.values() {
                run.control.cancel();
                run.stop.send_replace(true);
            }
            return Err(ForwardIssue::Unavailable);
        }
        Ok(())
    }

    /// Cancel every current owner before awaiting their cleanup under one 35-second budget.
    /// Store replacement may use this without permanently closing future admission.
    pub async fn stop_all(&self) -> Result<(), ForwardIssue> {
        let (runs, poisoned): (Vec<_>, _) = {
            let (registry, poisoned) = match self.registry.lock() {
                Ok(registry) => (registry, false),
                Err(error) => (error.into_inner(), true),
            };
            (registry.runs.values().cloned().collect(), poisoned)
        };
        for run in &runs {
            run.stop();
        }
        tokio::time::timeout(CLOSE_TIMEOUT, async {
            let mut shutdown_failed = false;
            for run in runs {
                let mut finished = run.finished.subscribe();
                finished
                    .wait_for(|finished| *finished)
                    .await
                    .map_err(|_| ForwardIssue::ShutdownFailed)?;
                if run.snapshot()?.last_issue == Some(ForwardIssue::ShutdownFailed) {
                    shutdown_failed = true;
                }
            }
            if shutdown_failed { Err(ForwardIssue::ShutdownFailed) } else { Ok(()) }
        })
        .await
        .map_err(|_| ForwardIssue::ShutdownFailed)??;
        if poisoned {
            return Err(ForwardIssue::Unavailable);
        }
        Ok(())
    }

    fn run(&self, store: &Arc<Store>, id: &str) -> Result<Arc<Run>, ForwardIssue> {
        let id = Uuid::parse_str(id).map_err(|_| ForwardIssue::Expired)?;
        let registry = self.registry.lock().map_err(|_| ForwardIssue::Unavailable)?;
        registry
            .runs
            .get(&id)
            .filter(|run| run.store.ptr_eq(&Arc::downgrade(store)))
            .cloned()
            .ok_or(ForwardIssue::Expired)
    }

    fn prune_completed(&self) {
        let Ok(mut registry) = self.registry.lock() else { return };
        let completed: Vec<_> = registry
            .runs
            .iter()
            .filter(|(_, run)| run.snapshot().is_ok_and(|s| !s.phase.live()))
            .map(|(id, _)| *id)
            .collect();
        let excess = completed.len().saturating_sub(MAX_COMPLETED_FORWARDS);
        for id in completed.into_iter().take(excess) {
            registry.runs.remove(&id);
        }
    }
}

pub(crate) fn start_configuration(
    store: &Store,
    intent: ForwardStartIntent,
) -> Result<(ForwardConfiguration, PreparationPlan), ForwardIssue> {
    let vault = store
        .personal_record()
        .map_err(|_| ForwardIssue::Unavailable)?
        .map(|record| record.personal_vault_id);
    let (source, profile_id, definition) = match intent {
        ForwardStartIntent::Saved { forward_id, profile_id } => {
            let id =
                Uuid::parse_str(&forward_id).map_err(|_| ForwardIssue::InvalidConfiguration)?;
            inventory_owner(store, id, vault)?;
            let forward = Repository::<Forward>::new(store)
                .get(id)
                .map_err(|_| ForwardIssue::Unavailable)?
                .ok_or(ForwardIssue::NotFound)?;
            let definition = saved_definition(forward)?;
            (ForwardSource::Saved { forward_id: id.to_string() }, profile_id, definition)
        }
        ForwardStartIntent::Temporary { profile_id, definition } => {
            (ForwardSource::Temporary, profile_id, definition)
        }
    };
    let profile = Uuid::parse_str(&profile_id).map_err(|_| ForwardIssue::InvalidConfiguration)?;
    inventory_owner(store, profile, vault)?;
    validate_definition(&definition)?;
    if Repository::<AccessProfile>::new(store)
        .get(profile)
        .map_err(|_| ForwardIssue::Unavailable)?
        .is_none()
    {
        return Err(ForwardIssue::NotFound);
    }
    let mut plan =
        resolve_preparation_plan(store, profile).map_err(|_| ForwardIssue::PreparationFailed)?;
    for (connection, credential) in plan.local_inputs() {
        for id in [connection.profile_id, connection.host_id, credential] {
            inventory_owner(store, id, vault)?;
        }
        let profile = Repository::<AccessProfile>::new(store)
            .get(connection.profile_id)
            .map_err(|_| ForwardIssue::Unavailable)?
            .ok_or(ForwardIssue::NotFound)?;
        if let RouteChoice::Route(route) = profile.route {
            inventory_owner(store, route, vault)?;
            let route = Repository::<Route>::new(store)
                .get(route)
                .map_err(|_| ForwardIssue::Unavailable)?
                .ok_or(ForwardIssue::NotFound)?;
            if let RouteKind::Socks5 { credential: Some(id), .. }
            | RouteKind::HttpConnect { credential: Some(id), .. } = route.kind
            {
                inventory_owner(store, id, vault)?;
            }
        }
    }
    plan.restrict_inventory(vault);
    let configuration = definition_configuration(source, plan.target_context().clone(), definition);
    Ok((configuration, plan))
}

fn validate_definition(definition: &ForwardDefinition) -> Result<(), ForwardIssue> {
    let (name, bind_address, bind_port, target) = match definition {
        ForwardDefinition::Local { name, bind_address, bind_port, target_host, target_port }
        | ForwardDefinition::Remote { name, bind_address, bind_port, target_host, target_port } => {
            (name, bind_address, *bind_port, Some((target_host, *target_port)))
        }
        ForwardDefinition::Dynamic { name, bind_address, bind_port } => {
            (name, bind_address, *bind_port, None)
        }
    };
    if name.trim().is_empty()
        || name.len() > scoplen_model::MAX_TEXT_BYTES
        || bind_address.parse::<IpAddr>().is_err()
        || bind_port == 0
    {
        return Err(ForwardIssue::InvalidConfiguration);
    }
    if let Some((host, port)) = target
        && (port == 0
            || host.is_empty()
            || host.len() > 1024
            || host.chars().any(|c| c.is_control() || c.is_whitespace()))
    {
        return Err(ForwardIssue::InvalidConfiguration);
    }
    Ok(())
}

fn definition_configuration(
    source: ForwardSource,
    login: PreparationContext,
    definition: ForwardDefinition,
) -> ForwardConfiguration {
    let profile_id = login.profile_id.clone();
    match definition {
        ForwardDefinition::Remote { name, bind_address, bind_port, target_host, target_port } => {
            ForwardConfiguration::Remote {
                source,
                name,
                profile_id,
                login,
                bind_address,
                bind_port,
                target_host,
                target_port,
            }
        }
        ForwardDefinition::Local { name, bind_address, bind_port, target_host, target_port } => {
            ForwardConfiguration::Local {
                source,
                name,
                profile_id,
                login,
                bind_address,
                bind_port,
                target_host,
                target_port,
            }
        }
        ForwardDefinition::Dynamic { name, bind_address, bind_port } => {
            ForwardConfiguration::Dynamic {
                source,
                name,
                profile_id,
                login,
                bind_address,
                bind_port,
            }
        }
    }
}

fn inventory_owner(store: &Store, id: Uuid, vault: Option<Uuid>) -> Result<(), ForwardIssue> {
    if store
        .object_vault(id)
        .map_err(|_| ForwardIssue::Unavailable)?
        .is_some_and(|owner| Some(owner) != vault)
    {
        return Err(ForwardIssue::NotFound);
    }
    Ok(())
}

fn saved_definition(forward: Forward) -> Result<ForwardDefinition, ForwardIssue> {
    let name = forward.name;
    let bind_address = forward.bind_address.ok_or(ForwardIssue::InvalidConfiguration)?;
    let bind_port = forward.bind_port.ok_or(ForwardIssue::InvalidConfiguration)?;
    Ok(match forward.kind {
        ForwardKind::Local => ForwardDefinition::Local {
            name,
            bind_address,
            bind_port,
            target_host: forward.target_host.ok_or(ForwardIssue::InvalidConfiguration)?,
            target_port: forward.target_port.ok_or(ForwardIssue::InvalidConfiguration)?,
        },
        ForwardKind::Remote => ForwardDefinition::Remote {
            name,
            bind_address,
            bind_port,
            target_host: forward.target_host.ok_or(ForwardIssue::InvalidConfiguration)?,
            target_port: forward.target_port.ok_or(ForwardIssue::InvalidConfiguration)?,
        },
        ForwardKind::Dynamic => ForwardDefinition::Dynamic { name, bind_address, bind_port },
    })
}

async fn execute(
    run: &Arc<Run>,
    store: Arc<Store>,
    plan: PreparationPlan,
) -> Result<(), ForwardIssue> {
    let mut stop = run.stop.subscribe();
    if *stop.borrow() {
        return Ok(());
    }
    let preparation = prepare_resolved_connection(&store, plan, &run.control, |event| {
        run.prepare(event);
        Ok(())
    });
    tokio::pin!(preparation);
    let connection = tokio::select! {
        biased;
        _ = async { let _ = stop.wait_for(|stopped| *stopped).await; } => {
            return settle_preparation(run, &mut preparation).await;
        },
        result = &mut preparation => {
            match result {
                Ok(connection) => connection,
                Err(_) if *run.stop.borrow() => return Ok(()),
                Err(_) => return Err(ForwardIssue::PreparationFailed),
            }
        }
    };
    if matches!(run.configuration, ForwardConfiguration::Remote { .. }) {
        return remote::execute(run, connection, &mut stop).await;
    }
    let mut connection = Arc::new(connection);
    let result = serve(run, &mut connection, &mut stop).await;
    let connection = Arc::try_unwrap(connection).map_err(|_| ForwardIssue::ShutdownFailed)?;
    let closed = tokio::time::timeout(CLOSE_TIMEOUT, connection.close()).await;
    match closed {
        Ok(Ok(())) => result,
        // A dead event loop may refuse the disconnect send; close still exhausts the chain.
        Ok(Err(_)) if result == Err(ForwardIssue::ConnectionLost) => result,
        _ => Err(ForwardIssue::ShutdownFailed),
    }
}

async fn settle_preparation(
    run: &Run,
    preparation: impl std::future::Future<
        Output = Result<SshConnection, crate::connection::preparation::PreparationError>,
    >,
) -> Result<(), ForwardIssue> {
    run.control.cancel();
    let cleanup = async {
        if let Ok(connection) = preparation.await {
            connection.close().await.map_err(|_| ForwardIssue::ShutdownFailed)?;
        }
        Ok(())
    };
    tokio::time::timeout(CLOSE_TIMEOUT, cleanup)
        .await
        .map_err(|_| ForwardIssue::ShutdownFailed)??;
    Ok(())
}

enum Activity {
    Stop,
    Accepted(std::io::Result<(TcpStream, SocketAddr)>),
    Peer(Option<Result<Result<PeerOutcome, ForwardIssue>, tokio::task::JoinError>>),
    Disconnected,
    UnexpectedChannel(scoplen_ssh::ForwardedChannel),
    Publish,
}

enum PeerOutcome {
    Complete,
    Negotiated(Box<socks::NegotiatedPeer>),
}

async fn serve(
    run: &Arc<Run>,
    connection: &mut Arc<SshConnection>,
    stop: &mut watch::Receiver<bool>,
) -> Result<(), ForwardIssue> {
    if *stop.borrow() {
        return Ok(());
    }
    let (bind_address, bind_port) = run.configuration.bind();
    let address = SocketAddr::new(
        bind_address.parse().map_err(|_| ForwardIssue::InvalidConfiguration)?,
        bind_port,
    );
    let listener = TcpListener::bind(address).await.map_err(|_| ForwardIssue::ListenFailed)?;
    if *stop.borrow() {
        return Ok(());
    }
    let bound = listener.local_addr().map_err(|_| ForwardIssue::ListenFailed)?.to_string();
    run.update(|snapshot| {
        if snapshot.phase == ForwardPhase::Preparing {
            snapshot.phase = ForwardPhase::Listening;
            snapshot.preparation = None;
            snapshot.bound_address = Some(bound);
        }
    });
    let mut peers = JoinSet::new();
    let publish = tokio::time::sleep(PUBLISH_INTERVAL);
    tokio::pin!(publish);
    let result = loop {
        let activity = tokio::select! {
            biased;
            _ = stop.wait_for(|stopped| *stopped) => Activity::Stop,
            result = peers.join_next(), if !peers.is_empty() => Activity::Peer(result),
            result = observe_connection(connection) => match result {
                Some(channel) => Activity::UnexpectedChannel(channel),
                None => Activity::Disconnected,
            },
            _ = &mut publish => Activity::Publish,
            result = listener.accept() => Activity::Accepted(result),
        };
        match activity {
            Activity::Stop => break Ok(()),
            Activity::Disconnected => break Err(ForwardIssue::ConnectionLost),
            Activity::UnexpectedChannel(channel) => {
                // Local forwarding never authorizes a server-initiated reverse channel.
                drop(channel);
                break Err(ForwardIssue::ConnectionLost);
            }
            Activity::Peer(Some(Ok(Err(ForwardIssue::ConnectionLost)))) => {
                break Err(ForwardIssue::ConnectionLost);
            }
            Activity::Peer(Some(Ok(Err(issue)))) => run.peer_failed(issue),
            Activity::Peer(Some(Err(_))) => break Err(ForwardIssue::PeerIo),
            Activity::Peer(Some(Ok(Ok(PeerOutcome::Negotiated(peer))))) => {
                if *stop.borrow() {
                    drop(peer);
                    break Ok(());
                }
                let connection = connection.clone();
                peers.spawn(async move {
                    socks::forward(*peer, connection).await.map(|()| PeerOutcome::Complete)
                });
            }
            Activity::Peer(_) => {}
            Activity::Publish => {
                run.update(|_| {});
                publish.as_mut().reset(tokio::time::Instant::now() + PUBLISH_INTERVAL);
            }
            Activity::Accepted(Err(_)) => break Err(ForwardIssue::ListenFailed),
            Activity::Accepted(Ok((socket, origin))) => {
                if *stop.borrow() {
                    drop(socket);
                    break Ok(());
                }
                if run.active.load(Ordering::Acquire) as usize >= MAX_FORWARD_PEERS {
                    drop(socket);
                    run.peer_failed(ForwardIssue::PeerLimitReached);
                    continue;
                }
                run.active.fetch_add(1, Ordering::AcqRel);
                let lease = PeerLease(run.clone());
                match &run.configuration {
                    ForwardConfiguration::Local { .. } => {
                        peers.spawn(peer(lease, connection.clone(), socket, origin));
                    }
                    ForwardConfiguration::Dynamic { .. } => {
                        let deadline = tokio::time::Instant::now() + socks::HANDSHAKE_TIMEOUT;
                        peers.spawn(async move {
                            socks::negotiate(lease, socket, origin, deadline)
                                .await
                                .map(|peer| PeerOutcome::Negotiated(Box::new(peer)))
                        });
                    }
                    ForwardConfiguration::Remote { .. } => {
                        break Err(ForwardIssue::InvalidConfiguration);
                    }
                }
            }
        }
    };
    drop(listener);
    peers.abort_all();
    while peers.join_next().await.is_some() {}
    run.update(|snapshot| {
        snapshot.phase = ForwardPhase::Stopping;
        snapshot.preparation = None;
        snapshot.bound_address = None;
    });
    result
}

async fn observe_connection(
    connection: &mut Arc<SshConnection>,
) -> Option<scoplen_ssh::ForwardedChannel> {
    // Openers share the connection only until they own a channel. They never queue behind a
    // mutable event-loop observer; the coalescing tick revisits observation after they finish.
    let Some(connection) = Arc::get_mut(connection) else { return pending().await };
    let connection = match connection.authenticated_connection_mut() {
        Ok(connection) => connection,
        Err(_) => return None,
    };
    connection.next_forwarded_channel().await
}

struct PeerLease(Arc<Run>);

impl Drop for PeerLease {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn peer(
    lease: PeerLease,
    connection: Arc<SshConnection>,
    socket: TcpStream,
    origin: SocketAddr,
) -> Result<PeerOutcome, ForwardIssue> {
    let run = &lease.0;
    if *run.stop.borrow() {
        return Ok(PeerOutcome::Complete);
    }
    let ForwardConfiguration::Local { target_host, target_port, .. } = &run.configuration else {
        return Err(ForwardIssue::InvalidConfiguration);
    };
    let channel = open_channel(&connection, target_host, *target_port, origin)
        .await
        .map_err(|failure| failure.issue)?;
    drop(connection);
    copy_peer(run, socket, channel, Vec::new()).await?;
    Ok(PeerOutcome::Complete)
}

struct OpenFailure {
    issue: ForwardIssue,
    reply: SocksReply,
}

async fn open_channel(
    connection: &SshConnection,
    host: &str,
    port: u16,
    origin: SocketAddr,
) -> Result<ClientChannel, OpenFailure> {
    let client = connection.authenticated_connection().map_err(|_| OpenFailure {
        issue: ForwardIssue::ConnectionLost,
        reply: SocksReply::GeneralFailure,
    })?;
    match tokio::time::timeout(
        OPEN_TIMEOUT,
        client.open_direct_tcpip(
            host,
            u32::from(port),
            &origin.ip().to_string(),
            u32::from(origin.port()),
        ),
    )
    .await
    {
        Ok(Ok(channel)) => Ok(channel),
        Ok(Err(ClientError::ConnectionClosed | ClientError::NetworkLost)) => Err(OpenFailure {
            issue: ForwardIssue::ConnectionLost,
            reply: SocksReply::GeneralFailure,
        }),
        Ok(Err(error)) => {
            let reply = match error {
                ClientError::ChannelOpen { code: 1, .. } | ClientError::NotAuthenticated => {
                    SocksReply::ConnectionNotAllowed
                }
                ClientError::ChannelOpen { code: 2, .. } => SocksReply::ConnectionRefused,
                ClientError::ChannelOpen { code: 3, .. } => SocksReply::CommandNotSupported,
                ClientError::Transport(error) => match error.kind() {
                    std::io::ErrorKind::ConnectionRefused => SocksReply::ConnectionRefused,
                    std::io::ErrorKind::HostUnreachable => SocksReply::HostUnreachable,
                    std::io::ErrorKind::NetworkUnreachable => SocksReply::NetworkUnreachable,
                    _ => SocksReply::GeneralFailure,
                },
                _ => SocksReply::GeneralFailure,
            };
            Err(OpenFailure { issue: ForwardIssue::TargetRejected, reply })
        }
        Err(_) => Err(OpenFailure {
            issue: ForwardIssue::TargetTimedOut,
            reply: SocksReply::GeneralFailure,
        }),
    }
}

fn copy_peer(
    run: &Run,
    socket: TcpStream,
    channel: ClientChannel,
    trailing: Vec<u8>,
) -> impl std::future::Future<Output = Result<(), ForwardIssue>> {
    // Construct the stream before polling so cancellation closes an admitted channel.
    let stream = channel.into_stream();
    async move {
        let (socket_read, socket_write) = tokio::io::split(socket);
        let (remote_read, remote_write) = tokio::io::split(stream);
        tokio::try_join!(
            copy(std::io::Cursor::new(trailing).chain(socket_read), remote_write, &run.uploaded),
            copy(remote_read, socket_write, &run.downloaded),
        )
        .map(|_| ())
        .map_err(|_| ForwardIssue::PeerIo)
    }
}

async fn copy(
    mut source: impl AsyncRead + Unpin,
    mut destination: impl AsyncWrite + Unpin,
    count: &AtomicU64,
) -> std::io::Result<()> {
    let mut buffer = vec![0; COPY_BUFFER];
    loop {
        let read = source.read(&mut buffer).await?;
        if read == 0 {
            destination.shutdown().await?;
            return Ok(());
        }
        let mut written = 0;
        while written < read {
            let bytes = destination.write(&buffer[written..read]).await?;
            if bytes == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            count.fetch_add(bytes as u64, Ordering::AcqRel);
            written += bytes;
        }
    }
}

#[cfg(test)]
mod tests;
