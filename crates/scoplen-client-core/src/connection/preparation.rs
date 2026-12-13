// SPDX-License-Identifier: Apache-2.0

//! Cancellable, per-hop SSH preparation. No authentication precedes host trust.

use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scoplen_crypto::SecretVec;
use scoplen_ssh::{
    ClientError, HostKey, HostKeyVerificationError, HostKeyVerifier,
    KeyboardInteractiveInfoRequest, KeyboardInteractiveResponse,
};
use serde::Serialize;
use specta::Type;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use uuid::Uuid;

use super::agent_forwarding::ForwardedAgent;
use super::trust::TrustPolicy;

use super::{
    ConnectionPlan, ConnectionRoute, CredentialMaterial, HostKeyPresentation, HostKeyReview,
    HostKeyStatus, HostKeyTrustSource, MAX_PRIVATE_KEY_PASSPHRASE, SshConnection,
    SshConnectionError, assess_host_key, private_key_passphrase_required,
    resolve_identified_connection_plan, transport_route, validate_credential,
};
use super::{SessionTarget, team::TeamConnectionSnapshot};
use crate::inventory::CredentialLabelKind;
use crate::personal_server::{PersonalServer, TeamSshError, TeamSshSource};
use crate::repository::{
    AccessProfile, Change, Edit, Host, Provenance, Record, RecordError, Repository, TrustRecord,
    TrustRecordChange,
};
use crate::store::{LocalWrite, Store};

const AUTHENTICATION_TIMEOUT: Duration = Duration::from_secs(300);
const CHALLENGE_TIMEOUT: Duration = Duration::from_secs(120);

/// One literal server prompt; its text never supplies trusted connection identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationPrompt {
    /// Untrusted server text, displayed literally.
    pub text: String,
    /// Whether entered characters may be shown.
    pub echo: bool,
}

/// Safe identity shown on every progress event and prompt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PreparationContext {
    /// Process-local revision of the saved login and its resolved route.
    #[specta(optional)]
    pub revision: Option<String>,
    /// Exact local terminal appearance name selected by this Login.
    pub terminal_profile: Option<String>,
    /// The explicit Host environment tag, when configured.
    #[specta(optional)]
    pub environment: Option<String>,
    /// The resolved credential kind without identifiers or key material.
    #[specta(optional)]
    pub authentication: Option<CredentialLabelKind>,
    /// Explicit Organization source; absent only for Local or Personal inventory.
    pub source: Option<TeamSshSource>,
    /// Login identifier.
    pub profile_id: String,
    /// Host identifier.
    pub host_id: String,
    /// Saved Login label, or its username.
    pub login: String,
    /// Saved Host label, or its address.
    pub host: String,
    /// Remote username.
    pub username: String,
    /// DNS name or IP literal.
    pub address: String,
    /// SSH port.
    pub port: u16,
    /// One-based position, including the target.
    pub position: u32,
    /// Number of hops plus target.
    pub total: u32,
    /// Whether this is the target rather than a jump host.
    pub target: bool,
}

/// Display-safe host key associated with the current unauthed connection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PreparationHostKey {
    /// Algorithm identifier.
    pub algorithm: String,
    /// OpenSSH public key.
    pub key: String,
    /// OpenSSH SHA-256 fingerprint.
    pub fingerprint: String,
    /// An active record exists but does not match.
    pub changed: bool,
    /// A matching key needs review because its source is no longer trusted.
    pub review: Option<HostKeyReview>,
    /// Previously verified provenance, present only for an authenticated source.
    pub previous_source: Option<HostKeyTrustSource>,
}

/// States emitted by the core, never inferred by the renderer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum PreparationPhase {
    /// Dialing or SSH key exchange.
    Connecting,
    /// Authentication after host trust.
    Authenticating,
}

/// Typed progress and current user intent requested by Rust.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum PreparationEvent {
    /// Review the exact connection or credential program before creating its local process.
    CommandExecution {
        /// Exact source and target selected by this preparation.
        context: PreparationContext,
        /// One-use approval token, never retained across reconnect.
        prompt_id: String,
        /// Parsed and expanded literal executable.
        program: String,
        /// Parsed and expanded literal arguments, including empty values.
        arguments: Vec<String>,
    },
    /// One complete ordered challenge round on the retained connection.
    KeyboardInteractive {
        /// Trusted identity of this hop.
        context: PreparationContext,
        /// Fresh one-use response token.
        prompt_id: String,
        /// Untrusted display name supplied by the server.
        name: String,
        /// Untrusted instructions supplied by the server.
        instruction: String,
        /// Ordered prompts, possibly empty.
        prompts: Vec<AuthenticationPrompt>,
    },
    /// Trust resolved on the retained connection, before credentials are used.
    Verified {
        /// Current hop.
        context: PreparationContext,
        /// Presented algorithm.
        algorithm: String,
        /// Presented fingerprint.
        fingerprint: String,
        /// Verified origin of the trust used for this connection.
        source: HostKeyTrustSource,
    },
    /// No user response is expected.
    Progress {
        /// Current hop.
        context: PreparationContext,
        /// Current operation.
        phase: PreparationPhase,
    },
    /// Confirm the actual key on this still unauthenticated connection.
    Trust {
        /// Current hop.
        context: PreparationContext,
        /// Fresh one-use response token.
        prompt_id: String,
        /// Key presented by this hop.
        host_key: PreparationHostKey,
    },
    /// Enter a one-time passphrase for this hop's encrypted software key.
    Passphrase {
        /// Current hop.
        context: PreparationContext,
        /// Fresh one-use response token.
        prompt_id: String,
        /// A preceding local decryption failed.
        incorrect: bool,
    },
}

/// One response converted at the IPC boundary. Secret debug output is redacted.
#[derive(Debug)]
pub enum PreparationResponse {
    /// Run the exact Organization command captured by this attempt.
    AcceptCommand,
    /// Ordered one-time answers, including an explicit empty response.
    KeyboardInteractive(KeyboardInteractiveResponse),
    /// Accept the exact key retained by the core.
    AcceptHostKey,
    /// One-time key passphrase.
    Passphrase(SecretVec),
}

impl PreparationResponse {
    /// Convert write-only IPC answers directly into redacting, zeroizing storage.
    pub fn keyboard_interactive(answers: Vec<Vec<u8>>) -> Result<Self, String> {
        let answers = KeyboardInteractiveResponse::new(answers)
            .map_err(|_| "authentication answers exceed the supported size".to_owned())?;
        if 5 + answers.responses().iter().map(|answer| 4 + answer.len()).sum::<usize>() > 256 * 1024
        {
            return Err("authentication answers exceed the supported size".into());
        }
        Ok(Self::KeyboardInteractive(answers))
    }
}

/// A preparation failure whose network cause remains available to session policy.
#[derive(Debug, thiserror::Error)]
pub enum PreparationError {
    /// Typed transport, authentication, or protocol failure.
    #[error(transparent)]
    Connection(#[from] SshConnectionError),
    /// Source-bound team certificate failure retained for localized terminal guidance.
    #[error(transparent)]
    TeamSsh(#[from] TeamSshError),
    /// Local configuration, cancellation, prompt, or frontend failure.
    #[error("{0}")]
    Local(String),
}

impl From<String> for PreparationError {
    fn from(value: String) -> Self {
        Self::Local(value)
    }
}

impl From<&str> for PreparationError {
    fn from(value: &str) -> Self {
        Self::Local(value.into())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PromptKind {
    Command,
    KeyboardInteractive,
    Trust,
    Passphrase,
}

struct PendingPrompt {
    id: String,
    kind: PromptKind,
    sender: oneshot::Sender<PreparationResponse>,
    deadline: Option<Instant>,
    response_count: Option<usize>,
}

#[derive(Default)]
struct ControlState {
    cancelled: bool,
    pending: Option<PendingPrompt>,
}

/// Session-owned cancellation and prompt fencing, shared with the IPC registry.
#[derive(Clone)]
pub struct PreparationControl {
    state: Arc<Mutex<ControlState>>,
    close: watch::Sender<bool>,
}

impl Default for PreparationControl {
    fn default() -> Self {
        let (close, _) = watch::channel(false);
        Self { state: Arc::default(), close }
    }
}

impl PreparationControl {
    /// Whether the person has cancelled this exact preparation attempt.
    pub fn is_cancelled(&self) -> bool {
        self.state.lock().map_or(true, |state| state.cancelled)
    }

    /// Cancel pending I/O and prompts. Linearizes against trust writes.
    pub fn cancel(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.cancelled = true;
            state.pending.take();
            self.close.send_replace(true);
        }
    }

    /// Wait until cancellation, including cancellation before subscription.
    pub async fn cancelled(&self) {
        let mut close = self.close.subscribe();
        let _ = close.wait_for(|closed| *closed).await;
    }

    /// Supply exactly one correctly typed response to the current prompt.
    pub fn respond(&self, prompt_id: &str, response: PreparationResponse) -> Result<(), String> {
        if let PreparationResponse::Passphrase(secret) = &response
            && (secret.as_bytes().is_empty() || secret.len() > MAX_PRIVATE_KEY_PASSPHRASE)
        {
            return Err("enter a private-key passphrase of 1-4096 bytes".into());
        }
        let mut state = self.state.lock().map_err(|_| "preparation is unavailable")?;
        let kind = match response {
            PreparationResponse::AcceptCommand => PromptKind::Command,
            PreparationResponse::KeyboardInteractive(_) => PromptKind::KeyboardInteractive,
            PreparationResponse::AcceptHostKey => PromptKind::Trust,
            PreparationResponse::Passphrase(_) => PromptKind::Passphrase,
        };
        if state.cancelled
            || !state.pending.as_ref().is_some_and(|p| p.id == prompt_id && p.kind == kind)
        {
            return Err("this connection prompt has expired".into());
        }
        let pending = state.pending.as_ref().expect("checked pending prompt");
        if pending.deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            state.pending.take();
            return Err("this connection prompt has expired".into());
        }
        if let PreparationResponse::KeyboardInteractive(answers) = &response {
            if pending.response_count != Some(answers.responses().len()) {
                return Err("answer every prompt in the current authentication request".into());
            }
            if answers.responses().len() > 64
                || answers.responses().iter().any(|answer| answer.len() > 64 * 1024)
                || 5 + answers.responses().iter().map(|answer| 4 + answer.len()).sum::<usize>()
                    > 256 * 1024
            {
                return Err("authentication answers exceed the supported size".into());
            }
        }
        let pending = state.pending.take().expect("checked pending prompt");
        pending.sender.send(response).map_err(|_| "this connection prompt has expired".into())
    }

    fn active<T>(&self, operation: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        let state = self.state.lock().map_err(|_| "preparation is unavailable")?;
        if state.cancelled {
            return Err("connection was cancelled".into());
        }
        operation()
    }

    async fn run<T>(
        &self,
        operation: impl Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        tokio::select! { biased;
            _ = self.cancelled() => Err("connection was cancelled".into()),
            result = operation => result,
        }
    }

    async fn prompt(
        &self,
        kind: PromptKind,
        event: impl FnOnce(String) -> PreparationEvent,
        emit: &impl Fn(PreparationEvent) -> Result<(), String>,
    ) -> Result<PreparationResponse, String> {
        self.prompt_until(kind, event, emit, None, None).await
    }

    async fn prompt_until(
        &self,
        kind: PromptKind,
        event: impl FnOnce(String) -> PreparationEvent,
        emit: &impl Fn(PreparationEvent) -> Result<(), String>,
        deadline: Option<Instant>,
        response_count: Option<usize>,
    ) -> Result<PreparationResponse, String> {
        let id = Uuid::now_v7().to_string();
        let (sender, receiver) = oneshot::channel();
        {
            let mut state = self.state.lock().map_err(|_| "preparation is unavailable")?;
            if state.cancelled {
                return Err("connection was cancelled".into());
            }
            state.pending =
                Some(PendingPrompt { id: id.clone(), kind, sender, deadline, response_count });
        }
        let result = async {
            emit(event(id.clone()))?;
            let receive = self.run(async {
                receiver.await.map_err(|_| "connection prompt was cancelled".into())
            });
            if let Some(deadline) = deadline {
                tokio::time::timeout_at(deadline, receive)
                    .await
                    .map_err(|_| "authentication response timed out; connect again".to_owned())?
            } else {
                receive.await
            }
        }
        .await;
        if let Ok(mut state) = self.state.lock()
            && state.pending.as_ref().is_some_and(|pending| pending.id == id)
        {
            state.pending.take();
        }
        result
    }

    async fn challenge(
        &self,
        request: KeyboardInteractiveInfoRequest,
        context: PreparationContext,
        deadline: Instant,
        emit: &impl Fn(PreparationEvent) -> Result<(), String>,
    ) -> Result<KeyboardInteractiveResponse, String> {
        let count = request.prompts().len();
        let response = self
            .prompt_until(
                PromptKind::KeyboardInteractive,
                |prompt_id| PreparationEvent::KeyboardInteractive {
                    context,
                    prompt_id,
                    name: String::from_utf8_lossy(request.name()).into_owned(),
                    instruction: String::from_utf8_lossy(request.instruction()).into_owned(),
                    prompts: request
                        .prompts()
                        .iter()
                        .map(|prompt| AuthenticationPrompt {
                            text: String::from_utf8_lossy(prompt.text()).into_owned(),
                            echo: prompt.echo(),
                        })
                        .collect(),
                },
                emit,
                Some(deadline.min(Instant::now() + CHALLENGE_TIMEOUT)),
                Some(count),
            )
            .await?;
        match response {
            PreparationResponse::KeyboardInteractive(answers) => Ok(answers),
            _ => Err("unexpected authentication response".into()),
        }
    }
}

/// Captures only the first negotiated key. Rekey may never change it, even
/// while the user is still reviewing that first key.
#[derive(Default)]
struct PresentedKey(Mutex<Option<HostKeyPresentation>>);

impl HostKeyVerifier for PresentedKey {
    fn verify(&self, _host: &str, key: &HostKey) -> Result<(), HostKeyVerificationError> {
        let presentation = HostKeyPresentation::from_host_key(key);
        let mut first = self.0.lock().map_err(|_| {
            HostKeyVerificationError::Rejected("host-key state is unavailable".into())
        })?;
        match first.as_ref() {
            Some(expected) if expected != &presentation => Err(HostKeyVerificationError::Rejected(
                "host key changed during this connection".into(),
            )),
            Some(_) => Ok(()),
            None => {
                *first = Some(presentation);
                Ok(())
            }
        }
    }
}

struct Step {
    plan: ConnectionPlan,
    credential_id: Option<Uuid>,
    context: PreparationContext,
    passphrase: bool,
    team: Option<Arc<TeamConnectionSnapshot>>,
    forwarded_agent: Option<ForwardedAgent>,
}

/// Locally resolved immutable inputs; credentials remain inside Rust preparation.
pub(crate) struct PreparationPlan {
    steps: Vec<Step>,
    // Some(None) admits Local trust only; outer None preserves ordinary preparation policy.
    inventory_vault: Option<Option<Uuid>>,
}

impl PreparationPlan {
    pub(crate) fn forwarded_agent(&self) -> Option<ForwardedAgent> {
        self.steps.last().and_then(|step| step.forwarded_agent.clone())
    }

    pub(crate) fn target_context(&self) -> &PreparationContext {
        &self.steps.last().expect("target step exists").context
    }

    pub(crate) fn team(&self) -> Option<&TeamConnectionSnapshot> {
        self.steps.last().and_then(|step| step.team.as_deref())
    }

    pub(crate) fn local_inputs(&self) -> impl Iterator<Item = (&ConnectionPlan, Uuid)> {
        self.steps.iter().filter_map(|step| step.credential_id.map(|id| (&step.plan, id)))
    }

    pub(crate) fn restrict_inventory(&mut self, vault: Option<Uuid>) {
        self.inventory_vault = Some(vault);
    }
}

pub(crate) fn resolve_target_preparation_plan(
    store: &Store,
    personal: &PersonalServer,
    target: &SessionTarget,
) -> Result<PreparationPlan, PreparationError> {
    let profile =
        Uuid::parse_str(target.profile_id()).map_err(|_| "The Login identifier is invalid.")?;
    let source = match target {
        SessionTarget::Organization { source, .. }
        | SessionTarget::OrganizationAccessRequest { source, .. } => source,
        SessionTarget::Personal { .. } => return resolve_preparation_plan(store, profile),
    };
    let snapshot = Arc::new(TeamConnectionSnapshot::load(store, personal, source)?);
    let plans = snapshot.plans(profile)?;
    if let SessionTarget::OrganizationAccessRequest { host_id, remote_user, .. } = target
        && plans.last().is_none_or(|(plan, _, _)| {
            plan.host_id.to_string() != *host_id || plan.username != *remote_user
        })
    {
        return Err(
            "The Login changed. Review a Login for the original request Host and SSH username."
                .into(),
        );
    }
    let total = u32::try_from(plans.len()).map_err(|_| "The team Jump route is too large.")?;
    let mut steps = Vec::with_capacity(plans.len());
    for (index, (plan, profile, host)) in plans.into_iter().enumerate() {
        let position = index as u32 + 1;
        if position == total && profile.agent_forwarding {
            return Err(
                "Agent forwarding is not supported for team Logins. Turn it off before connecting."
                    .into(),
            );
        }
        transport_route(&plan).map_err(|error| error.to_string())?;
        validate_credential(&plan.credential).map_err(|error| error.to_string())?;
        let context = PreparationContext {
            revision: None,
            terminal_profile: profile.terminal_profile.clone(),
            environment: host.tags.get("env").filter(|value| !value.trim().is_empty()).cloned(),
            authentication: Some(CredentialLabelKind::Certificate),
            source: Some(source.clone()),
            profile_id: plan.profile_id.to_string(),
            host_id: plan.host_id.to_string(),
            login: profile.name.unwrap_or_else(|| profile.username.clone()),
            host: host.name,
            username: plan.username.clone(),
            address: plan.address.clone(),
            port: plan.port,
            position,
            total,
            target: position == total,
        };
        steps.push(Step {
            plan,
            credential_id: None,
            context,
            passphrase: false,
            team: Some(snapshot.clone()),
            forwarded_agent: None,
        });
    }
    Ok(PreparationPlan { steps, inventory_vault: None })
}

pub(crate) fn resolve_preparation_plan(
    store: &Store,
    profile_id: Uuid,
) -> Result<PreparationPlan, PreparationError> {
    Ok(PreparationPlan { steps: resolve_steps(store, profile_id)?, inventory_vault: None })
}

struct ConnectionStack(Vec<SshConnection>);

impl Drop for ConnectionStack {
    fn drop(&mut self) {
        while self.0.pop().is_some() {}
    }
}

fn resolve_steps(store: &Store, target_id: Uuid) -> Result<Vec<Step>, String> {
    let (target, credential, revision) =
        resolve_identified_connection_plan(store, target_id).map_err(|e| e.to_string())?;
    let mut plans = Vec::new();
    let mut hop_revisions = Vec::new();
    if let ConnectionRoute::Jump { hops } = &target.route {
        if hops.is_empty() {
            return Err("the jump route has no Logins; edit the route before connecting".into());
        }
        let mut profiles = HashSet::from([target.profile_id]);
        let mut hosts = HashSet::from([target.host_id]);
        for id in hops {
            let (plan, credential, hop_revision) =
                resolve_identified_connection_plan(store, *id)
                    .map_err(|e| format!("jump Login could not be resolved: {e}"))?;
            if !profiles.insert(plan.profile_id) || !hosts.insert(plan.host_id) {
                return Err("the jump route repeats a Login or Host, or returns to the target; edit the route before connecting".into());
            }
            if plan.route != ConnectionRoute::Direct {
                return Err("a jump Login has its own non-Direct route; select Direct on each jump Login before connecting".into());
            }
            plans.push((plan, credential));
            hop_revisions.push(hop_revision);
        }
        let mut target = target;
        target.route = ConnectionRoute::Direct;
        plans.push((target, credential));
    } else {
        plans.push((target, credential));
    }
    let total = u32::try_from(plans.len()).map_err(|_| "the jump route is too large")?;
    let revision = super::path_revision(revision, hop_revisions.into_iter());
    let mut steps = Vec::with_capacity(plans.len());
    for (index, (plan, credential)) in plans.into_iter().enumerate() {
        transport_route(&plan).map_err(|e| e.to_string())?;
        validate_credential(&plan.credential).map_err(|e| e.to_string())?;
        let passphrase =
            private_key_passphrase_required(&plan.credential).map_err(|e| e.to_string())?;
        let profile = Repository::<AccessProfile>::new(store)
            .get(plan.profile_id)
            .map_err(|e| e.to_string())?
            .ok_or("the Login was not found")?;
        let host = Repository::<Host>::new(store)
            .get(plan.host_id)
            .map_err(|e| e.to_string())?
            .ok_or("the Host was not found")?;
        let forwarded_agent = if index as u32 + 1 == total {
            ForwardedAgent::capture(&profile, credential, &plan.credential)?
        } else {
            None
        };
        let context = PreparationContext {
            revision: (index as u32 + 1 == total).then(|| revision.clone()),
            terminal_profile: profile.terminal_profile.clone(),
            environment: host.tags.get("env").filter(|value| !value.trim().is_empty()).cloned(),
            authentication: Some(match &plan.credential {
                CredentialMaterial::KeyboardInteractive => CredentialLabelKind::KeyboardInteractive,
                CredentialMaterial::Password(_) => CredentialLabelKind::Password,
                CredentialMaterial::PrivateKey(_) => CredentialLabelKind::Key,
                CredentialMaterial::Agent { .. } => CredentialLabelKind::Agent,
                CredentialMaterial::SecurityKey { .. } => CredentialLabelKind::SecurityKey,
                CredentialMaterial::DeviceKey { .. } => CredentialLabelKind::DeviceKey,
                CredentialMaterial::External { .. } => CredentialLabelKind::External,
                CredentialMaterial::Certificate { .. }
                | CredentialMaterial::OrganizationCertificate => CredentialLabelKind::Certificate,
            }),
            source: None,
            profile_id: plan.profile_id.to_string(),
            host_id: plan.host_id.to_string(),
            login: profile.name.unwrap_or_else(|| plan.username.clone()),
            host: host.name,
            username: plan.username.clone(),
            address: plan.address.clone(),
            port: plan.port,
            position: index as u32 + 1,
            total,
            target: index as u32 + 1 == total,
        };
        steps.push(Step {
            plan,
            credential_id: Some(credential),
            context,
            passphrase,
            team: None,
            forwarded_agent,
        });
    }
    Ok(steps)
}

fn inventory_trust_records(
    store: &Store,
    host: Uuid,
    vault: Option<Option<Uuid>>,
) -> Result<Vec<TrustRecord>, String> {
    let records = Repository::<TrustRecord>::new(store).list().map_err(|e| e.to_string())?;
    let Some(vault) = vault else { return Ok(records) };
    let mut owned = Vec::new();
    for record in records.into_iter().filter(|record| record.host == Some(host)) {
        if store
            .object_vault(record.meta.id)
            .map_err(|e| e.to_string())?
            .is_none_or(|owner| Some(owner) == vault)
        {
            owned.push(record);
        }
    }
    Ok(owned)
}

fn assess_key(
    store: &Store,
    host: Uuid,
    key: &HostKeyPresentation,
    vault: Option<Option<Uuid>>,
) -> Result<super::HostKeyAssessment, String> {
    if vault.is_none() {
        return assess_host_key(store, host, key);
    }
    let records = inventory_trust_records(store, host, vault)?;
    Ok(TrustPolicy::load(store, &records)?.assess(host, key, &records))
}

fn accept_key(
    store: &Store,
    host: Uuid,
    key: &HostKeyPresentation,
    vault: Option<Option<Uuid>>,
) -> Result<(), String> {
    let records = inventory_trust_records(store, host, vault)?;
    let owned: HashSet<_> = records.iter().map(|record| record.meta.id).collect();
    let policy = TrustPolicy::load(store, &records)?;
    let account = policy.acceptance_account();
    store
        .write_batch_with_snapshot::<RecordError>(TrustRecord::TYPE, |objects| {
            let records = objects
                .iter()
                .filter(|object| vault.is_none() || owned.contains(&object.id))
                .map(TrustRecord::read)
                .collect::<Result<Vec<_>, _>>()?;
            if policy.assess(host, key, &records).status == HostKeyStatus::Trusted {
                return Ok(Vec::new());
            }
            let mut writes = Vec::new();
            for record in records.iter().filter(|r| {
                r.host == Some(host)
                    && !r.revoked
                    && !r.ca
                    && (r.key.as_deref() != Some(&key.key)
                        || r.fingerprint.as_deref() != Some(&key.fingerprint))
            }) {
                writes.push(LocalWrite {
                    id: Some(record.meta.id),
                    object_type: TrustRecord::TYPE,
                    fields: TrustRecordChange { revoked: Some(true), ..Default::default() }
                        .into_writes()?,
                });
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis().try_into().unwrap_or(u64::MAX));
            writes.push(LocalWrite {
                id: None,
                object_type: TrustRecord::TYPE,
                fields: TrustRecordChange {
                    host: Edit::Set(host),
                    key: Edit::Set(key.key.clone()),
                    fingerprint: Edit::Set(key.fingerprint.clone()),
                    provenance: Some(Provenance::Manual),
                    accepted_at: Edit::Set(now),
                    accepted_by_device: Edit::Set(store.device_id()),
                    accepted_by_account: account.map_or(Edit::Keep, Edit::Set),
                    ..Default::default()
                }
                .into_writes()?,
            });
            Ok(writes)
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Resolve the entire chain locally, then prepare each hop in order.
/// The returned target owns all parents. Errors close every retained connection
/// in reverse order, including the currently unauthenticated hop.
pub async fn prepare_connection(
    store: &Store,
    profile_id: Uuid,
    control: &PreparationControl,
    emit: impl Fn(PreparationEvent) -> Result<(), String> + Sync,
) -> Result<SshConnection, PreparationError> {
    let plan = resolve_preparation_plan(store, profile_id)?;
    prepare_resolved_connection(store, plan, control, emit).await
}

pub(crate) async fn prepare_resolved_connection(
    store: &Store,
    plan: PreparationPlan,
    control: &PreparationControl,
    emit: impl Fn(PreparationEvent) -> Result<(), String> + Sync,
) -> Result<SshConnection, PreparationError> {
    prepare_resolved_inner(store, plan, None, control, emit).await
}

pub(crate) async fn prepare_resolved_target_connection(
    store: &Arc<Store>,
    personal: &PersonalServer,
    plan: PreparationPlan,
    control: &PreparationControl,
    emit: impl Fn(PreparationEvent) -> Result<(), String> + Sync,
) -> Result<SshConnection, PreparationError> {
    prepare_resolved_inner(store, plan, Some((store, personal)), control, emit).await
}

async fn prepare_resolved_inner(
    store: &Store,
    plan: PreparationPlan,
    team_provider: Option<(&Arc<Store>, &PersonalServer)>,
    control: &PreparationControl,
    emit: impl Fn(PreparationEvent) -> Result<(), String> + Sync,
) -> Result<SshConnection, PreparationError> {
    let team = plan.team().map(|snapshot| (snapshot.source.clone(), snapshot.authority));
    let mut connections = ConnectionStack(Vec::new());
    let preparation = async {
        for step in plan.steps {
            control.active(|| Ok(()))?;
            if let Some(team) = &step.team {
                team.current(
                    store,
                    team_provider.ok_or("Team certificate provider is unavailable.")?.1,
                )?;
                if let ConnectionRoute::Command { command } = &step.plan.route {
                    let (program, arguments) = super::proxy_command::resolve(
                        command,
                        &step.plan.address,
                        step.plan.port,
                        &step.plan.username,
                    )?;
                    let program =
                        program.into_string().map_err(|_| "The connection program is invalid.")?;
                    let arguments = arguments
                        .into_iter()
                        .map(|argument| {
                            argument.into_string().map_err(|_| "A connection argument is invalid.")
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    control
                        .prompt(
                            PromptKind::Command,
                            |prompt_id| PreparationEvent::CommandExecution {
                                context: step.context.clone(),
                                prompt_id,
                                program,
                                arguments,
                            },
                            &emit,
                        )
                        .await?;
                    team.current(
                        store,
                        team_provider.ok_or("Team certificate provider is unavailable.")?.1,
                    )?;
                }
            }
            emit(PreparationEvent::Progress {
                context: step.context.clone(),
                phase: PreparationPhase::Connecting,
            })?;
            let presented = Arc::new(PresentedKey::default());
            let connection = control
                .run(async {
                    Ok(SshConnection::connect_over(
                        &step.plan,
                        Some(presented.clone()),
                        connections.0.last(),
                    )
                    .await)
                })
                .await??;
            connections.0.push(connection);
            let key = presented
                .0
                .lock()
                .map_err(|_| "host-key state is unavailable")?
                .clone()
                .ok_or("SSH server did not present a host key")?;
            let assessment = match &step.team {
                Some(team) => team.assess(store, step.plan.host_id, &key)?,
                None => assess_key(store, step.plan.host_id, &key, plan.inventory_vault)?,
            };
            let status = assessment.status;
            if status != HostKeyStatus::Trusted {
                control
                    .prompt(
                        PromptKind::Trust,
                        |prompt_id| PreparationEvent::Trust {
                            context: step.context.clone(),
                            prompt_id,
                            host_key: PreparationHostKey {
                                algorithm: key.algorithm.clone(),
                                key: key.key.clone(),
                                fingerprint: key.fingerprint.clone(),
                                changed: status == HostKeyStatus::Changed,
                                review: assessment.review,
                                previous_source: assessment.source.clone(),
                            },
                        },
                        &emit,
                    )
                    .await?;
                control.active(|| match &step.team {
                    Some(team) => {
                        team.current(
                            store,
                            team_provider.ok_or("Team certificate provider is unavailable.")?.1,
                        )?;
                        store
                            .accept_team_host_key(
                                &team.source,
                                step.plan.host_id,
                                &key.key,
                                &key.fingerprint,
                            )
                            .map_err(|_| "Team Host trust could not be saved.".into())
                    }
                    None => accept_key(store, step.plan.host_id, &key, plan.inventory_vault),
                })?;
            }
            let confirmed = match &step.team {
                Some(team) => team.assess(store, step.plan.host_id, &key)?,
                None => assess_key(store, step.plan.host_id, &key, plan.inventory_vault)?,
            };
            if confirmed.status != HostKeyStatus::Trusted {
                return Err(
                    "host-key trust changed during preparation; connect again to review it".into(),
                );
            }
            emit(PreparationEvent::Verified {
                context: step.context.clone(),
                algorithm: key.algorithm,
                fingerprint: key.fingerprint,
                source: confirmed.source.ok_or("host-key provenance is unavailable")?,
            })?;
            let connection = connections.0.last_mut().expect("current connection retained");
            if let Some(team) = &step.team {
                let (owner, personal) =
                    team_provider.ok_or("Team certificate provider is unavailable.")?;
                team.current(store, personal)?;
                emit(PreparationEvent::Progress {
                    context: step.context.clone(),
                    phase: PreparationPhase::Authenticating,
                })?;
                let authentication = async {
                    let certificate = control
                        .run(async {
                            Ok(personal
                                .team_ssh_certificate(
                                    (*owner).clone(),
                                    &team.source,
                                    step.plan.host_id,
                                    &step.plan.username,
                                )
                                .await)
                        })
                        .await??;
                    team.current(store, personal)?;
                    certificate.current(store).map_err(|error| error.to_string())?;
                    control
                        .run(async {
                            Ok(connection.authenticate_team_certificate(store, certificate).await)
                        })
                        .await??;
                    Ok::<(), PreparationError>(())
                };
                tokio::time::timeout(AUTHENTICATION_TIMEOUT, authentication).await.map_err(
                    |_| {
                        PreparationError::Local(
                            "SSH authentication timed out; connect again".into(),
                        )
                    },
                )??;
                continue;
            }
            let authentication_deadline = Instant::now() + AUTHENTICATION_TIMEOUT;
            let authentication = async {
                let mut passphrase_required = step.passphrase;
                if let CredentialMaterial::External { provider } = &step.plan.credential {
                    let command = super::command_credential::CommandCredential::parse(provider)?;
                    control
                        .prompt_until(
                            PromptKind::Command,
                            |prompt_id| PreparationEvent::CommandExecution {
                                context: step.context.clone(),
                                prompt_id,
                                program: command.program.clone(),
                                arguments: command.arguments.clone(),
                            },
                            &emit,
                            Some(authentication_deadline),
                            None,
                        )
                        .await?;
                    emit(PreparationEvent::Progress {
                        context: step.context.clone(),
                        phase: PreparationPhase::Authenticating,
                    })?;
                    let credential =
                        control.run(async { Ok(command.credential().await) }).await??;
                    passphrase_required = private_key_passphrase_required(&credential)?;
                    connection.credential = Some(credential);
                }
                let mut incorrect = false;
                loop {
                    let passphrase = if passphrase_required {
                        match control
                            .prompt_until(
                                PromptKind::Passphrase,
                                |prompt_id| PreparationEvent::Passphrase {
                                    context: step.context.clone(),
                                    prompt_id,
                                    incorrect,
                                },
                                &emit,
                                Some(authentication_deadline),
                                None,
                            )
                            .await?
                        {
                            PreparationResponse::Passphrase(secret) => Some(secret),
                            _ => return Err("unexpected connection response".into()),
                        }
                    } else {
                        None
                    };
                    control.active(|| Ok(()))?;
                    emit(PreparationEvent::Progress {
                        context: step.context.clone(),
                        phase: PreparationPhase::Authenticating,
                    })?;
                    let prompt_error = Arc::new(Mutex::new(None));
                    let errors = prompt_error.clone();
                    let emit = &emit;
                    let context = &step.context;
                    let authenticated = control
                        .run(async {
                            Ok(connection
                                .authenticate_with_challenges(passphrase, |request| {
                                    let errors = errors.clone();
                                    let context = context.clone();
                                    async move {
                                        match control
                                            .challenge(
                                                request,
                                                context,
                                                authentication_deadline,
                                                emit,
                                            )
                                            .await
                                        {
                                            Ok(answers) => Ok(answers),
                                            Err(error) => {
                                                if let Ok(mut failure) = errors.lock() {
                                                    *failure = Some(error);
                                                }
                                                Err(ClientError::ConnectionClosed)
                                            }
                                        }
                                    }
                                })
                                .await)
                        })
                        .await?;
                    if let Some(error) = prompt_error
                        .lock()
                        .map_err(|_| "authentication response is unavailable")?
                        .take()
                    {
                        return Err(PreparationError::Local(error));
                    }
                    match authenticated {
                        Err(
                            SshConnectionError::Engine(ClientError::AuthenticationRejected {
                                ..
                            })
                            | SshConnectionError::UnsupportedAuthenticationFactor,
                        ) if matches!(
                            step.plan.credential,
                            CredentialMaterial::External { .. }
                        ) =>
                        {
                            return Err(
                                SshConnectionError::CommandCredentialAuthenticationRejected.into(),
                            );
                        }
                        Err(SshConnectionError::InvalidPrivateKeyPassphrase)
                            if passphrase_required =>
                        {
                            incorrect = true
                        }
                        result => {
                            result?;
                            break;
                        }
                    }
                }
                Ok::<(), PreparationError>(())
            };
            tokio::time::timeout_at(authentication_deadline, authentication).await.map_err(
                |_| PreparationError::Local("SSH authentication timed out; connect again".into()),
            )??;
        }
        Ok::<(), PreparationError>(())
    };
    let result = if let Some((source, authority)) = team {
        let personal = team_provider.ok_or("Team certificate provider is unavailable.")?.1;
        let changes = async {
            let mut changes = store.team_asset_changes();
            loop {
                if personal.team_ssh_authority(store, &source).map_err(|error| error.to_string())?
                    != Some(authority)
                {
                    return Err(PreparationError::Local(
                        "Team access changed. Refresh its assets before connecting again.".into(),
                    ));
                }
                changes.changed().await.map_err(|_| "Team access is unavailable.")?;
            }
        };
        tokio::select! { biased;
            result = changes => result,
            result = preparation => result,
        }
    } else {
        preparation.await
    };
    if let Err(error) = result {
        // A certificate refusal may invalidate its own authority. Keep its typed
        // result while closing failed connections outside the authority watcher.
        // Expire interrupted prompts without turning a failure into user cancellation.
        if let Ok(mut state) = control.state.lock() {
            state.pending.take();
        }
        while let Some(connection) = connections.0.pop() {
            let _ = connection.close().await;
        }
        return Err(error);
    }
    let mut target = connections.0.pop().expect("target step exists");
    target.parents = std::mem::take(&mut connections.0)
        .into_iter()
        .filter_map(|mut connection| connection.connection.take())
        .collect();
    Ok(target)
}

#[cfg(test)]
mod command_password_tests;
#[cfg(test)]
mod command_private_key_tests;
#[cfg(test)]
mod tests;
