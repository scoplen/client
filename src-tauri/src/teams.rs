// SPDX-License-Identifier: Apache-2.0
//! Generation-bound adapters; Rust retains all team requests, sessions and recovery state.

use std::sync::Arc;

use scoplen_client_core::{
    locale::Locale,
    personal_server::{
        PersonalServer, PersonalServerError, SharedVaultRecipientReview, SharedVaultReviewError,
        SharedVaultReviewTarget, TeamAssetsView, TeamCapabilitiesView, TeamCreationView, TeamError,
        TeamFailure, TeamInvitationPageView, TeamInvitationView, TeamMemberPageView,
        TeamMemberView, TeamOperationKind, TeamOperationView, TeamPageView, TeamSettingsView,
        TeammateKeyReviewTarget, TeammateQrError, read_teammate_safety_qr,
    },
    store::Store,
};
use tauri::Manager as _;
use uuid::Uuid;

use crate::profile_context::ProfileRequest;

fn store(context: &ProfileRequest) -> Result<Arc<Store>, TeamError> {
    context.store().ok_or_else(|| PersonalServerError::Storage.into())
}

fn review_id(value: &str) -> Result<Uuid, SharedVaultReviewError> {
    let id = Uuid::parse_str(value).map_err(|_| SharedVaultReviewError::InvalidEvidence)?;
    if id.get_version_num() != 7 || id.to_string() != value {
        return Err(SharedVaultReviewError::InvalidEvidence);
    }
    Ok(id)
}

fn review_target(
    organization: &str,
    vault: &str,
    membership: &str,
) -> Result<SharedVaultReviewTarget, SharedVaultReviewError> {
    Ok(SharedVaultReviewTarget {
        organization: review_id(organization)?,
        vault: review_id(vault)?,
        membership: review_id(membership)?,
    })
}

/// Save the deployment audit key confirmed independently for the current Account.
#[tauri::command]
#[specta::specta]
pub async fn confirm_shared_vault_deployment_key(
    app: tauri::AppHandle,
    context: ProfileRequest,
    origin: String,
    public_key: String,
) -> Result<(), SharedVaultReviewError> {
    tauri::async_runtime::spawn_blocking(move || {
        context
            .with_store(|store| {
                app.state::<PersonalServer>().confirm_shared_vault_deployment(
                    store,
                    &origin,
                    &public_key,
                )
            })
            .ok_or(SharedVaultReviewError::Unavailable)?
            .map_err(SharedVaultReviewError::from)
    })
    .await
    .map_err(|_| SharedVaultReviewError::Storage)?
}

/// Values the desktop renders for a native teammate comparison.
#[derive(serde::Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct TeammateKeyReviewView {
    /// Binds confirmation to this reviewed publication and Device.
    pub review_id: String,
    /// Canonical 60-digit safety number.
    pub safety_number: String,
    /// PNG data URL of the safety QR.
    pub qr_image: String,
}

/// Fetch the selected teammate's current keys and prepare this device's comparison.
#[tauri::command]
#[specta::specta]
pub async fn prepare_teammate_key_review(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
    membership_id: String,
) -> Result<TeammateKeyReviewView, SharedVaultReviewError> {
    let store = context.store().ok_or(SharedVaultReviewError::Unavailable)?;
    let target = TeammateKeyReviewTarget {
        organization: review_id(&organization_id)?,
        membership: review_id(&membership_id)?,
    };
    let review = personal.prepare_teammate_key_review(store, target).await?;
    Ok(TeammateKeyReviewView {
        qr_image: review.safety_qr_image()?,
        review_id: review.review_id,
        safety_number: review.safety.number,
    })
}

/// Decode a teammate's safety QR from a PNG picked by the user.
#[tauri::command]
#[specta::specta]
pub async fn choose_teammate_safety_qr(
    app: tauri::AppHandle,
    context: ProfileRequest,
    locale: Locale,
) -> Result<Option<String>, TeammateQrError> {
    context.store().ok_or(TeammateQrError::FileUnavailable)?;
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt as _;
        let _context = context;
        let title = match locale {
            Locale::En => "Choose teammate safety QR",
            Locale::ZhHans => "选择成员安全二维码",
        };
        let Some(file) =
            app.dialog().file().set_title(title).add_filter("PNG", &["png"]).blocking_pick_file()
        else {
            return Ok(None);
        };
        let path = file.into_path().map_err(|_| TeammateQrError::FileUnavailable)?;
        read_teammate_safety_qr(&path).map(Some)
    })
    .await
    .map_err(|_| TeammateQrError::FileUnavailable)?
}

/// Save the independently compared keys only after a fresh publication lookup.
#[tauri::command]
#[specta::specta]
pub async fn confirm_teammate_key_review(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
    membership_id: String,
    original_review: String,
    proof: String,
) -> Result<(), SharedVaultReviewError> {
    let store = context.store().ok_or(SharedVaultReviewError::Unavailable)?;
    let target = TeammateKeyReviewTarget {
        organization: review_id(&organization_id)?,
        membership: review_id(&membership_id)?,
    };
    personal.confirm_teammate_key_review(store, target, &original_review, &proof).await
}

/// List this team's current Shared folders in the admitted Device session.
#[tauri::command]
#[specta::specta]
pub async fn shared_vaults_for_review(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
) -> Result<Vec<String>, SharedVaultReviewError> {
    let store = context.store().ok_or(SharedVaultReviewError::Unavailable)?;
    personal.shared_vaults_for_review(store, review_id(&organization_id)?).await
}

/// Prepare the current safety number for the selected Shared folder recipient.
#[tauri::command]
#[specta::specta]
pub async fn prepare_shared_vault_recipient_review(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
    vault_id: String,
    membership_id: String,
) -> Result<SharedVaultRecipientReview, SharedVaultReviewError> {
    let store = context.store().ok_or(SharedVaultReviewError::Unavailable)?;
    let target = review_target(&organization_id, &vault_id, &membership_id)?;
    personal.prepare_shared_vault_recipient_review(store, target).await
}

/// Confirm the supplied independent comparison against a fresh publication read.
#[tauri::command]
#[specta::specta]
pub async fn confirm_shared_vault_recipient_review(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
    vault_id: String,
    membership_id: String,
    original_review: String,
    proof: String,
) -> Result<(), SharedVaultReviewError> {
    let store = context.store().ok_or(SharedVaultReviewError::Unavailable)?;
    let target = review_target(&organization_id, &vault_id, &membership_id)?;
    personal.confirm_shared_vault_recipient_review(store, target, &original_review, &proof).await
}

/// Read this team's complete current projection without starting a request.
#[tauri::command]
#[specta::specta]
pub async fn team_assets(
    app: tauri::AppHandle,
    context: ProfileRequest,
    organization_id: String,
) -> Result<TeamAssetsView, TeamError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _context = context;
        app.state::<PersonalServer>().team_assets(&store, &organization_id)
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

/// Publish every permitted asset in one source-bound view, then acknowledge that revision.
#[tauri::command]
#[specta::specta]
pub async fn refresh_team_assets(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
) -> Result<TeamAssetsView, TeamError> {
    personal.refresh_team_assets(store(&context)?, &organization_id).await
}

/// Read only safe local retained lifecycle state.
#[tauri::command]
#[specta::specta]
pub async fn pending_team_operations(
    app: tauri::AppHandle,
    context: ProfileRequest,
) -> Result<Vec<TeamOperationView>, TeamError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PersonalServer>().pending_team_operations(&store)
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

/// Protect the generated separate invitation password before any creation request.
#[tauri::command]
#[specta::specta]
pub async fn prepare_team_invitation(
    app: tauri::AppHandle,
    context: ProfileRequest,
    organization_id: String,
    recipient_username: String,
    roles: Vec<String>,
) -> Result<TeamOperationView, TeamError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PersonalServer>().prepare_team_invitation(
            &store,
            &organization_id,
            recipient_username,
            roles,
        )
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

/// Preview the exact named recipient's invitation without accepting it.
#[tauri::command]
#[specta::specta]
pub async fn preview_team_invitation(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    link: String,
) -> Result<TeamInvitationView, TeamError> {
    personal.preview_team_invitation(store(&context)?, &link).await
}

/// Transfer the uncontrolled password directly into its protected acceptance operation.
#[tauri::command]
#[specta::specta]
pub async fn prepare_team_acceptance(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    link: String,
    preview_etag: String,
    password: String,
) -> Result<TeamOperationView, TeamError> {
    let password = scoplen_crypto::SecretVec::new(password.into_bytes());
    personal.prepare_team_acceptance(store(&context)?, &link, &preview_etag, password).await
}

/// Preserve the exact reviewed Organization precondition for explicit dissolution.
#[tauri::command]
#[specta::specta]
pub async fn prepare_team_dissolution(
    app: tauri::AppHandle,
    context: ProfileRequest,
    organization_id: String,
    etag: String,
) -> Result<TeamOperationView, TeamError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PersonalServer>().prepare_team_dissolution(&store, &organization_id, &etag)
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

/// Send only a retained original lifecycle request with a fresh proof.
#[tauri::command]
#[specta::specta]
pub async fn submit_team_operation(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    kind: TeamOperationKind,
    operation_id: String,
) -> Result<TeamOperationView, TeamError> {
    personal.submit_team_operation(store(&context)?, kind, &operation_id).await
}

/// Erase the local secret preparation or explicitly archive an expired unknown outcome.
#[tauri::command]
#[specta::specta]
pub async fn discard_team_operation(
    app: tauri::AppHandle,
    context: ProfileRequest,
    kind: TeamOperationKind,
    operation_id: String,
) -> Result<(), TeamError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PersonalServer>().discard_team_operation(&store, kind, &operation_id)
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

/// Reveal only to the explicit transient invitation-password control.
#[tauri::command]
#[specta::specta]
pub async fn reveal_team_invitation_password(
    app: tauri::AppHandle,
    context: ProfileRequest,
    operation_id: String,
) -> Result<String, TeamError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        let password =
            app.state::<PersonalServer>().team_invitation_password(&store, &operation_id)?;
        String::from_utf8(password.as_bytes().to_vec())
            .map_err(|_| PersonalServerError::Storage.into())
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

/// Copy the protected separate password through the native platform boundary.
#[tauri::command]
#[specta::specta]
pub async fn copy_team_invitation_password(
    app: tauri::AppHandle,
    context: ProfileRequest,
    operation_id: String,
) -> Result<(), TeamError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _context = context;
        let password =
            app.state::<PersonalServer>().team_invitation_password(&store, &operation_id)?;
        let text =
            std::str::from_utf8(password.as_bytes()).map_err(|_| PersonalServerError::Storage)?;
        scoplen_client_platform::clipboard::write_secret_text(text)
            .map_err(|_| TeamFailure::ClipboardUnavailable.into())
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

/// Copy only the confirmed public locator, never its separate password.
#[tauri::command]
#[specta::specta]
pub async fn copy_team_invitation_link(
    app: tauri::AppHandle,
    context: ProfileRequest,
    operation_id: String,
) -> Result<(), TeamError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _context = context;
        let link = app.state::<PersonalServer>().team_invitation_link(&store, &operation_id)?;
        scoplen_client_platform::clipboard::write_text(&link)
            .map_err(|_| TeamFailure::ClipboardUnavailable.into())
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

/// Read one current invitation page only on request.
#[tauri::command]
#[specta::specta]
pub async fn team_invitations(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
    cursor: Option<String>,
) -> Result<TeamInvitationPageView, TeamError> {
    personal.team_invitations(store(&context)?, &organization_id, cursor.as_deref()).await
}

/// Read one current administrative member page only on request.
#[tauri::command]
#[specta::specta]
pub async fn team_members(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
    cursor: Option<String>,
) -> Result<TeamMemberPageView, TeamError> {
    personal.team_members(store(&context)?, &organization_id, cursor.as_deref()).await
}

/// Revoke the captured invitation without a hidden refresh or replay.
#[tauri::command]
#[specta::specta]
pub async fn revoke_team_invitation(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
    invitation_id: String,
    etag: String,
) -> Result<(), TeamError> {
    personal.revoke_team_invitation(store(&context)?, &organization_id, &invitation_id, &etag).await
}

/// Apply exactly the reviewed role/status edit and precondition.
#[tauri::command]
#[specta::specta]
pub async fn update_team_member(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
    membership_id: String,
    etag: String,
    roles: Vec<String>,
    status: String,
) -> Result<TeamMemberView, TeamError> {
    personal
        .update_team_member(
            store(&context)?,
            &organization_id,
            &membership_id,
            &etag,
            roles,
            &status,
        )
        .await
}

/// Remove a reviewed member or leave through the captured own-membership projection.
#[tauri::command]
#[specta::specta]
pub async fn remove_team_member(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
    membership_id: String,
    etag: String,
) -> Result<(), TeamError> {
    personal.remove_team_member(store(&context)?, &organization_id, &membership_id, &etag).await
}

/// Read one current membership page only after the user requests it.
#[tauri::command]
#[specta::specta]
pub async fn teams_page(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    cursor: Option<String>,
) -> Result<TeamPageView, TeamError> {
    personal.teams_page(store(&context)?, cursor.as_deref()).await
}

/// Read deployment capabilities before rendering optional Team controls.
#[tauri::command]
#[specta::specta]
pub async fn team_capabilities(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
) -> Result<TeamCapabilitiesView, TeamError> {
    personal.team_capabilities(store(&context)?).await
}

/// Capture one current team's metadata and exact precondition for an explicit edit.
#[tauri::command]
#[specta::specta]
pub async fn team_settings(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
) -> Result<TeamSettingsView, TeamError> {
    personal.team_settings(store(&context)?, &organization_id).await
}

/// Send one name update without changing or refreshing its captured precondition.
#[tauri::command]
#[specta::specta]
pub async fn update_team_name(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    organization_id: String,
    etag: String,
    name: String,
) -> Result<TeamSettingsView, TeamError> {
    personal.update_team_name(store(&context)?, &organization_id, &etag, name).await
}

/// Read local pending state without contacting the server.
#[tauri::command]
#[specta::specta]
pub async fn pending_team_creation(
    app: tauri::AppHandle,
    context: ProfileRequest,
) -> Result<Option<TeamCreationView>, TeamError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PersonalServer>().pending_team_creation(&store)
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

/// Persist a new canonical creation; no network operation occurs here.
#[tauri::command]
#[specta::specta]
pub async fn prepare_team_creation(
    app: tauri::AppHandle,
    context: ProfileRequest,
    name: String,
) -> Result<TeamCreationView, TeamError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PersonalServer>().prepare_team_creation(&store, name)
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

/// Dispatch or explicitly retry only this Account's retained original creation.
#[tauri::command]
#[specta::specta]
pub async fn submit_team_creation(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    operation_id: String,
) -> Result<TeamCreationView, TeamError> {
    personal.submit_team_creation(store(&context)?, &operation_id).await
}

/// Clear only a prepared, confirmed or explicitly reviewed expired operation.
#[tauri::command]
#[specta::specta]
pub async fn discard_team_creation(
    app: tauri::AppHandle,
    context: ProfileRequest,
    operation_id: String,
) -> Result<(), TeamError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PersonalServer>().discard_team_creation(&store, &operation_id)
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}
