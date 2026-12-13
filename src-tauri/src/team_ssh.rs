// SPDX-License-Identifier: Apache-2.0
//! Account-generation-bound team SSH setup; private signing material never crosses IPC.

use std::{io::Write as _, path::Path, sync::Arc};

use scoplen_client_core::{
    locale::Locale,
    personal_server::{
        PersonalServer, PersonalServerError, TeamSshError, TeamSshFailure, TeamSshOperationKind,
        TeamSshOperationView, TeamSshSource, TeamUserCaView,
    },
    store::Store,
};
use tauri::Manager as _;
use tauri_plugin_dialog::DialogExt as _;

use crate::profile_context::ProfileRequest;

fn store(context: &ProfileRequest) -> Result<Arc<Store>, TeamSshError> {
    context.store().ok_or_else(|| PersonalServerError::Storage.into())
}

/// Read safe local recovery state without starting or retrying a server request.
#[tauri::command]
#[specta::specta]
pub async fn team_ssh_operations(
    app: tauri::AppHandle,
    context: ProfileRequest,
    source: TeamSshSource,
) -> Result<Vec<TeamSshOperationView>, TeamSshError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _context = context;
        app.state::<PersonalServer>().team_ssh_operations(&store, &source)
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

/// Fetch only this team's current authenticated public user CA.
#[tauri::command]
#[specta::specta]
pub async fn team_user_ca(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    source: TeamSshSource,
) -> Result<Option<TeamUserCaView>, TeamSshError> {
    personal.team_user_ca(store(&context)?, &source).await
}

/// Metadata for a validated local copy, without filesystem paths or revoked serials.
#[derive(serde::Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct SavedTeamKrl {
    /// Per-CA version preserved as a decimal string.
    pub version: String,
    /// Number of revoked serials in this snapshot.
    pub count: u32,
}

/// Save the reviewed CA's authenticated KRL to a new, explicitly chosen local file.
#[tauri::command]
#[specta::specta]
pub async fn save_team_user_ca_krl(
    app: tauri::AppHandle,
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    source: TeamSshSource,
    ca_id: String,
    fingerprint: String,
    locale: Locale,
) -> Result<Option<SavedTeamKrl>, TeamSshError> {
    let destination = tauri::async_runtime::spawn_blocking(move || {
        let title = match locale {
            Locale::En => "Save the team's key revocation list",
            Locale::ZhHans => "保存团队密钥撤销列表",
        };
        app.dialog()
            .file()
            .set_title(title)
            .set_file_name("scoplen-revoked.krl")
            .add_filter("OpenSSH KRL", &["krl"])
            .blocking_save_file()
    })
    .await
    .map_err(|_| TeamSshFailure::KrlSaveFailed)?;
    let Some(destination) = destination else { return Ok(None) };
    let path = destination.into_path().map_err(|_| TeamSshFailure::KrlSaveFailed)?;
    let store = store(&context)?;
    let krl = personal.team_user_ca_krl(&store, &source, &ca_id, &fingerprint).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let saved = SavedTeamKrl {
            version: krl.version().to_string(),
            count: u32::try_from(krl.revoked_serials().len())
                .map_err(|_| TeamSshFailure::KrlSaveFailed)?,
        };
        let bytes = krl.to_bytes().map_err(|_| TeamSshFailure::KrlSaveFailed)?;
        context
            .with_store(|current| {
                if !Arc::ptr_eq(current, &store) {
                    return Err(TeamSshFailure::InvalidSource.into());
                }
                publish_krl(&path, &bytes).map_err(|_| TeamSshFailure::KrlSaveFailed)?;
                Ok(Some(saved))
            })
            .ok_or(TeamSshFailure::InvalidSource)?
    })
    .await
    .map_err(|_| TeamSshFailure::KrlSaveFailed)?
}

fn publish_krl(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let mut file = tempfile::Builder::new().prefix(".scoplen-krl-").tempfile_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)?;
    Ok(())
}

/// Persist the original setup operation before the administrator submits it.
#[tauri::command]
#[specta::specta]
pub async fn prepare_team_user_ca(
    app: tauri::AppHandle,
    context: ProfileRequest,
    source: TeamSshSource,
) -> Result<TeamSshOperationView, TeamSshError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _context = context;
        app.state::<PersonalServer>().prepare_team_user_ca(&store, &source)
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

/// Explicitly confirm the original key/body, never silently minting a replacement request.
#[tauri::command]
#[specta::specta]
pub async fn confirm_team_ssh_operation(
    context: ProfileRequest,
    personal: tauri::State<'_, PersonalServer>,
    source: TeamSshSource,
    kind: TeamSshOperationKind,
    operation_id: String,
) -> Result<TeamSshOperationView, TeamSshError> {
    personal.confirm_team_ssh_operation(store(&context)?, &source, kind, &operation_id).await
}

/// Clear known setup state or explicitly archive an expired unknown operation.
#[tauri::command]
#[specta::specta]
pub async fn discard_team_ssh_operation(
    app: tauri::AppHandle,
    context: ProfileRequest,
    source: TeamSshSource,
    kind: TeamSshOperationKind,
    operation_id: String,
) -> Result<(), TeamSshError> {
    let store = store(&context)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _context = context;
        app.state::<PersonalServer>().discard_team_ssh_operation(
            &store,
            &source,
            kind,
            &operation_id,
        )
    })
    .await
    .map_err(|_| PersonalServerError::Storage)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn krl_publication_never_replaces_a_file_or_leaves_partial_copies() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("team.krl");
        let original = b"SSHKRL\n\0\x01\xff";
        publish_krl(&path, original).unwrap();
        assert!(publish_krl(&path, b"different").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(directory.path().read_dir().unwrap().count(), 1);
    }
}
