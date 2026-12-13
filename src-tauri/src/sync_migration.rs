// SPDX-License-Identifier: Apache-2.0
//! Native-only Local copy with the active profile request held through commit.

use std::sync::Arc;

use crate::profile_context::ProfileRequest;
use scoplen_client_core::{
    personal_inventory::PersonalInventoryError,
    profiles::{LocalSyncReview, LocalSyncReviews},
};

/// Review available Local data without copying it or contacting the server.
#[tauri::command]
#[specta::specta]
pub async fn review_local_sync(
    local: ProfileRequest,
    reviews: tauri::State<'_, Arc<LocalSyncReviews>>,
) -> Result<LocalSyncReview, PersonalInventoryError> {
    let reviews = reviews.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (profiles, lease) =
            local.account_context().map_err(|_| PersonalInventoryError::NotConfigured)?;
        reviews.review(profiles, lease)
    })
    .await
    .map_err(|_| PersonalInventoryError::Storage)?
}

/// Copy reviewed ids into the active account. Confirm exact trust and secret subsets separately.
#[tauri::command]
#[specta::specta]
pub async fn apply_local_sync(
    local: ProfileRequest,
    reviews: tauri::State<'_, Arc<LocalSyncReviews>>,
    token: String,
    ids: Vec<String>,
    trust_ids: Vec<String>,
    secret_ids: Vec<String>,
) -> Result<u32, PersonalInventoryError> {
    let reviews = reviews.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (profiles, lease) =
            local.account_context().map_err(|_| PersonalInventoryError::NotConfigured)?;
        reviews.apply(profiles, lease, &token, &ids, &trust_ids, &secret_ids)
    })
    .await
    .map_err(|_| PersonalInventoryError::Storage)?
}
