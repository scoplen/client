// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use scoplen_api::sync::{SyncSharedVaultKeyPublication, SyncVaultRecipient, VaultKind};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use specta::Type;
use uuid::Uuid;

use super::{
    BODY_LIMIT, PersonalServer, PersonalSyncError, SharedVaultReadError, SharedVaultSafety,
    SharedVaultSafetyProof, Store, SyncContext,
};
use crate::personal_server::PersonalServerError;

/// The team, Shared folder and prospective Membership selected in the client.
#[derive(Clone, Copy)]
pub struct SharedVaultReviewTarget {
    /// Organization owning the Shared folder.
    pub organization: Uuid,
    /// Shared folder identifier.
    pub vault: Uuid,
    /// Active native Membership being reviewed.
    pub membership: Uuid,
}

/// Renderable comparison material. Account keys and enrollment remain in Rust.
#[derive(Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SharedVaultRecipientReview {
    /// Binds confirmation to the reviewed publication and the exact local context.
    pub review_id: String,
    /// The canonical 60-digit safety number.
    pub safety_number: String,
}

/// A native teammate selected for comparison before any vault admission.
#[derive(Clone, Copy)]
pub struct TeammateKeyReviewTarget {
    /// Organization shared by both native Accounts.
    pub organization: Uuid,
    /// The peer's current native Membership.
    pub membership: Uuid,
}

/// Public values for comparing two native Account publications.
pub struct TeammateKeyReview {
    /// Binds confirmation to the reviewed publication and local Device context.
    pub review_id: String,
    /// The safety number and canonical QR payload derived by this Device.
    pub safety: SharedVaultSafety,
}

impl TeammateKeyReview {
    /// Render the public comparison payload as a PNG data URL for the desktop.
    ///
    /// # Errors
    /// Fails if the comparison payload cannot be rendered.
    pub fn safety_qr_image(&self) -> Result<String, SharedVaultReviewError> {
        crate::personal_server::teammate_safety_qr::safety_qr_image(&self.safety.qr)
    }
}

#[derive(Clone, Copy)]
enum KeyReviewTarget {
    Vault(SharedVaultReviewTarget),
    Teammate(TeammateKeyReviewTarget),
}

/// Bounded failures from Shared folder trust review.
#[derive(Debug, thiserror::Error, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum SharedVaultReviewError {
    /// This profile could not contact or authenticate to its configured deployment.
    #[error("Connect this account to its server and try again.")]
    Unavailable,
    /// The current Device cannot review that Membership in the selected vault.
    #[error("This account cannot review the selected member for this shared folder.")]
    NotAllowed,
    /// The current publication or authority differs from the review.
    #[error("The member's key information changed. Start a new review.")]
    ReviewChanged,
    /// The independent comparison failed or conflicts with an existing key pin.
    #[error("The safety value did not match or the member's saved keys changed.")]
    TrustMismatch,
    /// The response or local identity was not usable.
    #[error("The member's key information could not be verified.")]
    InvalidEvidence,
    /// The local encrypted store refused the pin.
    #[error("This device could not save the confirmed keys.")]
    Storage,
}

impl From<PersonalSyncError> for SharedVaultReviewError {
    fn from(error: PersonalSyncError) -> Self {
        match error {
            PersonalSyncError::InvalidResponse => Self::InvalidEvidence,
            PersonalSyncError::RotationRequired => Self::ReviewChanged,
            _ => Self::Unavailable,
        }
    }
}

impl From<SharedVaultReadError> for SharedVaultReviewError {
    fn from(error: SharedVaultReadError) -> Self {
        match error {
            SharedVaultReadError::TrustMismatch => Self::TrustMismatch,
            SharedVaultReadError::InvalidEvidence => Self::InvalidEvidence,
            SharedVaultReadError::Storage => Self::Storage,
            SharedVaultReadError::Sync(error) => error.into(),
            _ => Self::Unavailable,
        }
    }
}

impl PersonalServer {
    /// List current Shared folders owned by this Organization in the verified Device session.
    ///
    /// # Errors
    /// Fails if the current native Device session cannot be verified.
    pub async fn shared_vaults_for_review(
        &self,
        store: Arc<Store>,
        organization: Uuid,
    ) -> Result<Vec<String>, SharedVaultReviewError> {
        let _operation = self
            .operation
            .try_lock()
            .map_err(|_| PersonalServerError::Busy)
            .map_err(PersonalSyncError::from)?;
        let current = self.bootstrap_inner(&store, false, None).await?;
        Ok(current
            .bootstrap
            .session
            .vaults
            .iter()
            .filter(|entry| entry.kind == VaultKind::Shared { organization })
            .map(|entry| entry.id.to_string())
            .collect())
    }

    /// Read the selected recipient publication under current Shared folder administration.
    ///
    /// # Errors
    /// Rejects foreign folders, unavailable Memberships and substituted publications.
    pub async fn prepare_shared_vault_recipient_review(
        &self,
        store: Arc<Store>,
        target: SharedVaultReviewTarget,
    ) -> Result<SharedVaultRecipientReview, SharedVaultReviewError> {
        let review = self.prepare_key_review(store, KeyReviewTarget::Vault(target)).await?;
        Ok(SharedVaultRecipientReview {
            review_id: review.review_id,
            safety_number: review.safety.number,
        })
    }

    /// Read a native teammate publication and derive independent comparison values.
    ///
    /// # Errors
    /// Rejects unavailable teammates and responses that disagree with the selected Membership.
    pub async fn prepare_teammate_key_review(
        &self,
        store: Arc<Store>,
        target: TeammateKeyReviewTarget,
    ) -> Result<TeammateKeyReview, SharedVaultReviewError> {
        self.prepare_key_review(store, KeyReviewTarget::Teammate(target)).await
    }

    async fn prepare_key_review(
        &self,
        store: Arc<Store>,
        target: KeyReviewTarget,
    ) -> Result<TeammateKeyReview, SharedVaultReviewError> {
        let _operation = self
            .operation
            .try_lock()
            .map_err(|_| PersonalServerError::Busy)
            .map_err(PersonalSyncError::from)?;
        let current = self.bootstrap_inner(&store, false, None).await?;
        let (peer, review_id) = self.reviewed_publication(&current, target).await?;
        let safety = self.shared_vault_safety(&store, &peer)?;
        Ok(TeammateKeyReview { review_id, safety })
    }

    /// Confirm the original comparison after rereading the exact Membership and keys.
    ///
    /// # Errors
    /// Rejects changed review context, mismatching comparison or refused pin writes.
    pub async fn confirm_shared_vault_recipient_review(
        &self,
        store: Arc<Store>,
        target: SharedVaultReviewTarget,
        review_id: &str,
        independent_proof: &str,
    ) -> Result<(), SharedVaultReviewError> {
        self.confirm_key_review(store, KeyReviewTarget::Vault(target), review_id, independent_proof)
            .await
    }

    /// Pin a teammate's keys after an independent comparison and a fresh lookup.
    ///
    /// # Errors
    /// Rejects changed Memberships, keys or local context and any conflicting previous pin.
    pub async fn confirm_teammate_key_review(
        &self,
        store: Arc<Store>,
        target: TeammateKeyReviewTarget,
        review_id: &str,
        independent_proof: &str,
    ) -> Result<(), SharedVaultReviewError> {
        self.confirm_key_review(
            store,
            KeyReviewTarget::Teammate(target),
            review_id,
            independent_proof,
        )
        .await
    }

    async fn confirm_key_review(
        &self,
        store: Arc<Store>,
        target: KeyReviewTarget,
        review_id: &str,
        independent_proof: &str,
    ) -> Result<(), SharedVaultReviewError> {
        if review_id.len() != 64 || independent_proof.len() > 160 {
            return Err(SharedVaultReviewError::TrustMismatch);
        }
        let _operation = self
            .operation
            .try_lock()
            .map_err(|_| PersonalServerError::Busy)
            .map_err(PersonalSyncError::from)?;
        let current = self.bootstrap_inner(&store, false, None).await?;
        let (peer, expected) = self.reviewed_publication(&current, target).await?;
        if review_id != expected || store.personal_rotation() != current.rotation {
            return Err(SharedVaultReviewError::ReviewChanged);
        }
        let independent_proof = independent_proof.trim();
        let number;
        let proof = if independent_proof.starts_with("splsafety2:") {
            SharedVaultSafetyProof::Qr(independent_proof)
        } else {
            number =
                independent_proof.chars().filter(|c| !c.is_ascii_whitespace()).collect::<String>();
            SharedVaultSafetyProof::Number(&number)
        };
        self.pin_shared_vault_author(&store, &peer, proof)?;
        Ok(())
    }

    async fn reviewed_publication(
        &self,
        current: &SyncContext,
        target: KeyReviewTarget,
    ) -> Result<(SyncSharedVaultKeyPublication, String), SharedVaultReviewError> {
        let (organization, membership, path) = match target {
            KeyReviewTarget::Vault(target) => {
                if !current.bootstrap.session.vaults.iter().any(|entry| {
                    entry.id == target.vault
                        && entry.kind == VaultKind::Shared { organization: target.organization }
                }) {
                    return Err(SharedVaultReviewError::NotAllowed);
                }
                (
                    target.organization,
                    target.membership,
                    format!("/sync/v1/vaults/{}/recipients/{}", target.vault, target.membership),
                )
            }
            KeyReviewTarget::Teammate(target) => (
                target.organization,
                target.membership,
                format!(
                    "/sync/v1/orgs/{}/members/{}/key-publication",
                    target.organization, target.membership
                ),
            ),
        };
        let response = current.request(self, &path, None, None, BODY_LIMIT).await?;
        match response.status {
            200 => {}
            403 | 404 => return Err(SharedVaultReviewError::NotAllowed),
            _ => return Err(SharedVaultReviewError::Unavailable),
        }
        let peer = SyncVaultRecipient::from_cbor(response.body.as_bytes())
            .map_err(|_| SharedVaultReviewError::InvalidEvidence)?;
        peer.validate_for_membership(membership)
            .map_err(|_| SharedVaultReviewError::InvalidEvidence)?;
        let canonical = peer.to_cbor().map_err(|_| SharedVaultReviewError::InvalidEvidence)?;
        let mut digest = Sha256::new();
        digest.update(b"spl-key-publication-review-v2\0");
        digest.update(current.identity.origin.as_bytes());
        digest.update([0]);
        digest.update(current.identity.account_id.as_bytes());
        digest.update(current.device_id.as_bytes());
        digest.update(organization.as_bytes());
        digest.update(path.as_bytes());
        digest.update([0]);
        digest.update(canonical);
        Ok((
            SyncSharedVaultKeyPublication {
                account_id: peer.account_id,
                membership_id: peer.membership_id,
                revision: peer.recipient_key_revision,
                signing_public_key: peer.signing_public_key,
                kem_public_key: peer.kem_public_key,
            },
            format!("{:x}", digest.finalize()),
        ))
    }
}
