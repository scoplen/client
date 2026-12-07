// SPDX-License-Identifier: Apache-2.0

use std::{collections::BTreeMap, sync::Arc};

use ed25519_dalek::VerifyingKey;
use scoplen_api::sync::{
    MAX_SYNC_SHARED_OBJECT_AUTHOR_BYTES, SyncSharedObjectAuthor, SyncSharedVaultKeyDelivery,
    SyncSharedVaultKeyPublication, SyncVersionsResponse, VaultKind,
};
use scoplen_crypto::{
    AccountKemKeyPair, ObjectEnvelope, SharedObjectAuthorityContext, SharedVaultAuthorityContext,
    SharedVaultWrapContext, SharedVaultWrapParty, VaultKey, safety_number, safety_qr,
    verify_safety_qr,
};
use scoplen_model::{CURRENT_SCHEMA_VERSION, Object, ObjectType, validate_uuid_v7};
use uuid::Uuid;

use super::{
    BODY_LIMIT, PersonalServer, PersonalServerError, PersonalSyncError, Store, SyncContext,
    identity, inventory::READ_LIMITS,
};
use crate::personal_server::{record, retained::RetainedAccount, teams::TeamError};
use crate::store::StoreError;

/// Public comparison material for an independent review of another Account's keys.
pub struct SharedVaultSafety {
    /// Canonical 60 digits. Display as twelve groups of five.
    pub number: String,
    /// Canonical payload for a safety QR code.
    pub qr: String,
}

/// Comparison material obtained directly from the other Account holder.
pub enum SharedVaultSafetyProof<'a> {
    /// Canonical safety number, without visual spacing.
    Number(&'a str),
    /// Scanned safety QR payload.
    Qr(&'a str),
}

/// The existing local receipt state is retained on any failure.
#[derive(Debug, thiserror::Error)]
pub enum SharedVaultReadError {
    /// The Device or Personal bootstrap could not be verified.
    #[error(transparent)]
    Sync(#[from] PersonalSyncError),
    /// The current native Membership could not be read.
    #[error(transparent)]
    Team(#[from] TeamError),
    /// This selected vault has no current eligible key set.
    #[error("This account cannot read the selected shared vault.")]
    Unavailable,
    /// A key, receipt or state failed an expected binding or signature check.
    #[error("The shared vault response could not be verified.")]
    InvalidEvidence,
    /// An independently reviewed trust anchor is missing for the response.
    #[error("Verify the deployment and the shared vault's author keys before opening it.")]
    ReviewRequired,
    /// The comparison failed or the response used different keys from the saved pin.
    #[error("The shared vault trust check failed. Review the keys with their owner.")]
    TrustMismatch,
    /// The encrypted receipt transaction failed.
    #[error("The verified receipt state could not be saved on this device.")]
    Storage,
}

impl From<StoreError> for SharedVaultReadError {
    fn from(_: StoreError) -> Self {
        Self::Storage
    }
}

impl PersonalServer {
    /// Derive independent comparison material for the installed Account and a proposed peer.
    ///
    /// # Errors
    /// Requires the current local Account material and a different, valid peer Account.
    pub fn shared_vault_safety(
        &self,
        store: &Store,
        peer: &SyncSharedVaultKeyPublication,
    ) -> Result<SharedVaultSafety, SharedVaultReadError> {
        let local = record(store).map_err(PersonalSyncError::from)?;
        let retained = RetainedAccount::load(store, &local).map_err(PersonalSyncError::from)?;
        if peer.account_id == local.account_id || peer.account_id.get_version_num() != 7 {
            return Err(SharedVaultReadError::InvalidEvidence);
        }
        Ok(SharedVaultSafety {
            number: safety_number(
                local.account_id,
                &retained.signing_public,
                &retained.kem_public,
                peer.account_id,
                &peer.signing_public_key,
                &peer.kem_public_key,
            ),
            qr: safety_qr(
                local.account_id,
                &retained.signing_public,
                &retained.kem_public,
                peer.account_id,
                &peer.signing_public_key,
                &peer.kem_public_key,
            ),
        })
    }

    /// Pin a peer for future deliveries after checking an independent safety comparison.
    ///
    /// # Errors
    /// Rejects invalid comparison material and any replacement of a previous pin.
    pub fn confirm_shared_vault_author(
        &self,
        store: &Store,
        peer: &SyncSharedVaultKeyPublication,
        proof: SharedVaultSafetyProof<'_>,
    ) -> Result<(), SharedVaultReadError> {
        let _operation = self
            .operation
            .try_lock()
            .map_err(|_| PersonalSyncError::from(PersonalServerError::Busy))?;
        self.pin_shared_vault_author(store, peer, proof)
    }

    pub(super) fn pin_shared_vault_author(
        &self,
        store: &Store,
        peer: &SyncSharedVaultKeyPublication,
        proof: SharedVaultSafetyProof<'_>,
    ) -> Result<(), SharedVaultReadError> {
        let local = record(store).map_err(PersonalSyncError::from)?;
        let retained = RetainedAccount::load(store, &local).map_err(PersonalSyncError::from)?;
        if peer.account_id == local.account_id || peer.account_id.get_version_num() != 7 {
            return Err(SharedVaultReadError::InvalidEvidence);
        }
        let compared = match proof {
            SharedVaultSafetyProof::Number(expected) => {
                expected
                    == safety_number(
                        local.account_id,
                        &retained.signing_public,
                        &retained.kem_public,
                        peer.account_id,
                        &peer.signing_public_key,
                        &peer.kem_public_key,
                    )
            }
            SharedVaultSafetyProof::Qr(scanned) => verify_safety_qr(
                local.account_id,
                &retained.signing_public,
                &retained.kem_public,
                peer.account_id,
                &peer.signing_public_key,
                &peer.kem_public_key,
                scanned,
            )
            .is_ok(),
        };
        if !compared || !store.pin_shared_vault_account(&local.origin, local.account_id, peer)? {
            return Err(SharedVaultReadError::TrustMismatch);
        }
        Ok(())
    }

    /// Pin the audit verification key confirmed through an independent deployment channel.
    ///
    /// # Errors
    /// Rejects malformed keys, an origin other than the installed Account's, and pin changes.
    pub fn confirm_shared_vault_deployment(
        &self,
        store: &Store,
        independently_verified_origin: &str,
        independently_verified_key: &str,
    ) -> Result<(), SharedVaultReadError> {
        let key = independently_verified_key
            .strip_suffix("\r\n")
            .or_else(|| independently_verified_key.strip_suffix('\n'))
            .unwrap_or(independently_verified_key);
        if key.len() != 64 || !key.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(SharedVaultReadError::InvalidEvidence);
        }
        let mut public_key = [0; 32];
        for (offset, byte) in public_key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&key[offset * 2..offset * 2 + 2], 16)
                .map_err(|_| SharedVaultReadError::InvalidEvidence)?;
        }
        if !VerifyingKey::from_bytes(&public_key).is_ok_and(|key| !key.is_weak()) {
            return Err(SharedVaultReadError::InvalidEvidence);
        }
        let _operation = self
            .operation
            .try_lock()
            .map_err(|_| PersonalSyncError::from(PersonalServerError::Busy))?;
        let local = record(store).map_err(PersonalSyncError::from)?;
        if local.origin != independently_verified_origin
            || !store.pin_shared_vault_audit_key(&local.origin, local.account_id, &public_key)?
        {
            return Err(SharedVaultReadError::TrustMismatch);
        }
        Ok(())
    }

    /// Read current Shared vault keys with native Device authority and commit
    /// the verified receipt high-water marks before releasing the key set.
    /// Key material stays in Rust and must never cross IPC.
    ///
    /// # Errors
    /// Rejects unavailable admissions, missing independent trust, invalid evidence,
    /// superseded Account material, and failed receipt commits.
    pub async fn read_shared_vault_keys(
        &self,
        store: Arc<Store>,
        organization: Uuid,
        vault: Uuid,
    ) -> Result<BTreeMap<u32, VaultKey>, SharedVaultReadError> {
        let membership = self.shared_vault_membership(store.clone(), organization).await?;
        let _operation = self
            .operation
            .try_lock()
            .map_err(|_| PersonalSyncError::from(PersonalServerError::Busy))?;
        let current = self.bootstrap_inner(&store, false, None).await?;
        self.open_shared_vault_keys(&current, organization, vault, membership).await
    }

    /// Open one retained native Shared Credential version using current Device admission
    /// and independently pinned historical author and deployment roots.
    ///
    /// # Errors
    /// Rejects unavailable versions, missing eligible keys or trust, and mismatched evidence.
    /// The decoded Credential stays in Rust and must never cross IPC.
    pub async fn read_shared_vault_credential_version(
        &self,
        store: Arc<Store>,
        organization: Uuid,
        vault: Uuid,
        object: Uuid,
        sequence: u64,
    ) -> Result<Object, SharedVaultReadError> {
        if sequence == 0
            || [organization, vault, object].into_iter().any(|id| validate_uuid_v7(id).is_err())
        {
            return Err(SharedVaultReadError::InvalidEvidence);
        }
        let membership = self.shared_vault_membership(store.clone(), organization).await?;
        let _operation = self
            .operation
            .try_lock()
            .map_err(|_| PersonalSyncError::from(PersonalServerError::Busy))?;
        let current = self.bootstrap_inner(&store, false, None).await?;
        let keys = self.open_shared_vault_keys(&current, organization, vault, membership).await?;
        let path = format!("/sync/v1/vaults/{vault}/objects/{object}/versions");
        let response = current.request(self, &path, None, None, READ_LIMITS.max_body_bytes).await?;
        if response.status == 404 {
            return Err(SharedVaultReadError::Unavailable);
        }
        if response.status != 200 {
            return Err(SharedVaultReadError::InvalidEvidence);
        }
        let history =
            SyncVersionsResponse::from_cbor_with_limits(response.body.as_bytes(), READ_LIMITS)
                .map_err(|_| SharedVaultReadError::InvalidEvidence)?;
        history
            .validate_for_object_with_limits(object, READ_LIMITS)
            .map_err(|_| SharedVaultReadError::InvalidEvidence)?;
        let version = history
            .versions
            .iter()
            .find(|item| item.seq == sequence)
            .ok_or(SharedVaultReadError::Unavailable)?;
        let envelope = ObjectEnvelope::decode(&version.payload)
            .map_err(|_| SharedVaultReadError::InvalidEvidence)?;
        let epoch_key = keys.get(&envelope.key_epoch).ok_or(SharedVaultReadError::Unavailable)?;
        let author_path = format!("{path}/{sequence}/author");
        let response = current
            .request(self, &author_path, None, None, MAX_SYNC_SHARED_OBJECT_AUTHOR_BYTES)
            .await?;
        if response.status == 404 {
            return Err(SharedVaultReadError::Unavailable);
        }
        if response.status != 200 {
            return Err(SharedVaultReadError::InvalidEvidence);
        }
        let proof = SyncSharedObjectAuthor::from_cbor(response.body.as_bytes())
            .map_err(|_| SharedVaultReadError::InvalidEvidence)?;
        let certificate = &proof.device_certificate;
        if version.signer_device_id != Some(certificate.device_id) {
            return Err(SharedVaultReadError::InvalidEvidence);
        }
        let roots = store
            .shared_vault_author_roots(
                &current.identity.origin,
                current.identity.account_id,
                certificate.account_id,
            )?
            .ok_or(SharedVaultReadError::ReviewRequired)?;
        let writer_key = if certificate.account_id == current.identity.account_id {
            RetainedAccount::load(&store, &current.identity)
                .map_err(PersonalSyncError::from)?
                .signing_public
        } else {
            roots.peer.ok_or(SharedVaultReadError::ReviewRequired)?
        };
        if writer_key != proof.writer_account_signing_key {
            return Err(SharedVaultReadError::TrustMismatch);
        }
        let expected = SharedObjectAuthorityContext {
            organization,
            vault,
            object,
            sequence,
            epoch: envelope.key_epoch,
            tombstone: version.tombstone,
            writer_account: certificate.account_id,
            writer_membership: proof.writer_membership,
            writer_admission: proof.writer_admission,
            writer_device: certificate.device_id,
        };
        let opened = proof
            .authority_receipt
            .open(expected, &writer_key, certificate, &version.payload, &roots.audit, epoch_key)
            .map_err(|_| SharedVaultReadError::InvalidEvidence)?;
        if opened.object_type != ObjectType::CREDENTIAL || opened.schema > CURRENT_SCHEMA_VERSION {
            return Err(SharedVaultReadError::InvalidEvidence);
        }
        if store.personal_rotation() != current.rotation {
            return Err(PersonalSyncError::RotationRequired.into());
        }
        Ok(opened)
    }

    async fn shared_vault_membership(
        &self,
        store: Arc<Store>,
        organization: Uuid,
    ) -> Result<Uuid, SharedVaultReadError> {
        let team = self.team_settings(store, &organization.to_string()).await?;
        Uuid::parse_str(&team.membership_id).map_err(|_| SharedVaultReadError::InvalidEvidence)
    }

    async fn open_shared_vault_keys(
        &self,
        current: &SyncContext,
        organization: Uuid,
        vault: Uuid,
        membership: Uuid,
    ) -> Result<BTreeMap<u32, VaultKey>, SharedVaultReadError> {
        let descriptor = current
            .bootstrap
            .session
            .vaults
            .iter()
            .find(|entry| entry.id == vault && entry.kind == VaultKind::Shared { organization })
            .ok_or(SharedVaultReadError::Unavailable)?;
        let path = format!("/sync/v1/vaults/{vault}/keys");
        let response = current.request(self, &path, None, None, BODY_LIMIT).await?;
        if response.status == 404 {
            return Err(SharedVaultReadError::Unavailable);
        }
        if response.status != 200 {
            return Err(SharedVaultReadError::InvalidEvidence);
        }
        let delivery = SyncSharedVaultKeyDelivery::from_cbor(response.body.as_bytes())
            .map_err(|_| SharedVaultReadError::InvalidEvidence)?;
        if (delivery.organization, delivery.vault_id, delivery.account_id, delivery.membership_id)
            != (organization, vault, current.identity.account_id, membership)
            || delivery.keys.last().map(|entry| u64::from(entry.epoch))
                != Some(descriptor.key_epoch)
        {
            return Err(SharedVaultReadError::InvalidEvidence);
        }
        let retained = RetainedAccount::load(&current.store, &current.identity)
            .map_err(PersonalSyncError::from)?;
        let secrets = identity::Secrets::parse(&current.identity.private_material)
            .map_err(PersonalSyncError::from)?;
        let kem = AccountKemKeyPair::from_private_bytes(secrets.account_kem())
            .map_err(|_| SharedVaultReadError::InvalidEvidence)?;
        if current.store.personal_rotation() != current.rotation {
            return Err(PersonalSyncError::RotationRequired.into());
        }
        let recipient = SyncSharedVaultKeyPublication {
            account_id: current.identity.account_id,
            membership_id: membership,
            revision: retained.revision,
            signing_public_key: retained.signing_public,
            kem_public_key: retained.kem_public,
        };
        open_delivery(&current.store, &current.identity.origin, &delivery, &recipient, &kem)
    }
}

fn open_delivery(
    store: &Store,
    origin: &str,
    delivery: &SyncSharedVaultKeyDelivery,
    recipient: &SyncSharedVaultKeyPublication,
    kem: &AccountKemKeyPair,
) -> Result<BTreeMap<u32, VaultKey>, SharedVaultReadError> {
    store.verify_shared_vault_receipts(origin, delivery, |trust, known| {
        let audit_key = trust.audit_key.ok_or(SharedVaultReadError::ReviewRequired)?;
        let mut keys = BTreeMap::new();
        let mut pins = Vec::with_capacity(delivery.keys.len());
        for (entry, (_, previous)) in delivery.keys.iter().zip(known) {
            let matches_recipient = |publication: SyncSharedVaultKeyPublication| {
                publication.account_id == recipient.account_id
                    && publication.membership_id == recipient.membership_id
                    && publication.signing_public_key == recipient.signing_public_key
                    && publication.kem_public_key == recipient.kem_public_key
                    && publication.revision <= recipient.revision
            };
            if !matches_recipient(entry.recipient) {
                return Err(SharedVaultReadError::InvalidEvidence);
            }
            if entry.author.account_id == delivery.account_id {
                if !matches_recipient(entry.author) {
                    return Err(SharedVaultReadError::InvalidEvidence);
                }
            } else {
                let pinned = trust
                    .authors
                    .get(&entry.author.account_id)
                    .ok_or(SharedVaultReadError::ReviewRequired)?;
                if *pinned != (entry.author.signing_public_key, entry.author.kem_public_key) {
                    return Err(SharedVaultReadError::TrustMismatch);
                }
            }
            let context = SharedVaultAuthorityContext {
                wrap: SharedVaultWrapContext {
                    operation: entry.operation,
                    organization: delivery.organization,
                    vault: delivery.vault_id,
                    epoch: entry.epoch,
                    author: wrap_party(entry.author),
                    recipient: wrap_party(entry.recipient),
                    recipient_kem_key: entry.recipient.kem_public_key,
                },
                recipient_admission: delivery.admission_id,
                author_kem_key: entry.author.kem_public_key,
            };
            let (key, pin) = entry
                .authority_receipt
                .open(&context, &entry.wrapped_vault_key, &audit_key, *previous, kem)
                .map_err(|_| SharedVaultReadError::InvalidEvidence)?;
            keys.insert(entry.epoch, key);
            pins.push(pin);
        }
        Ok((keys, pins))
    })
}

fn wrap_party(publication: SyncSharedVaultKeyPublication) -> SharedVaultWrapParty {
    SharedVaultWrapParty {
        account: publication.account_id,
        membership: publication.membership_id,
        revision: publication.revision,
        signing_key: publication.signing_public_key,
    }
}

#[cfg(test)]
mod tests {
    use scoplen_api::sync::SyncSharedVaultKey;
    use scoplen_crypto::{
        Ed25519SigningKey, LocalDatabaseKey, SharedVaultAuthorityReceipt, SharedVaultKeyWrap,
        SharedVaultWrapOperation,
    };

    use super::*;

    #[test]
    fn shared_vault_receipt_pins_survive_reopen_and_reject_partial_updates() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("shared.db");
        let local_key = LocalDatabaseKey::new([11; 32]);
        let mut store = Store::open(&path, &local_key).unwrap();
        let author_key = Ed25519SigningKey::from_bytes(&[3; 32]).unwrap();
        let author_kem = AccountKemKeyPair::from_private_bytes(&[4; 32]).unwrap();
        let recipient_key = Ed25519SigningKey::from_bytes(&[5; 32]).unwrap();
        let recipient_kem = AccountKemKeyPair::from_private_bytes(&[6; 32]).unwrap();
        let publication =
            |signer: &Ed25519SigningKey, kem: &AccountKemKeyPair| SyncSharedVaultKeyPublication {
                account_id: Uuid::now_v7(),
                membership_id: Uuid::now_v7(),
                revision: 1,
                signing_public_key: signer.public_key(),
                kem_public_key: kem.public_key().try_into().unwrap(),
            };
        let author = publication(&author_key, &author_kem);
        let recipient = publication(&recipient_key, &recipient_kem);
        let organization = Uuid::now_v7();
        let vault_id = Uuid::now_v7();
        let admission = Uuid::now_v7();
        let audit = Ed25519SigningKey::from_bytes(&[7; 32]).unwrap();
        let origin = "https://teams.example.test";
        let entry = |epoch, sequence, byte| {
            let wrap = SharedVaultWrapContext {
                operation: SharedVaultWrapOperation::Admit,
                organization,
                vault: vault_id,
                epoch,
                author: wrap_party(author),
                recipient: wrap_party(recipient),
                recipient_kem_key: recipient.kem_public_key,
            };
            let wrapped_vault_key =
                SharedVaultKeyWrap::seal(&wrap, &author_key, &VaultKey::new([byte; 32])).unwrap();
            let context = SharedVaultAuthorityContext {
                wrap,
                recipient_admission: admission,
                author_kem_key: author.kem_public_key,
            };
            let authority_receipt =
                SharedVaultAuthorityReceipt::issue(&context, &wrapped_vault_key, sequence, &audit)
                    .unwrap();
            SyncSharedVaultKey {
                epoch,
                operation: wrap.operation,
                author,
                recipient,
                wrapped_vault_key,
                authority_receipt,
            }
        };
        let initial = entry(1, 9, 10);
        let mut delivery = SyncSharedVaultKeyDelivery {
            organization,
            vault_id,
            account_id: recipient.account_id,
            membership_id: recipient.membership_id,
            admission_id: admission,
            keys: vec![initial.clone()],
        };
        assert!(
            store
                .pin_shared_vault_audit_key(origin, recipient.account_id, &audit.public_key())
                .unwrap()
        );
        assert!(matches!(
            open_delivery(&store, origin, &delivery, &recipient, &recipient_kem),
            Err(SharedVaultReadError::ReviewRequired)
        ));
        assert!(store.pin_shared_vault_account(origin, recipient.account_id, &author).unwrap());
        let opened = open_delivery(&store, origin, &delivery, &recipient, &recipient_kem).unwrap();
        assert!(opened[&1].as_bytes() == &[10; 32]);
        drop(store);
        store = Store::open(&path, &local_key).unwrap();
        assert!(matches!(
            open_delivery(
                &store,
                "https://different.example.test",
                &delivery,
                &recipient,
                &recipient_kem
            ),
            Err(SharedVaultReadError::ReviewRequired)
        ));
        delivery.keys[0].author.kem_public_key = [55; 32];
        assert!(matches!(
            open_delivery(&store, origin, &delivery, &recipient, &recipient_kem),
            Err(SharedVaultReadError::TrustMismatch)
        ));
        let mut later = entry(2, 11, 12);
        later.authority_receipt = initial.authority_receipt.clone();
        delivery.keys = vec![entry(1, 10, 11), later];
        assert!(matches!(
            open_delivery(&store, origin, &delivery, &recipient, &recipient_kem),
            Err(SharedVaultReadError::InvalidEvidence)
        ));
        delivery.keys = vec![initial];
        assert!(open_delivery(&store, origin, &delivery, &recipient, &recipient_kem).is_ok());
        for sequence in [8, 9] {
            delivery.keys = vec![entry(1, sequence, 12)];
            assert!(matches!(
                open_delivery(&store, origin, &delivery, &recipient, &recipient_kem),
                Err(SharedVaultReadError::InvalidEvidence)
            ));
        }
    }
}
