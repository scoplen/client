// SPDX-License-Identifier: Apache-2.0

use std::{collections::BTreeMap, sync::Arc};

use scoplen_api::sync::{SyncSharedVaultKeyDelivery, SyncSharedVaultKeyPublication, VaultKind};
use scoplen_crypto::{
    AccountKemKeyPair, SharedVaultAuthorityContext, SharedVaultWrapContext, SharedVaultWrapParty,
    VaultKey,
};
use uuid::Uuid;

use super::{BODY_LIMIT, PersonalServer, PersonalServerError, PersonalSyncError, Store, identity};
use crate::personal_server::{retained::RetainedAccount, teams::TeamError};
use crate::store::StoreError;

/// Trust obtained independently of the key delivery being opened.
pub struct ReviewedSharedVaultTrust<'a> {
    /// Canonical deployment where these public keys were verified.
    pub origin: &'a str,
    /// Independently trusted deployment audit verification key.
    pub audit_key: &'a [u8; 32],
    /// Historical author publications reviewed or pinned by the caller.
    pub authors: &'a [SyncSharedVaultKeyPublication],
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
        trust: &ReviewedSharedVaultTrust<'_>,
    ) -> Result<BTreeMap<u32, VaultKey>, SharedVaultReadError> {
        let team = self.team_settings(store.clone(), &organization.to_string()).await?;
        let membership = Uuid::parse_str(&team.membership_id)
            .map_err(|_| SharedVaultReadError::InvalidEvidence)?;
        let _operation = self
            .operation
            .try_lock()
            .map_err(|_| PersonalSyncError::from(PersonalServerError::Busy))?;
        let current = self.bootstrap_inner(&store, false, None).await?;
        if current.identity.origin != trust.origin {
            return Err(SharedVaultReadError::ReviewRequired);
        }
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
        let retained =
            RetainedAccount::load(&store, &current.identity).map_err(PersonalSyncError::from)?;
        let secrets = identity::Secrets::parse(&current.identity.private_material)
            .map_err(PersonalSyncError::from)?;
        let kem = AccountKemKeyPair::from_private_bytes(secrets.account_kem())
            .map_err(|_| SharedVaultReadError::InvalidEvidence)?;
        if store.personal_rotation() != current.rotation {
            return Err(PersonalSyncError::RotationRequired.into());
        }
        let recipient = SyncSharedVaultKeyPublication {
            account_id: current.identity.account_id,
            membership_id: membership,
            revision: retained.revision,
            signing_public_key: retained.signing_public,
            kem_public_key: retained.kem_public,
        };
        open_delivery(&store, trust, &delivery, &recipient, &kem)
    }
}

fn open_delivery(
    store: &Store,
    trust: &ReviewedSharedVaultTrust<'_>,
    delivery: &SyncSharedVaultKeyDelivery,
    recipient: &SyncSharedVaultKeyPublication,
    kem: &AccountKemKeyPair,
) -> Result<BTreeMap<u32, VaultKey>, SharedVaultReadError> {
    store.verify_shared_vault_receipts(trust.origin, delivery, |known| {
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
            let author_trusted = if entry.author.account_id == delivery.account_id {
                entry.author.membership_id == delivery.membership_id
                    && matches_recipient(entry.author)
            } else {
                trust.authors.contains(&entry.author)
            };
            if !author_trusted {
                return Err(SharedVaultReadError::ReviewRequired);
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
                .open(&context, &entry.wrapped_vault_key, trust.audit_key, *previous, kem)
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
        let trust = ReviewedSharedVaultTrust {
            origin: "https://teams.example.test",
            audit_key: &audit.public_key(),
            authors: &[author],
        };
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
        let unreviewed = ReviewedSharedVaultTrust { authors: &[], ..trust };
        assert!(matches!(
            open_delivery(&store, &unreviewed, &delivery, &recipient, &recipient_kem),
            Err(SharedVaultReadError::ReviewRequired)
        ));
        let opened = open_delivery(&store, &trust, &delivery, &recipient, &recipient_kem).unwrap();
        assert!(opened[&1].as_bytes() == &[10; 32]);
        drop(store);
        store = Store::open(&path, &local_key).unwrap();
        let mut later = entry(2, 11, 12);
        later.authority_receipt = initial.authority_receipt.clone();
        delivery.keys = vec![entry(1, 10, 11), later];
        assert!(matches!(
            open_delivery(&store, &trust, &delivery, &recipient, &recipient_kem),
            Err(SharedVaultReadError::InvalidEvidence)
        ));
        delivery.keys = vec![initial];
        assert!(open_delivery(&store, &trust, &delivery, &recipient, &recipient_kem).is_ok());
        for sequence in [8, 9] {
            delivery.keys = vec![entry(1, sequence, 12)];
            assert!(matches!(
                open_delivery(&store, &trust, &delivery, &recipient, &recipient_kem),
                Err(SharedVaultReadError::InvalidEvidence)
            ));
        }
    }
}
