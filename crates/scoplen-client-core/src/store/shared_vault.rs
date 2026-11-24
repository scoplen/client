// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use scoplen_api::sync::{SyncSharedVaultKeyDelivery, SyncSharedVaultKeyPublication};
use scoplen_crypto::SharedVaultReceiptPin;
use uuid::Uuid;

use super::{Store, StoreError};

pub(crate) struct SharedVaultPins {
    pub audit_key: Option<[u8; 32]>,
    pub authors: BTreeMap<Uuid, ([u8; 32], [u8; 32])>,
}

pub(crate) struct SharedVaultAuthorRoots {
    pub audit: [u8; 32],
    pub peer: Option<[u8; 32]>,
}

impl Store {
    pub(crate) fn shared_vault_author_roots(
        &self,
        origin: &str,
        account: Uuid,
        author: Uuid,
    ) -> Result<Option<SharedVaultAuthorRoots>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT audit.audit_key, peer.signing_key FROM shared_vault_audit_pins AS audit
             LEFT JOIN shared_vault_account_pins AS peer
               ON peer.origin=audit.origin AND peer.account_id=audit.account_id AND peer.peer_id=?3
             WHERE audit.origin=?1 AND audit.account_id=?2",
                params![origin, account.as_bytes().as_slice(), author.as_bytes().as_slice()],
                |row| Ok(SharedVaultAuthorRoots { audit: row.get(0)?, peer: row.get(1)? }),
            )
            .optional()?)
    }

    /// First enrollment is durable and a matching confirmation is idempotent.
    pub(crate) fn pin_shared_vault_audit_key(
        &self,
        origin: &str,
        account: Uuid,
        key: &[u8; 32],
    ) -> Result<bool, StoreError> {
        let changed = self.conn().execute(
            "INSERT INTO shared_vault_audit_pins VALUES (?1,?2,?3)
             ON CONFLICT (origin,account_id) DO UPDATE SET audit_key=excluded.audit_key
             WHERE shared_vault_audit_pins.audit_key=excluded.audit_key",
            params![origin, account.as_bytes().as_slice(), key.as_slice()],
        )?;
        Ok(changed == 1)
    }

    pub(crate) fn pin_shared_vault_account(
        &self,
        origin: &str,
        account: Uuid,
        peer: &SyncSharedVaultKeyPublication,
    ) -> Result<bool, StoreError> {
        let changed = self.conn().execute(
            "INSERT INTO shared_vault_account_pins VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT (origin,account_id,peer_id) DO UPDATE
             SET signing_key=excluded.signing_key,kem_key=excluded.kem_key
             WHERE shared_vault_account_pins.signing_key=excluded.signing_key
               AND shared_vault_account_pins.kem_key=excluded.kem_key",
            params![
                origin,
                account.as_bytes().as_slice(),
                peer.account_id.as_bytes().as_slice(),
                peer.signing_public_key.as_slice(),
                peer.kem_public_key.as_slice()
            ],
        )?;
        Ok(changed == 1)
    }

    /// Verify and advance the receipt pins within one transaction before returning any keys.
    pub(crate) fn verify_shared_vault_receipts<T, E: From<StoreError>>(
        &self,
        origin: &str,
        delivery: &SyncSharedVaultKeyDelivery,
        verify: impl FnOnce(
            SharedVaultPins,
            &[(u32, Option<SharedVaultReceiptPin>)],
        ) -> Result<(T, Vec<SharedVaultReceiptPin>), E>,
    ) -> Result<T, E> {
        let mut connection = self.conn();
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        let account = delivery.account_id.as_bytes().as_slice();
        let organization = delivery.organization.as_bytes().as_slice();
        let vault = delivery.vault_id.as_bytes().as_slice();
        let admission = delivery.admission_id.as_bytes().as_slice();
        let audit_key = tx
            .query_row(
                "SELECT audit_key FROM shared_vault_audit_pins WHERE origin=?1 AND account_id=?2",
                params![origin, account],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::from)?;
        let mut authors = BTreeMap::new();
        let peers: BTreeSet<_> = delivery
            .keys
            .iter()
            .map(|key| key.author.account_id)
            .filter(|id| *id != delivery.account_id)
            .collect();
        for peer in peers {
            let pin = tx.query_row(
                "SELECT signing_key,kem_key FROM shared_vault_account_pins WHERE origin=?1 AND account_id=?2 AND peer_id=?3",
                params![origin, account, peer.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional().map_err(StoreError::from)?;
            if let Some(pin) = pin {
                authors.insert(peer, pin);
            }
        }
        let mut known = Vec::with_capacity(delivery.keys.len());
        for key in &delivery.keys {
            let pin = tx.query_row(
                "SELECT sequence,wrap_digest FROM shared_vault_receipts WHERE origin=?1 AND account_id=?2 AND organization_id=?3 AND vault_id=?4 AND admission_id=?5 AND epoch=?6",
                params![origin, account, organization, vault, admission, key.epoch],
                |row| Ok(SharedVaultReceiptPin {
                    sequence: u64::from_be_bytes(row.get(0)?),
                    wrap_digest: row.get(1)?,
                }),
            ).optional().map_err(StoreError::from)?;
            known.push((key.epoch, pin));
        }
        let (result, pins) = verify(SharedVaultPins { audit_key, authors }, &known)?;
        if pins.len() != known.len() {
            return Err(StoreError::SyncChanged.into());
        }
        for ((epoch, previous), pin) in known.into_iter().zip(pins) {
            if previous == Some(pin) {
                continue;
            }
            let changed = tx
                .execute(
                    "INSERT INTO shared_vault_receipts VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                 ON CONFLICT (origin,account_id,organization_id,vault_id,admission_id,epoch)
                 DO UPDATE SET sequence=excluded.sequence,wrap_digest=excluded.wrap_digest
                 WHERE excluded.sequence>shared_vault_receipts.sequence",
                    params![
                        origin,
                        account,
                        organization,
                        vault,
                        admission,
                        epoch,
                        pin.sequence.to_be_bytes().as_slice(),
                        pin.wrap_digest.as_slice()
                    ],
                )
                .map_err(StoreError::from)?;
            if changed != 1 {
                return Err(StoreError::SyncChanged.into());
            }
        }
        tx.commit().map_err(StoreError::from)?;
        Ok(result)
    }
}
