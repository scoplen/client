// SPDX-License-Identifier: Apache-2.0

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use scoplen_api::sync::SyncSharedVaultKeyDelivery;
use scoplen_crypto::SharedVaultReceiptPin;

use super::{Store, StoreError};

impl Store {
    /// Verify and advance the receipt pins within one transaction before returning any keys.
    pub(crate) fn verify_shared_vault_receipts<T, E: From<StoreError>>(
        &self,
        origin: &str,
        delivery: &SyncSharedVaultKeyDelivery,
        verify: impl FnOnce(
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
        let (result, pins) = verify(&known)?;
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
