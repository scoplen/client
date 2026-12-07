// SPDX-License-Identifier: Apache-2.0
//! A lock belongs to a writable Store generation, including callers that retain its Arc.

use std::collections::HashSet;
use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rusqlite::{Connection, Transaction, TransactionBehavior, params};

use super::{Store, StoreError};

pub(super) struct SessionOwners {
    directory: PathBuf,
    held: OnceLock<(i64, File)>,
}

impl SessionOwners {
    pub(super) fn new(database: &Path) -> Self {
        let mut directory = database.as_os_str().to_owned();
        directory.push(".session-owners");
        Self { directory: directory.into(), held: OnceLock::new() }
    }

    fn acquire(&self, tx: &Transaction<'_>) -> Result<(i64, File), StoreError> {
        let directory = DirBuilder::new();
        #[cfg(unix)]
        let directory = {
            use std::os::unix::fs::DirBuilderExt;
            let mut directory = directory;
            directory.mode(0o700);
            directory
        };
        match directory.create(&self.directory) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::AlreadyExists && self.directory.is_dir() => {}
            Err(_) => return Err(StoreError::SessionOwnerUnavailable),
        }
        for slot in 0_i64.. {
            let path = self.directory.join(slot.to_string());
            let mut options = OpenOptions::new();
            options.read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = match options.open(&path) {
                Ok(file) => file,
                Err(err) => {
                    if has_open_rows(tx, slot)? {
                        continue;
                    }
                    if err.kind() != ErrorKind::NotFound {
                        return Err(StoreError::SessionOwnerUnavailable);
                    }
                    options
                        .create_new(true)
                        .open(path)
                        .map_err(|_| StoreError::SessionOwnerUnavailable)?
                }
            };
            match file.try_lock() {
                Ok(()) => {
                    finish_interrupted(tx, slot)?;
                    return Ok((slot, file));
                }
                Err(TryLockError::WouldBlock) => continue,
                Err(TryLockError::Error(_)) if has_open_rows(tx, slot)? => continue,
                Err(TryLockError::Error(_)) => return Err(StoreError::SessionOwnerUnavailable),
            }
        }
        Err(StoreError::SessionOwnerUnavailable)
    }
}

fn has_open_rows(tx: &Transaction<'_>, slot: i64) -> Result<bool, StoreError> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_history WHERE owner_slot=?1 AND ended_at IS NULL)",
        [slot],
        |row| row.get(0),
    )?)
}

fn finish_interrupted(tx: &Transaction<'_>, slot: i64) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE session_history SET ended_at=MAX(started_at,?2),outcome=2
         WHERE ended_at IS NULL AND owner_slot=?1",
        params![slot, scoplen_model::system_time_millis()? as i64],
    )?;
    Ok(())
}

impl Store {
    pub(super) fn history_owner_slot(&self) -> Option<i64> {
        self.session_owners.as_ref()?.held.get().map(|(slot, _)| *slot)
    }

    pub(super) fn with_history_owner<T>(
        &self,
        write: impl FnOnce(&Transaction<'_>, i64) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let owners = self.session_owners.as_ref().ok_or(StoreError::SessionOwnerUnavailable)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((slot, _)) = owners.held.get() {
            let value = write(&tx, *slot)?;
            tx.commit()?;
            return Ok(value);
        }
        let acquired = owners.acquire(&tx)?;
        let result = write(&tx, acquired.0)?;
        tx.commit()?;
        // The connection mutex serializes this publication with all writers on this Store.
        let _ = owners.held.set(acquired);
        Ok(result)
    }

    pub(super) fn with_recovered_history<T>(
        &self,
        read: impl FnOnce(&Connection, &HashSet<i64>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut conn = self.conn();
        let mut live = HashSet::new();
        let Some(owners) = self.session_owners.as_ref() else { return read(&conn, &live) };
        let own = self.history_owner_slot();
        live.extend(own);
        let snapshot = conn.transaction()?;
        let other: bool = snapshot.query_row(
            "SELECT EXISTS(SELECT 1 FROM session_history WHERE ended_at IS NULL
             AND owner_slot IS NOT NULL AND owner_slot IS NOT ?1)",
            [own],
            |row| row.get(0),
        )?;
        if !other {
            let value = read(&snapshot, &live)?;
            snapshot.commit()?;
            return Ok(value);
        }
        drop(snapshot);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut locks = Vec::new();
        let mut statement = tx.prepare(
            "SELECT DISTINCT owner_slot FROM session_history WHERE ended_at IS NULL AND owner_slot IS NOT NULL",
        )?;
        let slots =
            statement.query_map([], |row| row.get::<_, i64>(0))?.collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        for slot in slots {
            if Some(slot) == own {
                continue;
            }
            let Ok(file) = OpenOptions::new()
                .read(true)
                .write(true)
                .open(owners.directory.join(slot.to_string()))
            else {
                continue;
            };
            match file.try_lock() {
                Ok(()) => {
                    finish_interrupted(&tx, slot)?;
                    locks.push(file);
                }
                Err(TryLockError::WouldBlock) => {
                    live.insert(slot);
                }
                Err(TryLockError::Error(_)) => {}
            }
        }
        let value = read(&tx, &live)?;
        tx.commit()?;
        drop(locks);
        Ok(value)
    }
}

#[cfg(test)]
mod tests;
