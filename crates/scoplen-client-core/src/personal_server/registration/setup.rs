// SPDX-License-Identifier: Apache-2.0
//! Read a user-selected native setup file without exporting its secret.

use std::{fs::File, io::Read as _};

use scoplen_api::hosted_personal_registration::{
    HostedPersonalSetupFile, MAX_HOSTED_PERSONAL_SETUP_FILE_BYTES,
};

use super::*;

/// A bounded, transient native selection for first Account registration.
pub struct RegistrationSetup {
    pub(super) grant: HostedRegistrationGrant,
    expires_at_ms: u64,
}

impl RegistrationSetup {
    /// Read the explicitly selected `.scoplen-setup` file into native memory.
    ///
    /// # Errors
    /// Rejects unreadable, malformed, oversized or expired setup files.
    pub fn read(path: &Path) -> Result<Self, RegistrationError> {
        let invalid = |_| RegistrationError::SetupFile;
        if !path
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|extension| extension.eq_ignore_ascii_case("scoplen-setup"))
            || !std::fs::symlink_metadata(path).map_err(invalid)?.is_file()
        {
            return Err(RegistrationError::SetupFile);
        }
        let file = File::open(path).map_err(invalid)?;
        let metadata = file.metadata().map_err(invalid)?;
        let limit = MAX_HOSTED_PERSONAL_SETUP_FILE_BYTES;
        if !metadata.is_file() || metadata.len() > limit as u64 {
            return Err(RegistrationError::SetupFile);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
        file.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(invalid)?;
        Self::from_bytes(&bytes)
    }

    /// Decode the original setup wire format without a file or a WebView round trip.
    ///
    /// # Errors
    /// Returns an error for an invalid or expired grant.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RegistrationError> {
        let setup =
            HostedPersonalSetupFile::from_json(bytes).map_err(|_| RegistrationError::SetupFile)?;
        let expires_at_ms = setup
            .expires_at()
            .ok()
            .and_then(|expiry| u64::try_from(expiry).ok())
            .ok_or(RegistrationError::SetupFile)?;
        let grant = HostedRegistrationGrant::new(
            setup.deployment_origin,
            setup.grant_id,
            setup.grant_secret,
        )
        .map_err(|_| RegistrationError::SetupFile)?;
        let selection = Self { grant, expires_at_ms };
        selection.check_expiry()?;
        Ok(selection)
    }

    /// The canonical native server address shown for confirmation.
    pub fn origin(&self) -> &str {
        &self.grant.origin
    }

    /// Public grant expiry in Unix milliseconds.
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    pub(in crate::personal_server) fn grant_id(&self) -> [u8; 16] {
        *self.grant.grant_id.as_bytes()
    }

    pub(super) fn check_expiry(&self) -> Result<(), RegistrationError> {
        if self.expires_at_ms <= now_ms()? { Err(RegistrationError::SetupExpired) } else { Ok(()) }
    }
}

impl PersonalServer {
    /// Check a setup selection against the current draft or original operation for preview.
    ///
    /// # Errors
    /// Rejects stale contexts, mismatched files, expired grants and unsafe replacement.
    pub fn review_registration_setup(
        &self,
        local: &LocalData,
        store: &Arc<Store>,
        operation_id: Option<Uuid>,
        setup: &RegistrationSetup,
        replace: bool,
    ) -> Result<(), RegistrationError> {
        current(local, store, || {
            setup.check_expiry()?;
            let Some(operation_id) = operation_id else {
                return if store.registration_available().map_err(storage)? {
                    Ok(())
                } else {
                    Err(RegistrationError::ExistingProfile)
                };
            };
            let record = record(store, operation_id)?;
            if record.phase != 0
                && (record.phase != 1 || record.dispatch_generation != record.unchanged_generation)
            {
                return Err(RegistrationError::OutcomeUnknown);
            }
            if verify(&record)?.origin != setup.origin()
                || (!replace && record.setup_grant_id.is_some_and(|id| id != setup.grant_id()))
            {
                return Err(RegistrationError::SetupMismatch);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_expired_oversized_and_non_setup_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("registration.scoplen-setup");
        let mut fixture = HostedPersonalSetupFile {
            deployment_origin: "https://personal.example.test".into(),
            grant_id: "00000000-0001-7000-8000-000000000000".parse().unwrap(),
            grant_secret: SecretVec::new(vec![80; 32]),
        };
        std::fs::write(&path, fixture.to_json().unwrap().as_bytes()).unwrap();
        assert!(matches!(RegistrationSetup::read(&path), Err(RegistrationError::SetupExpired)));
        std::fs::write(&path, vec![b' '; MAX_HOSTED_PERSONAL_SETUP_FILE_BYTES + 1]).unwrap();
        assert!(matches!(RegistrationSetup::read(&path), Err(RegistrationError::SetupFile)));
        fixture.grant_id = Uuid::now_v7();
        let other = directory.path().join("registration.json");
        std::fs::write(&other, fixture.to_json().unwrap().as_bytes()).unwrap();
        assert!(matches!(RegistrationSetup::read(&other), Err(RegistrationError::SetupFile)));
    }
}
