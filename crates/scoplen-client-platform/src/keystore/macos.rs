// SPDX-License-Identifier: Apache-2.0

//! The macOS Keychain.

use std::path::Path;
use uuid::Uuid;

use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::os::macos::keychain::SecKeychain;
use security_framework::passwords::{
    PasswordOptions, delete_generic_password_options, generic_password,
    set_generic_password_options,
};
use zeroize::Zeroizing;

use super::{Keystore, KeystoreError, MacKeychain};

const SERVICE: &str = "com.scoplen.client";
const NAME: &str = "macOS Keychain";
/// `errSecItemNotFound`.
const ITEM_NOT_FOUND: i32 = -25300;
/// `errSecInteractionNotAllowed`.
const INTERACTION_NOT_ALLOWED: i32 = -25308;
/// `errSecInteractionRequired`.
const INTERACTION_REQUIRED: i32 = -25315;
/// `errSecAuthFailed`.
const AUTH_FAILED: i32 = -25293;
/// `errSecMissingEntitlement`: the data-protection keychain needs a signed
/// build with the keychain entitlement.
const MISSING_ENTITLEMENT: i32 = -34018;

#[cfg(feature = "macos-keychain-test-fixture")]
#[allow(unsafe_code)]
#[path = "macos_fixture_access.rs"]
mod fixture_access;
#[cfg(feature = "macos-keychain-test-fixture")]
pub use fixture_access::authorize_test_login_keychain_helper;

/// Suppress Keychain dialogs for the lifetime of a noninteractive console command.
/// This policy is process-wide and is intended only for the standalone helper.
///
/// # Errors
/// Returns an error if the system cannot read or set the prompt policy.
pub fn suppress_keychain_prompts() -> Result<Option<impl Drop>, KeystoreError> {
    let policy_error = |error| Keychain::platform("set the interaction policy for", error);
    if SecKeychain::user_interaction_allowed().map_err(policy_error)? {
        Ok(Some(SecKeychain::disable_user_interaction().map_err(policy_error)?))
    } else {
        Ok(None)
    }
}

/// A generic-password item, one per store location.
pub(super) struct Keychain {
    account: String,
}

impl Keychain {
    pub(super) fn for_data_dir(data_dir: &Path) -> Keychain {
        Keychain { account: format!("local-database-key:{}", data_dir.display()) }
    }

    pub(super) fn for_credential(data_dir: &Path, credential: Uuid) -> Keychain {
        Keychain {
            account: format!(
                "device-credential:{}:{}",
                data_dir.display(),
                credential.hyphenated()
            ),
        }
    }

    /// The data-protection keychain item, readable after the first unlock
    /// since boot, never synchronized and never restored to another device.
    fn protected(&self) -> PasswordOptions {
        let mut options = PasswordOptions::new_generic_password(SERVICE, &self.account);
        options.use_protected_keychain();
        options
    }

    /// The login keychain item, used when the build lacks the entitlement.
    fn login(&self) -> PasswordOptions {
        PasswordOptions::new_generic_password(SERVICE, &self.account)
    }

    fn platform(operation: &'static str, error: security_framework::base::Error) -> KeystoreError {
        KeystoreError::Platform { keystore: NAME, operation, detail: error.to_string() }
    }

    fn read_error(error: security_framework::base::Error, keychain: MacKeychain) -> KeystoreError {
        match error.code() {
            INTERACTION_NOT_ALLOWED | INTERACTION_REQUIRED => KeystoreError::InteractionRequired,
            AUTH_FAILED => KeystoreError::AuthorizationFailed(keychain),
            _ => Self::platform("read", error),
        }
    }
}

impl Keystore for Keychain {
    fn name(&self) -> &'static str {
        NAME
    }

    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError> {
        for (keychain, options) in
            [(MacKeychain::DataProtection, self.protected()), (MacKeychain::Login, self.login())]
        {
            match generic_password(options) {
                Ok(secret) => return Ok(Some(Zeroizing::new(secret))),
                Err(e) if e.code() == ITEM_NOT_FOUND || e.code() == MISSING_ENTITLEMENT => continue,
                Err(e) => return Err(Self::read_error(e, keychain)),
            }
        }
        Ok(None)
    }

    fn store(&self, secret: &[u8]) -> Result<(), KeystoreError> {
        let mut protected = self.protected();
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly),
            0,
        )
        .map_err(|e| Self::platform("store", e))?;
        protected.set_access_control(access);
        protected.set_label("Scoplen local database key");
        match set_generic_password_options(secret, protected) {
            Ok(()) => {
                // A copy left in the login keychain by an earlier unsigned build
                // must not outlive the protected one.
                let _ = delete_generic_password_options(self.login());
                Ok(())
            }
            Err(e) if e.code() == MISSING_ENTITLEMENT => {
                let mut login = self.login();
                login.set_label("Scoplen local database key");
                set_generic_password_options(secret, login).map_err(|e| Self::platform("store", e))
            }
            Err(e) => Err(Self::platform("store", e)),
        }
    }

    fn delete(&self) -> Result<(), KeystoreError> {
        for options in [self.protected(), self.login()] {
            match delete_generic_password_options(options) {
                Ok(()) => {}
                Err(e) if e.code() == ITEM_NOT_FOUND || e.code() == MISSING_ENTITLEMENT => {}
                Err(e) => return Err(Self::platform("delete", e)),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keychain_read_refusals_preserve_interaction_and_authorization_categories() {
        use security_framework::base::Error;
        for status in [INTERACTION_NOT_ALLOWED, INTERACTION_REQUIRED] {
            assert!(matches!(
                Keychain::read_error(Error::from_code(status), MacKeychain::Login),
                KeystoreError::InteractionRequired
            ));
        }
        for keychain in [MacKeychain::DataProtection, MacKeychain::Login] {
            assert!(matches!(
                Keychain::read_error(Error::from_code(AUTH_FAILED), keychain),
                KeystoreError::AuthorizationFailed(actual) if actual == keychain
            ));
        }
        assert!(matches!(
            Keychain::read_error(Error::from_code(-50), MacKeychain::Login),
            KeystoreError::Platform { operation: "read", .. }
        ));
    }
}
