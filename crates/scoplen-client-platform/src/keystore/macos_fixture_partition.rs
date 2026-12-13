// SPDX-License-Identifier: Apache-2.0

//! Ad hoc signatures have distinct cdhash: partitions. securityd checks that list
//! independently of the trusted applications in SecAccess. Only change the list
//! on a fresh, test-owned file Keychain, never on the user's default Keychain.

use super::{KeystoreError, OwnedResource, Resource, SERVICE, error, status};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    ffi::{CString, c_char, c_void},
    io::Write as _,
    path::Path,
    process::{Command, Stdio},
    ptr::null,
    sync::Mutex,
};
use zeroize::Zeroizing;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecKeychainCreate(
        path: *const c_char,
        length: u32,
        password: *const c_void,
        prompt: u8,
        access: Resource,
        keychain: *mut Resource,
    ) -> i32;
    fn SecKeychainCopySearchList(list: *mut Resource) -> i32;
    fn SecKeychainSetSearchList(list: Resource) -> i32;
    fn SecKeychainDelete(keychain: Resource) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFArrayCreateMutableCopy(allocator: Resource, capacity: isize, list: Resource) -> Resource;
    fn CFArrayAppendValue(array: Resource, value: Resource);
}

// The native tests run concurrently. Only serialize changes to the search list.
static SEARCH_LIST: Mutex<()> = Mutex::new(());

pub(super) struct IsolatedKeychain {
    keychain: OwnedResource,
    path: String,
    password: Zeroizing<String>,
    partitions: String,
}

// SAFETY: The only retained object here is a SecKeychainRef, which supports
// cross-thread use (as in security_framework::os::macos::keychain::SecKeychain).
unsafe impl Send for IsolatedKeychain {}
// SAFETY: SecKeychainRef is thread-safe, other fields are immutable, and the
// last Arc owns deletion. Mutable Core Foundation arrays never leave their thread.
unsafe impl Sync for IsolatedKeychain {}

impl IsolatedKeychain {
    pub(super) fn new(root: &Path, helper: &Path) -> Result<Self, KeystoreError> {
        let writer = std::env::current_exe().map_err(|_| error("fixture writer unavailable"))?;
        let partitions = format!("cdhash:{},cdhash:{}", cdhash(&writer)?, cdhash(helper)?);
        let path = root
            .canonicalize()
            .map_err(|_| error("fixture directory unavailable"))?
            .join(format!("scoplen-test-{}.keychain-db", uuid::Uuid::now_v7().simple()))
            .into_os_string()
            .into_string()
            .map_err(|_| error("invalid fixture path"))?;
        let name = CString::new(path.as_str()).map_err(|_| error("invalid fixture path"))?;
        let mut random = Zeroizing::new([0_u8; 32]);
        getrandom::fill(random.as_mut()).map_err(|_| error("fixture randomness unavailable"))?;
        let mut password = Zeroizing::new(String::with_capacity(48));
        URL_SAFE_NO_PAD.encode_string(random.as_slice(), &mut password);
        let length = u32::try_from(password.len()).map_err(|_| error("invalid password length"))?;
        let keychain = OwnedResource::receive(|output| {
            // SAFETY: The terminated path and password bytes live through the call.
            // No prompt, default Keychain ACL, and writable retained-reference output.
            unsafe {
                SecKeychainCreate(
                    name.as_ptr(),
                    length,
                    password.as_ptr().cast(),
                    0,
                    null(),
                    output,
                )
            }
        })?;
        let fixture = Self { keychain, path, password, partitions };
        fixture.append_to_search_list()?;
        Ok(fixture)
    }

    pub(super) fn handle(&self) -> Resource {
        self.keychain.0
    }

    fn append_to_search_list(&self) -> Result<(), KeystoreError> {
        let _guard = SEARCH_LIST.lock().unwrap_or_else(|err| err.into_inner());
        let current = OwnedResource::receive(|output| {
            // SAFETY: The writable output receives a retained array.
            unsafe { SecKeychainCopySearchList(output) }
        })?;
        // SAFETY: The source is a live CFArray. Zero capacity permits growth.
        let list =
            OwnedResource::created(unsafe { CFArrayCreateMutableCopy(null(), 0, current.0) })?;
        // SAFETY: The private mutable copy and the appended Keychain are live.
        // Keep every existing entry and leave the default Keychain unchanged.
        unsafe {
            CFArrayAppendValue(list.0, self.handle());
            status(SecKeychainSetSearchList(list.0))
        }
    }

    pub(super) fn authorize(&self, account: &str) -> Result<(), KeystoreError> {
        // security -i reads one bounded command from a pipe. Do not place the
        // random test Keychain password in process arguments or the environment.
        let path = quoted(&self.path)?;
        let account = quoted(account)?;
        let command = Zeroizing::new(format!(
            "set-generic-password-partition-list -s {SERVICE} -a {account} -S {} -k {} {path}\n",
            self.partitions,
            self.password.as_str()
        ));
        if command.len() >= 4096 {
            return Err(error("fixture command too long"));
        }
        let mut security = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| error("cannot start security for fixture"))?;
        let sent = security.stdin.take().unwrap().write_all(command.as_bytes());
        let exit = security.wait().map_err(|_| error("fixture partition update interrupted"))?;
        if sent.is_err() || !exit.success() {
            return Err(error("fixture partition update failed"));
        }
        Ok(())
    }
}

impl Drop for IsolatedKeychain {
    fn drop(&mut self) {
        let _guard = SEARCH_LIST.lock().unwrap_or_else(|err| err.into_inner());
        // SAFETY: This handle is retained until after Drop and came only from a
        // successful create. Delete also removes just this entry from the list.
        let result = unsafe { SecKeychainDelete(self.handle()) };
        if result != 0 && !std::thread::panicking() {
            panic!("could not remove fixture Keychain (OSStatus {result})");
        }
    }
}

fn quoted(value: &str) -> Result<String, KeystoreError> {
    if value.chars().any(char::is_control) {
        return Err(error("invalid fixture argument"));
    }
    Ok(format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"")))
}

fn cdhash(executable: &Path) -> Result<String, KeystoreError> {
    let output = Command::new("/usr/bin/codesign")
        .args(["--display", "--verbose=4"])
        .arg(executable)
        .output()
        .map_err(|_| error("cannot inspect fixture signature"))?;
    if !output.status.success() {
        return Err(error("fixture executable is not signed"));
    }
    ad_hoc_cdhash(&String::from_utf8_lossy(&output.stderr))
}

fn ad_hoc_cdhash(details: &str) -> Result<String, KeystoreError> {
    let mut hashes = details.lines().filter_map(|line| line.strip_prefix("CDHash="));
    if details.lines().any(|line| line == "Signature=adhoc")
        && let Some(hash) = hashes.next()
        && hashes.next().is_none()
        && hash.len() == 40
        && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Ok(hash.to_ascii_lowercase());
    }
    Err(error("expected one ad hoc fixture code hash"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_ad_hoc_code_hashes_are_eligible() {
        let hash = "A1".repeat(20);
        let details = format!("Signature=adhoc\nCandidateCDHash sha256={hash}\nCDHash={hash}");
        assert_eq!(ad_hoc_cdhash(&details).unwrap(), hash.to_ascii_lowercase());
        assert!(ad_hoc_cdhash(&format!("CDHash={hash}")).is_err());
        assert!(ad_hoc_cdhash(&format!("{details}\nCDHash={hash}")).is_err());
        assert!(ad_hoc_cdhash(&format!("{details},unsigned:")).is_err());
        assert!(ad_hoc_cdhash("Signature=adhoc\nCDHash=abc").is_err());
    }

    #[test]
    fn security_arguments_cannot_introduce_another_command() {
        assert_eq!(quoted(r#"a "b" \ c"#).unwrap(), r#""a \"b\" \\ c""#);
        for input in ["a\nb", "a\rb", "a\0b"] {
            assert!(quoted(input).is_err());
        }
    }
}
