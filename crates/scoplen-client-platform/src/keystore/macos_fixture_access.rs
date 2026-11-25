// SPDX-License-Identifier: Apache-2.0

use std::{
    ffi::{CString, c_char, c_void},
    os::unix::ffi::OsStrExt,
    path::Path,
    ptr::null,
};

use super::{Keychain, KeystoreError, NAME, SERVICE};

type Resource = *const c_void;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecKeychainCopyDefault(keychain: *mut Resource) -> i32;
    fn SecKeychainFindGenericPassword(
        keychain: Resource,
        service_length: u32,
        service: *const c_char,
        account_length: u32,
        account: *const c_char,
        password_length: *mut u32,
        password: *mut *mut c_void,
        item: *mut Resource,
    ) -> i32;
    fn SecTrustedApplicationCreateFromPath(path: *const c_char, application: *mut Resource) -> i32;
    fn SecAccessCreate(label: Resource, applications: Resource, access: *mut Resource) -> i32;
    fn SecKeychainItemSetAccess(item: Resource, access: Resource) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(resource: Resource);
    fn CFArrayCreate(
        allocator: Resource,
        values: *const Resource,
        count: isize,
        callbacks: Resource,
    ) -> Resource;
    fn CFStringCreateWithCString(
        allocator: Resource,
        string: *const c_char,
        encoding: u32,
    ) -> Resource;
}

struct OwnedResource(Resource);

impl OwnedResource {
    fn receive(call: impl FnOnce(*mut Resource) -> i32) -> Result<Self, KeystoreError> {
        let mut resource = null();
        status(call(&mut resource))?;
        Self::created(resource)
    }

    fn created(resource: Resource) -> Result<Self, KeystoreError> {
        if resource.is_null() {
            Err(error("Security framework returned no fixture object"))
        } else {
            Ok(Self(resource))
        }
    }
}

impl Drop for OwnedResource {
    fn drop(&mut self) {
        // SAFETY: The Create/Copy/Find call returned an owned Core Foundation object.
        unsafe { CFRelease(self.0) };
    }
}

fn error(detail: impl Into<String>) -> KeystoreError {
    KeystoreError::Platform {
        keystore: NAME,
        operation: "authorize the test helper for",
        detail: detail.into(),
    }
}

fn status(code: i32) -> Result<(), KeystoreError> {
    if code == 0 { Ok(()) } else { Err(error(format!("OSStatus {code}"))) }
}

fn trusted_application(path: &Path) -> Result<OwnedResource, KeystoreError> {
    let path = path.canonicalize().map_err(|_| error("fixture executable is unavailable"))?;
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| error("invalid fixture executable path"))?;
    OwnedResource::receive(|output| {
        // SAFETY: `path` is a live NUL-terminated path, and `output` is writable storage.
        unsafe { SecTrustedApplicationCreateFromPath(path.as_ptr(), output) }
    })
}

/// Sets the ACL on an existing disposable login-Keychain fixture slot.
/// The writer and the named helper retain access to that one test item.
///
/// # Errors
/// Returns an error if the exact item, the fixture executables, or the OS ACL is unavailable.
pub fn authorize_test_login_keychain_helper(
    data_dir: &Path,
    helper: &Path,
) -> Result<(), KeystoreError> {
    let writer = std::env::current_exe().map_err(|_| error("fixture writer is unavailable"))?;
    let writer = trusted_application(&writer)?;
    let helper = trusted_application(helper)?;
    let keychain = OwnedResource::receive(|output| {
        // SAFETY: `output` points to writable storage for a retained default Keychain reference.
        unsafe { SecKeychainCopyDefault(output) }
    })?;
    let account = Keychain::for_data_dir(data_dir).account;
    let service_length =
        u32::try_from(SERVICE.len()).map_err(|_| error("invalid fixture service"))?;
    let account_length =
        u32::try_from(account.len()).map_err(|_| error("invalid fixture account"))?;
    let item = OwnedResource::receive(|output| {
        // SAFETY: Both byte buffers and the Keychain are live. Null password outputs request only
        // the retained item reference without copying the database key.
        unsafe {
            SecKeychainFindGenericPassword(
                keychain.0,
                service_length,
                SERVICE.as_ptr().cast(),
                account_length,
                account.as_ptr().cast(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                output,
            )
        }
    })?;
    let applications = [writer.0, helper.0];
    // SAFETY: Both borrowed application references outlive this array. Null callbacks leave
    // ownership with their Rust wrappers, and a null allocator selects the default allocator.
    let applications =
        OwnedResource::created(unsafe { CFArrayCreate(null(), applications.as_ptr(), 2, null()) })?;
    // SAFETY: The label is a static NUL-terminated UTF-8 C string with the UTF-8 CF encoding.
    let label = OwnedResource::created(unsafe {
        CFStringCreateWithCString(null(), c"Scoplen export test fixture".as_ptr(), 0x0800_0100)
    })?;
    let access = OwnedResource::receive(|output| {
        // SAFETY: The label and application list are valid and `output` is writable storage.
        unsafe { SecAccessCreate(label.0, applications.0, output) }
    })?;
    // SAFETY: Both objects are live and this call updates only the exact disposable fixture item.
    status(unsafe { SecKeychainItemSetAccess(item.0, access.0) })
}
