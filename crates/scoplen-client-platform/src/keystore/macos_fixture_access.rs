// SPDX-License-Identifier: Apache-2.0

use std::{
    ffi::{CString, c_char, c_void},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::Arc,
};
use zeroize::Zeroizing;

use super::{ITEM_NOT_FOUND, Keychain, Keystore, KeystoreError, NAME, SERVICE};

#[path = "macos_fixture_partition.rs"]
mod partition;
use partition::IsolatedKeychain;

type Resource = *const c_void;

#[repr(C)]
struct KeychainAttribute {
    tag: u32,
    length: u32,
    data: *mut c_void,
}

#[repr(C)]
struct KeychainAttributes {
    count: u32,
    attributes: *mut KeychainAttribute,
}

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
    fn SecKeychainItemCreateFromContent(
        class: u32,
        attributes: *mut KeychainAttributes,
        length: u32,
        data: *const c_void,
        keychain: Resource,
        access: Resource,
        item: *mut Resource,
    ) -> i32;
    fn SecKeychainItemModifyAttributesAndData(
        item: Resource,
        attributes: *const KeychainAttributes,
        length: u32,
        data: *const c_void,
    ) -> i32;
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
        operation: "store a test fixture for",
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

fn fixture_access(helper: &Path) -> Result<OwnedResource, KeystoreError> {
    let writer = std::env::current_exe().map_err(|_| error("fixture writer is unavailable"))?;
    let writer = trusted_application(&writer)?;
    let helper = trusted_application(helper)?;
    let applications = [writer.0, helper.0];
    // SAFETY: Both borrowed application references outlive this array. Null callbacks leave
    // ownership with their Rust wrappers, and a null allocator selects the default allocator.
    let applications =
        OwnedResource::created(unsafe { CFArrayCreate(null(), applications.as_ptr(), 2, null()) })?;
    // SAFETY: The label is a static NUL-terminated UTF-8 C string with the UTF-8 CF encoding.
    let label = OwnedResource::created(unsafe {
        CFStringCreateWithCString(null(), c"Scoplen export test fixture".as_ptr(), 0x0800_0100)
    })?;
    OwnedResource::receive(|output| {
        // SAFETY: The label and application list are valid and `output` is writable storage.
        unsafe { SecAccessCreate(label.0, applications.0, output) }
    })
}

/// A test writer and its approved helper. Only the isolated ad hoc test mode
/// provisions a separate file Keychain and its code-signature partitions.
#[derive(Clone)]
pub struct LoginKeychainTestFixture {
    helper: PathBuf,
    isolated: Option<Arc<IsolatedKeychain>>,
}

impl LoginKeychainTestFixture {
    /// Prepare one fixture for a temporary Local store and any Personal profiles it owns.
    ///
    /// # Errors
    /// Fails closed if the requested test Keychain cannot be prepared.
    pub fn new(root: &Path, helper: &Path) -> Result<Self, KeystoreError> {
        let isolated = match std::env::var_os("SCOPLEN_MACOS_TEST_KEYCHAIN") {
            None => None,
            Some(mode) if mode == "isolated" => {
                Some(Arc::new(IsolatedKeychain::new(root, helper)?))
            }
            Some(_) => return Err(error("invalid test Keychain mode")),
        };
        Ok(Self { helper: helper.into(), isolated })
    }

    /// Both processes reopen this slot through the ordinary platform keystore.
    pub fn slot(&self, data_dir: &Path) -> Box<dyn Keystore> {
        Box::new(FixtureSlot { item: Keychain::for_data_dir(data_dir), fixture: self.clone() })
    }
}

struct FixtureSlot {
    item: Keychain,
    fixture: LoginKeychainTestFixture,
}

impl Keystore for FixtureSlot {
    fn name(&self) -> &'static str {
        self.item.name()
    }

    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError> {
        self.item.load()
    }

    fn store(&self, secret: &[u8]) -> Result<(), KeystoreError> {
        let default;
        let keychain = if let Some(isolated) = &self.fixture.isolated {
            isolated.handle()
        } else {
            default = OwnedResource::receive(|output| {
                // SAFETY: `output` points to storage for a retained default Keychain reference.
                unsafe { SecKeychainCopyDefault(output) }
            })?;
            default.0
        };
        let service_length =
            u32::try_from(SERVICE.len()).map_err(|_| error("invalid fixture service"))?;
        let account = &self.item.account;
        let account_length =
            u32::try_from(account.len()).map_err(|_| error("invalid fixture account"))?;
        let length = u32::try_from(secret.len()).map_err(|_| error("invalid fixture data"))?;
        let mut item = null();
        // SAFETY: The attribute buffers, Keychain and output are live. Null password outputs
        // request the retained item without reading or copying its data.
        let found = unsafe {
            SecKeychainFindGenericPassword(
                keychain,
                service_length,
                SERVICE.as_ptr().cast(),
                account_length,
                account.as_ptr().cast(),
                null_mut(),
                null_mut(),
                &mut item,
            )
        };
        if found != ITEM_NOT_FOUND {
            status(found)?;
            let item = OwnedResource::created(item)?;
            // SAFETY: The item and data are live. A null attribute list changes only the key
            // data during passphrase wrapping and preserves the initial access policy.
            return status(unsafe {
                SecKeychainItemModifyAttributesAndData(
                    item.0,
                    null(),
                    length,
                    secret.as_ptr().cast(),
                )
            });
        }

        let access = fixture_access(&self.fixture.helper)?;
        let mut attributes = [
            KeychainAttribute {
                tag: u32::from_be_bytes(*b"svce"),
                length: service_length,
                data: SERVICE.as_ptr().cast_mut().cast(),
            },
            KeychainAttribute {
                tag: u32::from_be_bytes(*b"acct"),
                length: account_length,
                data: account.as_ptr().cast_mut().cast(),
            },
        ];
        let mut attribute_list =
            KeychainAttributes { count: 2, attributes: attributes.as_mut_ptr() };
        // SAFETY: The references and buffers are live. Security reads the input attribute
        // values, and a null output requests no retained item.
        status(unsafe {
            SecKeychainItemCreateFromContent(
                u32::from_be_bytes(*b"genp"),
                &mut attribute_list,
                length,
                secret.as_ptr().cast(),
                keychain,
                access.0,
                null_mut(),
            )
        })?;
        if let Some(isolated) = &self.fixture.isolated {
            isolated.authorize(account)?;
        }
        Ok(())
    }

    fn delete(&self) -> Result<(), KeystoreError> {
        self.item.delete()
    }
}
