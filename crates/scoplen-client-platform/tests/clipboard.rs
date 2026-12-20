// SPDX-License-Identifier: Apache-2.0

//! Exercise the public clipboard boundary. Native writes run on disposable CI machines.

use scoplen_client_platform::clipboard::{ClipboardUnavailable, write_secret_text};

#[test]
fn empty_or_truncated_secrets_are_rejected_before_copying() {
    for input in ["", "fixture\0suffix"] {
        assert_eq!(write_secret_text(input), Err(ClipboardUnavailable));
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn protected() -> bool {
    use windows_sys::Win32::System::DataExchange::{
        IsClipboardFormatAvailable, RegisterClipboardFormatW,
    };
    use windows_sys::core::w;

    // SAFETY: the format name is a static NUL-terminated string. The second call
    // only checks the availability of the registered format.
    unsafe {
        let marker = RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing"));
        assert_ne!(marker, 0);
        IsClipboardFormatAvailable(marker) != 0
    }
}

#[cfg(target_os = "macos")]
fn protected() -> bool {
    let check = std::process::Command::new("osascript")
        .args(["-l", "JavaScript", "-e", "ObjC.import('AppKit'); $.NSPasteboard.generalPasteboard.types.containsObject('org.nspasteboard.ConcealedType')"])
        .output()
        .unwrap();
    assert!(check.status.success());
    match check.stdout.trim_ascii() {
        b"true" => true,
        b"false" => false,
        _ => panic!("could not inspect the clipboard privacy marker"),
    }
}

#[cfg(any(windows, target_os = "macos"))]
#[test]
#[ignore = "replaces the clipboard on dedicated CI runners"]
fn only_private_text_requests_exclusion_from_history() {
    use scoplen_client_platform::clipboard::{read_text, write_text};

    assert_eq!(std::env::var("SCOPLEN_TEST_DISPOSABLE_CLIPBOARD").as_deref(), Ok("yes"));
    write_secret_text("invitation fixture").unwrap();
    assert!(protected());
    assert!(read_text().is_ok_and(|text| text == "invitation fixture"));
    write_text("public locator").unwrap();
    assert!(!protected());
    assert!(read_text().is_ok_and(|text| text == "public locator"));
}
