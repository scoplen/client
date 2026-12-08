// SPDX-License-Identifier: Apache-2.0

//! Open a validated HTTPS destination in the system browser.

/// Open an HTTPS URL that the application has already validated.
///
/// # Errors
/// Returns an error if the destination is inadmissible or the system rejects the launch.
pub fn open_https(url: &str) -> std::io::Result<()> {
    if !url.starts_with("https://") || url.chars().any(char::is_control) {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    #[cfg(windows)]
    {
        windows_browser::open(url)
    }
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("/usr/bin/open")
            .arg("--")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        if status.success() { Ok(()) } else { Err(std::io::Error::other("browser launch failed")) }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_browser {
    use windows::{
        Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
        core::{PCWSTR, w},
    };

    pub(super) fn open(url: &str) -> std::io::Result<()> {
        let address: Vec<_> = url.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: address is a NUL-terminated UTF-16 string that outlives the call.
        // The shell receives one literal HTTPS URL with no parameters or working directory.
        let result = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                PCWSTR(address.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if result.0 as isize > 32 {
            Ok(())
        } else {
            Err(std::io::Error::other("browser launch failed"))
        }
    }
}
