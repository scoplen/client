// SPDX-License-Identifier: Apache-2.0

//! Explicit native text clipboard operations, without exposing platform diagnostics.

/// The operating system could not complete a text clipboard operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the clipboard is unavailable")]
pub struct ClipboardUnavailable;

/// WebView2 can own keyboard focus inside the active top-level window.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn is_foreground_window(hwnd: usize) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

    // SAFETY: the OS takes no arguments. We only compare the borrowed handle, never dereference it.
    let foreground = unsafe { GetForegroundWindow() };
    hwnd != 0 && foreground.0 as usize == hwnd
}

/// Read plain text once for an explicit Paste. A clipboard without text is an empty paste.
pub fn read_text() -> Result<String, ClipboardUnavailable> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.get_text()) {
            Ok(text) => Ok(text),
            Err(arboard::Error::ContentNotAvailable) => Ok(String::new()),
            Err(_) => Err(ClipboardUnavailable),
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    Err(ClipboardUnavailable)
}

/// Replace the native clipboard with text after an explicit user action.
pub fn write_text(text: &str) -> Result<(), ClipboardUnavailable> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        arboard::Clipboard::new()
            .and_then(|mut clipboard| clipboard.set_text(text))
            .map_err(|_| ClipboardUnavailable)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = text;
        Err(ClipboardUnavailable)
    }
}

/// Copy a secret once, requesting exclusion from clipboard history where supported.
/// A clipboard manager can ignore the request. Never retry as ordinary text.
pub fn write_secret_text(text: &str) -> Result<(), ClipboardUnavailable> {
    if text.is_empty() || text.contains('\0') {
        return Err(ClipboardUnavailable);
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        #[cfg(target_os = "macos")]
        use arboard::SetExtApple as _;
        #[cfg(windows)]
        use arboard::SetExtWindows as _;

        let mut clipboard = arboard::Clipboard::new().map_err(|_| ClipboardUnavailable)?;
        #[cfg(windows)]
        let private = clipboard.set().exclude_from_monitoring();
        #[cfg(target_os = "macos")]
        let private = clipboard.set().exclude_from_history();
        private.text(text).map_err(|_| ClipboardUnavailable)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    Err(ClipboardUnavailable)
}
