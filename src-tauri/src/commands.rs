// SPDX-License-Identifier: Apache-2.0

//! Commands the frontend invokes. Each is a thin adapter over
//! `scoplen-client-core`; no behavior lives here.

use scoplen_client_core::locale::Locale;
use scoplen_client_platform::clipboard;
use serde::Serialize;
use specta::Type;

/// The desktop platform the application runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    /// macOS.
    Macos,
    /// Windows.
    Windows,
    /// Any other system; Phase 1 ships only macOS and Windows builds.
    Other,
}

impl Platform {
    /// The platform this binary was built for.
    pub const fn current() -> Platform {
        if cfg!(target_os = "macos") {
            Platform::Macos
        } else if cfg!(target_os = "windows") {
            Platform::Windows
        } else {
            Platform::Other
        }
    }
}

/// What the interface needs to know about the running application.
#[derive(Clone, Debug, Serialize, Type)]
pub struct AppInfo {
    /// The application version.
    pub version: String,
    /// The platform the application runs on.
    pub platform: Platform,
    /// The interface language chosen from the system's preferences.
    pub locale: Locale,
}

/// Returns the application version, platform, and interface language.
#[tauri::command]
#[specta::specta]
pub fn app_info() -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        platform: Platform::current(),
        locale: Locale::negotiate(&scoplen_client_platform::preferred_languages()),
    }
}

/// Called by the frontend once its first screen has rendered.
#[tauri::command]
#[specta::specta]
pub fn shell_ready(app: tauri::AppHandle, smoke: tauri::State<'_, crate::smoke::SmokeTest>) {
    smoke.ready(&app);
}

/// Read plain text for a Paste action in the foreground main window, including at unlock.
#[tauri::command]
#[specta::specta]
pub async fn paste_text(window: tauri::WebviewWindow) -> Result<String, String> {
    let focused = || {
        if window.label() != crate::window_state::MAIN {
            return false;
        }
        #[cfg(windows)]
        return window.hwnd().is_ok_and(|hwnd| clipboard::is_foreground_window(hwnd.0 as usize));
        #[cfg(not(windows))]
        window.is_focused().unwrap_or(false)
    };
    read_paste(focused, clipboard::read_text).map_err(|_| "clipboardUnavailable".into())
}

// Bound the IPC response independently of the terminal's smaller, framing-aware input limit.
const MAX_PASTE_BYTES: usize = 1024 * 1024;

fn read_paste(
    focused: impl Fn() -> bool,
    read: impl FnOnce() -> Result<String, clipboard::ClipboardUnavailable>,
) -> Result<String, clipboard::ClipboardUnavailable> {
    if !focused() {
        return Err(clipboard::ClipboardUnavailable);
    }
    let text = read()?;
    if text.len() > MAX_PASTE_BYTES || !focused() {
        return Err(clipboard::ClipboardUnavailable);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paste_requires_foreground_ownership_before_and_after_the_read() {
        assert!(read_paste(|| false, || panic!("background clipboard read")).is_err());
        let focused = std::cell::Cell::new(true);
        let result = read_paste(
            || focused.get(),
            || {
                focused.set(false);
                Ok("stale".into())
            },
        );
        assert!(result.is_err());
    }

    #[test]
    fn paste_preserves_plain_text_and_rejects_oversize_without_truncating() {
        for text in ["", "one\r\ntwo", "a\u{4e2d}"] {
            assert_eq!(read_paste(|| true, || Ok(text.into())).unwrap(), text);
        }
        assert!(read_paste(|| true, || Ok("a".repeat(MAX_PASTE_BYTES + 1))).is_err());
    }
}
