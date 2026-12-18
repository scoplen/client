// SPDX-License-Identifier: Apache-2.0

//! Desktop-only hosting entry and user-initiated setup file activation.

use std::{path::PathBuf, sync::Mutex};

use serde::Serialize;
use specta::Type;
use tauri::Url;

const OFFICIAL_SETUP: &str = "https://on.airily.io/scoplen/create-instance";

fn hosted_personal_url() -> Option<Url> {
    checked_https_destination(option_env!("SCOPLEN_HOSTED_PERSONAL_URL").unwrap_or(OFFICIAL_SETUP))
}

fn checked_https_destination(value: &str) -> Option<Url> {
    if value.chars().any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\') {
        return None;
    }
    let destination = Url::parse(value).ok()?;
    (destination.scheme() == "https"
        && destination.host_str().is_some()
        && destination.username().is_empty()
        && destination.password().is_none()
        && destination.query().is_none()
        && destination.fragment().is_none())
    .then_some(destination)
}

/// Report whether this build includes a valid hosted Personal destination.
#[tauri::command]
#[specta::specta]
pub fn hosted_personal_available() -> bool {
    hosted_personal_url().is_some()
}

/// Only the official signup page may advertise the airily.io free allocation.
#[tauri::command]
#[specta::specta]
pub fn hosted_personal_official() -> bool {
    hosted_personal_url().is_some_and(|url| url.as_str() == OFFICIAL_SETUP)
}

/// Open this build's configured destination in the system browser.
#[tauri::command]
#[specta::specta]
pub async fn open_hosted_personal() -> Result<(), String> {
    let destination = hosted_personal_url()
        .filter(|url| url.as_str() != OFFICIAL_SETUP)
        .ok_or("hostedPersonalUnavailable")?;
    tauri::async_runtime::spawn_blocking(move || {
        scoplen_client_platform::browser::open_https(destination.as_str())
            .map_err(|_| "hostedPersonalBrowser".into())
    })
    .await
    .map_err(|_| "hostedPersonalBrowser")?
}

/// Signal an OS setup file activation without exposing the path or its contents.
#[derive(Clone, Serialize, Type, tauri_specta::Event)]
pub struct RegistrationSetupOpened;

#[derive(Default)]
pub(crate) struct RegistrationSetupLaunch(Mutex<RegistrationSetupQueue>);

#[derive(Default)]
struct RegistrationSetupQueue {
    path: Option<PathBuf>,
    sequence: u32,
}

impl RegistrationSetupLaunch {
    pub(crate) fn at_startup() -> Self {
        let state = Self::default();
        #[cfg(windows)]
        state.offer_arguments(std::env::args_os().map(PathBuf::from));
        state
    }

    #[cfg(windows)]
    fn offer_arguments(&self, arguments: impl Iterator<Item = PathBuf>) -> bool {
        let mut files = arguments.skip(1);
        match (files.next(), files.next()) {
            (Some(file), None) => self.offer(file),
            _ => false,
        }
    }

    #[cfg(any(test, windows, target_os = "macos"))]
    pub(crate) fn offer(&self, path: PathBuf) -> bool {
        if !local_setup_path(&path) {
            return false;
        }
        let Ok(mut pending) = self.0.lock() else { return false };
        let Some(sequence) = pending.sequence.checked_add(1) else { return false };
        pending.sequence = sequence;
        pending.path = Some(path);
        true
    }

    pub(crate) fn take(&self, activation: u32) -> Result<Option<PathBuf>, String> {
        let mut pending = self.0.lock().map_err(|_| "setupFile")?;
        if pending.sequence != activation {
            return Ok(None);
        }
        Ok(pending.path.take())
    }

    fn pending(&self) -> Option<u32> {
        let pending = self.0.lock().ok()?;
        pending.path.as_ref().map(|_| pending.sequence)
    }
}

#[cfg(windows)]
pub(crate) fn open_forwarded_setup(app: &tauri::AppHandle, arguments: Vec<String>) {
    use tauri::Manager as _;
    use tauri_specta::Event as _;

    let launch = app.state::<RegistrationSetupLaunch>();
    if launch.offer_arguments(arguments.into_iter().map(PathBuf::from))
        && app.try_state::<crate::local_data::LocalDataState>().is_some()
    {
        let _ = RegistrationSetupOpened.emit(app);
    }
    if let Some(window) = crate::window_state::main_window(app) {
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[cfg(any(test, windows, target_os = "macos"))]
fn local_setup_path(path: &std::path::Path) -> bool {
    #[cfg(windows)]
    if !matches!(
        path.components().next(),
        Some(std::path::Component::Prefix(prefix))
            if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_))
    ) {
        return false;
    }
    path.is_absolute()
        && path
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|extension| extension.eq_ignore_ascii_case("scoplen-setup"))
}

/// Read the pending native activation number without exposing the setup file or its contents.
#[tauri::command]
#[specta::specta]
pub fn registration_setup_pending(
    launch: tauri::State<'_, RegistrationSetupLaunch>,
) -> Option<u32> {
    launch.pending()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_destination_is_a_plain_https_address_with_the_configured_path() {
        assert_eq!(checked_https_destination(OFFICIAL_SETUP).unwrap().as_str(), OFFICIAL_SETUP);
        assert!(checked_https_destination("").is_none());
        let destination =
            checked_https_destination("https://hosting.example.test/console/scoplen/personal")
                .expect("an official build can choose a hosted path");
        assert_eq!(destination.path(), "/console/scoplen/personal");
        for rejected in [
            "http://hosting.example.test/console/scoplen/personal",
            "https://user:password@hosting.example.test/console",
            "https://hosting.example.test/console?grant=private",
            "https://hosting.example.test/console#private",
            "https://hosting.example.test/console\\other",
            " https://hosting.example.test/console",
            "file:///console/scoplen/personal",
        ] {
            assert!(checked_https_destination(rejected).is_none());
        }
    }

    #[tokio::test]
    async fn official_discovery_has_no_direct_creation_shortcut() {
        if hosted_personal_official() {
            assert_eq!(open_hosted_personal().await, Err("hostedPersonalUnavailable".into()));
        }
    }

    #[test]
    fn setup_activation_reviews_the_latest_local_path() {
        let launch = RegistrationSetupLaunch::default();
        assert_eq!(launch.pending(), None);
        assert!(!launch.offer(PathBuf::from("relative.scoplen-setup")));
        let directory = tempfile::tempdir().expect("test paths");
        assert!(!launch.offer(directory.path().join("wrong.json")));
        let path = directory.path().join("registration.scoplen-setup");
        assert!(launch.offer(path));
        let first = launch.pending().unwrap();
        let latest = directory.path().join("replacement.scoplen-setup");
        assert!(launch.offer(latest.clone()), "a new open must remain reviewable");
        let replacement = launch.pending().unwrap();
        assert!(replacement > first);
        assert!(!launch.offer(directory.path().join("other.json")));
        assert_eq!(launch.take(first).unwrap(), None);
        assert_eq!(launch.pending(), Some(replacement));
        assert_eq!(launch.take(replacement).unwrap(), Some(latest));
        assert_eq!(launch.pending(), None);
        assert_eq!(launch.take(replacement).unwrap(), None);
    }

    #[cfg(windows)]
    #[test]
    fn forwarded_windows_arguments_offer_only_one_setup_file() {
        let launch = RegistrationSetupLaunch::default();
        let executable = PathBuf::from("Scoplen.exe");
        let setup = PathBuf::from(r"C:\User documents\registration.scoplen-setup");
        assert!(!launch.offer_arguments([executable.clone()].into_iter()));
        assert!(
            !launch.offer_arguments([executable.clone(), setup.clone(), setup.clone()].into_iter())
        );
        assert!(launch.offer_arguments([executable, setup.clone()].into_iter()));
        assert_eq!(launch.take(launch.pending().unwrap()).unwrap(), Some(setup));
    }

    #[cfg(windows)]
    #[test]
    fn windows_setup_launch_rejects_drive_relative_network_and_device_paths() {
        use std::path::Path;

        assert!(local_setup_path(Path::new(r"C:\User documents\registration.SCOPLEN-SETUP")));
        for rejected in [
            r"C:registration.scoplen-setup",
            r"\\host\files\registration.scoplen-setup",
            r"\\?\UNC\host\files\registration.scoplen-setup",
            r"\\.\pipe\registration.scoplen-setup",
        ] {
            assert!(!local_setup_path(Path::new(rejected)));
        }
    }
}
