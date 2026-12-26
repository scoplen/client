// SPDX-License-Identifier: Apache-2.0

//! Native-only update channel. No caller-provided URLs, signatures, file paths or installers.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use minisign_verify::{PublicKey, Signature};
use scoplen_engine::{
    forwards::ForwardManager, local_data::LocalDataState, profile_context::NativeProfiles,
    ssh::SessionManager, window_state,
};
use semver::Version;
use serde::{Deserialize, Serialize};
use specta::Type;
use tauri::{AppHandle, Manager as _, Url};
use tauri_plugin_updater::{Update, UpdaterExt as _};

const RELEASES: &str = "https://github.com/scoplen/client/releases/latest/download/latest.json";
// GitHub's REST release index is rate-limited for unauthenticated desktop
// clients. The public Atom feed has the same release ordering without needing
// a token, and release assets are still fetched from their signed URLs below.
const PREVIEWS: &str = "https://github.com/scoplen/client/releases.atom";
const INDEX_LIMIT: usize = 2 * 1024 * 1024;
const MANIFEST_LIMIT: usize = 256 * 1024;
const PACKAGE_LIMIT: usize = 256 * 1024 * 1024;

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Policy {
    #[serde(default)]
    disabled: bool,
    manifest_url: Option<String>,
}

fn policy_path() -> Option<PathBuf> {
    #[cfg(windows)]
    return std::env::var_os("ProgramData")
        .map(|path| PathBuf::from(path).join("Scoplen/updates.json"));
    #[cfg(target_os = "macos")]
    return Some(PathBuf::from("/Library/Application Support/Scoplen/updates.json"));
    #[cfg(not(any(windows, target_os = "macos")))]
    None
}

// The macOS updater replaces a whole directory. A standalone executable has no
// application bundle to replace, even if it contains our verification key.
#[cfg(any(target_os = "macos", test))]
fn is_macos_bundle(executable: &std::path::Path) -> bool {
    let Some(contents) = executable.parent().and_then(std::path::Path::parent) else {
        return false;
    };
    executable.ends_with("Contents/MacOS/scoplen")
        && contents.parent().and_then(std::path::Path::extension).is_some_and(|ext| ext == "app")
        && contents.join("Info.plist").is_file()
}

fn policy() -> Result<Policy, Issue> {
    #[cfg(target_os = "macos")]
    if !tauri::utils::platform::current_exe().is_ok_and(|exe| is_macos_bundle(&exe)) {
        return Err(Issue::Unconfigured);
    }
    let path = policy_path().ok_or(Issue::Policy)?;
    match std::fs::read(path) {
        Ok(data) if data.len() <= 8192 => serde_json::from_slice(&data).map_err(|_| Issue::Policy),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Policy::default()),
        _ => Err(Issue::Policy),
    }
}

fn secure_address(url: &Url) -> bool {
    url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

fn endpoint(policy: Policy, version: &Version) -> Result<Url, Issue> {
    if policy.disabled {
        return Err(Issue::Disabled);
    }
    let channel = if version.pre.is_empty() { RELEASES } else { PREVIEWS };
    let raw = policy.manifest_url.as_deref().unwrap_or(channel);
    let url = Url::parse(raw).map_err(|_| Issue::Policy)?;
    if !secure_address(&url)
        || raw.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(Issue::Policy);
    }
    Ok(url)
}

// GitHub's "latest" excludes release candidates. Use only release names from the
// public index, never accept a download URL or a signing key from it.
fn preview_version(bytes: &[u8]) -> Result<Version, Issue> {
    #[derive(Deserialize)]
    struct Release {
        tag_name: String,
        draft: bool,
        assets: Vec<Asset>,
    }
    #[derive(Deserialize)]
    struct Asset {
        name: String,
    }
    // Keep accepting the REST response for policy mirrors and older test
    // fixtures. The default endpoint uses the Atom branch below.
    if let Ok(releases) = serde_json::from_slice::<Vec<Release>>(bytes) {
        let (version, release) = releases
            .into_iter()
            .filter(|release| !release.draft)
            .filter_map(|release| {
                let version = Version::parse(release.tag_name.strip_prefix('v')?).ok()?;
                Some((version, release))
            })
            .filter(|(v, _)| preview_version_is_supported(v))
            .max_by(|a, b| a.0.cmp(&b.0))
            .ok_or(Issue::Unpublished)?;
        if !["latest.json", "latest.json.sig"]
            .iter()
            .all(|name| release.assets.iter().any(|asset| asset.name == *name))
        {
            return Err(Issue::Unpublished);
        }
        return Ok(version);
    }

    // A malformed JSON response is still an invalid release index. Only XML
    // documents are parsed as the public Atom fallback.
    let text = std::str::from_utf8(bytes).map_err(|_| Issue::Invalid)?;
    if !text.trim_start().starts_with('<') {
        return Err(Issue::Invalid);
    }
    let mut selected = None;
    for entry in text.split("<entry>").skip(1) {
        let Some(title) = entry
            .split_once("<title>")
            .and_then(|(_, rest)| rest.split_once("</title>"))
            .map(|(title, _)| title.trim())
        else {
            continue;
        };
        let Some(tag) = title.strip_prefix("Scoplen v") else { continue };
        let Ok(version) = Version::parse(tag) else { continue };
        if preview_version_is_supported(&version)
            && selected.as_ref().is_none_or(|current: &Version| version > *current)
        {
            selected = Some(version);
        }
    }
    selected.ok_or(Issue::Unpublished)
}

fn preview_version_is_supported(version: &Version) -> bool {
    version.build.is_empty()
        && (version.pre.is_empty()
            || version.pre.as_str().strip_prefix("rc.").is_some_and(|n| n.parse::<u64>().is_ok()))
}

fn decode(value: &str) -> Result<String, Issue> {
    String::from_utf8(STANDARD.decode(value.trim()).map_err(|_| Issue::Invalid)?)
        .map_err(|_| Issue::Invalid)
}

fn key(app: &AppHandle) -> Result<PublicKey, Issue> {
    let config = app.config();
    let encoded = config
        .plugins
        .0
        .get("updater")
        .and_then(|plugin| plugin.get("pubkey"))
        .and_then(|value| value.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or(Issue::Unconfigured)?;
    PublicKey::decode(&decode(encoded)?).map_err(|_| Issue::Unconfigured)
}

fn manifest(key: &PublicKey, bytes: &[u8], signature: &[u8]) -> Result<serde_json::Value, Issue> {
    let text = std::str::from_utf8(signature).map_err(|_| Issue::Invalid)?;
    let signature = Signature::decode(&decode(text)?).map_err(|_| Issue::Invalid)?;
    key.verify(bytes, &signature, false).map_err(|_| Issue::Invalid)?;
    let json: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| Issue::Invalid)?;
    let signed_version =
        signature.trusted_comment().split('\t').find_map(|field| field.strip_prefix("version:"));
    if !json["platforms"].is_object()
        || signed_version.is_none()
        || json["version"].as_str() != signed_version
    {
        return Err(Issue::Invalid);
    }
    Ok(json)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum Issue {
    Unconfigured,
    Disabled,
    Policy,
    Unpublished,
    Network,
    Invalid,
    InUse,
    Install,
    Preference,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum UpdatePhase {
    Idle,
    Checking,
    Current,
    Available,
    Downloading,
    Ready,
    Installing,
}

#[derive(Clone, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct DesktopUpdateStatus {
    current_version: String,
    next_version: Option<String>,
    phase: UpdatePhase,
    automatic: bool,
    issue: Option<Issue>,
}

#[derive(Deserialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum DesktopUpdateAction {
    Automatic { enabled: bool },
    Check,
    Download { version: String },
    Install { version: String },
}

struct Candidate {
    endpoint: Url,
    update: Update,
    package: Option<Vec<u8>>,
}

pub struct DesktopUpdates {
    status: Mutex<DesktopUpdateStatus>,
    // A second caller can read the current status, but cannot replace the reviewed release.
    candidate: tokio::sync::Mutex<Option<Candidate>>,
    preference: Option<PathBuf>,
}

impl DesktopUpdates {
    fn snapshot(&self) -> DesktopUpdateStatus {
        self.status.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn transition(&self, phase: UpdatePhase, issue: Option<Issue>, version: Option<&str>) {
        let mut state = self.status.lock().unwrap_or_else(|e| e.into_inner());
        state.phase = phase;
        state.issue = issue;
        state.next_version = version.map(String::from);
    }

    fn automatic(&self, enabled: bool) -> Result<(), Issue> {
        let path = self.preference.as_ref().ok_or(Issue::Preference)?;
        if enabled {
            if let Err(error) = std::fs::File::create_new(path)
                && (error.kind() != std::io::ErrorKind::AlreadyExists || !path.is_file())
            {
                return Err(Issue::Preference);
            }
        } else if let Err(error) = std::fs::remove_file(path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(Issue::Preference);
        }
        self.status.lock().unwrap_or_else(|e| e.into_inner()).automatic = enabled;
        Ok(())
    }
}

pub fn start(app: &AppHandle) {
    let preference = std::env::var_os("SPL_DATA_DIR")
        .map(PathBuf::from)
        .or_else(|| app.path().app_data_dir().ok())
        .map(|dir| dir.join("automatic-updates.enabled"));
    let issue = policy()
        .and_then(|p| endpoint(p, &app.package_info().version))
        .and_then(|_| key(app))
        .err();
    let automatic = preference.as_ref().is_some_and(|path| path.is_file());
    app.manage(DesktopUpdates {
        status: Mutex::new(DesktopUpdateStatus {
            current_version: app.package_info().version.to_string(),
            next_version: None,
            phase: UpdatePhase::Idle,
            automatic,
            issue,
        }),
        preference,
        candidate: tokio::sync::Mutex::new(None),
    });
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            let updates = handle.state::<DesktopUpdates>();
            let state = updates.snapshot();
            if state.automatic && matches!(state.phase, UpdatePhase::Idle | UpdatePhase::Current) {
                run(&handle, &updates, DesktopUpdateAction::Check, true).await;
            }
            tokio::time::sleep(Duration::from_secs(24 * 60 * 60)).await;
        }
    });
}

async fn fetch(url: Url, limit: usize) -> Result<Vec<u8>, Issue> {
    if !secure_address(&url) {
        return Err(Issue::Invalid);
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let timeout = if limit == PACKAGE_LIMIT { 300 } else { 20 };
    let client = reqwest::Client::builder()
        .user_agent("Scoplen-Desktop-Updater")
        .https_only(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(timeout))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|_| Issue::Network)?;
    let mut response = client.get(url).send().await.map_err(|_| Issue::Network)?;
    if response.status() == reqwest::StatusCode::NOT_FOUND && limit == MANIFEST_LIMIT {
        return Err(Issue::Unpublished);
    }
    if !response.status().is_success() {
        return Err(Issue::Network);
    }
    if response.content_length().is_some_and(|length| length > limit as u64) {
        return Err(Issue::Invalid);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Issue::Network)? {
        if chunk.len() > limit - bytes.len() {
            return Err(Issue::Invalid);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn check(app: &AppHandle, channel: Url, key: &PublicKey) -> Result<Option<Candidate>, Issue> {
    let (url, expected) = if channel.as_str() == PREVIEWS {
        let version = preview_version(&fetch(channel.clone(), INDEX_LIMIT).await?)?;
        let path =
            format!("https://github.com/scoplen/client/releases/download/v{version}/latest.json");
        (Url::parse(&path).map_err(|_| Issue::Invalid)?, Some(version))
    } else {
        (channel.clone(), None)
    };
    let signature_url = Url::parse(&format!("{url}.sig")).map_err(|_| Issue::Policy)?;
    let bytes = fetch(url.clone(), MANIFEST_LIMIT).await?;
    let signature = fetch(signature_url, 8192).await?;
    let json = manifest(key, &bytes, &signature)?;
    let version =
        json["version"].as_str().and_then(|v| Version::parse(v).ok()).ok_or(Issue::Invalid)?;
    if expected.is_some_and(|v| version != v)
        || (app.package_info().version.pre.is_empty() && !version.pre.is_empty())
    {
        return Err(Issue::Invalid);
    }
    let updater = app
        .updater_builder()
        .endpoints(vec![url])
        .map_err(|_| Issue::Policy)?
        .build()
        .map_err(|_| Issue::Unconfigured)?;
    // Restore applies Tauri's platform and strict newer-version checks and requires
    // a package signature that binds the exact announced version.
    let Some(update) = updater.restore_update(json).map_err(|_| Issue::Invalid)? else {
        return Ok(None);
    };
    if !secure_address(&update.download_url) {
        return Err(Issue::Invalid);
    }
    Ok(Some(Candidate { endpoint: channel, update, package: None }))
}

fn install(app: &AppHandle, candidate: &Candidate) -> Result<(), Issue> {
    let package = candidate.package.as_deref().ok_or(Issue::Invalid)?;
    let profiles = app.state::<Arc<NativeProfiles>>();
    if !profiles.pause_for_update() {
        return Err(Issue::InUse);
    }
    let result = (|| {
        if !app.state::<SessionManager>().idle_for_update()
            || !app.state::<ForwardManager>().idle_for_update()
        {
            return Err(Issue::InUse);
        }
        if let (Some(store), Some(window)) =
            (app.state::<LocalDataState>().store(), window_state::main_window(app))
        {
            window_state::save(&window, &store);
        }
        candidate.update.install(package).map_err(|_| Issue::Install)?;
        app.restart()
    })();
    profiles.end_switch();
    result
}

async fn run(
    app: &AppHandle,
    state: &DesktopUpdates,
    action: DesktopUpdateAction,
    background: bool,
) {
    let Ok(mut slot) = state.candidate.try_lock() else { return };
    let result = async {
        if let DesktopUpdateAction::Automatic { enabled: false } = action {
            state.automatic(false)?;
            return Ok(());
        }
        let url = endpoint(policy()?, &app.package_info().version)?;
        let public_key = key(app)?;
        if let DesktopUpdateAction::Automatic { enabled: true } = action {
            state.automatic(true)?;
            if slot.is_some() {
                return Ok(());
            }
        }
        if matches!(action, DesktopUpdateAction::Check | DesktopUpdateAction::Automatic { .. }) {
            if background && (!state.snapshot().automatic || slot.is_some()) {
                return Ok(());
            }
            state.transition(UpdatePhase::Checking, None, None);
            *slot = None;
            *slot = check(app, url.clone(), &public_key).await?;
            let Some(candidate) = slot.as_ref() else {
                state.transition(UpdatePhase::Current, None, None);
                return Ok(());
            };
            state.transition(UpdatePhase::Available, None, Some(&candidate.update.version));
            if !state.snapshot().automatic {
                return Ok(());
            }
        }
        let candidate = slot.as_mut().ok_or(Issue::Invalid)?;
        if candidate.endpoint != url {
            return Err(Issue::Policy);
        }
        let version = &candidate.update.version;
        match action {
            DesktopUpdateAction::Install { version: expected }
                if &expected == version && candidate.package.is_some() =>
            {
                state.transition(UpdatePhase::Installing, None, Some(version));
                return install(app, candidate);
            }
            DesktopUpdateAction::Install { .. } => return Err(Issue::Invalid),
            DesktopUpdateAction::Download { version: expected } if &expected != version => {
                return Err(Issue::Invalid);
            }
            _ => {}
        }
        state.transition(UpdatePhase::Downloading, None, Some(version));
        let package = fetch(candidate.update.download_url.clone(), PACKAGE_LIMIT).await?;
        candidate.update.verify(&package).map_err(|_| Issue::Invalid)?;
        candidate.package = Some(package);
        state.transition(UpdatePhase::Ready, None, Some(version));
        Ok(())
    }
    .await;
    if let Err(issue) = result {
        let (phase, version) = match slot.as_ref() {
            Some(candidate) => (
                if candidate.package.is_some() {
                    UpdatePhase::Ready
                } else {
                    UpdatePhase::Available
                },
                Some(candidate.update.version.as_str()),
            ),
            None => (UpdatePhase::Idle, None),
        };
        state.transition(phase, Some(issue), version);
    }
}

/// Read device-wide update state without a network request.
#[tauri::command]
#[specta::specta]
pub fn desktop_update_status(state: tauri::State<'_, DesktopUpdates>) -> DesktopUpdateStatus {
    state.snapshot()
}

/// Check, stage, or explicitly apply one reviewed version.
#[tauri::command]
#[specta::specta]
pub async fn desktop_update(app: AppHandle, action: DesktopUpdateAction) -> DesktopUpdateStatus {
    let state = app.state::<DesktopUpdates>();
    run(&app, &state, action, false).await;
    state.snapshot()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_updater_requires_an_installed_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let contents = dir.path().join("Scoplen.app/Contents");
        std::fs::create_dir_all(contents.join("MacOS")).unwrap();
        let executable = contents.join("MacOS/scoplen");
        assert!(!is_macos_bundle(&executable));
        std::fs::write(contents.join("Info.plist"), "").unwrap();
        assert!(is_macos_bundle(&executable));
        assert!(!is_macos_bundle(&contents.join("MacOS/sssh")));
        assert!(!is_macos_bundle(&dir.path().join("target/debug/scoplen")));
    }

    #[test]
    fn only_https_mirrors_and_known_policy_fields_are_allowed() {
        let stable = Version::new(1, 0, 0);
        let preview = Version::parse("0.1.0-rc.1").unwrap();
        assert_eq!(endpoint(Policy::default(), &stable).unwrap().as_str(), RELEASES);
        assert_eq!(endpoint(Policy::default(), &preview).unwrap().as_str(), PREVIEWS);
        assert_eq!(
            endpoint(Policy { disabled: true, ..Default::default() }, &preview),
            Err(Issue::Disabled)
        );
        assert!(serde_json::from_str::<Policy>(r#"{"disable":true}"#).is_err());
        let mirror = "https://mirror.example.org/desktop/latest.json";
        assert_eq!(
            endpoint(Policy { disabled: false, manifest_url: Some(mirror.into()) }, &preview)
                .unwrap()
                .as_str(),
            mirror
        );
        for value in [
            "http://mirror.example.org",
            "file:///latest.json",
            "https://user@host.test",
            "https://host.test/?grant=x",
            "https://host.test/#x",
            " https://host.test/",
        ] {
            assert_eq!(
                endpoint(Policy { disabled: false, manifest_url: Some(value.into()) }, &stable),
                Err(Issue::Policy)
            );
        }
    }

    #[test]
    fn preview_index_requires_a_complete_manifest_pair_and_orders_by_version() {
        let release = |tag: &str, draft: bool| {
            serde_json::json!({
                "tag_name": tag, "draft": draft,
                "assets": [{"name":"latest.json"}, {"name":"latest.json.sig"}]
            })
        };
        let mut list = vec![
            release("v1.0.0", true),
            release("v0.3.0-nightly", false),
            release("v0.4.0/other", false),
            serde_json::json!({"tag_name":"v0.2.0","draft":false,"assets":[{"name":"latest.json"}]}),
        ];
        let selected = |items: &[_]| preview_version(&serde_json::to_vec(items).unwrap());
        assert_eq!(selected(&list), Err(Issue::Unpublished));
        list.push(release("v0.1.0-rc.10", false));
        assert_eq!(selected(&list), Err(Issue::Unpublished));
        list.remove(3);
        list.push(release("v0.1.0-rc.2", false));
        assert_eq!(selected(&list).unwrap().to_string(), "0.1.0-rc.10");
        list.push(release("v0.1.0", false));
        assert_eq!(selected(&list).unwrap(), Version::new(0, 1, 0));
        assert_eq!(preview_version(b"{}"), Err(Issue::Invalid));
    }

    #[test]
    fn preview_atom_feed_selects_the_newest_supported_release() {
        let feed = br#"
            <feed>
              <title>Release notes from client</title>
              <entry><title>Scoplen v0.2.0-nightly</title></entry>
              <entry><title>Scoplen v0.1.0-rc.1</title></entry>
              <entry><title>Scoplen v0.1.0-rc.2</title></entry>
              <entry><title>Scoplen v0.1.0</title></entry>
            </feed>
        "#;
        assert_eq!(preview_version(feed).unwrap(), Version::new(0, 1, 0));
    }

    #[test]
    fn default_desktop_build_has_a_version_bound_verification_key() {
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let updater = &config["plugins"]["updater"];
        assert_eq!(updater["requireSignedVersion"], true);
        PublicKey::decode(&decode(updater["pubkey"].as_str().unwrap()).unwrap()).unwrap();
    }

    #[test]
    fn tauri_signed_manifest_rejects_changed_content_and_forged_signatures() {
        // A disposable Tauri CLI test identity. Only the public verification material is retained.
        let public = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDA2NzJGRjdFODM4NTg2OTAKUldTUWhvV0Rmdjl5QnJYaUJvRDdFWU8wZ3I1cUVyZkdTbUFrbWFGK1NidmkyQStuTmg3UFROajgK";
        let signature = b"dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVTUWhvV0Rmdjl5QmdFZC9xNTRHWnBTZFplVVVMUE9qVTR5WnRJMFVGUi9MQUlLN1VTV3NNMmJFKzRWcVNRRk0wMUtRZmNkYzN1QjdacG9SRk5QOWpYak5KNFVjZ0xVY3dBPQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzk3MTgxMjk1CWZpbGU6bGF0ZXN0Lmpzb24JdmVyc2lvbjowLjEuMQpmclBjaVp1VkRyU1JqaWRWUjc0SFZXYVhKaGhWdklZZ1VQZUVLNWg2cGRPejBtYTU5eHVmK1NhSFFGZ1JRK2VudDhVQWVDdHFJVnNKbVRNUjlGN1BDZz09Cg==";
        let key = PublicKey::decode(&decode(public).unwrap()).unwrap();
        let payload = br#"{"version":"0.1.1","platforms":{}}"#;
        assert_eq!(manifest(&key, payload, signature).unwrap()["version"], "0.1.1");
        let changed = br#"{"version":"0.1.2","platforms":{}}"#;
        assert_eq!(manifest(&key, changed, signature), Err(Issue::Invalid));
        assert_eq!(manifest(&key, payload, b"unsigned"), Err(Issue::Invalid));
    }

    #[test]
    fn automatic_download_requires_an_explicit_device_preference() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("automatic-updates.enabled");
        let state = DesktopUpdates {
            preference: Some(path.clone()),
            status: Mutex::new(DesktopUpdateStatus {
                current_version: "0.1.0".into(),
                next_version: None,
                phase: UpdatePhase::Idle,
                automatic: false,
                issue: None,
            }),
            candidate: tokio::sync::Mutex::new(None),
        };
        assert!(!path.exists());
        for enabled in [true, true, false, false] {
            state.automatic(enabled).unwrap();
            assert_eq!(state.snapshot().automatic, enabled);
            assert_eq!(path.is_file(), enabled);
        }
    }

    #[test]
    fn reserved_session_prevents_restart_even_before_authentication() {
        let sessions = SessionManager::default();
        assert!(sessions.idle_for_update());
        sessions.reserve("launching", true).unwrap();
        assert!(!sessions.idle_for_update());
    }
}
