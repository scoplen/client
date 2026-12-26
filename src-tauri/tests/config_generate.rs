// SPDX-License-Identifier: Apache-2.0
//! Exercise the actual console binary with an independently protected Local store.

#![cfg(any(windows, target_os = "macos"))]

use scoplen_client_core::{
    inventory::{HostSource, Inventory, NewHost, SignIn},
    local_data::LocalData,
    personal_server::PersonalSyncRuntime,
    profiles::AccountProfiles,
};
use scoplen_client_platform::keystore::local_key_store;
use std::{
    path::Path,
    process::{Command, Output, Stdio},
    sync::Arc,
};

struct Fixture {
    data: Arc<LocalData>,
    directory: tempfile::TempDir,
    #[cfg(windows)]
    _keystore: std::sync::MutexGuard<'static, ()>,
}

impl Fixture {
    fn new() -> Self {
        // Concurrent TPM slot creation and deletion can leave the Windows
        // provider temporarily unavailable, even with distinct test stores.
        #[cfg(windows)]
        let keystore = {
            static PROVIDER: std::sync::Mutex<()> = std::sync::Mutex::new(());
            PROVIDER.lock().unwrap_or_else(|error| error.into_inner())
        };
        let directory = tempfile::tempdir().unwrap();
        #[cfg(target_os = "macos")]
        let slot = Some(
            scoplen_client_platform::keystore::LoginKeychainTestFixture::new(
                directory.path(),
                Path::new(env!("CARGO_BIN_EXE_sssh")),
            )
            .unwrap()
            .slot(directory.path()),
        );
        #[cfg(windows)]
        let slot = local_key_store(directory.path());
        let data = Arc::new(LocalData::start(directory.path(), slot).unwrap());
        assert!(data.store().is_some());
        Self {
            data,
            directory,
            #[cfg(windows)]
            _keystore: keystore,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(slot) = local_key_store(self.directory.path()) {
            slot.delete().expect("remove the test-owned key slot");
        }
    }
}

fn helper(directory: &Path, args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sssh"))
        .env("SPL_DATA_DIR", directory)
        .env_remove("SPL_CLI_PROFILE")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn run(directory: &Path, args: &[&str]) -> Output {
    helper(directory, &args.iter().map(std::ffi::OsStr::new).collect::<Vec<_>>())
}

fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[test]
fn bundled_command_keeps_the_desktop_version_and_complete_operation_catalog() {
    use std::collections::BTreeSet;
    use tauri_specta::{BuilderConfiguration, LanguageExt};

    #[derive(Default)]
    struct Catalog {
        operations: BTreeSet<String>,
        events: BTreeSet<String>,
    }
    impl LanguageExt for &mut Catalog {
        type Error = std::io::Error;

        fn export(self, ipc: &BuilderConfiguration, _: &Path) -> std::io::Result<()> {
            self.operations.extend(ipc.commands.iter().map(|cmd| cmd.name().to_owned()));
            self.events.extend(ipc.events.keys().map(|name| (*name).to_owned()));
            Ok(())
        }
    }

    let parent = tempfile::tempdir().unwrap();
    let missing = parent.path().join("not-created");
    let version = run(&missing, &["--version"]);
    assert!(version.status.success());
    assert_eq!(text(&version).trim(), concat!("sssh ", env!("CARGO_PKG_VERSION")));

    let list = run(&missing, &["workspace", "list"]);
    assert!(list.status.success());
    let catalog: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    let mut desktop = Catalog::default();
    scoplen_client_app::ipc().export(&mut desktop, Path::new("")).unwrap();
    desktop.operations.insert("interface_preferences".into());
    assert_eq!(catalog["operations"], serde_json::json!(desktop.operations));
    assert_eq!(catalog["events"], serde_json::json!(desktop.events));
    for (name, argument) in
        [("desktop_update", "DesktopUpdateAction"), ("inventory_hosts", "HostSource")]
    {
        let describe = run(&missing, &["workspace", "describe", name]);
        assert!(describe.status.success());
        let info: serde_json::Value = serde_json::from_slice(&describe.stdout).unwrap();
        assert!(info["types"][argument].is_string(), "missing {argument} in {name}");
    }
    assert!(!missing.exists());
}

#[test]
fn cli_setup_respects_the_workspace_lock_and_saves_to_the_desktop_inventory() {
    use std::io::Write as _;

    let fixture = Fixture::new();
    let directory = fixture.directory.path();
    let lock = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(directory.join(".workspace.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    let blocked = run(directory, &["init", "--profile", "local"]);
    assert_eq!(blocked.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("in use"));
    drop(lock);
    assert!(run(directory, &["init", "--profile", "local"]).status.success());

    let mut add = Command::new(env!("CARGO_BIN_EXE_sssh"))
        .env("SPL_DATA_DIR", directory)
        .env_remove("SPL_CLI_PROFILE")
        .args([
            "host",
            "add",
            "--name",
            "build",
            "--address",
            "build.example.com",
            "--user",
            "qa",
            "--password-stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let secret = uuid::Uuid::now_v7().to_string();
    add.stdin.take().unwrap().write_all(secret.as_bytes()).unwrap();
    let result = add.wait_with_output().unwrap();
    assert!(result.status.success());
    assert!(!text(&result).contains(&secret));
    assert!(!String::from_utf8_lossy(&result.stderr).contains(&secret));
    let saved: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let inventory = Inventory::new(fixture.data.store().unwrap());
    let hosts = inventory.hosts(HostSource::All, String::new()).unwrap();
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].name, "build");
    assert_eq!(saved["hostId"], hosts[0].id);
}

#[test]
fn help_version_usage_and_missing_data_never_initialize_a_store() {
    let parent = tempfile::tempdir().unwrap();
    let missing = parent.path().join("not-created");
    for args in [
        vec!["--help"],
        vec!["init", "--help"],
        vec!["host", "add", "--help"],
        vec!["host", "trust", "--help"],
        vec!["profile", "--help"],
        vec!["--version"],
        vec!["config", "generate", "--help"],
        vec!["export", "--help"],
    ] {
        let output = run(&missing, &args);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(!text(&output).is_empty());
    }
    for args in [
        vec!["profile"],
        vec!["profile", "list", "--json", "--json"],
        vec!["profile", "list", "--profile", "local"],
        vec!["profile", "list", "--passphrase-file", "key"],
        vec!["host", "list", "--json", "--json"],
        vec!["--json", "test"],
        vec!["config", "generate"],
        vec!["config", "generate", "--profile", "local"],
        vec!["config", "generate", "--clear"],
        vec!["config", "generate", "--profile", "local", "--output", "copy", "--yes"],
        vec!["export", "--profile", "local", "--yes"],
        vec!["export", "--output", "copy", "--yes"],
        vec!["export", "--profile", "local", "--output", "copy"],
        vec!["export", "--profile", "local", "--output", "copy", "--yes", "--dry-run"],
        vec!["export", "--profile", "local", "--output", "copy", "--output", "two", "--yes"],
    ] {
        let output = run(&missing, &args);
        assert_eq!(output.status.code(), Some(2));
    }
    for args in [
        vec!["profile", "list", "--json"],
        vec!["host", "list", "--json"],
        vec!["config", "generate", "--profile", "local", "--yes"],
        vec!["config", "generate", "--list-profiles"],
        vec!["export", "--profile", "local", "--output", "copy", "--yes"],
    ] {
        let output = run(&missing, &args);
        assert_eq!(output.status.code(), Some(1));
    }
    assert!(!missing.exists());
}

#[test]
fn login_pickers_never_read_a_store_or_prompt_without_a_terminal() {
    let parent = tempfile::tempdir().unwrap();
    let missing = parent.path().join("not-created");
    let help = run(&missing, &[]);
    assert!(help.status.success());
    assert!(text(&help).contains("Choose a workspace"));
    let id = uuid::Uuid::now_v7().to_string();
    for args in
        [&["--profile", "local"][..], &["--profile", &id], &["--passphrase-file", "not-readable"]]
    {
        let result = run(&missing, args);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("requires a terminal"));
    }
    assert!(!missing.exists());
}

#[test]
fn saved_targets_require_exact_users_and_ports_and_hide_secrets() {
    let fixture = Fixture::new();
    let directory = fixture.directory.path();
    let inventory = Inventory::new(fixture.data.store().unwrap());
    for (name, address, port) in
        [("build", "a.test", 2222), ("test\n\u{1b}[31m", "2001:db8::1", 22)]
    {
        inventory
            .add_host(NewHost {
                name: Some(name.into()),
                address: address.into(),
                port: Some(port),
                username: "qa".into(),
                sign_in: SignIn::Password { password: "fixture-omitted-secret".into() },
            })
            .unwrap();
    }
    let output = run(directory, &["host", "list"]);
    assert!(output.status.success());
    let listing = text(&output);
    assert!(listing.contains("build  qa@a.test:2222  Direct"));
    assert!(listing.contains(r"test\n\u{1b}[31m  qa@[2001:db8::1]:22  Direct"));
    assert!(!listing.contains("fixture-omitted-secret"));
    assert!(!listing.contains('\u{1b}'));
    let profiles = run(directory, &["profile", "list", "--json"]);
    assert!(profiles.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&profiles.stdout).unwrap(),
        serde_json::json!({"version": 1, "defaultProfile": "local", "profiles": [{"id": "local","kind": "local"}]})
    );
    let output = run(directory, &["host", "list", "--json"]);
    assert!(output.status.success());
    assert!(!text(&output).contains("fixture-omitted-secret"));
    assert!(!text(&output).contains('\u{1b}'));
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["version"], 1);
    assert_eq!(document["profile"], "local");
    let logins = document["logins"].as_array().unwrap();
    assert_eq!(logins.len(), 2);
    let ipv6 = logins.iter().find(|row| row["address"] == "2001:db8::1").unwrap();
    assert_eq!(ipv6["host"], "test\n\u{1b}[31m");
    assert_eq!(ipv6["route"]["kind"], "direct");
    assert_eq!(ipv6["port"], 22);
    assert_eq!(ipv6["username"], "qa");
    assert!(ipv6.get("revision").is_none());
    assert!(ipv6.get("credential").is_none());
    for target in ["a.test:22", "other@build", "qa@[2001:db8::1]:2222", "buil"] {
        let result = run(directory, &[target, "true"]);
        assert_eq!(result.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&result.stderr).contains("No matching saved Login"));
    }
}

#[test]
fn invalid_or_stale_shell_default_never_falls_back_to_local() {
    let fixture = Fixture::new();
    let list = |profile: &str, flags: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sssh"))
            .env("SPL_DATA_DIR", fixture.directory.path())
            .env("SPL_CLI_PROFILE", profile)
            .args(["host", "list", "--json"])
            .args(flags)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let stale = uuid::Uuid::now_v7().to_string();
    for (value, code) in [("invalid", 2), (stale.as_str(), 1)] {
        let rejected = list(value, &[]);
        assert_eq!(rejected.status.code(), Some(code));
        assert!(rejected.stdout.is_empty());
        let overridden = list(value, &["--profile", "local"]);
        assert!(overridden.status.success());
        let document: serde_json::Value = serde_json::from_slice(&overridden.stdout).unwrap();
        assert_eq!(document["profile"], "local");
        assert_eq!(document["logins"], serde_json::json!([]));
    }
}

#[test]
fn standalone_export_reviews_the_selected_profile_and_never_replaces_existing_files() {
    let fixture = Fixture::new();
    let directory = fixture.directory.path();
    let inventory = Inventory::new(fixture.data.store().unwrap());
    let parent = tempfile::tempdir().unwrap();
    let destination = parent.path().join("independent export");
    let export = |target: &Path, mode: &str| {
        helper(
            directory,
            &[
                "export".as_ref(),
                "--profile".as_ref(),
                "local".as_ref(),
                "--output".as_ref(),
                target.as_os_str(),
                mode.as_ref(),
            ],
        )
    };
    let empty = export(&destination, "--dry-run");
    assert!(empty.status.success());
    assert!(text(&empty).contains("Compatible Logins (0)"));
    assert_eq!(export(&destination, "--yes").status.code(), Some(1));
    assert!(!destination.exists());

    inventory
        .add_host(NewHost {
            name: Some("Office".into()),
            address: "office.example".into(),
            port: Some(2222),
            username: "operator".into(),
            sign_in: SignIn::Password { password: "fixture-omitted-secret".into() },
        })
        .unwrap();
    inventory
        .add_host(NewHost {
            name: Some("Unsupported\n\u{1b}[31m".into()),
            address: "interactive.example".into(),
            port: None,
            username: "operator".into(),
            sign_in: SignIn::KeyboardInteractive,
        })
        .unwrap();
    let invalid = parent.path().join("missing").join("output");
    assert_eq!(export(&invalid, "--dry-run").status.code(), Some(1));
    assert!(!invalid.parent().unwrap().exists());
    assert_eq!(export(&parent.path().join("bad%path"), "--dry-run").status.code(), Some(1));
    let review = export(&destination, "--dry-run");
    assert!(review.status.success());
    let report = text(&review);
    assert!(report.contains("independent export"));
    assert!(report.contains("ssh -F config <alias>"));
    assert!(report.contains("Compatible Logins (1)"));
    assert!(report.contains("Excluded rows (1)"));
    assert!(report.contains("Unsupported\\n\\u{1b}[31m"));
    assert!(!report.contains('\u{1b}'));
    assert!(!report.contains("fixture-omitted-secret"));
    assert!(!report.contains("Generated Include"));
    assert!(!destination.exists());
    assert!(!directory.join("openssh").exists());

    let generated = run(directory, &["config", "generate", "--profile", "local", "--yes"]);
    assert!(generated.status.success());
    let wrapper = directory.join("openssh/local/active.conf");
    let original = std::fs::read(&wrapper).unwrap();
    let written = export(&destination, "--yes");
    assert!(written.status.success());
    assert!(text(&written).contains("Compatible Logins: 1. Files: 2."));
    let config = std::fs::read_to_string(destination.join("config")).unwrap();
    assert!(config.contains(" office\n"));
    assert!(config.contains("office.example"));
    assert!(config.contains("Port 2222"));
    assert!(!config.contains("interactive.example"));
    assert!(!config.contains("fixture-omitted-secret"));
    assert!(destination.join("known_hosts").is_file());
    assert_eq!(export(&destination, "--yes").status.code(), Some(1));
    assert_eq!(export(&destination.join("config"), "--yes").status.code(), Some(1));
    assert_eq!(std::fs::read_to_string(destination.join("config")).unwrap(), config);
    assert_eq!(std::fs::read(wrapper).unwrap(), original);
}

#[test]
fn desktop_publication_lock_excludes_the_helper_until_cleanup_finishes() {
    let fixture = Fixture::new();
    let directory = fixture.directory.path();
    let publish = || run(directory, &["config", "generate", "--profile", "local", "--yes"]);
    assert!(publish().status.success());
    let scope = directory.join("openssh/local");
    let wrapper = scope.join("active.conf");
    let original = std::fs::read(&wrapper).unwrap();
    let lock =
        std::fs::File::options().write(true).open(scope.join(".scoplen-publication.lock")).unwrap();
    lock.try_lock().unwrap();
    assert_eq!(publish().status.code(), Some(1));
    assert_eq!(std::fs::read(&wrapper).unwrap(), original);
    assert_eq!(std::fs::read_dir(scope.join("generations")).unwrap().count(), 1);
    drop(lock);
    assert!(publish().status.success());
    assert_ne!(std::fs::read(wrapper).unwrap(), original);
}

#[test]
fn actual_local_process_reviews_publishes_regenerates_and_keeps_the_desktop_lease_usable() {
    let fixture = Fixture::new();
    let directory = fixture.directory.path();
    let desktop =
        AccountProfiles::new(fixture.data.clone(), Arc::new(PersonalSyncRuntime::default()))
            .unwrap();
    let lease = desktop.current().unwrap();
    let store = fixture.data.store().unwrap();
    let inventory = Inventory::new(store.clone());
    let host = inventory
        .add_host(NewHost {
            name: Some("Production".into()),
            address: "fixture.example".into(),
            port: Some(2200),
            username: "deploy".into(),
            sign_in: SignIn::Password { password: "never-export-this-password".into() },
        })
        .unwrap();
    inventory
        .add_host(NewHost {
            name: Some("Unusual\n\u{1b}[31m".into()),
            address: "second.example".into(),
            port: None,
            username: "deploy".into(),
            sign_in: SignIn::Password { password: "second-test-password".into() },
        })
        .unwrap();
    inventory
        .add_host(NewHost {
            name: Some("Interactive".into()),
            address: "interactive.example".into(),
            port: None,
            username: "deploy".into(),
            sign_in: SignIn::KeyboardInteractive,
        })
        .unwrap();
    let listing = run(directory, &["config", "generate", "--list-profiles"]);
    assert!(listing.status.success());
    assert!(text(&listing).contains("local\tLocal"));
    let review = run(directory, &["config", "generate", "--profile", "local", "--dry-run"]);
    assert!(review.status.success(), "{}", String::from_utf8_lossy(&review.stderr));
    let review = text(&review);
    assert!(review.contains("Compatible Logins (2):"));
    assert!(review.contains("Excluded rows (1):"));
    assert!(review.contains("Friendly alias outcomes (3):"));
    assert!(review.contains("The Credential cannot be represented without exporting a secret."));
    assert!(review.contains("OpenSSH prompts for the password"));
    assert!(review.contains("Unusual\\n\\u{1b}[31m"));
    assert!(!review.contains('\u{1b}'));
    assert!(!review.contains("never-export-this-password"));
    assert!(!directory.join("openssh").exists());
    desktop.with_current_store(&lease, |_| ()).unwrap();
    let published = run(directory, &["config", "generate", "--profile", "local", "--yes"]);
    assert!(published.status.success(), "{}", String::from_utf8_lossy(&published.stderr));
    let active = directory.join("openssh/local/active.conf");
    assert!(active.is_file());
    assert_eq!(text(&published).lines().filter(|line| line.starts_with("Include \"")).count(), 1);
    let first = std::fs::read(&active).unwrap();
    inventory.delete_host(host.summary.id).unwrap();
    let again = run(directory, &["config", "generate", "--profile", "local", "--yes"]);
    assert!(again.status.success());
    assert!(text(&again).contains("Compatible Logins (1):"));
    assert_ne!(std::fs::read(&active).unwrap(), first);
    desktop.with_current_store(&lease, |_| ()).unwrap();
    assert_eq!(desktop.current().unwrap().generation(), lease.generation());
}

#[test]
fn actual_local_process_requires_exact_nonempty_utf8_passphrase_files_and_accepts_empty_generation()
{
    let fixture = Fixture::new();
    let directory = fixture.directory.path();
    let secret = " exact local passphrase \n";
    fixture.data.set_passphrase(secret).unwrap();
    let passphrase = directory.join("local passphrase.txt");
    for contents in [vec![], vec![0xff], b"exact local passphrase".to_vec()] {
        std::fs::write(&passphrase, contents).unwrap();
        let output = helper(
            directory,
            &[
                "config".as_ref(),
                "generate".as_ref(),
                "--profile".as_ref(),
                "local".as_ref(),
                "--yes".as_ref(),
                "--passphrase-file".as_ref(),
                passphrase.as_os_str(),
            ],
        );
        assert_eq!(output.status.code(), Some(1));
        assert!(!directory.join("openssh").exists());
    }
    let locked = run(directory, &["config", "generate", "--profile", "local", "--yes"]);
    assert_eq!(locked.status.code(), Some(1));
    std::fs::write(&passphrase, secret).unwrap();
    let generated = helper(
        directory,
        &[
            "config".as_ref(),
            "generate".as_ref(),
            "--profile".as_ref(),
            "local".as_ref(),
            "--yes".as_ref(),
            "--passphrase-file".as_ref(),
            passphrase.as_os_str(),
        ],
    );
    assert!(generated.status.success(), "{}", String::from_utf8_lossy(&generated.stderr));
    assert!(text(&generated).contains("Compatible Logins (0):"));
    assert!(text(&generated).contains("Published 0 compatible Logins"));
    assert!(!text(&generated).contains(secret));
    assert!(directory.join("openssh/local/active.conf").is_file());
    let listing = helper(
        directory,
        &[
            "config".as_ref(),
            "generate".as_ref(),
            "--list-profiles".as_ref(),
            "--catalog-passphrase-file".as_ref(),
            passphrase.as_os_str(),
        ],
    );
    assert!(listing.status.success());
}

#[cfg(windows)]
#[test]
#[ignore = "requires a Windows machine with a working hardware TPM"]
fn hardware_tpm_wrapped_database_reopens_in_the_cli() {
    use std::io::Read as _;

    let fixture = Fixture::new();
    let directory = fixture.directory.path();
    let mut method = [0; 1];
    std::fs::File::open(directory.join("local-key.protected"))
        .unwrap()
        .read_exact(&mut method)
        .unwrap();
    // The persisted method distinguishes TPM wrapping (2) from the DPAPI fallback (1).
    assert_eq!(method, [2], "this run requires a TPM-wrapped database key");
    let host = Inventory::new(fixture.data.store().unwrap())
        .add_host(NewHost {
            name: Some("TPM fixture".into()),
            address: "tpm.example.test".into(),
            port: None,
            username: "fixture".into(),
            sign_in: SignIn::Password { password: uuid::Uuid::now_v7().to_string() },
        })
        .unwrap();

    let review = run(directory, &["config", "generate", "--profile", "local", "--dry-run"]);
    assert!(review.status.success(), "{}", String::from_utf8_lossy(&review.stderr));
    assert!(text(&review).contains(&format!("Host={}", host.summary.id)));
}

#[cfg(target_os = "macos")]
#[test]
fn a_differently_signed_helper_cannot_export_a_fresh_desktop_store() {
    use scoplen_client_core::profiles::OpenSshExportProfileError;
    use scoplen_client_platform::keystore::MacKeychain;

    let fixture = Fixture::new();
    let directory = fixture.directory.path();
    let slot = local_key_store(directory).unwrap();
    let original = slot.load().unwrap().expect("the writer created the native key");
    let inventory = Inventory::new(fixture.data.store().unwrap());
    inventory
        .add_host(NewHost {
            name: Some("Private fixture".into()),
            address: "private-fixture.example".into(),
            port: None,
            username: "deploy".into(),
            sign_in: SignIn::Password { password: "fixture-only-secret".into() },
        })
        .unwrap();

    let untrusted = tempfile::tempdir().unwrap();
    let executable = untrusted.path().join("sssh");
    std::fs::copy(env!("CARGO_BIN_EXE_sssh"), &executable).unwrap();
    let signed = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--identifier", "org.example.unapproved-helper"])
        .arg(&executable)
        .output()
        .unwrap();
    assert!(signed.status.success(), "could not sign the test-owned executable copy");
    let refused = Command::new(&executable)
        .env("SPL_DATA_DIR", directory)
        .args(["config", "generate", "--profile", "local", "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    // A separate application can receive a refusal or be unable to see the item.
    let message = std::str::from_utf8(&refused.stderr).unwrap();
    let refusals = [
        OpenSshExportProfileError::KeyAuthorizationFailed(MacKeychain::Login),
        OpenSshExportProfileError::KeyAuthorizationFailed(MacKeychain::DataProtection),
        OpenSshExportProfileError::InteractionRequired,
        OpenSshExportProfileError::KeyUnavailable,
    ];
    let reason = message.lines().last().expect("the helper explains the refusal");
    assert!(refusals.iter().any(|error| reason == error.to_string()));
    assert!(!message.contains("private-fixture.example"));
    assert!(!message.contains("fixture-only-secret"));
    assert!(!directory.join("openssh").exists());
    let approved = run(directory, &["config", "generate", "--profile", "local", "--dry-run"]);
    assert!(approved.status.success(), "the authorized helper must read this exact slot");
    assert!(text(&approved).contains("Compatible Logins (1)"));
    assert!(!directory.join("openssh").exists());
    let after = slot.load().unwrap().expect("the writer can still read the native key");
    assert!(after.as_slice() == original.as_slice(), "the test-owned slot changed");
}
