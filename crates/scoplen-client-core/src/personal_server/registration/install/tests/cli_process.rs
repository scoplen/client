// SPDX-License-Identifier: Apache-2.0
//! Actual helper processes against installed Accounts and native keystore slots.

use super::*;
use crate::{
    inventory::{HostSource, Inventory, NewHost, SignIn, generated_open_ssh_include_line},
    local_key::{LocalKeys, Unlock},
    profiles::OpenSshExportProfileError as ProfileError,
    testing::FAST,
};
use scoplen_client_platform::keystore::local_key_store;
use std::{
    collections::BTreeSet,
    ffi::OsString,
    process::{Output, Stdio},
};

const PASSPHRASES: [&str; 3] = [
    " catalog fixture passphrase \n",
    " first profile fixture passphrase \r\n",
    " second profile fixture passphrase \n",
];
const PASSWORD: &str = "cli-profile-password-must-stay-private";

struct NativeSlots(Arc<StdMutex<BTreeSet<PathBuf>>>);

impl Drop for NativeSlots {
    fn drop(&mut self) {
        for directory in self.0.lock().unwrap().iter() {
            local_key_store(directory).unwrap().delete().expect("remove test-owned native slot");
        }
    }
}

async fn install(
    peer: &Peer,
    local: &LocalData,
    profiles: &AccountProfiles,
    username: &str,
) -> ProfileLease {
    let source = profiles.current().unwrap();
    assert!(source.account().is_none());
    let server = peer.manager(Duration::from_secs(2));
    let pending = server
        .prepare_registration(
            local,
            &source.store,
            &peer.origin,
            username,
            "CLI profile fixture",
            SecretVec::new(b"disposable registration password".to_vec()),
        )
        .unwrap();
    server
        .save_registration_recovery(
            local,
            &source.store,
            pending.operation_id,
            &source.store.data_dir().join(format!("{username}-recovery.txt")),
        )
        .unwrap();
    server.confirm_registration_recovery(local, &source.store, pending.operation_id).unwrap();
    server
        .exchange_registration(
            local,
            source.store.clone(),
            pending.operation_id,
            RegistrationAction::Submit,
            &RegistrationCancellation::default(),
        )
        .await
        .unwrap();
    CurrentPeer::attach(peer);
    server
        .install_registration_profile(
            profiles,
            &source,
            pending.operation_id,
            None,
            &RegistrationCancellation::default(),
        )
        .await
        .unwrap()
}

struct Namespace {
    store: Arc<Store>,
    profile: Option<AccountProfile>,
    name: &'static str,
    passphrase: &'static str,
    file: PathBuf,
    wrapper: PathBuf,
    database: rusqlite::Connection,
    version: i64,
    slot: Zeroizing<Vec<u8>>,
}

impl Namespace {
    fn new(
        store: Arc<Store>,
        profile: Option<AccountProfile>,
        name: &'static str,
        passphrase: &'static str,
        keystores: &ExportSlots,
    ) -> Self {
        Inventory::new(store.clone())
            .add_host(NewHost {
                name: Some(name.into()),
                address: format!("{name}.example"),
                port: Some(2200),
                username: name.into(),
                sign_in: SignIn::Password { password: PASSWORD.into() },
            })
            .unwrap();
        if let Some(profile) = &profile {
            let selected = [ObjectType::HOST, ObjectType::ACCESS_PROFILE, ObjectType::CREDENTIAL]
                .into_iter()
                .flat_map(|kind| store.list(kind).unwrap().into_iter().map(|object| object.id))
                .collect::<Vec<_>>();
            store.adopt_personal_objects(profile.personal_vault_id, &selected).unwrap();
        }
        let directory = store.data_dir();
        let keys = LocalKeys::new(directory, keystores(directory)).with_params(FAST);
        let Unlock::Ready(key, _) = keys.existing().unwrap() else {
            panic!("fixture starts with an unwrapped native key");
        };
        keys.set_passphrase(&key, passphrase).unwrap();
        let file = directory.join("exact local passphrase.txt");
        std::fs::write(&file, passphrase).unwrap();
        let database = rusqlite::Connection::open_with_flags(
            directory.join("local.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let hex = Zeroizing::new(
            key.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        );
        let pragma = Zeroizing::new(format!("x'{}'", hex.as_str()));
        database.pragma_update(None, "key", pragma.as_str()).unwrap();
        let version = database.pragma_query_value(None, "data_version", |row| row.get(0)).unwrap();
        let slot = local_key_store(directory).unwrap().load().unwrap().unwrap();
        let scope = profile.as_ref().map_or_else(
            || "local".to_owned(),
            |profile| format!("personal-{}", profile.personal_vault_id),
        );
        let wrapper =
            directory.canonicalize().unwrap().join("openssh").join(scope).join("active.conf");
        Self { store, profile, name, passphrase, file, wrapper, database, version, slot }
    }

    fn selection(&self) -> String {
        self.profile.as_ref().map_or_else(|| "local".into(), |profile| profile.id.to_string())
    }

    fn unchanged(&self) {
        let version: i64 =
            self.database.pragma_query_value(None, "data_version", |row| row.get(0)).unwrap();
        assert_eq!(version, self.version, "helper must not commit any database mutation");
        let slot = local_key_store(self.store.data_dir()).unwrap().load().unwrap().unwrap();
        assert!(slot.as_slice() == self.slot.as_slice(), "helper changed key protection");
        let hosts =
            Inventory::new(self.store.clone()).hosts(HostSource::All, String::new()).unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].name, self.name);
    }
}

fn arguments(
    profile: &str,
    mode: &str,
    catalog: Option<&Path>,
    selected: Option<&Path>,
) -> Vec<OsString> {
    profile_arguments(vec!["config".into(), "generate".into()], profile, mode, catalog, selected)
}

fn profile_arguments(
    mut args: Vec<OsString>,
    profile: &str,
    mode: &str,
    catalog: Option<&Path>,
    selected: Option<&Path>,
) -> Vec<OsString> {
    args.extend(["--profile", profile, mode].map(OsString::from));
    for (flag, file) in [("--catalog-passphrase-file", catalog), ("--passphrase-file", selected)] {
        if let Some(file) = file {
            args.extend([OsString::from(flag), file.as_os_str().to_owned()]);
        }
    }
    args
}

async fn helper(binary: &Path, directory: &Path, args: Vec<OsString>, code: i32) -> Output {
    checked_helper(binary, directory, args, code, "local").await
}

async fn checked_helper(
    binary: &Path,
    directory: &Path,
    args: Vec<OsString>,
    code: i32,
    default_profile: &str,
) -> Output {
    let output = tokio::time::timeout(
        Duration::from_secs(60),
        tokio::process::Command::new(binary)
            .args(args)
            .env("SPL_DATA_DIR", directory)
            .env("SPL_CLI_PROFILE", default_profile)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("actual helper exceeded its bounded local operation")
    .expect("start the built helper");
    assert_eq!(output.status.code(), Some(code), "unexpected helper exit classification");
    assert_no_fixture_secrets(&output.stdout);
    assert_no_fixture_secrets(&output.stderr);
    output
}

fn assert_no_fixture_secrets(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    for secret in PASSPHRASES.into_iter().chain([PASSWORD]) {
        assert!(!text.contains(secret.trim()), "helper disclosed fixture secret");
    }
}

#[tokio::test]
#[ignore = "run scripts/test-cli-profile-process.ps1 with the actual sssh executable"]
async fn actual_cli_selects_two_installed_personal_profiles_and_local_without_mutating_desktop() {
    let binary = PathBuf::from(
        std::env::var_os("SCOPLEN_CONFIG_GENERATE_HELPER")
            .expect("provide the actual built sssh helper"),
    );
    assert!(
        binary.is_absolute() && binary.is_file(),
        "helper must be an existing absolute executable"
    );
    let directory = tempfile::tempdir().unwrap();
    let paths = Arc::new(StdMutex::new(BTreeSet::new()));
    let _native_slots = NativeSlots(paths.clone());
    #[cfg(target_os = "macos")]
    let fixture =
        scoplen_client_platform::keystore::LoginKeychainTestFixture::new(directory.path(), &binary)
            .unwrap();
    let keys: ExportSlots = Arc::new(move |path| {
        paths.lock().unwrap().insert(path.to_path_buf());
        #[cfg(target_os = "macos")]
        {
            Some(fixture.slot(path))
        }
        #[cfg(windows)]
        {
            local_key_store(path)
        }
    });
    let local = Arc::new(LocalData::start(directory.path(), keys(directory.path())).unwrap());
    let profiles = AccountProfiles::with_keystores(
        local.clone(),
        Arc::new(PersonalSyncRuntime::default()),
        keys.clone(),
    )
    .unwrap();
    let first_peer = Peer::new().await;
    let first = install(&first_peer, &local, &profiles, "first").await;
    profiles.open_local().unwrap();
    let second_peer = Peer::new().await;
    let second = install(&second_peer, &local, &profiles, "second").await;
    let namespaces = [
        Namespace::new(local.store().unwrap(), None, "LocalOnly", PASSPHRASES[0], &keys),
        Namespace::new(
            first.store.clone(),
            first.account().cloned(),
            "FirstOnly",
            PASSPHRASES[1],
            &keys,
        ),
        Namespace::new(
            second.store.clone(),
            second.account().cloned(),
            "SecondOnly",
            PASSPHRASES[2],
            &keys,
        ),
    ];
    let catalog = &namespaces[0].file;
    let installed = profiles.list().unwrap();
    assert_eq!(installed.len(), 2);
    let selection = profiles.last_selected().unwrap();
    let generation = second.generation();
    let requests = [first_peer.paths(), second_peer.paths()];
    let listing = helper(
        &binary,
        directory.path(),
        vec![
            "config".into(),
            "generate".into(),
            "--list-profiles".into(),
            "--catalog-passphrase-file".into(),
            catalog.as_os_str().to_owned(),
        ],
        0,
    )
    .await;
    let listing = String::from_utf8(listing.stdout).unwrap();
    assert!(listing.contains("local\tLocal"));
    for profile in &installed {
        assert!(listing.contains(&profile.id.to_string()));
        assert!(listing.contains(&profile.account_id.to_string()));
    }
    let list_args = |json| {
        let mut args = vec![
            "profile".into(),
            "list".into(),
            "--catalog-passphrase-file".into(),
            catalog.as_os_str().to_owned(),
        ];
        if json {
            args.push("--json".into());
        }
        args
    };
    let default = namespaces[1].selection();
    let text = checked_helper(&binary, directory.path(), list_args(false), 0, &default).await;
    assert_eq!(
        String::from_utf8(text.stdout).unwrap(),
        format!("CLI default: {default}\n{listing}")
    );
    let json = checked_helper(&binary, directory.path(), list_args(true), 0, &default).await;
    let data: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(data["defaultProfile"], default);
    let rows = data["profiles"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for profile in &installed {
        assert!(rows.contains(&serde_json::json!({
            "kind": "personal", "id": profile.id.to_string(),
            "origin": profile.origin, "accountId": profile.account_id.to_string()
        })));
    }
    for (i, namespace) in namespaces.iter().enumerate() {
        let mut args = vec![
            "host".into(),
            "list".into(),
            "--json".into(),
            "--passphrase-file".into(),
            namespace.file.as_os_str().to_owned(),
        ];
        if i != 1 {
            args.extend(["--profile".into(), namespace.selection().into()]);
        }
        if namespace.profile.is_some() {
            args.extend(["--catalog-passphrase-file".into(), catalog.as_os_str().to_owned()]);
        }
        let output = checked_helper(&binary, directory.path(), args, 0, &default).await;
        let data: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(data["profile"], namespace.selection());
        let logins = data["logins"].as_array().unwrap();
        assert_eq!(logins.len(), 1);
        assert_eq!(logins[0]["host"], namespace.name);
    }
    for namespace in &namespaces {
        let catalog = namespace.profile.as_ref().map(|_| catalog.as_path());
        for mode in ["--dry-run", "--yes"] {
            let output = helper(
                &binary,
                directory.path(),
                arguments(&namespace.selection(), mode, catalog, Some(&namespace.file)),
                0,
            )
            .await;
            let report = String::from_utf8(output.stdout).unwrap();
            assert!(
                report.contains("Compatible Logins (1):"),
                "incorrect count for {}",
                namespace.name
            );
            assert!(report.contains(namespace.name));
            assert!(report.contains(&generated_open_ssh_include_line(&namespace.wrapper).unwrap()));
            for other in &namespaces {
                if other.name != namespace.name {
                    assert!(!report.contains(other.name), "helper selected a foreign namespace");
                }
            }
            if mode == "--dry-run" {
                assert!(!namespace.wrapper.exists());
            } else {
                assert!(namespace.wrapper.is_file());
            }
        }
    }
    let published = namespaces
        .iter()
        .map(|namespace| std::fs::read(&namespace.wrapper).unwrap())
        .collect::<Vec<_>>();
    for namespace in &namespaces {
        let destination = directory.path().join(format!("export-{}", namespace.name));
        let export_args = |mode| {
            profile_arguments(
                vec!["export".into(), "--output".into(), destination.as_os_str().to_owned()],
                &namespace.selection(),
                mode,
                namespace.profile.as_ref().map(|_| catalog.as_path()),
                Some(&namespace.file),
            )
        };
        for mode in ["--dry-run", "--yes"] {
            let output = helper(&binary, directory.path(), export_args(mode), 0).await;
            let report = String::from_utf8(output.stdout).unwrap();
            assert!(report.contains("Compatible Logins (1):"));
            assert!(report.contains(namespace.name));
            assert!(!report.contains("Generated Include"));
            for other in &namespaces {
                if other.name != namespace.name {
                    assert!(!report.contains(other.name), "export reviewed a foreign namespace");
                }
            }
            assert_eq!(destination.exists(), mode == "--yes");
        }
        let config = std::fs::read_to_string(destination.join("config")).unwrap();
        assert!(config.contains(&format!(" {}\n", namespace.name.to_ascii_lowercase())));
        assert!(destination.join("known_hosts").is_file());
        for other in &namespaces {
            if other.name != namespace.name {
                assert!(!config.to_ascii_lowercase().contains(&other.name.to_ascii_lowercase()));
            }
        }
        assert_no_fixture_secrets(config.as_bytes());
        helper(&binary, directory.path(), export_args("--yes"), 1).await;
        assert!(std::fs::read_to_string(destination.join("config")).unwrap() == config);
    }
    for (profile, catalog_file, selected_file, error) in [
        (namespaces[1].selection(), None, Some(namespaces[1].file.as_path()), ProfileError::Locked),
        (
            namespaces[1].selection(),
            Some(catalog.as_path()),
            Some(namespaces[2].file.as_path()),
            ProfileError::WrongPassphrase,
        ),
        (namespaces[2].selection(), Some(catalog.as_path()), None, ProfileError::Locked),
        (
            namespaces[2].selection(),
            Some(namespaces[1].file.as_path()),
            Some(namespaces[2].file.as_path()),
            ProfileError::WrongPassphrase,
        ),
        (
            scoplen_model::new_uuid_v7().unwrap().to_string(),
            Some(catalog.as_path()),
            Some(namespaces[1].file.as_path()),
            ProfileError::ProfileUnavailable,
        ),
        (
            first.account().unwrap().account_id.to_string(),
            Some(catalog.as_path()),
            Some(namespaces[1].file.as_path()),
            ProfileError::ProfileUnavailable,
        ),
        ("local".into(), None, None, ProfileError::Locked),
    ] {
        let refused = helper(
            &binary,
            directory.path(),
            arguments(&profile, "--yes", catalog_file, selected_file),
            1,
        )
        .await;
        assert!(
            String::from_utf8_lossy(&refused.stderr).trim_end() == error.to_string(),
            "unexpected profile refusal"
        );
    }
    helper(&binary, directory.path(), arguments("local", "--yes", Some(catalog), None), 2).await;
    let mut duplicate =
        arguments(&namespaces[1].selection(), "--yes", Some(catalog), Some(&namespaces[1].file));
    duplicate.extend(["--profile".into(), namespaces[2].selection().into()]);
    helper(&binary, directory.path(), duplicate, 2).await;
    for (namespace, bytes) in namespaces.iter().zip(published) {
        namespace.unchanged();
        assert!(
            std::fs::read(&namespace.wrapper).unwrap() == bytes,
            "standalone export or refusal changed published output"
        );
        let active = std::fs::read_to_string(&namespace.wrapper).unwrap();
        let id = active.lines().find_map(|line| line.strip_prefix("# Generation ")).unwrap();
        let config =
            namespace.wrapper.parent().unwrap().join("generations").join(id).join("config");
        let config = std::fs::read_to_string(config).unwrap();
        assert!(config.contains(&namespace.name.to_ascii_lowercase()));
        for other in &namespaces {
            if other.name != namespace.name {
                assert!(!config.contains(&other.name.to_ascii_lowercase()));
            }
        }
        assert_no_fixture_secrets(config.as_bytes());
    }
    assert_eq!(profiles.current().unwrap().generation(), generation);
    assert_eq!(profiles.last_selected().unwrap(), selection);
    assert_eq!(profiles.list().unwrap(), installed);
    assert_eq!(
        [first_peer.paths(), second_peer.paths()],
        requests,
        "helper performed a network action"
    );
    profiles
        .with_current_store(&second, |store| {
            Inventory::new(store.clone())
                .add_host(NewHost {
                    name: Some("DesktopStillUsable".into()),
                    address: "desktop.example".into(),
                    port: None,
                    username: "deploy".into(),
                    sign_in: SignIn::Password { password: PASSWORD.into() },
                })
                .unwrap();
        })
        .unwrap();
    for namespace in &namespaces {
        let reopened = if let Some(profile) = &namespace.profile {
            profiles
                .open(profile.id, Some(SecretVec::new(namespace.passphrase.as_bytes().to_vec())))
                .unwrap()
        } else {
            profiles.open_local().unwrap()
        };
        let expected = if namespace.name == "SecondOnly" { 2 } else { 1 };
        assert_eq!(
            Inventory::new(reopened.store.clone())
                .hosts(HostSource::All, String::new())
                .unwrap()
                .len(),
            expected
        );
        assert_eq!(reopened.account(), namespace.profile.as_ref());
    }
    first_peer.healthy();
    second_peer.healthy();
}
