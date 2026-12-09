// SPDX-License-Identifier: Apache-2.0
//! Native registration and sync on an owned disposable hosted deployment.

use std::{
    collections::BTreeSet,
    future::Future,
    io::{ErrorKind, Write as _},
    net::SocketAddr,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use scoplen_api::hosted_personal_registration::HostedPersonalSetupFile;
use serde::Serialize;
use uuid::Uuid;

use super::*;

const HOSTED_TEST: &str = "personal_server::live_server::password_entry::personal_add_host::hosted::live_hosted_personal_registration_and_native_sync";
const INTERRUPTED_SUBMIT: &str = "SCOPLEN_LIVE_HOSTED_PERSONAL_INTERRUPTED_SUBMIT";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture<'a> {
    origin: String,
    ca_certificate: PathBuf,
    #[serde(borrow)]
    grants: Option<Vec<Option<Grant<'a>>>>,
    setup_files: Option<Vec<Option<PathBuf>>>,
    registration_reply_proxy: Option<SocketAddr>,
    #[serde(default)]
    sync_load_seconds: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant<'a> {
    id: String,
    secret: &'a str,
}

struct Deployment {
    directory: PathBuf,
    origin: String,
    ca_certificate: PathBuf,
    grants: Vec<(Uuid, RegistrationSetup)>,
    sync_load_duration: Duration,
    registration_reply_proxy: Option<SocketAddr>,
}

impl Deployment {
    fn read() -> Self {
        let file = std::env::var_os("SCOPLEN_LIVE_HOSTED_PERSONAL_FIXTURE")
            .expect("provide a private disposable hosted Personal fixture");
        let path = std::fs::canonicalize(file).expect("locate the private fixture");
        let directory = path.parent().expect("private fixture directory").to_owned();
        let mut bytes = Zeroizing::new(Vec::new());
        std::fs::File::open(path)
            .expect("open the private fixture")
            .take(8_193)
            .read_to_end(&mut bytes)
            .expect("read the private fixture");
        assert!(bytes.len() <= 8_192, "private fixture exceeds its bound");
        let fixture: Fixture<'_> =
            serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("invalid private fixture"));
        assert!(fixture.sync_load_seconds <= 1_800, "native sync load is bounded to 30 minutes");
        let sync_load_duration = Duration::from_secs(fixture.sync_load_seconds.into());
        let origin = fixture.origin;
        let url = reqwest::Url::parse(&origin).expect("valid native fixture origin");
        assert!(
            matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
            "native fixture requires a loopback deployment"
        );
        assert!(fixture.registration_reply_proxy.is_none_or(|address| {
            url.host_str() == Some("localhost")
                && address.ip().is_loopback()
                && Some(address.port()) == url.port_or_known_default()
        }));
        let ca_certificate = directory.join(fixture.ca_certificate);
        let mut files = fixture.setup_files.unwrap_or_default();
        let mut inline_grants = fixture.grants.unwrap_or_default();
        let accounts = files.len().max(inline_grants.len());
        assert!((2..=3).contains(&accounts), "provide two or three hosted Accounts");
        files.resize_with(accounts, || None);
        inline_grants.resize_with(accounts, || None);
        let grants: Vec<_> = files
            .into_iter()
            .zip(inline_grants)
            .map(|(file, grant)| {
                let selected = match (file, grant) {
                    (Some(file), None) => {
                        let file = std::fs::canonicalize(directory.join(file))
                            .expect("locate the private downloaded setup file");
                        assert!(
                            file.starts_with(&directory),
                            "setup file must stay in the private fixture directory"
                        );
                        RegistrationSetup::read(&file).expect("read the downloaded setup file")
                    }
                    (None, Some(grant)) => read_inline_setup(&directory, &origin, grant),
                    _ => panic!("provide exactly one source for each setup file"),
                };
                assert_eq!(selected.origin(), origin, "select the designated fixture deployment");
                (Uuid::from_bytes(selected.grant_id()), selected)
            })
            .collect();
        assert_eq!(grants.iter().map(|(id, _)| *id).collect::<BTreeSet<_>>().len(), accounts);
        Self {
            directory,
            origin,
            ca_certificate,
            grants,
            sync_load_duration,
            registration_reply_proxy: fixture.registration_reply_proxy,
        }
    }
}

fn read_inline_setup(directory: &Path, origin: &str, grant: Grant<'_>) -> RegistrationSetup {
    let id = Uuid::parse_str(&grant.id).expect("valid grant identifier");
    assert!(id.to_string() == grant.id, "canonical grant identifier");
    let mut decoded = Zeroizing::new([0; 33]);
    assert!(
        grant.secret.len() == 43
            && URL_SAFE_NO_PAD.decode_slice(grant.secret, decoded.as_mut()) == Ok(32),
        "valid canonical grant secret"
    );
    let grant = HostedPersonalSetupFile {
        deployment_origin: origin.into(),
        grant_id: id,
        grant_secret: SecretVec::new(decoded[..32].to_vec()),
    };
    let mut file = tempfile::Builder::new()
        .suffix(".scoplen-setup")
        .tempfile_in(directory)
        .expect("owned setup file");
    let bytes = grant.to_json().expect("encode issued setup grant");
    file.write_all(bytes.as_bytes()).expect("write the private setup file");
    let selected = RegistrationSetup::read(file.path()).expect("read the native setup selection");
    file.close().expect("remove the one-time setup file");
    selected
}

#[derive(Serialize)]
struct Registration {
    grant_id: String,
    account_id: String,
}

fn publish_registrations(directory: &Path, registrations: &[Registration]) {
    #[derive(Serialize)]
    struct Registrations<'a> {
        registrations: &'a [Registration],
    }

    let mut staged = tempfile::NamedTempFile::new_in(directory).expect("create private result");
    serde_json::to_writer(&mut staged, &Registrations { registrations })
        .expect("write the public registration identities");
    staged.as_file().sync_all().expect("flush the complete result");
    staged
        .persist_noclobber(directory.join("registrations.json"))
        .unwrap_or_else(|_| panic!("publish new registration identities without replacement"));
}

async fn wait_for_continue(directory: &Path) {
    let marker = directory.join("continue");
    tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            match std::fs::File::open(&marker) {
                Ok(file) => {
                    let mut bytes = Vec::new();
                    file.take(10).read_to_end(&mut bytes).expect("read the controller marker");
                    assert!(bytes.as_slice() == b"continue\n", "invalid controller marker");
                    return;
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(_) => panic!("cannot read the controller marker"),
            }
        }
    })
    .await
    .expect("controller verified the registrations and stopped hosted services");
}

fn prepare(
    device: &Device,
    manager: &PersonalServer,
    username: &str,
    password: SecretVec,
    recovery_path: &Path,
    setup: &RegistrationSetup,
) -> (ProfileLease, RegistrationStatus) {
    let source = device.profiles.current().expect("independent Local context");
    let store = device.store(&source);
    let prepared = manager
        .prepare_registration_with_setup(
            &device.local,
            &store,
            setup,
            username,
            "First device",
            password,
        )
        .expect("prepare the native Account and Device");
    assert!(prepared.setup_required);
    manager
        .save_registration_recovery(&device.local, &store, prepared.operation_id, recovery_path)
        .expect("save private recovery material");
    manager
        .confirm_registration_recovery(&device.local, &store, prepared.operation_id)
        .expect("confirm recovery custody");
    (source, prepared)
}

async fn submit(
    device: &Device,
    manager: &PersonalServer,
    username: &str,
    password: SecretVec,
    recovery_path: &Path,
    setup: &RegistrationSetup,
) -> (ProfileLease, RegistrationStatus) {
    let (source, prepared) = prepare(device, manager, username, password, recovery_path, setup);
    let committed = manager
        .exchange_registration_with_setup(
            &device.local,
            device.store(&source),
            prepared.operation_id,
            RegistrationAction::Submit,
            setup,
            false,
            &RegistrationCancellation::default(),
        )
        .await
        .expect("commit hosted registration through the native HTTPS API");
    assert_eq!(committed.phase, RegistrationPhase::Committed);
    (source, committed)
}

fn first_identity(suffix: Uuid) -> (String, SecretVec) {
    (
        format!("hosted-{}", suffix.simple()),
        SecretVec::new(format!("Disposable hosted Account {suffix}").into_bytes()),
    )
}

async fn submit_with_lost_reply(deployment: &Deployment, suffix: Uuid) {
    let directory = deployment.directory.join("interrupted-first-device");
    std::fs::create_dir(&directory).expect("create a fresh owned first-Device directory");
    let device = Device::new(&directory);
    let ca = bounded_file(&deployment.ca_certificate, 65_536);
    let proxy = deployment.registration_reply_proxy.expect("private reply-loss proxy");
    let manager = manager_with_loopback(&ca, Some(proxy));
    let (username, password) = first_identity(suffix);
    let (_, setup) = deployment.grants.first().expect("first hosted setup file");
    let (source, prepared) =
        prepare(&device, &manager, &username, password, &directory.join("recovery.txt"), setup);
    let store = device.store(&source);
    assert_eq!(
        manager
            .exchange_registration_with_setup(
                &device.local,
                store.clone(),
                prepared.operation_id,
                RegistrationAction::Submit,
                setup,
                false,
                &RegistrationCancellation::default(),
            )
            .await,
        Err(RegistrationError::Network)
    );
    let pending = manager.registration_status(&device.local, &store).unwrap().unwrap();
    assert_eq!(pending.phase, RegistrationPhase::OutcomeUnknown);
    assert_eq!(pending.dispatch_generation, 1);
}

async fn resume_after_lost_reply(
    directory: &Path,
    manager: &PersonalServer,
    suffix: Uuid,
) -> (Device, ProfileLease, RegistrationStatus) {
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", HOSTED_TEST])
        .env(INTERRUPTED_SUBMIT, suffix.to_string())
        .kill_on_drop(true)
        .spawn()
        .expect("start an independent first-Device registration process");
    let exit = tokio::time::timeout(Duration::from_secs(60), child.wait())
        .await
        .expect("the interrupted registration process exited in time")
        .expect("read the first-Device process result");
    assert!(exit.success(), "the first-Device process must retain its unresolved registration");

    let device = Device::reopen(&directory.join("interrupted-first-device"));
    let source = device.profiles.current().expect("reopened Local context");
    let store = device.store(&source);
    let pending = manager.registration_status(&device.local, &store).unwrap().unwrap();
    assert_eq!(pending.phase, RegistrationPhase::OutcomeUnknown);
    assert!(pending.recovery_saved && pending.recovery_confirmed);
    let committed = manager
        .exchange_registration(
            &device.local,
            store,
            pending.operation_id,
            RegistrationAction::Confirm,
            &RegistrationCancellation::default(),
        )
        .await
        .expect("confirm the original registration without submitting the setup grant again");
    assert_eq!(committed, RegistrationStatus { phase: RegistrationPhase::Committed, ..pending });
    (device, source, committed)
}

async fn install(
    device: &Device,
    manager: &PersonalServer,
    source: &ProfileLease,
    committed: &RegistrationStatus,
) -> ProfileLease {
    manager
        .install_registration_profile(
            &device.profiles,
            source,
            committed.operation_id,
            local_passphrase(),
            &RegistrationCancellation::default(),
        )
        .await
        .expect("authenticate the original Device using native authority")
}

async fn sync_and_shut_down(
    device: &Device,
    manager: &PersonalServer,
    check: impl Future<Output = ()>,
) {
    let owner = device.runtime.run(manager);
    tokio::pin!(owner);
    tokio::select! {
        _ = &mut owner => panic!("the Device stopped before synchronizing"),
        () = async {
            wait_for_connection(&device.runtime, true).await;
            check.await;
        } => {},
    }
    device.runtime.shutdown();
    tokio::time::timeout(Duration::from_secs(5), owner)
        .await
        .expect("the Device's synchronization runtime shut down");
}

async fn save_host_and_close(
    device: Device,
    manager: PersonalServer,
    source: ProfileLease,
    registration: &RegistrationStatus,
) -> (Uuid, HostDetails) {
    let lease = install(&device, &manager, &source, registration).await;
    let profile = lease.account().unwrap();
    let vault = profile.personal_vault_id;
    let store = device.store(&lease);
    let host = Inventory::new(store.clone())
        .add_personal_host(
            host_input("Personal Host saved before device sign-in", SignIn::GenerateKey),
            vault,
        )
        .expect("save a Host and its portable Credential through the normal Personal action");
    sync_and_shut_down(&device, &manager, wait_for_persisted_changes(&store, vault)).await;
    (profile.id, host)
}

async fn sign_in_and_receive_existing_host(
    directory: &Path,
    manager: &PersonalServer,
    origin: &str,
    username: &str,
    password: SecretVec,
    expected: &HostDetails,
) -> Uuid {
    let device = Device::new(directory);
    let lease = sign_in(&device, manager, origin, username, password).await;
    let profile = lease.account().unwrap();
    let store = device.store(&lease);
    let inventory = Inventory::new(store.clone());
    let receive = async {
        tokio::time::timeout(STATUS_WAIT, async {
            loop {
                if inventory.host(expected.summary.id.clone()).unwrap().as_ref() == Some(expected)
                    && store.get(credential_id(expected)).unwrap().is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("the new Device automatically opens the existing Host and Credential");
        assert_eq!(
            store.object_vault(credential_id(expected)).unwrap(),
            Some(profile.personal_vault_id)
        );
        assert_eq!(
            inventory.hosts(HostSource::All, String::new()).unwrap().as_slice(),
            std::slice::from_ref(&expected.summary)
        );
    };
    sync_and_shut_down(&device, manager, receive).await;
    profile.id
}

#[tokio::test]
async fn live_hosted_personal_registration_and_native_sync() {
    let deployment = Deployment::read();
    if let Ok(suffix) = std::env::var(INTERRUPTED_SUBMIT) {
        assert!(deployment.registration_reply_proxy.is_some());
        submit_with_lost_reply(&deployment, Uuid::parse_str(&suffix).unwrap()).await;
        return;
    }
    let directory = OwnedDirectory::new();
    verify(deployment, directory.path()).await;
    directory.close();
}

async fn verify(deployment: Deployment, directory: &Path) {
    let ca = bounded_file(&deployment.ca_certificate, 65_536);
    let second_directory = directory.join("second");
    let other = Device::new(&directory.join("other-account"));
    let receiving_link = ReceivingLink::start(&deployment.origin).await;
    let upstream = receiving_link.as_ref().map(|link| link.upstream);
    let first_manager = manager_with_loopback(&ca, upstream);
    let second_manager =
        manager_with_loopback(&ca, receiving_link.as_ref().map(|link| link.address));
    let other_manager = manager_with_loopback(&ca, upstream);
    let suffix = scoplen_model::new_uuid_v7().expect("unique disposable identity");
    let (first_user, password) = first_identity(suffix);
    let other_user = format!("other-{}", suffix.simple());
    let mut grants = deployment.grants.into_iter();
    let (first_grant_id, first_setup) = grants.next().expect("first hosted setup grant");
    let (other_grant_id, other_setup) = grants.next().expect("independent hosted setup grant");
    let first_directory = if deployment.registration_reply_proxy.is_some() {
        deployment.directory.join("interrupted-first-device")
    } else {
        directory.join("first")
    };
    let (first, first_source, first_result) = if deployment.registration_reply_proxy.is_some() {
        drop(first_setup);
        resume_after_lost_reply(&deployment.directory, &first_manager, suffix).await
    } else {
        let first = Device::new(&first_directory);
        let (source, result) = submit(
            &first,
            &first_manager,
            &first_user,
            password.clone(),
            &directory.join("first-recovery.txt"),
            &first_setup,
        )
        .await;
        (first, source, result)
    };
    let (other_source, other_result) = submit(
        &other,
        &other_manager,
        &other_user,
        SecretVec::new(format!("Independent disposable Account {suffix}").into_bytes()),
        &directory.join("other-recovery.txt"),
        &other_setup,
    )
    .await;
    drop(other_setup);
    assert_ne!(first_result.account_id, other_result.account_id);
    let mut registrations = vec![
        Registration {
            grant_id: first_grant_id.to_string(),
            account_id: first_result.account_id.to_string(),
        },
        Registration {
            grant_id: other_grant_id.to_string(),
            account_id: other_result.account_id.to_string(),
        },
    ];
    let third = if let Some((grant_id, setup)) = grants.next() {
        let device = Device::new(&directory.join("third-account"));
        let (source, result) = submit(
            &device,
            &other_manager,
            &format!("third-{}", suffix.simple()),
            SecretVec::new(format!("Third disposable Account {suffix}").into_bytes()),
            &directory.join("third-recovery.txt"),
            &setup,
        )
        .await;
        assert_ne!(result.account_id, first_result.account_id);
        assert_ne!(result.account_id, other_result.account_id);
        registrations.push(Registration {
            grant_id: grant_id.to_string(),
            account_id: result.account_id.to_string(),
        });
        Some((device, source, result))
    } else {
        None
    };
    publish_registrations(&deployment.directory, &registrations);
    wait_for_continue(&deployment.directory).await;

    let (first_profile, existing_host) =
        save_host_and_close(first, first_manager, first_source, &first_result).await;
    let second_profile = sign_in_and_receive_existing_host(
        &second_directory,
        &second_manager,
        &deployment.origin,
        &first_user,
        password,
        &existing_host,
    )
    .await;
    let first = Device::reopen(&first_directory);
    let second = Device::reopen(&second_directory);
    let first_manager = manager_with_loopback(&ca, upstream);
    let first_lease = first
        .profiles
        .open(first_profile, local_passphrase())
        .expect("reopen the original Device's Account");
    let second_lease = second
        .profiles
        .open(second_profile, local_passphrase())
        .expect("reopen the independently admitted Device's Account");
    let other_lease = install(&other, &other_manager, &other_source, &other_result).await;
    assert_eq!(first_lease.account().unwrap().account_id, first_result.account_id);
    assert_eq!(other_lease.account().unwrap().account_id, other_result.account_id);
    verify_installed_devices(
        SyncDevice { device: &first, manager: &first_manager, lease: &first_lease },
        SyncDevice { device: &second, manager: &second_manager, lease: &second_lease },
        SyncDevice { device: &other, manager: &other_manager, lease: &other_lease },
        receiving_link.as_ref(),
        Some(&deployment.directory),
        None,
        deployment.sync_load_duration,
    )
    .await;
    assert!(other.store(&other_lease).get(credential_id(&existing_host)).unwrap().is_none());
    if let Some((device, source, result)) = third {
        let lease = install(&device, &other_manager, &source, &result).await;
        let profile = lease.account().unwrap();
        assert_eq!(profile.account_id, result.account_id);
        isolation::unavailable_keys(
            &other_manager,
            &device.store(&lease),
            first_lease.account().unwrap().personal_vault_id,
        )
        .await;
        isolation::unavailable_keys(
            &first_manager,
            &first.store(&first_lease),
            profile.personal_vault_id,
        )
        .await;
    }
}
