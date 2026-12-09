// SPDX-License-Identifier: Apache-2.0
//! Native registration and sync on an owned disposable hosted deployment.

use std::{
    collections::BTreeSet,
    io::{ErrorKind, Write as _},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use scoplen_api::hosted_personal_registration::HostedPersonalSetupFile;
use serde::Serialize;
use uuid::Uuid;

use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture<'a> {
    origin: String,
    ca_certificate: PathBuf,
    #[serde(borrow)]
    grants: Option<Vec<Option<Grant<'a>>>>,
    setup_files: Option<Vec<Option<PathBuf>>>,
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
        Self { directory, origin, ca_certificate, grants, sync_load_duration }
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

async fn submit(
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
    let committed = manager
        .exchange_registration_with_setup(
            &device.local,
            store,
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

#[tokio::test]
async fn live_hosted_personal_registration_and_native_sync() {
    let deployment = Deployment::read();
    let directory = OwnedDirectory::new();
    verify(deployment, directory.path()).await;
    directory.close();
}

async fn verify(deployment: Deployment, directory: &Path) {
    let ca = bounded_file(&deployment.ca_certificate, 65_536);
    let first = Device::new(&directory.join("first"));
    let second = Device::new(&directory.join("second"));
    let other = Device::new(&directory.join("other-account"));
    let receiving_link = ReceivingLink::start(&deployment.origin).await;
    let upstream = receiving_link.as_ref().map(|link| link.upstream);
    let first_manager = manager_with_loopback(&ca, upstream);
    let second_manager =
        manager_with_loopback(&ca, receiving_link.as_ref().map(|link| link.address));
    let other_manager = manager_with_loopback(&ca, upstream);
    let suffix = scoplen_model::new_uuid_v7().expect("unique disposable identity");
    let first_user = format!("hosted-{}", suffix.simple());
    let other_user = format!("other-{}", suffix.simple());
    let password = SecretVec::new(format!("Disposable hosted Account {suffix}").into_bytes());
    let mut grants = deployment.grants.into_iter();
    let (first_grant_id, first_setup) = grants.next().expect("first hosted setup grant");
    let (other_grant_id, other_setup) = grants.next().expect("independent hosted setup grant");
    let (first_source, first_result) = submit(
        &first,
        &first_manager,
        &first_user,
        password.clone(),
        &directory.join("first-recovery.txt"),
        &first_setup,
    )
    .await;
    let (other_source, other_result) = submit(
        &other,
        &other_manager,
        &other_user,
        SecretVec::new(format!("Independent disposable Account {suffix}").into_bytes()),
        &directory.join("other-recovery.txt"),
        &other_setup,
    )
    .await;
    drop((first_setup, other_setup));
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

    let second_lease =
        sign_in(&second, &second_manager, &deployment.origin, &first_user, password).await;
    let first_lease = install(&first, &first_manager, &first_source, &first_result).await;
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
