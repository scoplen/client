// SPDX-License-Identifier: Apache-2.0
//! Native registration and sync on an owned disposable hosted deployment.

use std::io::{ErrorKind, Write as _};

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
    grants: Option<[Option<Grant<'a>>; 2]>,
    setup_files: Option<[Option<PathBuf>; 2]>,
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
    grants: [(Uuid, RegistrationSetup); 2],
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
        let origin = fixture.origin;
        let url = reqwest::Url::parse(&origin).expect("valid native fixture origin");
        assert!(
            matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
            "native fixture requires a loopback deployment"
        );
        let ca_certificate = directory.join(fixture.ca_certificate);
        let [first_file, second_file] = fixture.setup_files.unwrap_or_default();
        let [first_grant, second_grant] = fixture.grants.unwrap_or_default();
        let grants =
            [(first_file, first_grant), (second_file, second_grant)].map(|(file, grant)| {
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
            });
        assert_ne!(grants[0].0, grants[1].0);
        Self { directory, origin, ca_certificate, grants }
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

fn publish_registrations(directory: &Path, registrations: [Registration; 2]) {
    #[derive(Serialize)]
    struct Registrations {
        registrations: [Registration; 2],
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
    let [(first_grant_id, first_setup), (other_grant_id, other_setup)] = deployment.grants;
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
    publish_registrations(
        &deployment.directory,
        [
            Registration {
                grant_id: first_grant_id.to_string(),
                account_id: first_result.account_id.to_string(),
            },
            Registration {
                grant_id: other_grant_id.to_string(),
                account_id: other_result.account_id.to_string(),
            },
        ],
    );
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
    )
    .await;
}
