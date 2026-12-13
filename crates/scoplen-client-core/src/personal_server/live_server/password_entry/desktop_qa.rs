// SPDX-License-Identifier: Apache-2.0
//! Build independent, genuinely admitted desktop profiles for native QA.

use crate::inventory::{
    AccessProfileInput, CredentialBindingInput, CredentialInput, CredentialKindInput,
    CredentialSummary, Inventory, NewHost, SignIn,
};
use crate::{
    connection::SessionTarget,
    personal_server::{
        TeamAuthoringData, TeamHostFields, TeamLoginFields, TeamPolicyFields, TeamRouteReference,
        TeamSshSource,
    },
};
use scoplen_client_platform::keystore::local_key_store;
use uuid::Uuid;

use super::{
    team_inventory::{create_resource, create_team},
    team_ssh::{SshFixture, provision_user_ca, terminal_and_files},
    *,
};

fn fixture_directory() -> PathBuf {
    let descriptor = PathBuf::from(
        std::env::var_os("SCOPLEN_LIVE_ACCOUNT_DEPLOYMENT").expect("disposable deployment"),
    );
    assert!(descriptor.is_absolute());
    descriptor.parent().unwrap().join("desktop-profiles")
}

fn native_device(directory: &Path) -> Device {
    let local = Arc::new(
        LocalData::start(directory, local_key_store(directory)).expect("independent native store"),
    );
    assert!(matches!(local.status(), Status::Open { .. }));
    local.set_passphrase(LOCAL_PASSPHRASE).expect("protect the test-owned native key");
    let runtime = Arc::new(PersonalSyncRuntime::default());
    let profiles =
        AccountProfiles::with_keystores(local.clone(), runtime.clone(), Arc::new(local_key_store))
            .expect("native Account catalog");
    Device { local, profiles, runtime }
}

fn device_key(inventory: &Inventory, name: &str) -> (CredentialSummary, String) {
    let mut seed = Zeroizing::new([0; 32]);
    scoplen_crypto::random_bytes(seed.as_mut()).expect("generate an independent test key");
    let key =
        ssh_key::PrivateKey::new(ssh_key::private::Ed25519Keypair::from_seed(&seed).into(), "")
            .expect("test private key");
    let public_key = key.public_key().to_openssh().expect("test public key");
    let credential = inventory
        .create_credential(CredentialInput {
            name: Some(name.into()),
            kind: CredentialKindInput::Key,
            binding: CredentialBindingInput::Device,
            secret: None,
            device_secret: Some(key.to_openssh(ssh_key::LineEnding::LF).unwrap().to_string()),
            public_key: None,
            provider: Default::default(),
            certificate_scope: None,
        })
        .expect("store only local key material");
    assert!(credential.has_secret);
    (credential, public_key)
}

async fn prepare_team_session(
    manager: &PersonalServer,
    store: &Arc<Store>,
    deployment: &PasswordDeployment,
    directory: &Path,
    fixture: &Path,
) {
    let ssh: SshFixture = serde_json::from_slice(&bounded_file(fixture, 8192)).unwrap();
    ssh.verify().await;
    let team = create_team(manager, store, "Desktop QA team").await;
    let host = create_resource(
        manager,
        store,
        &team.id,
        TeamAuthoringData::Host(TeamHostFields {
            name: Some("QA certificate host".into()),
            address: "127.0.0.1".into(),
            port: Some(ssh.port),
            ..Default::default()
        }),
    )
    .await;
    let login = create_resource(
        manager,
        store,
        &team.id,
        TeamAuthoringData::Login(TeamLoginFields {
            host: host.id,
            name: Some("QA certificate login".into()),
            username: "smoke".into(),
            route: Some(TeamRouteReference::Direct(0)),
            terminal_profile: None,
            startup_command: None,
            agent_forwarding: None,
        }),
    )
    .await;
    create_resource(
        manager,
        store,
        &team.id,
        TeamAuthoringData::Policy(TeamPolicyFields {
            name: "Isolated synthetic SSH authorization".into(),
            source: "permit(principal, action, resource);".into(),
            enabled: true,
        }),
    )
    .await;
    manager.refresh_team_assets(store.clone(), &team.id).await.unwrap();
    let source = TeamSshSource {
        origin: deployment.origin.clone(),
        account_id: record(store).unwrap().account_id.to_string(),
        organization_id: team.id,
        device_id: store.device_id().to_string(),
    };
    let user_ca = provision_user_ca(manager, store, &source).await;
    let setup = user_ca.setups.iter().find(|setup| setup.profile_id == login.id).unwrap();
    ssh.install(&user_ca.public_key, &setup.principal).await;
    let target = SessionTarget::Organization { source, profile_id: login.id };
    terminal_and_files(manager, store.clone(), &target, directory).await;
}

#[tokio::test]
async fn live_prepare_desktop_profiles() {
    let deployment = password_deployment();
    let directory = fixture_directory();
    std::fs::create_dir(&directory).expect("create a fresh private desktop fixture");
    let port: u16 = std::env::var("SCOPLEN_LIVE_DESKTOP_SSH_PORT")
        .expect("owned loopback OpenSSH port")
        .parse()
        .expect("valid port");
    assert!(port > 1024);

    let ca = bounded_file(&deployment.ca_certificate, 65_536);
    let manager = manager(&ca);
    let first = native_device(&directory.join("first"));
    let second = native_device(&directory.join("second"));
    let suffix = scoplen_model::new_uuid_v7().expect("unique disposable identity");
    let username = format!("desktop-{}", suffix.simple());
    let password = SecretVec::new(format!("Disposable Desktop {suffix}").into_bytes());
    let first_lease = register(
        &first,
        &manager,
        &deployment.origin,
        &username,
        password.clone(),
        &directory.join("first-recovery.txt"),
    )
    .await;
    let first_profile = first_lease.account().expect("first admitted profile").clone();
    let first_store = first.store(&first_lease);
    let inventory = Inventory::new(first_store.clone());
    let (key, public_key) = device_key(&inventory, "QA device-only key");
    let host = inventory
        .add_host(NewHost {
            name: Some("QA device-only host".into()),
            address: "127.0.0.1".into(),
            port: Some(port),
            username: "deploy".into(),
            sign_in: SignIn::KeyboardInteractive,
        })
        .expect("create the owned SSH endpoint");
    let login = inventory
        .update_access_profile(
            host.logins[0].id.clone(),
            AccessProfileInput {
                host: host.summary.id.clone(),
                name: None,
                username: "deploy".into(),
                credential: Some(key.id.clone()),
                route: None,
                terminal_profile: None,
                startup_command: None,
                agent_forwarding: false,
                forwards: vec![],
                default_profile: true,
            },
        )
        .expect("bind the exact device-only key");

    let settings = PersonalInventorySettings::default();
    let plan = settings
        .preview(&first_store, vec![host.summary.id.clone(), login.id.clone(), key.id.clone()])
        .expect("review the encrypted Host, Login and credential description");
    assert!(plan.missing.is_empty() && plan.token.is_some());
    assert_eq!(
        settings.synchronize(&manager, first_store.clone(), plan.token).await.unwrap().uploaded,
        3
    );

    let second_lease = sign_in(&second, &manager, &deployment.origin, &username, password).await;
    let second_profile = second_lease.account().expect("independent admitted Device").clone();
    assert_eq!(first_profile.account_id, second_profile.account_id);
    assert_ne!(first_profile.device_id, second_profile.device_id);
    let second_store = second.store(&second_lease);
    settings.synchronize(&manager, second_store.clone(), None).await.unwrap();
    let second_inventory = Inventory::new(second_store.clone());
    let remote_host = second_inventory.host(host.summary.id).unwrap().unwrap();
    assert_eq!(remote_host.logins[0].credential.as_ref().unwrap().id, key.id);
    let remote_key = second_inventory.credential_object(key.id.clone()).unwrap().unwrap();
    assert_eq!(remote_key.binding, CredentialBindingInput::Device);
    assert!(!remote_key.has_secret);
    assert!(second_store.device_credential(key.id.parse().unwrap()).unwrap().is_none());
    let (_, other_public_key) = device_key(&second_inventory, "QA different local key");
    assert_ne!(public_key, other_public_key);

    if let Some(fixture) = std::env::var_os("SCOPLEN_QA_DESKTOP_TEAM_SSH") {
        Box::pin(prepare_team_session(
            &manager,
            &first_store,
            &deployment,
            &directory,
            Path::new(&fixture),
        ))
        .await;
    }

    drop(inventory);
    drop(first_store);
    drop(first_lease);
    first.profiles.open_local().expect("close the first Account before installing another");
    let alternate = register(
        &first,
        &manager,
        &deployment.origin,
        &format!("alternate-{}", suffix.simple()),
        SecretVec::new(format!("Independent Desktop {suffix}").into_bytes()),
        &directory.join("alternate-recovery.txt"),
    )
    .await;
    let alternate_profile = alternate.account().expect("independent account profile");
    assert_ne!(first_profile.account_id, alternate_profile.account_id);
    let metadata = serde_json::json!({
        "primary": first_profile.id.to_string(),
        "alternate": alternate_profile.id.to_string(),
        "secondDevice": second_profile.id.to_string(),
        "publicKey": public_key,
    });
    std::fs::write(directory.join("profiles.json"), serde_json::to_vec(&metadata).unwrap())
        .expect("write only public native fixture metadata");
}

#[test]
fn live_cleanup_desktop_profile_key_slots() {
    let _ = password_deployment();
    let directory = fixture_directory();
    let canonical = directory.canonicalize().expect("owned desktop fixture");
    assert_eq!(
        canonical.parent(),
        Some(directory.parent().unwrap().canonicalize().unwrap().as_path())
    );
    for name in ["first", "second"] {
        let device = directory.join(name);
        if !device.exists() {
            continue;
        }
        let canonical_device = device.canonicalize().unwrap();
        assert_eq!(canonical_device.parent(), Some(canonical.as_path()));
        let mut stores = vec![device.clone()];
        let accounts = device.join("accounts");
        if accounts.exists() {
            let canonical_accounts = accounts.canonicalize().unwrap();
            assert_eq!(canonical_accounts.parent(), Some(canonical_device.as_path()));
            for entry in std::fs::read_dir(&accounts).unwrap() {
                let entry = entry.unwrap();
                let Some(id) =
                    entry.file_name().to_str().and_then(|value| value.parse::<Uuid>().ok())
                else {
                    continue;
                };
                assert_eq!(id.to_string(), entry.file_name().to_string_lossy());
                assert_eq!(
                    entry.path().canonicalize().unwrap().parent(),
                    Some(canonical_accounts.as_path())
                );
                stores.push(entry.path());
            }
        }
        for store in stores {
            if store.join("local-key.protected").is_file() {
                local_key_store(&store).unwrap().delete().expect("remove the owned native slot");
            }
        }
    }
}
