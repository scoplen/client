// SPDX-License-Identifier: Apache-2.0
//! Ordinary Personal Host creation through the same inventory intent as the desktop.

use crate::{
    inventory::{
        CredentialBindingInput, CredentialInput, CredentialKindInput, EditHost, HostDetails,
        HostSource, Inventory, NewHost, SignIn,
    },
    repository::credential_secret,
    store::Change,
};
use tokio::{sync::mpsc, time::Instant};

use super::*;

mod hosted;
mod receiving_link;

use receiving_link::ReceivingLink;

const STATUS_WAIT: Duration = Duration::from_secs(30);
const BACKUP_CONTROLLER_WAIT: Duration = Duration::from_secs(180);

fn host_input(name: &str, sign_in: SignIn) -> NewHost {
    NewHost {
        name: Some(name.into()),
        address: "192.0.2.42".into(),
        port: None,
        username: "disposable".into(),
        sign_in,
    }
}

fn credential_id(host: &HostDetails) -> uuid::Uuid {
    host.logins[0].credential.as_ref().expect("default credential").id.parse().unwrap()
}

fn checkpoint(directory: &Path, name: &str) {
    std::fs::File::options()
        .create_new(true)
        .write(true)
        .open(directory.join(name))
        .expect("publish this run's restart checkpoint");
}

async fn wait_for_checkpoint(directory: &Path, name: &str, timeout: Duration) {
    tokio::time::timeout(timeout, async {
        while !directory.join(name).is_file() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the owned server controller did not publish {name}"));
}

async fn wait_for_connection(runtime: &PersonalSyncRuntime, connected: bool) {
    let mut status = runtime.subscribe();
    tokio::time::timeout(STATUS_WAIT, async {
        while (*status.borrow_and_update() == PersonalBackgroundStatus::Connected) != connected {
            status.changed().await.expect("production Personal runtime stays active");
        }
    })
    .await
    .expect("production Personal notification connection changed after the server lifecycle event");
}

async fn wait_for_persisted_changes(store: &Store, vault: uuid::Uuid) {
    tokio::time::timeout(STATUS_WAIT, async {
        while !store.pending_personal_objects(vault, 1).unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the online sending Device received durable acknowledgement");
}

async fn wait_for_credential_secret(store: &Store, credential: uuid::Uuid, expected: &[u8]) {
    tokio::time::timeout(STATUS_WAIT, async {
        while !credential_secret(store, credential)
            .expect("read the synchronized Credential for SSH")
            .is_some_and(|secret| secret.as_bytes() == expected)
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the receiving Device decrypts the expected shared SSH material");
}

async fn wait_for_list_changes(
    events: &mut mpsc::UnboundedReceiver<Change>,
    inventory: &Inventory,
    hosts: &[&HostDetails],
) {
    let mut unseen =
        hosts.iter().map(|host| host.summary.id.parse().unwrap()).collect::<Vec<uuid::Uuid>>();
    // The notification route must beat the 60-second fallback poll while both Devices are open.
    tokio::time::timeout(STATUS_WAIT, async {
        loop {
            let change =
                events.recv().await.expect("the Device's inventory subscription stays active");
            if change.object_type == ObjectType::HOST {
                unseen.retain(|id| !change.ids.contains(id));
            }
            if !unseen.is_empty() {
                continue;
            }
            let displayed = inventory.hosts(HostSource::All, String::new()).unwrap();
            if hosts.iter().all(|host| {
                displayed.contains(&host.summary)
                    && inventory.host(host.summary.id.clone()).unwrap().as_ref() == Some(*host)
            }) {
                return;
            }
        }
    })
    .await
    .expect("the open inventory automatically receives the committed Host and default Login");
}

async fn wait_for_host_removal(
    events: &mut mpsc::UnboundedReceiver<Change>,
    inventory: &Inventory,
    store: &Store,
    host: &HostDetails,
) {
    let host_id = host.summary.id.parse().unwrap();
    let login_id = host.logins[0].id.parse().unwrap();
    tokio::time::timeout(STATUS_WAIT, async {
        loop {
            let change = events.recv().await.expect("the inventory subscription stays active");
            if (change.ids.contains(&host_id) || change.ids.contains(&login_id))
                && inventory.host(host.summary.id.clone()).unwrap().is_none()
                && store.get(login_id).unwrap().is_none_or(|object| object.is_tombstoned())
            {
                return;
            }
        }
    })
    .await
    .expect("the receiving Device automatically removes the deleted Host and default Login");
}

async fn sustain_bidirectional_sync(
    directory: &Path,
    duration: Duration,
    host: &HostDetails,
    (first, first_events): (&Inventory, &mut mpsc::UnboundedReceiver<Change>),
    (second, second_events): (&Inventory, &mut mpsc::UnboundedReceiver<Change>),
) {
    let started = Instant::now();
    let deadline = started + duration;
    let mut updates = 0;
    let mut slowest = Duration::ZERO;
    while Instant::now() < deadline {
        for (sender, receiver, events) in
            [(first, second, &mut *second_events), (second, first, &mut *first_events)]
        {
            let sent_at = Instant::now();
            let updated = sender
                .update_host(
                    host.summary.id.clone(),
                    EditHost {
                        name: host.summary.name.clone(),
                        address: host.summary.address.clone(),
                        port: host.summary.port.into(),
                        notes: Some(format!("Sustained sync edit {}", updates + 1)),
                        tags: host.summary.tags.clone(),
                        groups: host.summary.groups.clone(),
                        login_credentials: Default::default(),
                    },
                )
                .expect("edit the existing Personal Host through the normal inventory action");
            wait_for_list_changes(events, receiver, &[&updated]).await;
            slowest = slowest.max(sent_at.elapsed());
            updates += 1;
        }
        tokio::time::sleep_until((Instant::now() + Duration::from_secs(5)).min(deadline)).await;
    }
    let sample = serde_json::json!({
        "elapsed_millis": started.elapsed().as_millis(),
        "updates": updates,
        "slowest_delivery_millis": slowest.as_millis(),
    });
    std::fs::write(directory.join("sync-load.json"), sample.to_string())
        .expect("record confirmed end-to-end Host edits before the restart checkpoint");
}

#[tokio::test]
async fn live_personal_add_host_background() {
    live(None, false).await;
}

#[tokio::test]
async fn live_personal_add_host_background_with_team_member() {
    live(None, true).await;
}

#[tokio::test]
async fn live_personal_add_host_background_and_reconnect() {
    let restart_directory = PathBuf::from(
        std::env::var_os("SCOPLEN_LIVE_HOST_RESTART_DIR")
            .expect("provide an unused private directory for the owned HTTPS server controller"),
    );
    assert!(restart_directory.is_absolute());
    std::fs::create_dir(&restart_directory).expect("create a new restart checkpoint directory");
    live(Some(&restart_directory), false).await;
}

async fn live(restart_directory: Option<&Path>, with_team_member: bool) {
    let deployment = password_deployment();
    let directory = OwnedDirectory::new();
    verify(&deployment, directory.path(), restart_directory, with_team_member).await;
    directory.close();
}

async fn verify(
    deployment: &PasswordDeployment,
    directory: &Path,
    restart_directory: Option<&Path>,
    with_team_member: bool,
) {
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
    let user = format!("background-{}", suffix.simple());
    let other_user = format!("other-{}", suffix.simple());
    let password = SecretVec::new(format!("Disposable Account {suffix}").into_bytes());
    let first_lease = register(
        &first,
        &first_manager,
        &deployment.origin,
        &user,
        password.clone(),
        &directory.join("first-recovery.txt"),
    )
    .await;
    let second_lease = sign_in(&second, &second_manager, &deployment.origin, &user, password).await;
    let other_lease = register(
        &other,
        &other_manager,
        &deployment.origin,
        &other_user,
        SecretVec::new(format!("Independent disposable Account {suffix}").into_bytes()),
        &directory.join("other-recovery.txt"),
    )
    .await;
    verify_installed_devices(
        SyncDevice { device: &first, manager: &first_manager, lease: &first_lease },
        SyncDevice { device: &second, manager: &second_manager, lease: &second_lease },
        SyncDevice { device: &other, manager: &other_manager, lease: &other_lease },
        receiving_link.as_ref(),
        restart_directory,
        with_team_member.then_some(other_user.as_str()),
        Duration::ZERO,
    )
    .await;
}

struct SyncDevice<'a> {
    device: &'a Device,
    manager: &'a PersonalServer,
    lease: &'a ProfileLease,
}

async fn verify_installed_devices(
    first: SyncDevice<'_>,
    second: SyncDevice<'_>,
    other: SyncDevice<'_>,
    receiving_link: Option<&ReceivingLink>,
    restart_directory: Option<&Path>,
    team_member: Option<&str>,
    sync_load_duration: Duration,
) {
    let SyncDevice { device: first, manager: first_manager, lease: first_lease } = first;
    let SyncDevice { device: second, manager: second_manager, lease: second_lease } = second;
    let SyncDevice { device: other, manager: other_manager, lease: other_lease } = other;
    let first_profile = first_lease.account().unwrap();
    let second_profile = second_lease.account().unwrap();
    let other_profile = other_lease.account().unwrap();
    let vault = first_profile.personal_vault_id;
    assert_eq!(first_profile.account_id, second_profile.account_id);
    assert_eq!(vault, second_profile.personal_vault_id);
    assert_ne!(first_profile.device_id, second_profile.device_id);
    assert_ne!(first_profile.account_id, other_profile.account_id);
    let first_store = first.store(first_lease);
    let second_store = second.store(second_lease);
    let other_store = other.store(other_lease);
    let team = if let Some(other_user) = team_member {
        let team =
            team_inventory::create_team(first_manager, &first_store, "Personal isolation").await;
        team_inventory::join_team(
            first_manager,
            &first_store,
            other_manager,
            &other_store,
            &team.id,
            other_user,
        )
        .await;
        Some(team)
    } else {
        None
    };
    let first_inventory = Inventory::new(first_store.clone());
    let second_inventory = Inventory::new(second_store.clone());
    let other_inventory = Inventory::new(other_store.clone());
    let subscribe = |store: &Arc<Store>| {
        let (sender, events) = mpsc::unbounded_channel();
        let subscription = store.subscribe(move |change| {
            if matches!(
                change.object_type,
                ObjectType::HOST | ObjectType::ACCESS_PROFILE | ObjectType::CREDENTIAL
            ) {
                let _ = sender.send(change.clone());
            }
        });
        (subscription, events)
    };
    let (_first_subscription, mut first_events) = subscribe(&first_store);
    let (_second_subscription, mut second_events) = subscribe(&second_store);
    let owners = async {
        tokio::join!(
            first.runtime.run(first_manager),
            second.runtime.run(second_manager),
            other.runtime.run(other_manager),
        );
    };
    tokio::pin!(owners);
    let scenario = async {
        wait_for_connection(&first.runtime, true).await;
        wait_for_connection(&second.runtime, true).await;
        wait_for_connection(&other.runtime, true).await;
        let existing_hosts = first_inventory.hosts(HostSource::All, String::new()).unwrap();
        assert_eq!(second_inventory.hosts(HostSource::All, String::new()).unwrap(), existing_hosts);

        let mut seed = Zeroizing::new([0; 32]);
        scoplen_crypto::random_bytes(seed.as_mut()).unwrap();
        let key =
            ssh_key::PrivateKey::new(ssh_key::private::Ed25519Keypair::from_seed(&seed).into(), "")
                .unwrap()
                .to_openssh(ssh_key::LineEnding::LF)
                .unwrap();
        let sign_in = || SignIn::KeyText { key: key.to_string() };
        let local = first_inventory.add_host(host_input("Existing local Host", sign_in())).unwrap();
        let local_credential = credential_id(&local);
        assert!(
            first_inventory
                .add_personal_host(
                    host_input("Wrong vault", sign_in()),
                    other_profile.personal_vault_id
                )
                .is_err()
        );
        let with_local = first_inventory.hosts(HostSource::All, String::new()).unwrap();
        assert_eq!(with_local.len(), existing_hosts.len() + 1);
        assert!(with_local.contains(&local.summary));
        assert!(existing_hosts.iter().all(|host| with_local.contains(host)));

        let personal = first_inventory
            .add_personal_host(host_input("New Personal Host", sign_in()), vault)
            .expect("ordinary Host creation selects the active Personal vault");
        let personal_credential = credential_id(&personal);
        assert_ne!(local_credential, personal_credential);
        assert_eq!(first_store.object_vault(local_credential).unwrap(), None);
        assert_eq!(first_store.object_vault(personal_credential).unwrap(), Some(vault));
        let pending = first_store.pending_personal_objects(vault, 8).unwrap();
        for id in [
            personal.summary.id.parse().unwrap(),
            personal.logins[0].id.parse().unwrap(),
            personal_credential,
        ] {
            assert!(pending.iter().any(|entry| entry.object.id == id && entry.base.is_none()));
        }
        wait_for_list_changes(&mut second_events, &second_inventory, &[&personal]).await;
        let first_secret = credential_secret(&first_store, personal_credential).unwrap().unwrap();
        wait_for_credential_secret(&second_store, personal_credential, first_secret.as_bytes())
            .await;
        drop(first_secret);
        assert!(second_inventory.host(local.summary.id).unwrap().is_none());
        assert!(second_store.get(local_credential).unwrap().is_none());

        let from_second = second_inventory
            .add_personal_host(
                host_input("Personal Host added by the second Device", sign_in()),
                vault,
            )
            .expect("ordinary Host creation on the second Device selects its Personal vault");
        wait_for_list_changes(&mut first_events, &first_inventory, &[&from_second]).await;
        assert_eq!(credential_id(&from_second), personal_credential);
        assert!(
            other_inventory.host(from_second.summary.id.clone()).unwrap().is_none(),
            "the independent Account cannot see the Host added by the second Device"
        );
        isolation::unavailable_keys(other_manager, &other_store, vault).await;
        isolation::unavailable_keys(first_manager, &first_store, other_profile.personal_vault_id)
            .await;
        if let Some(team) = &team {
            team_inventory::member_view(first_manager, &first_store, &team.id, &[]).await;
            team_inventory::member_view(other_manager, &other_store, &team.id, &[]).await;
        }

        if !sync_load_duration.is_zero() {
            let directory =
                restart_directory.expect("the sustained fixture has an owned checkpoint directory");
            checkpoint(directory, "sync-load.ready");
            wait_for_checkpoint(directory, "sync-load.start", Duration::from_secs(180)).await;
            sustain_bidirectional_sync(
                directory,
                sync_load_duration,
                &personal,
                (&first_inventory, &mut first_events),
                (&second_inventory, &mut second_events),
            )
            .await;
        }

        let disconnected_status = if let Some(link) = receiving_link {
            link.set_online(false);
            PersonalBackgroundStatus::Polling
        } else {
            second.runtime.set_store(None);
            PersonalBackgroundStatus::Inactive
        };
        tokio::time::timeout(STATUS_WAIT, async {
            second
                .runtime
                .subscribe()
                .wait_for(|status| *status == disconnected_status)
                .await
                .expect("observe the receiving Device after disconnection");
        })
        .await
        .expect("the receiving Device is disconnected");
        if receiving_link.is_some() {
            assert!(
                matches!(
                    second_manager.query_account(second_store.clone()).await,
                    Err(PersonalServerError::Network | PersonalServerError::ConnectionBeforeRequest)
                ),
                "the receiving Device's HTTPS connection is also interrupted"
            );
        }
        let offline_password =
            Zeroizing::new(format!("Disposable SSH password {}", uuid::Uuid::now_v7()));
        let from_offline = second_inventory
            .add_personal_host(
                host_input(
                    "Personal Host saved on the offline Device",
                    SignIn::Password { password: offline_password.to_string() },
                ),
                vault,
            )
            .expect("the receiving Device saves a Host and its own Credential while disconnected");
        let offline_credential = credential_id(&from_offline);
        assert_ne!(offline_credential, personal_credential);
        let older_host = second_inventory
            .update_host(
                from_second.summary.id.clone(),
                EditHost {
                    name: from_second.summary.name.clone(),
                    address: from_second.summary.address.clone(),
                    port: from_second.summary.port.into(),
                    notes: Some("Offline edit before the other Device deletes this Host".into()),
                    tags: from_second.summary.tags.clone(),
                    groups: from_second.summary.groups.clone(),
                    login_credentials: Default::default(),
                },
            )
            .expect("edit the Personal Host on the disconnected Device");
        let removed_id = from_second.summary.id.parse().unwrap();
        let edit_clock = second_store.get(removed_id).unwrap().unwrap().field(7).unwrap().clock;
        tokio::time::timeout(STATUS_WAIT, async {
            // Writes on one host can share a millisecond even across independent profiles.
            while scoplen_model::system_time_millis().unwrap() <= edit_clock.physical_millis() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("advance physical time past the unobserved edit before deletion");
        first_inventory
            .delete_host(from_second.summary.id.clone())
            .expect("delete the same Host through the ordinary inventory action");
        {
            let deleted = first_store.get(removed_id).unwrap().unwrap();
            assert!(deleted.is_tombstoned());
            assert!(deleted.tombstone.unwrap().clock > edit_clock);
        }
        let missed = first_inventory
            .add_personal_host(
                host_input("Personal Host added while the second Device was away", sign_in()),
                vault,
            )
            .expect("the sending Device can save with the receiving Device away");
        wait_for_persisted_changes(&first_store, vault).await;
        assert_eq!(first.runtime.status(), PersonalBackgroundStatus::Connected);
        assert!(second_inventory.host(missed.summary.id.clone()).unwrap().is_none());
        assert!(first_inventory.host(from_offline.summary.id.clone()).unwrap().is_none());
        assert!(credential_secret(&first_store, offline_credential).unwrap().is_none());
        assert_eq!(
            second_inventory.host(from_second.summary.id.clone()).unwrap(),
            Some(older_host)
        );
        let (_removal_subscription, mut removal_events) = subscribe(&second_store);
        if let Some(link) = receiving_link {
            link.set_online(true);
        } else {
            second.runtime.set_store(Some(second_store.clone()));
        }
        wait_for_connection(&second.runtime, true).await;
        wait_for_list_changes(&mut second_events, &second_inventory, &[&missed]).await;
        wait_for_list_changes(&mut first_events, &first_inventory, &[&from_offline]).await;
        wait_for_credential_secret(&first_store, offline_credential, offline_password.as_bytes())
            .await;
        wait_for_host_removal(&mut removal_events, &second_inventory, &second_store, &from_second)
            .await;
        wait_for_persisted_changes(&second_store, vault).await;
        for inventory in [&first_inventory, &second_inventory] {
            assert!(inventory.host(from_second.summary.id.clone()).unwrap().is_none());
            let retained = inventory.host(personal.summary.id.clone()).unwrap().unwrap();
            assert_eq!(credential_id(&retained), personal_credential);
            assert!(
                inventory
                    .credential_object(personal_credential.to_string())
                    .unwrap()
                    .unwrap()
                    .has_secret
            );
        }

        let replacement_password =
            Zeroizing::new(format!("Replacement SSH password {}", uuid::Uuid::now_v7()));
        first_inventory
            .update_credential(
                offline_credential.to_string(),
                CredentialInput {
                    name: None,
                    kind: CredentialKindInput::Password,
                    binding: CredentialBindingInput::Shared,
                    secret: Some(replacement_password.to_string()),
                    device_secret: None,
                    public_key: None,
                    provider: Default::default(),
                    certificate_scope: None,
                },
            )
            .expect("update the decrypted shared Credential through the normal inventory action");
        wait_for_credential_secret(
            &second_store,
            offline_credential,
            replacement_password.as_bytes(),
        )
        .await;
        PersonalInventorySettings::default()
            .synchronize(other_manager, other_store.clone(), None)
            .await
            .expect("the separate Account completes a sync of its own Personal vault");
        assert!(other_inventory.host(from_offline.summary.id.clone()).unwrap().is_none());
        assert!(credential_secret(&other_store, offline_credential).unwrap().is_none());

        if let Some(restart_directory) = restart_directory {
            second.runtime.set_store(None);
            wait_for_connection(&second.runtime, false).await;
            let captured = first_inventory
                .add_personal_host(
                    host_input("Personal Host committed before the restart", SignIn::GenerateKey),
                    vault,
                )
                .expect("save a Host and distinct portable Credential before the restart");
            let captured_credential = credential_id(&captured);
            wait_for_persisted_changes(&first_store, vault).await;
            let captured_secret = credential_secret(&first_store, captured_credential)
                .expect("read the committed Credential for SSH")
                .expect("the committed portable Credential contains a private key");
            assert!(second_inventory.host(captured.summary.id.clone()).unwrap().is_none());
            let captured_login = captured.logins[0].id.parse().unwrap();
            assert!(second_store.get(captured_login).unwrap().is_none());
            assert!(second_store.get(captured_credential).unwrap().is_none());
            checkpoint(restart_directory, "stop.ready");
            // The controller may round-trip a live archive through object storage before stopping.
            let stop_wait = if restart_directory.join("backup.expected").is_file() {
                BACKUP_CONTROLLER_WAIT
            } else {
                STATUS_WAIT
            };
            wait_for_checkpoint(restart_directory, "stopped.ready", stop_wait).await;
            wait_for_connection(&first.runtime, false).await;
            wait_for_connection(&second.runtime, false).await;
            // The restarted endpoint must supply the captured data while its writer is detached.
            first.runtime.set_store(None);
            let offline = first_inventory
                .add_personal_host(host_input("Personal Host added offline", sign_in()), vault)
                .expect("ordinary Add host stays available without the service");
            assert_eq!(credential_id(&offline), personal_credential);
            let pending = first_store.pending_personal_objects(vault, 8).unwrap();
            for id in [&offline.summary.id, &offline.logins[0].id] {
                let id: uuid::Uuid = id.parse().unwrap();
                assert!(pending.iter().any(|entry| entry.object.id == id && entry.base.is_none()));
            }
            assert!(second_inventory.host(offline.summary.id.clone()).unwrap().is_none());
            checkpoint(restart_directory, "restart.ready");
            second.runtime.set_store(Some(second_store.clone()));
            wait_for_connection(&second.runtime, true).await;
            wait_for_list_changes(&mut second_events, &second_inventory, &[&captured]).await;
            wait_for_credential_secret(
                &second_store,
                captured_credential,
                captured_secret.as_bytes(),
            )
            .await;
            drop(captured_secret);
            assert_eq!(second_store.object_vault(captured_credential).unwrap(), Some(vault));
            assert_eq!(first.runtime.status(), PersonalBackgroundStatus::Inactive);
            assert!(second_inventory.host(offline.summary.id.clone()).unwrap().is_none());
            first.runtime.set_store(Some(first_store.clone()));
            wait_for_connection(&first.runtime, true).await;
            wait_for_list_changes(&mut second_events, &second_inventory, &[&offline]).await;
            wait_for_connection(&other.runtime, true).await;
            assert!(other_store.get(captured_credential).unwrap().is_none());
        }
        assert!(other_inventory.hosts(HostSource::All, String::new()).unwrap().is_empty());
        assert!(other_store.get(personal_credential).unwrap().is_none());
        first.runtime.shutdown();
        second.runtime.shutdown();
        other.runtime.shutdown();
    };
    tokio::select! {
        biased;
        _ = &mut owners => panic!("Personal runtimes stopped before the acceptance completed"),
        () = scenario => {},
    }
    tokio::time::timeout(Duration::from_secs(5), owners)
        .await
        .expect("all owned Personal runtimes shut down");
}
