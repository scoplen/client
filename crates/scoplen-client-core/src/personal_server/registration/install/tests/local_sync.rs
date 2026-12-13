// SPDX-License-Identifier: Apache-2.0
//! Account-profile migration through the real native registration and storage surface.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::{
    connection::{
        preparation::{
            PreparationControl, PreparationEvent, PreparationResponse, prepare_connection,
        },
        test_peer::{Authentication, Peer as SshPeer},
    },
    inventory::{Inventory, NewHost, SignIn},
    personal_inventory::PersonalInventoryError as Error,
    profiles::{LocalSyncIssue, LocalSyncReviews},
};

#[tokio::test]
async fn local_sync_requires_dependency_and_host_key_consent_then_opens_ssh_after_reopen() {
    let h = Harness::new().await;
    let reviews = LocalSyncReviews::default();
    let local = h.profiles.current().unwrap();
    assert!(matches!(reviews.review(&h.profiles, &local), Err(Error::NotConfigured)));
    let password_peer = SshPeer::start().await;
    let key_peer = SshPeer::with_authentication(Authentication::KeyThenInteractive).await;
    let mut trust_ids = Vec::new();
    let mut originals = Vec::new();
    for (peer, name, sign_in) in [
        (
            &password_peer,
            "password",
            SignIn::Password { password: "disposable-trust-password".into() },
        ),
        (&key_peer, "key", SignIn::GenerateKey),
    ] {
        let details = Inventory::new(h.f.store.clone())
            .add_host(NewHost {
                name: Some(name.into()),
                address: "127.0.0.1".into(),
                port: Some(peer.port),
                username: "trust-fixture".into(),
                sign_in,
            })
            .unwrap();
        let source = Uuid::parse_str(&details.summary.id).unwrap();
        originals.push(h.f.store.get(source).unwrap().unwrap());
        let trust =
            h.f.store
                .write(LocalWrite {
                    id: None,
                    object_type: ObjectType::TRUST_RECORD,
                    fields: vec![
                        (FieldPath::Field(1), Value::Bytes(source.as_bytes().to_vec())),
                        (FieldPath::Field(3), Value::Text(peer.key.key.clone())),
                        (FieldPath::Field(4), Value::Text(peer.key.fingerprint.clone())),
                    ],
                })
                .unwrap();
        trust_ids.push(trust.id.to_string());
    }
    let device =
        h.f.store
            .write(LocalWrite {
                id: None,
                object_type: ObjectType::CREDENTIAL,
                fields: vec![
                    (FieldPath::Field(2), Value::UInt(6)),
                    (FieldPath::Field(3), Value::UInt(2)),
                ],
            })
            .unwrap();
    h.f.store.set_device_keystore_handle(device.id, "local-device-only").unwrap();
    let installed = h.install().await.unwrap();
    let account = installed.account().unwrap();
    let review = || reviews.review(&h.profiles, &installed).unwrap();
    let preview = review();
    assert_eq!(preview.origin, account.origin);
    assert_eq!(preview.account_id, account.account_id.to_string());
    assert_eq!(preview.items.len(), 9);
    assert_eq!(preview.items.iter().filter(|item| item.shared_secret).count(), 2);
    assert_eq!(preview.items.iter().filter(|item| item.software_key).count(), 1);
    assert_eq!(preview.items.iter().filter(|item| item.device_bound).count(), 1);
    assert_eq!(preview.items.iter().filter(|item| item.trust.is_some()).count(), 2);
    assert!(
        preview
            .items
            .iter()
            .filter(|item| item.trust.is_some())
            .all(|row| matches!(row.name.as_deref(), Some("password" | "key")))
    );
    let json = serde_json::to_string(&preview).unwrap();
    for forbidden in
        ["PRIVATE KEY", "disposable-trust-password", "local-device-only", "trust-fixture"]
    {
        assert!(!json.contains(forbidden));
    }
    let ids: Vec<_> = preview.items.iter().map(|item| item.id.clone()).collect();
    let secrets: Vec<_> = preview
        .items
        .iter()
        .filter(|item| item.shared_secret)
        .map(|item| item.id.clone())
        .collect();
    let apply = |token: &str, selected: &[String], trust: &[String]| {
        reviews.apply(&h.profiles, &installed, token, selected, trust, &secrets)
    };
    assert_eq!(apply(&preview.token, &ids, &[]), Err(Error::Selection));
    assert_eq!(apply(&preview.token, &ids, &trust_ids), Err(Error::PreviewExpired));
    for insufficient in [&[][..], &secrets[..1], ids.as_slice()] {
        assert_eq!(
            reviews.apply(&h.profiles, &installed, &review().token, &ids, &trust_ids, insufficient),
            Err(Error::Selection)
        );
    }
    assert_eq!(
        reviews.apply(
            &h.profiles,
            &installed,
            &review().token,
            &[originals[0].id.to_string()],
            &[],
            &[]
        ),
        Err(Error::Selection)
    );
    assert!(installed.store.list(ObjectType::HOST).unwrap().is_empty());
    let changes = installed.store.personal_changes();
    assert_eq!(apply(&review().token, &ids, &trust_ids), Ok(9));
    assert!(changes.has_changed().unwrap());
    assert!(review().items.iter().all(|row| row.issue == Some(LocalSyncIssue::AlreadyCopied)));
    assert_eq!(apply(&review().token, &ids, &trust_ids), Err(Error::Selection));
    assert_eq!(
        installed.store.personal_inventory_snapshot(account.personal_vault_id).unwrap().pending,
        9
    );
    let binding = installed
        .store
        .list(ObjectType::CREDENTIAL)
        .unwrap()
        .into_iter()
        .find(|credential| credential.required_uint(3).unwrap() == 2)
        .unwrap();
    assert!(installed.store.device_credential(binding.id).unwrap().is_none());
    assert!(h.f.store.device_credential(device.id).unwrap().is_some());
    let stale = review();
    let original = h.profiles.open_local().unwrap();
    for object in originals {
        assert_eq!(original.store.get(object.id).unwrap(), Some(object));
    }
    let reopened = h.profiles.open(account.id, None).unwrap();
    assert_eq!(
        reviews.apply(&h.profiles, &reopened, &stale.token, &ids, &trust_ids, &secrets),
        Err(Error::PreviewExpired)
    );
    let hosts = reopened.store.list(ObjectType::HOST).unwrap();
    assert_eq!(hosts.len(), 2);
    let rounds = AtomicUsize::new(0);
    for host in hosts {
        assert!(original.store.get(host.id).unwrap().is_none());
        let login = host.required_uuid(8).unwrap();
        assert_eq!(reopened.store.get(login).unwrap().unwrap().required_uuid(1).unwrap(), host.id);
        let control = PreparationControl::default();
        let connection = tokio::time::timeout(
            Duration::from_secs(30),
            prepare_connection(&reopened.store, login, &control, |event| {
                match event {
                    PreparationEvent::Trust { .. } => {
                        panic!("explicitly reviewed key must match the original peer")
                    }
                    PreparationEvent::KeyboardInteractive { prompt_id, .. } => {
                        let answers = match rounds.fetch_add(1, Ordering::SeqCst) {
                            0 => vec![b"visible".to_vec(), vec![]],
                            1 => vec![],
                            _ => vec![b"123456".to_vec()],
                        };
                        control.respond(
                            &prompt_id,
                            PreparationResponse::keyboard_interactive(answers).unwrap(),
                        )?;
                    }
                    _ => {}
                }
                Ok(())
            }),
        )
        .await
        .unwrap()
        .unwrap();
        let mut channel = connection.open_session().await.unwrap();
        let result = channel.exec(b"printf scoplen-interactive-ok", None).await.unwrap();
        assert_eq!(result.stdout, b"scoplen-interactive-ok");
        connection.close().await.unwrap();
    }
    assert_eq!(rounds.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn local_sync_checks_both_stores_never_replaces_and_rolls_back_on_queue_failure() {
    let h = Harness::new().await;
    let reviews = LocalSyncReviews::default();
    let installed = h.install().await.unwrap();
    let account = installed.account().unwrap();
    let review = || reviews.review(&h.profiles, &installed).unwrap();
    assert!(review().items.is_empty());
    let new_host = |name| {
        h.f.store
            .write(LocalWrite { id: None, object_type: ObjectType::HOST, fields: host(name) })
            .unwrap()
    };
    let first = new_host("duplicate");
    let preview = review();
    let ids = [first.id.to_string(), new_host("second").id.to_string()];
    let apply = |token: &str, selected: &[String]| {
        reviews.apply(&h.profiles, &installed, token, selected, &[], &[])
    };
    assert_eq!(apply(&preview.token, &ids[..1]), Err(Error::PreviewExpired));
    let preview = review();
    installed
        .store
        .create_personal_host_batch(
            vec![NewObject {
                id: first.id,
                object_type: ObjectType::HOST,
                fields: host("duplicate"),
            }],
            vec![],
            vec![],
            account.personal_vault_id,
        )
        .unwrap();
    assert_eq!(apply(&preview.token, &ids), Err(Error::PreviewExpired));
    let db = h.database(account.id);
    db.execute_batch("CREATE TRIGGER reject_next_copy BEFORE INSERT ON personal_sync_objects WHEN (SELECT count(*) FROM personal_sync_objects)>1 BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
    assert_eq!(apply(&review().token, &ids), Err(Error::Storage));
    assert_eq!(installed.store.list(ObjectType::HOST).unwrap().len(), 1);
    assert_eq!(
        db.query_row("SELECT count(*) FROM portable_import_receipts", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    db.execute_batch("DROP TRIGGER reject_next_copy").unwrap();
    assert_eq!(apply(&review().token, &ids), Ok(2));
    assert_eq!(installed.store.list(ObjectType::HOST).unwrap().len(), 3);
    h.f.store
        .write(LocalWrite {
            id: Some(first.id),
            object_type: ObjectType::HOST,
            fields: host("local revision"),
        })
        .unwrap();
    let preview = review();
    assert_eq!(
        preview.items.iter().find(|row| row.id == ids[0]).unwrap().issue,
        Some(LocalSyncIssue::Conflict)
    );
    assert_eq!(apply(&preview.token, &ids), Err(Error::Selection));
    assert!(
        installed
            .store
            .list(ObjectType::HOST)
            .unwrap()
            .iter()
            .all(|host| host.required_text(1).unwrap() != "local revision")
    );
}
