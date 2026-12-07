// SPDX-License-Identifier: Apache-2.0

use scoplen_api::sync::{
    SyncSharedVaultKey, SyncSharedVaultKeyDelivery, SyncSharedVaultKeyPublication,
    SyncVaultRecipient,
};
use scoplen_crypto::{
    SharedVaultAuthorityContext, SharedVaultAuthorityReceipt, SharedVaultKeyWrap,
    SharedVaultWrapContext, SharedVaultWrapOperation, SharedVaultWrapParty, VaultKey,
    safety_number, safety_qr,
};
use uuid::Uuid;

use super::*;
use crate::personal_server::retained::RetainedAccount;

#[tokio::test]
async fn native_teammate_review_rechecks_publication_before_pin_without_vault_admission() {
    let peer = Peer::new().await;
    let dir = tempfile::tempdir().unwrap();
    let store = local(&dir);
    let manager = peer.prepare(&store).await;
    let identity = record(&store).unwrap();
    let retained = RetainedAccount::load(&store, &identity).unwrap();
    let target =
        TeammateKeyReviewTarget { organization: Uuid::now_v7(), membership: Uuid::now_v7() };
    let publication = SyncVaultRecipient {
        membership_id: target.membership,
        account_id: Uuid::now_v7(),
        recipient_key_revision: 1,
        signing_public_key: Ed25519SigningKey::from_bytes(&[81; 32]).unwrap().public_key(),
        kem_public_key: [83; 32],
    };
    let path = format!(
        "/sync/v1/orgs/{}/members/{}/key-publication",
        target.organization, target.membership
    );
    let encode_proof = |publication: &SyncVaultRecipient| {
        safety_qr(
            publication.account_id,
            &publication.signing_public_key,
            &publication.kem_public_key,
            identity.account_id,
            &retained.signing_public,
            &retained.kem_public,
        )
    };
    let substituted = SyncVaultRecipient { membership_id: Uuid::now_v7(), ..publication.clone() };
    peer.reply(&path, Reply::cbor(substituted.to_cbor().unwrap()));
    assert!(matches!(
        manager.prepare_teammate_key_review(store.clone(), target).await,
        Err(SharedVaultReviewError::InvalidEvidence)
    ));
    peer.reply(&path, Reply::cbor(publication.to_cbor().unwrap()));
    let review = manager.prepare_teammate_key_review(store.clone(), target).await.unwrap();
    let scanned = encode_proof(&publication);
    assert_eq!(review.safety.qr, scanned);
    assert_eq!(review.safety.number.len(), 60);

    let changed = SyncVaultRecipient {
        recipient_key_revision: 2,
        kem_public_key: [85; 32],
        ..publication.clone()
    };
    peer.reply(&path, Reply::cbor(changed.to_cbor().unwrap()));
    assert!(matches!(
        manager
            .confirm_teammate_key_review(store.clone(), target, &review.review_id, &scanned)
            .await,
        Err(SharedVaultReviewError::ReviewChanged)
    ));
    peer.reply(&path, Reply { status: 404, ..Reply::cbor(vec![]) });
    assert!(matches!(
        manager
            .confirm_teammate_key_review(store.clone(), target, &review.review_id, &scanned)
            .await,
        Err(SharedVaultReviewError::NotAllowed)
    ));
    peer.reply(&path, Reply::cbor(publication.to_cbor().unwrap()));
    manager
        .confirm_teammate_key_review(store.clone(), target, &review.review_id, &scanned)
        .await
        .unwrap();

    peer.reply(&path, Reply::cbor(changed.to_cbor().unwrap()));
    let replacement = manager.prepare_teammate_key_review(store.clone(), target).await.unwrap();
    assert!(matches!(
        manager
            .confirm_teammate_key_review(
                store,
                target,
                &replacement.review_id,
                &encode_proof(&changed)
            )
            .await,
        Err(SharedVaultReviewError::TrustMismatch)
    ));
    peer.assert_healthy();
}

#[tokio::test]
async fn shared_vault_device_read_requires_enrolled_trust_and_honors_withdrawal() {
    let peer = Peer::new().await;
    let dir = tempfile::tempdir().unwrap();
    let store = local(&dir);
    let manager = peer.prepare(&store).await;
    let identity = record(&store).unwrap();
    let retained = RetainedAccount::load(&store, &identity).unwrap();
    let team = teams::resource(identity.account_id, "Fixture team");
    let org_path = format!("/api/v1/orgs/{}", team.id);
    peer.reply(&org_path, teams::resource_reply(&team));
    let vault = Uuid::now_v7();
    let mut session = {
        let state = peer.state.lock().unwrap();
        SyncSessionResponse::from_cbor(&state.replies["/sync/v1/session"].body).unwrap()
    };
    session.vaults.push(SessionVault {
        id: vault,
        kind: VaultKind::Shared { organization: team.id },
        seq: 0,
        key_epoch: 1,
        rotation_pending: false,
        organization: None,
    });
    peer.reply("/sync/v1/session", Reply::cbor(session.to_cbor().unwrap()));
    let recipient = SyncSharedVaultKeyPublication {
        account_id: identity.account_id,
        membership_id: team.membership.id,
        revision: retained.revision,
        signing_public_key: retained.signing_public,
        kem_public_key: retained.kem_public,
    };
    let author_key = Ed25519SigningKey::from_bytes(&[61; 32]).unwrap();
    let audit = Ed25519SigningKey::from_bytes(&[62; 32]).unwrap();
    let author = SyncSharedVaultKeyPublication {
        account_id: Uuid::now_v7(),
        membership_id: Uuid::now_v7(),
        revision: 1,
        signing_public_key: author_key.public_key(),
        kem_public_key: [63; 32],
    };
    let party = |key: SyncSharedVaultKeyPublication| SharedVaultWrapParty {
        account: key.account_id,
        membership: key.membership_id,
        revision: key.revision,
        signing_key: key.signing_public_key,
    };
    let context = SharedVaultAuthorityContext {
        wrap: SharedVaultWrapContext {
            operation: SharedVaultWrapOperation::Admit,
            organization: team.id,
            vault,
            epoch: 1,
            author: party(author),
            recipient: party(recipient),
            recipient_kem_key: recipient.kem_public_key,
        },
        recipient_admission: Uuid::now_v7(),
        author_kem_key: author.kem_public_key,
    };
    let key = VaultKey::new([64; 32]);
    let wrapped_vault_key = SharedVaultKeyWrap::seal(&context.wrap, &author_key, &key).unwrap();
    let authority_receipt =
        SharedVaultAuthorityReceipt::issue(&context, &wrapped_vault_key, 1, &audit).unwrap();
    let delivery = SyncSharedVaultKeyDelivery {
        organization: team.id,
        vault_id: vault,
        account_id: identity.account_id,
        membership_id: recipient.membership_id,
        admission_id: context.recipient_admission,
        keys: vec![SyncSharedVaultKey {
            epoch: 1,
            operation: context.wrap.operation,
            author,
            recipient,
            wrapped_vault_key,
            authority_receipt,
        }],
    };
    let path = format!("/sync/v1/vaults/{vault}/keys");
    peer.reply(&path, Reply::cbor(delivery.to_cbor().unwrap()));
    assert!(matches!(
        manager.read_shared_vault_keys(store.clone(), team.id, vault).await,
        Err(SharedVaultReadError::ReviewRequired)
    ));
    let encoded_key = |key: [u8; 32]| {
        use std::fmt::Write as _;
        let mut text = String::with_capacity(64);
        for byte in key {
            write!(&mut text, "{byte:02x}").unwrap();
        }
        text
    };
    let key_line = format!("{}\r\n", encoded_key(audit.public_key()));
    assert!(matches!(
        manager.confirm_shared_vault_deployment(&store, "https://another.example.test", &key_line),
        Err(SharedVaultReadError::TrustMismatch)
    ));
    for invalid in ["0".repeat(64), "A".repeat(64), "f".repeat(65)] {
        assert!(matches!(
            manager.confirm_shared_vault_deployment(&store, &identity.origin, &invalid),
            Err(SharedVaultReadError::InvalidEvidence)
        ));
    }
    manager.confirm_shared_vault_deployment(&store, &identity.origin, &key_line).unwrap();
    manager.confirm_shared_vault_deployment(&store, &identity.origin, &key_line).unwrap();
    assert!(matches!(
        manager.confirm_shared_vault_deployment(
            &store,
            &identity.origin,
            &encoded_key(author.signing_public_key)
        ),
        Err(SharedVaultReadError::TrustMismatch)
    ));
    assert!(matches!(
        manager.read_shared_vault_keys(store.clone(), team.id, vault).await,
        Err(SharedVaultReadError::ReviewRequired)
    ));
    let review = manager.shared_vault_safety(&store, &author).unwrap();
    let number = safety_number(
        author.account_id,
        &author.signing_public_key,
        &author.kem_public_key,
        recipient.account_id,
        &recipient.signing_public_key,
        &recipient.kem_public_key,
    );
    let scanned = safety_qr(
        author.account_id,
        &author.signing_public_key,
        &author.kem_public_key,
        recipient.account_id,
        &recipient.signing_public_key,
        &recipient.kem_public_key,
    );
    assert_eq!(review.number, number);
    assert_eq!(review.qr, scanned);
    assert!(matches!(
        manager.confirm_shared_vault_author(
            &store,
            &author,
            SharedVaultSafetyProof::Number("incorrect")
        ),
        Err(SharedVaultReadError::TrustMismatch)
    ));
    assert_eq!(
        manager.shared_vaults_for_review(store.clone(), team.id).await.unwrap(),
        vec![vault.to_string()]
    );
    let target =
        SharedVaultReviewTarget { organization: team.id, vault, membership: author.membership_id };
    let lookup = format!("/sync/v1/vaults/{vault}/recipients/{}", target.membership);
    let publication = SyncVaultRecipient {
        membership_id: author.membership_id,
        account_id: author.account_id,
        recipient_key_revision: author.revision,
        signing_public_key: author.signing_public_key,
        kem_public_key: author.kem_public_key,
    };
    peer.reply(&lookup, Reply::cbor(publication.to_cbor().unwrap()));
    let foreign = SharedVaultReviewTarget { organization: Uuid::now_v7(), ..target };
    assert!(matches!(
        manager.prepare_shared_vault_recipient_review(store.clone(), foreign).await,
        Err(SharedVaultReviewError::NotAllowed)
    ));
    let reviewed =
        manager.prepare_shared_vault_recipient_review(store.clone(), target).await.unwrap();
    assert_eq!(reviewed.safety_number, number);
    let changed =
        SyncVaultRecipient { recipient_key_revision: author.revision + 1, ..publication.clone() };
    peer.reply(&lookup, Reply::cbor(changed.to_cbor().unwrap()));
    assert!(matches!(
        manager
            .confirm_shared_vault_recipient_review(
                store.clone(),
                target,
                &reviewed.review_id,
                &scanned
            )
            .await,
        Err(SharedVaultReviewError::ReviewChanged)
    ));
    peer.reply(&lookup, Reply::cbor(publication.to_cbor().unwrap()));
    assert!(matches!(
        manager
            .confirm_shared_vault_recipient_review(
                store.clone(),
                target,
                &reviewed.review_id,
                "00000"
            )
            .await,
        Err(SharedVaultReviewError::TrustMismatch)
    ));
    assert!(matches!(
        manager.read_shared_vault_keys(store.clone(), team.id, vault).await,
        Err(SharedVaultReadError::ReviewRequired)
    ));
    manager
        .confirm_shared_vault_recipient_review(store.clone(), target, &reviewed.review_id, &scanned)
        .await
        .unwrap();
    let replacement = SyncSharedVaultKeyPublication { kem_public_key: [65; 32], ..author };
    let replacement_review = manager.shared_vault_safety(&store, &replacement).unwrap();
    assert!(matches!(
        manager.confirm_shared_vault_author(
            &store,
            &replacement,
            SharedVaultSafetyProof::Qr(&replacement_review.qr)
        ),
        Err(SharedVaultReadError::TrustMismatch)
    ));
    drop(store);
    let store = local(&dir);
    let opened = manager.read_shared_vault_keys(store.clone(), team.id, vault).await.unwrap();
    assert!(opened[&1].as_bytes() == key.as_bytes());
    peer.reply(&lookup, Reply { status: 404, ..Reply::cbor(vec![]) });
    assert!(matches!(
        manager
            .confirm_shared_vault_recipient_review(
                store.clone(),
                target,
                &reviewed.review_id,
                &number
            )
            .await,
        Err(SharedVaultReviewError::NotAllowed)
    ));
    peer.reply(&path, Reply { status: 404, ..Reply::cbor(vec![]) });
    assert!(matches!(
        manager.read_shared_vault_keys(store, team.id, vault).await,
        Err(SharedVaultReadError::Unavailable)
    ));
    peer.assert_healthy();
}
