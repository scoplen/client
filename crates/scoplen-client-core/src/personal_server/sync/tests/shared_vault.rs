// SPDX-License-Identifier: Apache-2.0

use scoplen_api::sync::{
    SyncSharedVaultKey, SyncSharedVaultKeyDelivery, SyncSharedVaultKeyPublication,
};
use scoplen_crypto::{
    SharedVaultAuthorityContext, SharedVaultAuthorityReceipt, SharedVaultKeyWrap,
    SharedVaultWrapContext, SharedVaultWrapOperation, SharedVaultWrapParty, VaultKey,
};
use uuid::Uuid;

use super::*;
use crate::personal_server::retained::RetainedAccount;

#[tokio::test]
async fn shared_vault_device_read_opens_reviewed_keys_and_honors_withdrawal() {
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
    let trust = ReviewedSharedVaultTrust {
        origin: &peer.origin,
        audit_key: &audit.public_key(),
        authors: &[author],
    };
    let opened =
        manager.read_shared_vault_keys(store.clone(), team.id, vault, &trust).await.unwrap();
    assert!(opened[&1].as_bytes() == key.as_bytes());
    peer.reply(&path, Reply { status: 404, ..Reply::cbor(vec![]) });
    assert!(matches!(
        manager.read_shared_vault_keys(store, team.id, vault, &trust).await,
        Err(SharedVaultReadError::Unavailable)
    ));
    peer.assert_healthy();
}
