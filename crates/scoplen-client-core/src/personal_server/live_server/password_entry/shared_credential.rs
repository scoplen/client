// SPDX-License-Identifier: Apache-2.0
//! Independent native consumption of a Shared Credential over the deployment's public APIs.

use std::net::SocketAddr;

use scoplen_api::sync::SyncSharedVaultKeyPublication;
use uuid::Uuid;
use zeroize::Zeroize as _;

use super::*;
use crate::personal_server::{
    SharedVaultReadError, SharedVaultSafetyProof, TeamError, TeamFailure,
};

const ORIGIN: &str = "https://example.com";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    disposable: bool,
    loopback: SocketAddr,
    certificate_pem: String,
    username: String,
    password: String,
    #[serde(deserialize_with = "fixture_uuid")]
    account: Uuid,
    #[serde(deserialize_with = "fixture_uuid")]
    organization: Uuid,
    #[serde(deserialize_with = "fixture_uuid")]
    vault: Uuid,
    #[serde(deserialize_with = "fixture_uuid")]
    object: Uuid,
    #[serde(deserialize_with = "fixture_uuid")]
    writer: Uuid,
    #[serde(deserialize_with = "fixture_uuid")]
    writer_membership: Uuid,
    writer_signature: [u8; 32],
    writer_kem: [u8; 32],
    safety_number: String,
    audit: String,
    reader_withdrawn: bool,
}

fn fixture_uuid<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Uuid, D::Error> {
    let value = String::deserialize(deserializer)?;
    Uuid::parse_str(&value).map_err(serde::de::Error::custom)
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

async fn await_file(path: &Path) {
    tokio::time::timeout(Duration::from_secs(120), async {
        while !path.is_file() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the disposable deployment reached its synchronization point");
}

async fn verify_case(directory: &Path, case: &str) {
    let path = |extension: &str| directory.join(format!("{case}.{extension}"));
    let descriptor = path("json");
    await_file(&descriptor).await;
    let bytes = Zeroizing::new(bounded_file(&descriptor, 16_384));
    let fixture: Fixture = serde_json::from_slice(&bytes).expect("private test descriptor");
    assert!(fixture.disposable && fixture.loopback.ip().is_loopback());
    let certificate = reqwest::Certificate::from_pem(fixture.certificate_pem.as_bytes())
        .expect("the disposable deployment's certificate");
    let manager = PersonalServer {
        operation: Mutex::new(()),
        transport: Ok(Transport::fixture_with_loopback(
            certificate,
            Duration::from_secs(15),
            Some(("example.com", fixture.loopback)),
        )),
        import_preview: Default::default(),
    };
    let owned = OwnedDirectory::new();
    let device = Device::new(owned.path());
    let lease = sign_in(
        &device,
        &manager,
        ORIGIN,
        &fixture.username,
        SecretVec::new(fixture.password.as_bytes().to_vec()),
    )
    .await;
    let store = device.store(&lease);
    assert_eq!(record(&store).expect("native enrollment").account_id, fixture.account);
    let read = || {
        manager.read_shared_vault_credential_version(
            store.clone(),
            fixture.organization,
            fixture.vault,
            fixture.object,
            1,
        )
    };
    assert!(matches!(read().await, Err(SharedVaultReadError::ReviewRequired)));
    manager
        .confirm_shared_vault_deployment(&store, ORIGIN, &fixture.audit)
        .expect("review the deployment's independent public audit key");
    manager
        .confirm_shared_vault_author(
            &store,
            &SyncSharedVaultKeyPublication {
                account_id: fixture.writer,
                membership_id: fixture.writer_membership,
                revision: 1,
                signing_public_key: fixture.writer_signature,
                kem_public_key: fixture.writer_kem,
            },
            SharedVaultSafetyProof::Number(&fixture.safety_number),
        )
        .expect("confirm the peer's independent safety number");
    let original = read().await.expect("open the retained Credential through verified HTTPS");
    assert_eq!(original.id, fixture.object);
    assert_eq!(original.object_type, ObjectType::CREDENTIAL);
    assert!(matches!(
        original.field(4).map(|field| &field.value),
        Some(Value::Bytes(value)) if value == b"test-only shared password"
    ));
    std::fs::write(path("opened"), []).expect("signal verified credential read");
    await_file(&path("changed")).await;
    if fixture.reader_withdrawn {
        assert!(matches!(
            read().await,
            Err(SharedVaultReadError::Team(TeamError::Team(TeamFailure::TeamNotFound)))
                | Err(SharedVaultReadError::Unavailable)
        ));
    } else {
        let retained =
            read().await.expect("the remaining member can still verify the departed author");
        assert!(retained == original, "writer withdrawal changed the accepted Credential version");
    }
    drop(store);
    drop(lease);
    drop(device);
    owned.close();
    std::fs::write(path("checked"), []).expect("signal verified withdrawal outcome");
}

#[tokio::test]
#[ignore = "requires the independently running disposable native Shared vault candidate"]
async fn live_shared_credential_history_and_withdrawal() {
    let directory = PathBuf::from(
        std::env::var_os("SCOPLEN_LIVE_SHARED_VAULT_DIR")
            .expect("set SCOPLEN_LIVE_SHARED_VAULT_DIR to an owned empty test directory"),
    );
    for case in ["postgres-reader", "postgres-writer", "sqlite-reader", "sqlite-writer"] {
        verify_case(&directory, case).await;
    }
}
