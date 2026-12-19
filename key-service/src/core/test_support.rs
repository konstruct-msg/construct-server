//! Fixtures the section tests share: a signing device, prekey batches and test
//! device rows in PostgreSQL.

use ed25519_dalek::{Signer, SigningKey};
use sqlx::PgPool;

use super::keys::{KYBER_PUBLIC_KEY_SIZE, KyberOneTimePreKey, OneTimePreKey};

#[path = "../../../shared/test_support/postgres.rs"]
pub(super) mod postgres;

// ── Helpers ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub(super) struct TestPreKey {
    key_id: u32,
    public_key: Vec<u8>,
}

impl From<TestPreKey> for OneTimePreKey {
    fn from(k: TestPreKey) -> Self {
        OneTimePreKey {
            key_id: k.key_id,
            public_key: k.public_key,
        }
    }
}

pub(super) fn make_prekeys(n: u32) -> Vec<OneTimePreKey> {
    (1..=n)
        .map(|i| OneTimePreKey {
            key_id: i,
            public_key: vec![i as u8; 32],
        })
        .collect()
}

pub(super) const NOW: u64 = 1_800_000_000;

/// A device as a PQXDH v2 core signs its keys: Ed25519 identity plus hybrid identity.
pub(super) struct SigningDevice {
    pub(super) ed25519: SigningKey,
    pub(super) hybrid_sk: Vec<u8>,
    pub(super) hybrid_pk: Vec<u8>,
}

impl SigningDevice {
    pub(super) fn new() -> Self {
        let (hybrid_sk, hybrid_pk) = construct_crypto::pqc::generate_hybrid_signature_keypair();
        Self {
            ed25519: SigningKey::from_bytes(&[9u8; 32]),
            hybrid_sk,
            hybrid_pk,
        }
    }

    pub(super) fn verifying_key(&self) -> Vec<u8> {
        self.ed25519.verifying_key().to_bytes().to_vec()
    }

    pub(super) fn kyber_key(&self, key_id: u32, created_at: u64) -> KyberOneTimePreKey {
        let public_key = vec![key_id as u8; KYBER_PUBLIC_KEY_SIZE];
        let message =
            construct_crypto::pqc::build_kyber_prekey_sign_message_v2(created_at, &public_key);
        KyberOneTimePreKey {
            key_id,
            signature: self.ed25519.sign(&message).to_bytes().to_vec(),
            hybrid_signature: construct_crypto::pqc::hybrid_sign(&self.hybrid_sk, &message)
                .unwrap(),
            public_key,
            created_at,
        }
    }
}
// ── Database tests (require PostgreSQL) ──────────────────────────────────
//
// These tests are #[ignore] by default and must be run explicitly.
// They require the construct DB schema to be migrated:
//   DATABASE_URL=postgres://construct:password@localhost/construct \
//   cargo test --package key-service -- --ignored

pub(super) async fn get_test_db() -> PgPool {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://construct:password@localhost/construct".to_string());
    sqlx::PgPool::connect(&url)
        .await
        .expect("Failed to connect to test DB")
}

pub(super) async fn insert_test_device(db: &PgPool) -> String {
    insert_test_device_with_user(db).await.0
}

/// Like `insert_test_device` but also returns the owning user_id, for tests that
/// need to reason about device↔user ownership. A 32-hex device id and the NOT NULL key
/// columns, as `devices` has them today; the old helper wrote `users(user_id, username)`
/// and `devices.created_at`, neither of which exists, and so never ran.
pub(super) async fn insert_test_device_with_user(db: &PgPool) -> (String, uuid::Uuid) {
    let device_id = uuid::Uuid::new_v4().simple().to_string();
    let user_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (device_id, user_id, server_hostname, verifying_key,
                              identity_public, signed_prekey_public, is_active)
         VALUES ($1, $2, 'test', $3, $3, $3, true)",
    )
    .bind(&device_id)
    .bind(user_id)
    .bind(device_id.as_bytes())
    .execute(db)
    .await
    .expect("Failed to insert test device");
    (device_id, user_id)
}

pub(super) async fn cleanup_device(db: &PgPool, device_id: &str) {
    sqlx::query("DELETE FROM one_time_prekeys WHERE device_id = $1")
        .bind(device_id)
        .execute(db)
        .await
        .expect("delete test prekeys");
    sqlx::query("DELETE FROM devices WHERE device_id = $1")
        .bind(device_id)
        .execute(db)
        .await
        .expect("delete test device");
}

/// A device row with everything the bundle query reads. `insert_test_device` above predates
/// the NOT NULL key columns and fails on today's schema.
pub(super) async fn insert_signing_device(
    db: &PgPool,
    device: &SigningDevice,
    with_hybrid_identity: bool,
) -> (String, uuid::Uuid) {
    let user_id = uuid::Uuid::new_v4();
    let device_id = uuid::Uuid::new_v4().simple().to_string();
    sqlx::query(
        r#"
        INSERT INTO devices (device_id, user_id, server_hostname, verifying_key,
                             identity_public, signed_prekey_public, hybrid_identity_key)
        VALUES ($1, $2, 'test', $3, $4, $5, $6)
        "#,
    )
    .bind(&device_id)
    .bind(user_id)
    .bind(device.verifying_key())
    .bind(uuid::Uuid::new_v4().as_bytes().to_vec())
    .bind(vec![1u8; 32])
    .bind(with_hybrid_identity.then(|| device.hybrid_pk.clone()))
    .execute(db)
    .await
    .expect("Failed to insert test device");
    (device_id, user_id)
}
