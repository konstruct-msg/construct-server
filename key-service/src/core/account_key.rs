//! The key of an account, as anybody reads it who may read the keys of its devices.

use anyhow::Result;
use construct_crypto::server_trust::account_key::fingerprint;
use sqlx::PgPool;
use uuid::Uuid;

/// The account's key by name: what every bundle answer carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountKeyHint {
    pub generation: u32,
    pub fingerprint: [u8; 32],
}

/// The account's key with everything signed for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountKeyListing {
    pub generation: u32,
    pub public_key: Vec<u8>,
    /// The phrase over the key: `(recovery public key, signature)`.
    pub root: Option<(Vec<u8>, Vec<u8>)>,
    pub devices: Vec<SignedDevice>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDevice {
    pub device_id: String,
    pub signed_by_account: Option<Vec<u8>>,
    pub signs_account: Option<Vec<u8>>,
}

pub async fn account_key_hint(db: &PgPool, user_id: &str) -> Result<Option<AccountKeyHint>> {
    let row: Option<(i32, Vec<u8>)> =
        sqlx::query_as("SELECT generation, public_key FROM account_keys WHERE user_id = $1::uuid")
            .bind(user_id)
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(generation, public_key)| AccountKeyHint {
        generation: generation as u32,
        fingerprint: fingerprint(&public_key),
    }))
}

/// One statement, so that the signatures are those of the key they come with: beside the key before
/// it they would read as a device nobody signed, an alarm about somebody who did nothing.
pub async fn account_key_listing(db: &PgPool, user_id: Uuid) -> Result<Option<AccountKeyListing>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        generation: i32,
        public_key: Vec<u8>,
        root_signature: Option<Vec<u8>>,
        recovery_public: Option<Vec<u8>>,
        device_id: Option<String>,
        signed_by_account: Option<Vec<u8>>,
        signs_account: Option<Vec<u8>>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        r#"
        SELECT k.generation, k.public_key, k.root_signature,
               u.recovery_public_key || u.recovery_mldsa_public_key AS recovery_public,
               d.device_id, d.signed_by_account, d.signs_account
        FROM account_keys k
        JOIN users u ON u.id = k.user_id
        LEFT JOIN devices d ON d.user_id = k.user_id AND d.is_active
             AND (d.signed_by_account IS NOT NULL OR d.signs_account IS NOT NULL)
        WHERE k.user_id = $1
        ORDER BY d.device_id
        "#,
    )
    .bind(user_id)
    .fetch_all(db)
    .await?;

    let mut listing: Option<AccountKeyListing> = None;
    for row in rows {
        let listing = listing.get_or_insert_with(|| AccountKeyListing {
            generation: row.generation as u32,
            public_key: row.public_key,
            root: row.recovery_public.zip(row.root_signature),
            devices: Vec::new(),
        });
        if let Some(device_id) = row.device_id {
            listing.devices.push(SignedDevice {
                device_id,
                signed_by_account: row.signed_by_account,
                signs_account: row.signs_account,
            });
        }
    }
    Ok(listing)
}

#[cfg(test)]
#[path = "account_key_contract.rs"]
mod contract;
