//! Crypto agility: the protocol version and suites an account's devices support.

use anyhow::{Context, Result};
use uuid::Uuid;

use crate::DbPool;

use crypto_agility::{CryptoSuite, ProtocolVersion, UserCapabilities};

/// Get user capabilities (protocol version and supported crypto suites)
pub async fn get_user_capabilities(
    pool: &DbPool,
    user_id: &Uuid,
) -> Result<Option<UserCapabilities>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        protocol_version: i32,
        crypto_suites: Option<serde_json::Value>,
    }

    let row = sqlx::query_as::<_, Row>(
        r#"
        SELECT protocol_version, crypto_suites
        FROM users
        WHERE id = $1
        "#,
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;

    match row {
        Some(r) => {
            let protocol_version = match r.protocol_version {
                1 => ProtocolVersion::V1Classic,
                2 => ProtocolVersion::V2HybridPQ,
                v => anyhow::bail!("Unknown protocol version: {}", v),
            };

            let crypto_suites: Vec<CryptoSuite> = if let Some(suites_json) = r.crypto_suites {
                serde_json::from_value(suites_json).context("Failed to parse crypto_suites JSON")?
            } else {
                vec![CryptoSuite::ClassicX25519]
            };

            Ok(Some(UserCapabilities {
                user_id: *user_id,
                protocol_version,
                crypto_suites,
            }))
        }
        None => Ok(None),
    }
}
