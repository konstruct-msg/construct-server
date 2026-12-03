use anyhow::Result;
use sqlx::PgPool;

// ============================================================================
// Cleanup Jobs
// ============================================================================

/// Fleet-wide one-time pre-key inventory, for metrics.
///
/// Counts devices, not keys. A total key count would be dominated by whichever
/// device last uploaded a hundred of them and would say nothing about whether
/// anyone can still start a session; the number that matters is how many
/// devices are at zero, because a peer contacting one of those gets an SPK-only
/// bundle — the session still forms, but without the one-time key, and neither
/// user is told.
///
/// The LEFT JOIN is load-bearing: a device with no rows in `one_time_prekeys` at
/// all is exactly the exhausted case, and an inner join would silently drop
/// precisely the devices being counted.
pub struct OtpkInventory {
    pub devices: i64,
    pub low: i64,
    pub exhausted: i64,
}

pub const OTPK_LOW_WATER_MARK: i64 = 10;

pub async fn otpk_inventory(db: &PgPool) -> Result<OtpkInventory> {
    let row: (i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT count(*),
               count(*) FILTER (WHERE n < $1),
               count(*) FILTER (WHERE n = 0)
        FROM (
            SELECT d.device_id, count(o.key_id) AS n
            FROM devices d
            LEFT JOIN one_time_prekeys o
              ON o.device_id = d.device_id AND o.is_expired = false
            WHERE d.is_active = true
            GROUP BY d.device_id
        ) t
        "#,
    )
    .bind(OTPK_LOW_WATER_MARK)
    .fetch_one(db)
    .await?;

    Ok(OtpkInventory {
        devices: row.0,
        low: row.1,
        exhausted: row.2,
    })
}

/// Hard-delete OTPKs that were soft-expired more than 48 hours ago.
///
/// Called on a schedule (e.g. every hour). The 48-hour window gives in-flight prekey
/// messages time to arrive.
pub async fn cleanup_expired_otpks(db: &PgPool) -> Result<u64> {
    let result = sqlx::query(
        "DELETE FROM one_time_prekeys
         WHERE is_expired = true
           AND expired_at < NOW() - INTERVAL '48 hours'",
    )
    .execute(db)
    .await?;
    Ok(result.rows_affected())
}

/// Hard-delete Kyber OTPKs that were soft-expired more than 48 hours ago.
/// Same retention policy as classic OTPKs.
pub async fn cleanup_expired_kyber_otpks(db: &PgPool) -> Result<u64> {
    let result = sqlx::query(
        "DELETE FROM kyber_one_time_pre_keys
         WHERE is_expired = true
           AND expired_at < NOW() - INTERVAL '48 hours'",
    )
    .execute(db)
    .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::prekeys::upload_prekeys;
    use crate::core::test_support::*;

    #[tokio::test]
    #[ignore = "requires PostgreSQL"]
    async fn test_cleanup_expired_otpks_only_removes_old_expired_keys() {
        let db = get_test_db().await;
        let device_id = insert_test_device(&db).await;

        // Upload and immediately soft-expire keys 1-5 with backdated expired_at
        let keys = make_prekeys(5);
        upload_prekeys(&db, &device_id, &keys, false, &[])
            .await
            .unwrap();

        // Backdate expired_at to 3 days ago to simulate old expired keys
        sqlx::query(
            "UPDATE one_time_prekeys
             SET is_expired = true, expired_at = NOW() - INTERVAL '3 days'
             WHERE device_id = $1 AND key_id <= 3",
        )
        .bind(&device_id)
        .execute(&db)
        .await
        .unwrap();

        // Soft-expire keys 4-5 but keep them recent (< 48h ago)
        sqlx::query(
            "UPDATE one_time_prekeys
             SET is_expired = true, expired_at = NOW() - INTERVAL '1 hour'
             WHERE device_id = $1 AND key_id > 3",
        )
        .bind(&device_id)
        .execute(&db)
        .await
        .unwrap();

        // cleanup_expired_otpks must only delete keys older than 48h
        let deleted = cleanup_expired_otpks(&db).await.unwrap();
        assert!(
            deleted >= 3,
            "should have deleted at least 3 old expired keys"
        );

        // Keys 4-5 (recent soft-expire) must still be present
        let recent_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM one_time_prekeys WHERE device_id = $1 AND key_id > 3",
        )
        .bind(&device_id)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(
            recent_count, 2,
            "recently expired keys must not be cleaned up yet"
        );

        cleanup_device(&db, &device_id).await;
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL"]
    async fn the_kyber_otpk_sweep_removes_only_keys_expired_over_48_hours_ago() {
        let db = get_test_db().await;
        let device_id = insert_test_device(&db).await;
        for (key_id, expired) in [(1, None), (2, Some("1 hour")), (3, Some("49 hours"))] {
            sqlx::query(
                "INSERT INTO kyber_one_time_pre_keys
                     (device_id, key_id, public_key, signature, is_expired, expired_at)
                 VALUES ($1, $2, $3, $3, $4, NOW() - $5::interval)",
            )
            .bind(&device_id)
            .bind(key_id)
            .bind(vec![0u8])
            .bind(expired.is_some())
            .bind(expired)
            .execute(&db)
            .await
            .unwrap();
        }

        cleanup_expired_kyber_otpks(&db).await.unwrap();
        let left: Vec<i32> = sqlx::query_scalar(
            "SELECT key_id FROM kyber_one_time_pre_keys WHERE device_id = $1 ORDER BY key_id",
        )
        .bind(&device_id)
        .fetch_all(&db)
        .await
        .unwrap();
        cleanup_device(&db, &device_id).await;

        assert_eq!(left, [1, 2]);
    }
}
