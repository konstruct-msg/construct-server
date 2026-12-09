//! A scoped mailbox commit owns the wake job. This reader is independent of the send RPC.
use std::{
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
    time::Duration,
};

use anyhow::{Context, Result};
use construct_queue::read_live_streams;
use redis::{
    aio::ConnectionManager,
    streams::{StreamId, StreamReadReply},
};
use uuid::Uuid;

use crate::{
    notification_context::NotificationServiceContext,
    notification_core::{
        PushAudience, SendBlindNotificationInput, WakePush, send_blind_notification,
    },
};

pub(crate) const GROUP: &str = "apns";
// Slot zero keeps the original consumer name. All slot names must remain stable
// across restart; do not run two pools against one namespace or retire a slot with pending work.
pub(crate) const CONSUMER: &str = "messaging";
const READ_BLOCK_MS: u64 = 250; // Below the shared 500 ms Redis response timeout.
const RETRY_DELAY: Duration = construct_redis::connect::LIVENESS_INTERVAL;

pub(crate) async fn run(
    context: Arc<NotificationServiceContext>,
    redis_url: &str,
    slots: NonZeroUsize,
) {
    if context.wake_outbox.is_none() {
        return;
    }
    if slots == NonZeroUsize::MIN {
        return run_slot(&context, redis_url, CONSUMER).await;
    }

    // One PEL owner and one blocking Redis connection per in-flight job. A
    // lost read or ACK on one slot cannot block or repeat work in another.
    let mut tasks = tokio::task::JoinSet::new();
    let url = Arc::<str>::from(redis_url);
    for slot in 0..slots.get() {
        let context = context.clone();
        let url = url.clone();
        tasks.spawn(async move {
            let consumer = if slot == 0 {
                CONSUMER.to_owned()
            } else {
                format!("{CONSUMER}:{slot}")
            };
            run_slot(&context, &url, &consumer).await;
        });
    }
    while let Some(ended) = tasks.join_next().await {
        tracing::error!(?ended, "Wake reader slot terminated");
    }
}

async fn run_slot(context: &NotificationServiceContext, redis_url: &str, consumer: &str) {
    let Some(outbox) = &context.wake_outbox else {
        return;
    };
    let stream = outbox.stream();
    // Never block a connection shared with sending, auth, or mailbox reads.
    let mut conn = loop {
        match construct_redis::connect_manager(redis_url).await {
            Ok(conn) => break conn,
            Err(error) => tracing::warn!(%error, "Wake reader could not connect to Redis"),
        }
        tokio::time::sleep(RETRY_DELAY).await;
    };
    let mut read_pending = true;
    let mut completed: Option<String> = None;
    loop {
        if let Some(id) = completed.as_ref() {
            match acknowledge(stream, id, &mut conn).await {
                Ok(()) => completed = None,
                Err(error) => {
                    // APNs has already been attempted. Retry only the idempotent ACK,
                    // even when Redis performed it but did not answer.
                    tracing::warn!(%error, "Wake reader could not acknowledge its completed job");
                    tokio::time::sleep(RETRY_DELAY).await;
                    continue;
                }
            }
        }
        if read_pending && let Err(error) = ensure_group(stream, &mut conn).await {
            tracing::warn!(%error, "Wake reader could not open its consumer group");
            tokio::time::sleep(RETRY_DELAY).await;
            continue;
        }
        match read_one(stream, &mut conn, consumer, read_pending).await {
            Ok(Some(entry)) => match WakeJob::decode(&entry) {
                Ok(job) => match job.dispatch(context, &mut conn).await {
                    Ok(()) => completed = Some(entry.id),
                    Err(error) => {
                        tracing::warn!(%error, "Wake reader could not dispatch its pending job");
                        read_pending = true;
                        tokio::time::sleep(RETRY_DELAY).await;
                    }
                },
                Err(error) => {
                    tracing::error!(%error, "Discarding malformed wake job");
                    completed = Some(entry.id);
                }
            },
            Ok(None) => read_pending = false,
            Err(error) => {
                tracing::warn!(%error, "Wake reader could not read its group");
                // A failed read can have moved an entry into the PEL. Read it again,
                // not just the next stream entry (which would silently skip this one).
                read_pending = true;
                tokio::time::sleep(RETRY_DELAY).await;
            }
        }
    }
}

pub(crate) async fn ensure_group(
    stream: &str,
    conn: &mut ConnectionManager,
) -> redis::RedisResult<()> {
    let result: redis::RedisResult<()> = redis::cmd("XGROUP")
        .arg("CREATE")
        .arg(stream)
        .arg(GROUP)
        .arg("0")
        .arg("MKSTREAM")
        .query_async(conn)
        .await;
    match result {
        Err(error) if error.code() == Some("BUSYGROUP") => Ok(()),
        result => result,
    }
}

pub(crate) async fn read_one(
    stream: &str,
    conn: &mut ConnectionManager,
    consumer: &str,
    pending: bool,
) -> redis::RedisResult<Option<StreamId>> {
    let mut cmd = redis::cmd("XREADGROUP");
    cmd.arg("GROUP")
        .arg(GROUP)
        .arg(consumer)
        .arg("COUNT")
        .arg(1);
    if !pending {
        cmd.arg("BLOCK").arg(READ_BLOCK_MS);
    }
    let reply: StreamReadReply = cmd
        .arg("STREAMS")
        .arg(stream)
        .arg(if pending { "0" } else { ">" })
        .query_async(conn)
        .await?;
    Ok(reply.keys.into_iter().flat_map(|key| key.ids).next())
}

// If XACK is refused, leave the entry intact; EXEC would still execute XDEL.
// If the response is lost, running both again for the same ID is harmless.
static ACK_WAKE: LazyLock<redis::Script> = LazyLock::new(|| {
    redis::Script::new(
        "redis.call('XACK', KEYS[1], ARGV[1], ARGV[2]); return redis.call('XDEL', KEYS[1], ARGV[2])",
    )
});

async fn acknowledge(
    stream: &str,
    id: &str,
    conn: &mut ConnectionManager,
) -> redis::RedisResult<()> {
    let _: usize = ACK_WAKE
        .key(stream)
        .arg(GROUP)
        .arg(id)
        .invoke_async(conn)
        .await?;
    Ok(())
}

struct WakeJob {
    recipient: Uuid,
    devices: Vec<String>,
    legacy: bool,
    announce: bool,
}

impl WakeJob {
    fn decode(entry: &StreamId) -> Result<Self> {
        let flag = |name| match entry.get::<u8>(name) {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => anyhow::bail!("invalid wake job flag"),
        };
        let raw = entry
            .get::<Vec<u8>>("devices")
            .context("missing wake job devices")?;
        Ok(Self {
            recipient: entry
                .get::<String>("recipient")
                .and_then(|id| Uuid::parse_str(&id).ok())
                .context("invalid wake job recipient")?,
            devices: rmp_serde::from_slice(&raw).context("invalid wake job devices")?,
            legacy: flag("legacy")?,
            announce: flag("announce")?,
        })
    }

    async fn dispatch(
        self,
        context: &NotificationServiceContext,
        conn: &mut ConnectionManager,
    ) -> Result<()> {
        let active = construct_db::get_active_device_ids(&context.db_pool, &self.recipient)
            .await
            .context("lookup wake recipient's active devices")?;
        let live = read_live_streams(conn, &self.recipient.to_string(), &self.devices).await?;
        let offline: Vec<_> = self
            .devices
            .into_iter()
            .filter(|device| active.contains(device) && !live.devices.contains(device))
            .collect();
        let legacy = self.legacy && !live.account;
        if offline.is_empty() && !legacy {
            return Ok(());
        }
        // The existing APNs routine already bounds its provider attempts. Do not retry
        // the whole fan-out after a token lookup/decrypt error there: earlier tokens may
        // already have been handed off, and a bad token must not pin the whole queue.
        if let Err(error) = send_blind_notification(
            context,
            SendBlindNotificationInput {
                user_id: self.recipient,
                badge_count: None,
                activity_type: Some("new_message".into()),
                conversation_id: None,
                announce: self.announce,
                audience: PushAudience::QueuedWake(WakePush::new(active, offline, legacy)),
            },
        )
        .await
        {
            tracing::warn!(%error, "Queued wake ended without completing its best-effort APNs send");
        }
        Ok(())
    }
}
