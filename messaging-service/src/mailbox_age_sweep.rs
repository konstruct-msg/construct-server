use construct_queue::MessageQueue;
use tokio::{task::JoinHandle, time};

pub(crate) fn spawn(mut queue: MessageQueue) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = time::interval(time::Duration::from_secs(3600));
        interval.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            match queue
                .trim_streams_by_age(
                    construct_queue::MAILBOX_MAX_AGE_DAYS
                        * construct_config::SECONDS_PER_DAY as u64,
                )
                .await
            {
                Ok(n) if n > 0 => {
                    tracing::info!(trimmed = n, "Queue TTL: trimmed old messages");
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %format_args!("{e:#}"), "Queue TTL trim failed");
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use construct_config::QueueConfig;
    use construct_message::types::MessageEnvelope;
    use std::time::Duration;
    use tokio::sync::Mutex;

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn mailbox_age_sweep_can_trim_while_delivery_holds_its_queue() {
        let redis_url =
            std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
        let prefix = format!("test_sweep_{}", uuid::Uuid::new_v4());
        let queue = MessageQueue::new(QueueConfig {
            redis_url: &redis_url,
            delivery_queue_prefix: &prefix,
            queue_maxlen_standard: 10_000,
            mailbox_user_write: false,
        })
        .await
        .unwrap();
        let mut redis = queue.clone_redis_connection();
        let key = format!("{prefix}:offline:recipient:device");
        let _: String = redis::cmd("XADD")
            .arg((&key, "1-0", "payload", "old"))
            .query_async(&mut redis)
            .await
            .unwrap();

        let maintenance_queue = queue.clone();
        let queue = Mutex::new(queue);
        let mut delivery = queue.lock().await;
        let sweep = spawn(maintenance_queue);
        let message = MessageEnvelope::new_key_sync("sender".into(), "recipient".into());
        let writes = delivery
            .write_message_to_device_streams("recipient", &["device".into()], &message)
            .await
            .unwrap();
        assert_eq!(writes.device_streams, 1);

        // The sweep must make progress while delivery still has its mutex.
        let trimmed = time::timeout(Duration::from_secs(2), async {
            loop {
                let length: u64 = redis::cmd("XLEN")
                    .arg(&key)
                    .query_async(&mut redis)
                    .await
                    .unwrap();
                if length == 1 {
                    break;
                }
                time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        let result = delivery
            .mailbox_gap("recipient", Some("device"), "0-0")
            .await
            .unwrap();
        sweep.abort();
        let _: () = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut redis)
            .await
            .unwrap();

        trimmed.expect("age sweep was blocked by the delivery queue");
        assert!(result.is_some(), "the sweep must also record the gap");
    }
}
