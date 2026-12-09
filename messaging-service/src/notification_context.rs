//! What the in-process APNs path needs: the stores, both APNs clients and the token
//! encryption. Messaging is its only consumer; until 358 it was a crate of its own.

use construct_apns::{ApnsClient, DeviceTokenEncryption};
use construct_config::Config;
use construct_db::DbPool;
use construct_queue::{MessageQueue, WakeOutbox};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Notification Service context (minimal dependencies)
#[derive(Clone)]
pub struct NotificationServiceContext {
    pub db_pool: Arc<DbPool>,
    pub queue: Arc<Mutex<MessageQueue>>,
    /// APNS client for production tokens (api.push.apple.com)
    pub apns_client: Arc<ApnsClient>,
    /// APNS client for sandbox tokens (api.sandbox.push.apple.com)
    pub apns_sandbox_client: Arc<ApnsClient>,
    pub token_encryption: Arc<DeviceTokenEncryption>,
    pub config: Arc<Config>,
    /// If present, a scoped mailbox commit may hand its wake to the in-process reader.
    pub wake_outbox: Option<WakeOutbox>,
    #[cfg(test)]
    pub(crate) apns_probe: Option<ApnsProbe>,
}

/// Replace only the provider call. The actual wake selection and storage remain on the test stand.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct ApnsProbe {
    pub(crate) recorder: tokio::sync::mpsc::UnboundedSender<String>,
    pub(crate) gate: Option<Arc<tokio::sync::Semaphore>>,
    pub(crate) delay: std::time::Duration,
    pub(crate) slow_token: Option<(String, std::time::Duration)>,
}

impl NotificationServiceContext {
    /// Send a blind notification on the device token's declared APNs environment.
    pub(crate) async fn send_apns(
        &self,
        environment: construct_config::ApnsEnvironment,
        device_token: &str,
        payload: construct_apns::ApnsPayload,
        push_type: construct_apns::PushType,
        priority: construct_apns::NotificationPriority,
    ) -> Result<(), construct_apns::ApnsSendError> {
        #[cfg(test)]
        if let Some(probe) = &self.apns_probe {
            probe
                .recorder
                .send(device_token.to_owned())
                .map_err(|_| anyhow::anyhow!("test APNs recorder was dropped"))?;
            let delay = match &probe.slow_token {
                Some((token, delay)) if token == device_token => *delay,
                _ => probe.delay,
            };
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if let Some(gate) = &probe.gate {
                gate.acquire()
                    .await
                    .map_err(|_| anyhow::anyhow!("test APNs gate closed"))?
                    .forget();
            }
            return Ok(());
        }
        let client = match environment {
            construct_config::ApnsEnvironment::Development => &self.apns_sandbox_client,
            construct_config::ApnsEnvironment::Production => &self.apns_client,
        };
        client
            .send_notification(device_token, payload, push_type, priority)
            .await
    }
}
