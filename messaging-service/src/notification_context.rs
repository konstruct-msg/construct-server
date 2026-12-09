//! What the in-process APNs path needs: the stores, both APNs clients and the token
//! encryption. Messaging is its only consumer; until 358 it was a crate of its own.

use construct_apns::{ApnsClient, DeviceTokenEncryption};
use construct_config::Config;
use construct_db::DbPool;
use construct_queue::MessageQueue;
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
    /// Receives each device token instead of Apple.
    #[cfg(test)]
    pub(crate) apns_probe: Option<tokio::sync::mpsc::UnboundedSender<String>>,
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
                .send(device_token.to_owned())
                .map_err(|_| anyhow::anyhow!("test APNs recorder was dropped"))?;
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
