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
}
