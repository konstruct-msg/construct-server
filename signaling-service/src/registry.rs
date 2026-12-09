use std::collections::HashMap;
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use redis::aio::ConnectionManager;
use tokio::sync::{RwLock, broadcast};
use tokio_stream::StreamExt;
use tonic::Status;
use tracing::{error, info, warn};

use construct_server_shared::metrics;
use construct_server_shared::shared::proto::signaling::v1::{
    CallHangup, HangupReason, SignalErrorCode, WebRtcSignal, web_rtc_signal,
};

use crate::forwarded::{
    ForwardedSignal, InstanceEnvelope, SignalErrorInfo, decode_signal_response_base64,
    encode_signal_response_base64, forwarded_from_signal_response, signal_response_from_forwarded,
};
use crate::time::{unix_millis, unix_seconds};

/// Maximum number of destination devices a single signal may be forwarded to.
/// Caps fanout to prevent amplification attacks in multi-device scenarios.
const MAX_SIGNAL_DESTINATIONS: usize = 5;

/// Redis key for the set of all active call IDs.
/// Used by cleanup_loop for O(1) lookup instead of SCAN call:*.
const ACTIVE_CALLS_SET_KEY: &str = "signaling:active_calls";
/// Redis lifetime of a call's keys past its last refresh: retention, not call length.
const CALL_TTL_SECS: i64 = 300;

/// Lua script for atomic SCAN+GET to avoid N+1 queries.
/// KEYS[1] = pattern for SCAN
/// Returns flat array: [key1, value1, key2, value2, ...]
const SCAN_GET_LUA: &str = r#"
local pattern = KEYS[1]
local cursor = "0"
local results = {}
repeat
    local res = redis.call("SCAN", cursor, "MATCH", pattern, "COUNT", 100)
    cursor = res[1]
    local keys = res[2]
    for i, key in ipairs(keys) do
        local val = redis.call("GET", key)
        if val then
            table.insert(results, key)
            table.insert(results, val)
        end
    end
until cursor == "0"
return results
"#;

#[derive(Clone)]
pub(crate) struct CallState {
    pub(crate) call_id: String,
    pub(crate) caller_user_id: String,
    pub(crate) callee_user_id: String,
    pub(crate) caller_device_id: String,
    pub(crate) accepted_callee_device_id: Option<String>,
    pub(crate) offered_at_ms: i64,
    pub(crate) ringing_at_ms: Option<i64>,
    pub(crate) answered_at_ms: Option<i64>,
    pub(crate) caller_last_keepalive_at: u64,
    pub(crate) callee_last_keepalive_at: u64,
}

/// Which side of a call a user is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallRole {
    Caller,
    Callee,
}

/// A signal for a call the sender is not a party to. One constructor for both places that refuse
/// it (`forward_signal`, and the gate in `handle_outbound_signal` before any call state changes).
pub(crate) fn not_a_participant() -> Status {
    Status::permission_denied("Not a participant in this call")
}

/// A signal naming a device other than the stream's authenticated one.
pub(crate) fn not_the_stream_device() -> Status {
    Status::permission_denied("sender_device_id does not match the authenticated device")
}

impl CallState {
    /// `None` for anyone who is neither party — the one check every signal that touches a call
    /// must pass before it changes anything. Caller first, matching `forward_signal`, so a call
    /// between two devices of one account reads the same in both places.
    pub(crate) fn role_of(&self, user_id: &str) -> Option<CallRole> {
        if self.caller_user_id == user_id {
            Some(CallRole::Caller)
        } else if self.callee_user_id == user_id {
            Some(CallRole::Callee)
        } else {
            None
        }
    }
}

pub(crate) struct CallRegistry {
    calls: RwLock<HashMap<String, CallState>>,
    active_calls: RwLock<HashMap<String, String>>,
    // user_id -> device_id -> sender
    user_channels: RwLock<HashMap<String, HashMap<String, broadcast::Sender<ForwardedSignal>>>>,
    instance_id: String,
    redis: ConnectionManager,
    /// Kept separately because ConnectionManager does not support PubSub.
    redis_pubsub_client: redis::Client,
}

impl CallRegistry {
    pub(crate) async fn new(redis_url: &str, instance_id: String) -> Result<Self, anyhow::Error> {
        let client = redis::Client::open(redis_url)?;
        // Shared timeouts, not the library's defaults — see `construct_redis::connect`.
        let redis = construct_redis::manager_for(client.clone()).await?;
        Ok(Self {
            calls: RwLock::new(HashMap::new()),
            active_calls: RwLock::new(HashMap::new()),
            user_channels: RwLock::new(HashMap::new()),
            instance_id,
            redis,
            redis_pubsub_client: client,
        })
    }

    pub(crate) fn redis_client(&self) -> ConnectionManager {
        self.redis.clone()
    }

    fn online_key(user_id: &str, device_id: &str) -> String {
        format!("signaling:online:{}:{}", user_id, device_id)
    }

    fn call_key(call_id: &str) -> String {
        format!("call:{}", call_id)
    }

    pub(crate) async fn register_user(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> broadcast::Sender<ForwardedSignal> {
        let (tx, _) = broadcast::channel(256);
        let mut users = self.user_channels.write().await;
        users
            .entry(user_id.to_string())
            .or_default()
            .insert(device_id.to_string(), tx.clone());
        tx
    }

    pub(crate) async fn unregister_user(&self, user_id: &str, device_id: &str) {
        let mut users = self.user_channels.write().await;
        let Some(devices) = users.get_mut(user_id) else {
            return;
        };
        devices.remove(device_id);
        if devices.is_empty() {
            users.remove(user_id);
        }

        {
            let mut conn = self.redis.clone();
            let _: Result<(), _> = redis::cmd("DEL")
                .arg(Self::online_key(user_id, device_id))
                .query_async(&mut conn)
                .await;
        }
    }

    async fn get_user_senders(
        &self,
        user_id: &str,
    ) -> Vec<(String, broadcast::Sender<ForwardedSignal>)> {
        let users = self.user_channels.read().await;
        users
            .get(user_id)
            .map(|devices| {
                devices
                    .iter()
                    .map(|(device_id, tx)| (device_id.clone(), tx.clone()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    }

    pub(crate) async fn touch_online(&self, user_id: &str, device_id: &str) {
        {
            let mut conn = self.redis.clone();
            let key = Self::online_key(user_id, device_id);
            let _: Result<(), _> = redis::pipe()
                .set_ex(key, &self.instance_id, 90)
                .query_async(&mut conn)
                .await;
        }
    }

    async fn lookup_device_instance(&self, user_id: &str, device_id: &str) -> Option<String> {
        let mut conn = self.redis.clone();
        redis::cmd("GET")
            .arg(Self::online_key(user_id, device_id))
            .query_async::<Option<String>>(&mut conn)
            .await
            .ok()
            .flatten()
    }

    pub(crate) async fn list_online_devices(&self, user_id: &str) -> Vec<(String, String)> {
        let mut conn = self.redis.clone();
        let pattern = format!("signaling:online:{}:*", user_id);

        let results: Vec<String> = redis::Script::new(SCAN_GET_LUA)
            .key(&pattern)
            .invoke_async(&mut conn)
            .await
            .unwrap_or_default();

        let mut out = Vec::new();
        // `as_chunks::<2>()` rather than `chunks_exact(2)`: the pair is a fixed shape, so the
        // type says so and the indexing below cannot go out of bounds. Clippy started requiring
        // this in 1.98 (`chunks_exact_to_as_chunks`).
        for chunk in results.as_chunks::<2>().0 {
            let key = &chunk[0];
            let instance = &chunk[1];
            let device_id = key
                .rsplit_once(':')
                .map(|(_, d)| d.to_string())
                .unwrap_or_default();
            if !device_id.is_empty() {
                out.push((device_id, instance.clone()));
            }
        }
        out
    }

    async fn publish_to_instance(
        &self,
        instance_id: &str,
        env: InstanceEnvelope,
    ) -> Result<(), anyhow::Error> {
        let payload = serde_json::to_string(&env)?;
        let channel = format!("signaling:instance:{}", instance_id);
        let mut conn = self.redis.clone();
        let _: i64 = redis::cmd("PUBLISH")
            .arg(channel)
            .arg(payload)
            .query_async(&mut conn)
            .await?;
        Ok(())
    }

    pub(crate) async fn send_to_user(
        &self,
        user_id: &str,
        target_device_id: Option<&str>,
        signal: ForwardedSignal,
    ) -> usize {
        let local_sent = self
            .send_local_to_user(user_id, target_device_id, signal.clone())
            .await;
        let remote_sent = self
            .send_remote_to_user(user_id, target_device_id, None, signal)
            .await;
        local_sent + remote_sent
    }

    pub(crate) async fn send_local_to_user(
        &self,
        user_id: &str,
        target_device_id: Option<&str>,
        signal: ForwardedSignal,
    ) -> usize {
        let targets = self.get_user_senders(user_id).await;
        let mut sent = 0usize;
        for (device_id, tx) in targets {
            if let Some(target_device_id) = target_device_id
                && device_id != target_device_id
            {
                continue;
            }
            // Cap fanout to MAX_DESTINATIONS devices to prevent amplification attacks.
            if sent >= MAX_SIGNAL_DESTINATIONS {
                tracing::warn!(
                    user_hash = %construct_config::log_id(user_id),
                    sent,
                    "Signal fanout capped at MAX_SIGNAL_DESTINATIONS",
                );
                break;
            }
            if tx.send(signal.clone()).is_ok() {
                sent += 1;
            }
        }
        sent
    }

    async fn send_remote_to_user(
        &self,
        user_id: &str,
        target_device_id: Option<&str>,
        except_device_id: Option<&str>,
        signal: ForwardedSignal,
    ) -> usize {
        let response = signal_response_from_forwarded(&signal);
        let response_b64 = encode_signal_response_base64(response);

        let mut published = 0usize;
        match target_device_id {
            Some(device_id) => {
                if Some(device_id) == except_device_id {
                    return 0;
                }
                let Some(instance) = self.lookup_device_instance(user_id, device_id).await else {
                    return 0;
                };
                if instance == self.instance_id {
                    return 0;
                }
                let env = InstanceEnvelope {
                    user_id: user_id.to_string(),
                    device_id: Some(device_id.to_string()),
                    response_b64,
                };
                if self.publish_to_instance(&instance, env).await.is_ok() {
                    published += 1;
                }
            }
            None => {
                let devices = self.list_online_devices(user_id).await;
                for (device_id, instance) in devices {
                    if published >= MAX_SIGNAL_DESTINATIONS {
                        tracing::warn!(
                            user_hash = %construct_config::log_id(user_id),
                            published,
                            "Remote signal fanout capped at MAX_SIGNAL_DESTINATIONS",
                        );
                        break;
                    }
                    if Some(device_id.as_str()) == except_device_id {
                        continue;
                    }
                    if instance == self.instance_id {
                        continue;
                    }
                    let env = InstanceEnvelope {
                        user_id: user_id.to_string(),
                        device_id: Some(device_id),
                        response_b64: response_b64.clone(),
                    };
                    if self.publish_to_instance(&instance, env).await.is_ok() {
                        published += 1;
                    }
                }
            }
        }
        published
    }

    pub(crate) async fn send_to_user_except(
        &self,
        user_id: &str,
        except_device_id: &str,
        signal: ForwardedSignal,
    ) -> usize {
        let local_targets = self.get_user_senders(user_id).await;
        let mut local_sent = 0usize;
        for (device_id, tx) in local_targets {
            if device_id == except_device_id {
                continue;
            }
            if tx.send(signal.clone()).is_ok() {
                local_sent += 1;
            }
        }

        let remote_sent = self
            .send_remote_to_user(user_id, None, Some(except_device_id), signal)
            .await;
        local_sent + remote_sent
    }

    pub(crate) async fn create_call(
        &self,
        call_id: &str,
        caller_user_id: &str,
        caller_device_id: &str,
        callee_user_id: &str,
        offered_at_ms: i64,
    ) {
        let now = unix_seconds();

        let state = CallState {
            call_id: call_id.to_string(),
            caller_user_id: caller_user_id.to_string(),
            callee_user_id: callee_user_id.to_string(),
            caller_device_id: caller_device_id.to_string(),
            accepted_callee_device_id: None,
            offered_at_ms,
            ringing_at_ms: None,
            answered_at_ms: None,
            caller_last_keepalive_at: now,
            callee_last_keepalive_at: now,
        };

        {
            let mut calls = self.calls.write().await;
            calls.insert(call_id.to_string(), state);
        }
        {
            let mut active = self.active_calls.write().await;
            active.insert(caller_user_id.to_string(), call_id.to_string());
            active.insert(callee_user_id.to_string(), call_id.to_string());
        }

        {
            let mut conn = self.redis.clone();
            let call_key = Self::call_key(call_id);
            let _: Result<(), _> = redis::pipe()
                .cmd("HSET")
                .arg(&call_key)
                .arg("call_id")
                .arg(call_id)
                .arg("caller_user_id")
                .arg(caller_user_id)
                .arg("caller_device_id")
                .arg(caller_device_id)
                .arg("callee_user_id")
                .arg(callee_user_id)
                .arg("accepted_callee_device_id")
                .arg("")
                .arg("offer_b64")
                .arg("")
                .arg("caller_name")
                .arg("")
                .arg("caller_avatar_b64")
                .arg("")
                .arg("created_at_s")
                .arg(now.to_string())
                .arg("offered_at_ms")
                .arg(offered_at_ms.to_string())
                .arg("ringing_at_ms")
                .arg("")
                .arg("answered_at_ms")
                .arg("")
                .arg("caller_last_keepalive_at_s")
                .arg(now.to_string())
                .arg("callee_last_keepalive_at_s")
                .arg(now.to_string())
                .cmd("EXPIRE")
                .arg(&call_key)
                .arg(CALL_TTL_SECS)
                .set_ex(
                    format!("user:{}:active_call", caller_user_id),
                    call_id,
                    CALL_TTL_SECS as u64,
                )
                .set_ex(
                    format!("user:{}:active_call", callee_user_id),
                    call_id,
                    CALL_TTL_SECS as u64,
                )
                .cmd("SADD")
                .arg(ACTIVE_CALLS_SET_KEY)
                .arg(call_id)
                .cmd("EXPIRE")
                .arg(ACTIVE_CALLS_SET_KEY)
                .arg(CALL_TTL_SECS)
                .query_async(&mut conn)
                .await;
        }

        metrics::ACTIVE_CALLS.inc();
    }

    pub(crate) async fn store_call_metadata(
        &self,
        call_id: &str,
        caller_name: &str,
        caller_avatar: &[u8],
    ) {
        let caller_name: String = caller_name.chars().take(128).collect();
        let avatar_b64 = if caller_avatar.len() <= 4096 {
            BASE64.encode(caller_avatar)
        } else {
            String::new()
        };

        {
            let mut conn = self.redis.clone();
            let key = Self::call_key(call_id);
            let _: Result<(), _> = redis::pipe()
                .cmd("HSET")
                .arg(&key)
                .arg("caller_name")
                .arg(caller_name)
                .arg("caller_avatar_b64")
                .arg(avatar_b64)
                .cmd("EXPIRE")
                .arg(&key)
                .arg(CALL_TTL_SECS)
                .query_async(&mut conn)
                .await;
        }
    }

    /// Remove all in-memory and Redis state for a completed/ended call.
    ///
    /// # Privacy invariant
    /// Do NOT add database persistence here. Storing (caller_id, callee_id,
    /// timestamp) tuples creates a durable social graph — exactly what this
    /// system is designed to prevent. Call history belongs on-device only,
    /// encrypted, and synced via the E2EE SenderSync channel.
    pub(crate) async fn remove_call(&self, call_id: &str) {
        let state = {
            let mut calls = self.calls.write().await;
            calls.remove(call_id)
        };

        if let Some(state) = state {
            {
                let mut active = self.active_calls.write().await;
                active.remove(&state.caller_user_id);
                active.remove(&state.callee_user_id);
            }

            {
                let mut conn = self.redis.clone();
                let call_key = Self::call_key(call_id);
                let _: Result<(), _> = redis::pipe()
                    .del(call_key)
                    .del(format!("user:{}:active_call", state.caller_user_id))
                    .del(format!("user:{}:active_call", state.callee_user_id))
                    .cmd("SREM")
                    .arg(ACTIVE_CALLS_SET_KEY)
                    .arg(call_id)
                    .query_async(&mut conn)
                    .await;
            }

            metrics::ACTIVE_CALLS.dec();
        }
    }

    pub(crate) async fn load_call_state(&self, call_id: &str) -> Option<CallState> {
        {
            let calls = self.calls.read().await;
            if let Some(state) = calls.get(call_id) {
                return Some(state.clone());
            }
        }

        let mut conn = self.redis.clone();
        let key = Self::call_key(call_id);
        let map: HashMap<String, String> = redis::cmd("HGETALL")
            .arg(&key)
            .query_async(&mut conn)
            .await
            .ok()?;
        if map.is_empty() {
            return None;
        }

        let caller_user_id = map.get("caller_user_id")?.to_string();
        let callee_user_id = map.get("callee_user_id")?.to_string();
        let caller_device_id = map.get("caller_device_id")?.to_string();
        let accepted_callee_device_id = map.get("accepted_callee_device_id").and_then(|s| {
            if s.is_empty() {
                None
            } else {
                Some(s.to_string())
            }
        });

        let created_at: u64 = map
            .get("created_at_s")
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(unix_seconds);
        let offered_at_ms: i64 = map
            .get("offered_at_ms")
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(unix_millis);
        let ringing_at_ms: Option<i64> = map.get("ringing_at_ms").and_then(|s| s.parse().ok());
        let answered_at_ms: Option<i64> = map.get("answered_at_ms").and_then(|s| s.parse().ok());
        let caller_last_keepalive_at: u64 = map
            .get("caller_last_keepalive_at_s")
            .and_then(|s| s.parse().ok())
            .unwrap_or(created_at);
        let callee_last_keepalive_at: u64 = map
            .get("callee_last_keepalive_at_s")
            .and_then(|s| s.parse().ok())
            .unwrap_or(created_at);

        let state = CallState {
            call_id: call_id.to_string(),
            caller_user_id,
            callee_user_id,
            caller_device_id,
            accepted_callee_device_id,
            offered_at_ms,
            ringing_at_ms,
            answered_at_ms,
            caller_last_keepalive_at,
            callee_last_keepalive_at,
        };

        {
            let mut calls = self.calls.write().await;
            calls.insert(call_id.to_string(), state.clone());
        }
        Some(state)
    }

    pub(crate) async fn get_user_call(&self, user_id: &str) -> Option<String> {
        let call_id = {
            let active = self.active_calls.read().await;
            active.get(user_id).cloned()
        };

        if let Some(call_id) = call_id {
            if self.call_exists_in_redis(&call_id).await {
                return Some(call_id);
            }
            self.remove_call(&call_id).await;
            return None;
        }

        let mut conn = self.redis.clone();
        let redis_call_id: String = redis::cmd("GET")
            .arg(format!("user:{}:active_call", user_id))
            .query_async(&mut conn)
            .await
            .ok()
            .flatten()?;

        if self.call_exists_in_redis(&redis_call_id).await {
            let mut active = self.active_calls.write().await;
            active.insert(user_id.to_string(), redis_call_id.clone());
            Some(redis_call_id)
        } else {
            let mut conn = self.redis.clone();
            let _: Result<(), _> = redis::cmd("DEL")
                .arg(format!("user:{}:active_call", user_id))
                .query_async(&mut conn)
                .await;
            None
        }
    }

    async fn call_exists_in_redis(&self, call_id: &str) -> bool {
        let mut conn = self.redis.clone();
        let exists: bool = redis::cmd("EXISTS")
            .arg(Self::call_key(call_id))
            .query_async(&mut conn)
            .await
            .unwrap_or(false);
        exists
    }

    pub(crate) async fn call_ended_by_disconnect(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Option<CallState> {
        let call_id = self.get_user_call(user_id).await?;
        let state = self.load_call_state(&call_id).await?;
        if state.caller_user_id == user_id && state.caller_device_id == device_id {
            return Some(state.clone());
        }
        if state.callee_user_id == user_id
            && state
                .accepted_callee_device_id
                .as_deref()
                .is_some_and(|d| d == device_id)
        {
            let other_devices = self.list_online_devices(user_id).await;
            if other_devices.is_empty() {
                return Some(state.clone());
            }
        }
        None
    }

    pub(crate) async fn note_keepalive(&self, user_id: &str) {
        let Some(call_id) = self.get_user_call(user_id).await else {
            return;
        };
        let now = unix_seconds();
        let Some(mut state) = self.load_call_state(&call_id).await else {
            return;
        };
        let field = if state.caller_user_id == user_id {
            state.caller_last_keepalive_at = now;
            "caller_last_keepalive_at_s"
        } else if state.callee_user_id == user_id {
            state.callee_last_keepalive_at = now;
            "callee_last_keepalive_at_s"
        } else {
            return;
        };

        {
            let mut conn = self.redis.clone();
            let key = Self::call_key(&call_id);
            let _: Result<(), _> = redis::pipe()
                .cmd("HSET")
                .arg(&key)
                .arg(field)
                .arg(now.to_string())
                .expire(&key, CALL_TTL_SECS)
                // Every key that leads to the call, not the hash alone. EXPIRE, never SET: a ping
                // racing the end of the call must not make its users busy again.
                .expire(
                    format!("user:{}:active_call", state.caller_user_id),
                    CALL_TTL_SECS,
                )
                .expire(
                    format!("user:{}:active_call", state.callee_user_id),
                    CALL_TTL_SECS,
                )
                .expire(ACTIVE_CALLS_SET_KEY, CALL_TTL_SECS)
                .query_async(&mut conn)
                .await;
        }

        let mut calls = self.calls.write().await;
        calls.insert(call_id, state);
    }

    pub(crate) async fn note_ringing(&self, call_id: &str) {
        let now_ms = unix_millis();
        let Some(mut state) = self.load_call_state(call_id).await else {
            return;
        };
        if state.ringing_at_ms.is_some() {
            return;
        }
        state.ringing_at_ms = Some(now_ms);

        {
            let mut conn = self.redis.clone();
            let key = Self::call_key(call_id);
            let _: Result<(), _> = redis::pipe()
                .cmd("HSET")
                .arg(&key)
                .arg("ringing_at_ms")
                .arg(now_ms.to_string())
                .cmd("EXPIRE")
                .arg(&key)
                .arg(CALL_TTL_SECS)
                .query_async(&mut conn)
                .await;
        }

        let mut calls = self.calls.write().await;
        calls.insert(call_id.to_string(), state);
    }

    /// Mark the call answered. `callee_device` is the device that answered, and only the
    /// callee's own `Connected` may name it: until 2026-10-29 whichever side sent `Connected`
    /// first became `accepted_callee_device_id`, so a caller arriving first had the callee's
    /// signals routed back to the caller's own device. The caller's `Connected` still marks the
    /// call answered (passing `None`) so the reaper stops treating it as ringing.
    pub(crate) async fn note_connected(&self, call_id: &str, callee_device: Option<&str>) {
        let Some(mut state) = self.load_call_state(call_id).await else {
            return;
        };
        if state.accepted_callee_device_id.is_none() {
            state.accepted_callee_device_id = callee_device.map(str::to_string);
        }
        let newly_answered = state.answered_at_ms.is_none();
        if !newly_answered && callee_device.is_none() {
            return;
        }
        let now_ms = state.answered_at_ms.unwrap_or_else(unix_millis);
        state.answered_at_ms = Some(now_ms);

        {
            let mut conn = self.redis.clone();
            let key = Self::call_key(call_id);
            let mut pipe = redis::pipe();
            pipe.cmd("HSET")
                .arg(&key)
                .arg("answered_at_ms")
                .arg(now_ms.to_string());
            if let Some(accepted) = state.accepted_callee_device_id.as_deref() {
                pipe.cmd("HSET")
                    .arg(&key)
                    .arg("accepted_callee_device_id")
                    .arg(accepted);
            }
            let _: Result<(), _> = pipe
                .cmd("EXPIRE")
                .arg(&key)
                .arg(CALL_TTL_SECS)
                .query_async(&mut conn)
                .await;
        }

        let mut calls = self.calls.write().await;
        calls.insert(call_id.to_string(), state);
    }

    pub(crate) async fn is_user_busy(&self, user_id: &str) -> bool {
        self.get_user_call(user_id).await.is_some()
    }

    pub(crate) async fn forward_signal(
        &self,
        call_id: &str,
        from_user_id: &str,
        from_device_id: &str,
        signal: ForwardedSignal,
    ) -> Result<(), Status> {
        let state = self
            .load_call_state(call_id)
            .await
            // Not which call: the caller of this logs the error whole, beside a user_hash, and a
            // call id there would join the two ends of the call (vault 391).
            .ok_or_else(|| Status::not_found("Call not found"))?;

        let (target_user_id, target_device_id) = if state.caller_user_id == from_user_id {
            (
                state.callee_user_id.clone(),
                state.accepted_callee_device_id.clone(),
            )
        } else if state.callee_user_id == from_user_id {
            (
                state.caller_user_id.clone(),
                Some(state.caller_device_id.clone()),
            )
        } else {
            return Err(not_a_participant());
        };

        let sent = if target_user_id == from_user_id {
            self.send_to_user_except(&target_user_id, from_device_id, signal)
                .await
        } else {
            self.send_to_user(&target_user_id, target_device_id.as_deref(), signal)
                .await
        };

        if sent == 0 {
            return Err(Status::unavailable("Peer is offline"));
        }
        Ok(())
    }

    pub(crate) async fn cleanup_loop(self: Arc<Self>) {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            interval.tick().await;
            if !self.try_acquire_cleanup_lock().await {
                continue;
            }
            self.cleanup_pass(unix_seconds(), unix_millis()).await;
        }
    }

    /// One pass over the active calls at the given time.
    pub(crate) async fn cleanup_pass(&self, now_s: u64, now_ms: i64) {
        #[derive(Clone)]
        enum CleanupAction {
            ErrorToCaller {
                caller_user_id: String,
                caller_device_id: String,
                code: i32,
                message: String,
            },
            HangupBoth {
                call_id: String,
                caller_user_id: String,
                caller_device_id: String,
                callee_user_id: String,
                callee_device_id: Option<String>,
                reason: i32,
            },
            RemoveCall {
                call_id: String,
            },
        }

        let mut actions: Vec<CleanupAction> = Vec::new();
        let call_ids = self.list_active_call_ids().await;
        for call_id in call_ids {
            let Some(state) = self.load_call_state(&call_id).await else {
                continue;
            };

            // A call ends by silence or by a side's word, never by its age: both sides ping every
            // 10 s, and the client's own call machine ends a ring nobody answers.

            // 45s gives enough headroom for the slow paths in production:
            //   E2EE-direct accept (offer arrives via encrypted messaging, callee
            //   processes crypto + WebRTC ensureWebRTC + applies SDP + sends ringing
            //   via signaling stream) can take 10-20s under poor networks before the
            //   ringing signal arrives. 15s was reaping these calls mid-flight even
            //   after iceConnectionState already reached `connected`.
            if state.ringing_at_ms.is_none()
                && state.answered_at_ms.is_none()
                && now_ms.saturating_sub(state.offered_at_ms) > 45_000
            {
                actions.push(CleanupAction::ErrorToCaller {
                    caller_user_id: state.caller_user_id.clone(),
                    caller_device_id: state.caller_device_id.clone(),
                    code: SignalErrorCode::CalleeOffline as i32,
                    message: "No ringing from callee".into(),
                });
                actions.push(CleanupAction::RemoveCall {
                    call_id: state.call_id.clone(),
                });
                continue;
            }

            // In the E2EE-direct flow the callee's Answer SDP is forwarded
            // to the caller via encrypted messaging, not over the signaling
            // stream — so `answered_at_ms` stays `None` until the client
            // sends a `CallConnected` signal after iceConnectionState reaches
            // "connected". Once `note_connected` fires, `answered_at_ms` is
            // set and this reaper no longer applies — the call falls through
            // to the softer 60s keepalive reaper below.
            //
            // The 30s keepalive staleness threshold (3× the 10s client
            // interval) tolerates a couple of lost pings without reaping a
            // healthy call that is still waiting for the connected signal.
            if state.ringing_at_ms.is_some()
                && state.answered_at_ms.is_none()
                && now_ms.saturating_sub(state.ringing_at_ms.unwrap()) > 30_000
                && now_s.saturating_sub(state.caller_last_keepalive_at) > 30
                && now_s.saturating_sub(state.callee_last_keepalive_at) > 30
            {
                actions.push(CleanupAction::HangupBoth {
                    call_id: state.call_id.clone(),
                    caller_user_id: state.caller_user_id.clone(),
                    caller_device_id: state.caller_device_id.clone(),
                    callee_user_id: state.callee_user_id.clone(),
                    callee_device_id: state.accepted_callee_device_id.clone(),
                    reason: HangupReason::Timeout as i32,
                });
                actions.push(CleanupAction::RemoveCall {
                    call_id: state.call_id.clone(),
                });
                continue;
            }

            if now_s.saturating_sub(state.caller_last_keepalive_at) > 60
                || now_s.saturating_sub(state.callee_last_keepalive_at) > 60
            {
                actions.push(CleanupAction::HangupBoth {
                    call_id: state.call_id.clone(),
                    caller_user_id: state.caller_user_id.clone(),
                    caller_device_id: state.caller_device_id.clone(),
                    callee_user_id: state.callee_user_id.clone(),
                    callee_device_id: state.accepted_callee_device_id.clone(),
                    reason: HangupReason::ConnectionFailed as i32,
                });
                actions.push(CleanupAction::RemoveCall {
                    call_id: state.call_id.clone(),
                });
            }
        }

        for action in actions {
            match action {
                CleanupAction::ErrorToCaller {
                    caller_user_id,
                    caller_device_id,
                    code,
                    message,
                } => {
                    warn!(
                        caller_hash = %construct_config::log_id(&caller_user_id),
                        "call cleanup: sending error to caller",
                    );
                    let code_str = code.to_string();
                    metrics::SIGNALING_ERRORS_TOTAL
                        .with_label_values(&[code_str.as_str()])
                        .inc();
                    let _ = self
                        .send_to_user(
                            &caller_user_id,
                            Some(&caller_device_id),
                            ForwardedSignal::Error(SignalErrorInfo { code, message }),
                        )
                        .await;
                }
                CleanupAction::HangupBoth {
                    call_id,
                    caller_user_id,
                    caller_device_id,
                    callee_user_id,
                    callee_device_id,
                    reason,
                } => {
                    warn!("call cleanup: sending synthetic hangup");
                    match reason {
                        r if r == HangupReason::Timeout as i32 => {
                            metrics::CALLS_MISSED_TOTAL.inc();
                        }
                        r if r == HangupReason::ConnectionFailed as i32 => {
                            metrics::CALLS_FAILED_TOTAL.inc();
                        }
                        _ => {}
                    }
                    let hangup = WebRtcSignal {
                        call_id: call_id.clone(),
                        signal: Some(web_rtc_signal::Signal::Hangup(CallHangup {
                            reason,
                            device_id: "server".into(),
                            hangup_at: unix_millis(),
                            message: None,
                        })),
                        sender_device_id: "server".into(),
                        timestamp: unix_millis(),
                    };
                    let _ = self
                        .send_to_user(
                            &caller_user_id,
                            Some(&caller_device_id),
                            ForwardedSignal::Signal(hangup.clone()),
                        )
                        .await;
                    let _ = self
                        .send_to_user(
                            &callee_user_id,
                            callee_device_id.as_deref(),
                            ForwardedSignal::Signal(hangup),
                        )
                        .await;
                }
                CleanupAction::RemoveCall { call_id } => {
                    warn!("removing stale/expired call");
                    self.remove_call(&call_id).await;
                }
            }
        }
    }

    async fn try_acquire_cleanup_lock(&self) -> bool {
        let mut conn = self.redis.clone();
        let key = "signaling:cleanup_lock";
        let res: redis::RedisResult<String> = redis::cmd("SET")
            .arg(key)
            .arg(&self.instance_id)
            .arg("NX")
            .arg("EX")
            .arg(4)
            .query_async(&mut conn)
            .await;
        matches!(res.as_deref(), Ok("OK"))
    }

    async fn list_active_call_ids(&self) -> Vec<String> {
        let mut conn = self.redis.clone();
        redis::cmd("SMEMBERS")
            .arg(ACTIVE_CALLS_SET_KEY)
            .query_async::<Vec<String>>(&mut conn)
            .await
            .unwrap_or_default()
    }

    pub(crate) async fn instance_pubsub_loop(self: Arc<Self>) {
        let channel = format!("signaling:instance:{}", self.instance_id);
        let mut backoff_secs = 1u64;
        let max_backoff_secs = 30u64;

        loop {
            match self.run_pubsub_connection(&channel).await {
                Ok(()) => {
                    info!("pubsub connection closed cleanly, reconnecting immediately");
                    backoff_secs = 1;
                }
                Err(e) => {
                    error!(
                        error = %e,
                        backoff_secs,
                        "pubsub connection error, reconnecting"
                    );
                }
            }

            tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
            backoff_secs = (backoff_secs * 2).min(max_backoff_secs);
        }
    }

    async fn run_pubsub_connection(&self, channel: &str) -> Result<(), anyhow::Error> {
        let mut pubsub = self.redis_pubsub_client.get_async_pubsub().await?;
        pubsub.subscribe(channel).await?;

        info!(
            channel_hash = %construct_config::log_id(channel),
            "subscribed to instance pubsub channel",
        );

        let mut messages = pubsub.on_message();
        while let Some(msg) = messages.next().await {
            let payload: String = match msg.get_payload::<String>() {
                Ok(p) => p,
                Err(e) => {
                    error!(error = %e, "failed to read pubsub payload");
                    continue;
                }
            };

            let env: InstanceEnvelope = match serde_json::from_str(&payload) {
                Ok(v) => v,
                Err(e) => {
                    error!(error = %e, "failed to decode pubsub envelope");
                    continue;
                }
            };

            let resp = match decode_signal_response_base64(&env.response_b64) {
                Ok(r) => r,
                Err(e) => {
                    error!(error = %e, "failed to decode pubsub SignalResponse");
                    continue;
                }
            };

            let Some(forwarded) = forwarded_from_signal_response(resp) else {
                continue;
            };

            let _ = self
                .send_local_to_user(&env.user_id, env.device_id.as_deref(), forwarded)
                .await;
        }

        Ok(())
    }
}

#[cfg(all(test, unix, feature = "allocation-profile"))]
#[path = "cleanup_profile.rs"]
mod cleanup_profile;

#[cfg(test)]
mod tests {
    use super::*;

    /// Names unique to one test. These tests share whatever Redis `TEST_REDIS_URL` points
    /// at — a developer's, by default — and run in parallel; they used to `FLUSHDB` it
    /// instead, which wiped the dev Redis and let one test erase another's call mid-run.
    struct Names(String);

    impl Names {
        fn id(&self, name: &str) -> String {
            format!("{name}-{}", self.0)
        }
    }

    async fn start_test_registry() -> (CallRegistry, Names) {
        let url =
            std::env::var("TEST_REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
        let registry = CallRegistry::new(&url, "test-instance".into())
            .await
            .expect("failed to create registry");
        (registry, Names(uuid::Uuid::new_v4().simple().to_string()))
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn test_call_ended_by_disconnect_caller() {
        let (registry, t) = start_test_registry().await;

        registry
            .create_call(
                &t.id("call-1"),
                &t.id("caller-user"),
                &t.id("caller-device"),
                &t.id("callee-user"),
                1000,
            )
            .await;

        registry
            .register_user(&t.id("caller-user"), &t.id("caller-device"))
            .await;
        registry
            .touch_online(&t.id("caller-user"), &t.id("caller-device"))
            .await;

        registry
            .unregister_user(&t.id("caller-user"), &t.id("caller-device"))
            .await;

        let state = registry
            .call_ended_by_disconnect(&t.id("caller-user"), &t.id("caller-device"))
            .await;
        assert!(state.is_some(), "call should end when caller disconnects");
        assert_eq!(state.unwrap().call_id, t.id("call-1"));
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn test_call_ended_by_disconnect_callee_single_device() {
        let (registry, t) = start_test_registry().await;

        registry
            .create_call(
                &t.id("call-1"),
                &t.id("caller-user"),
                &t.id("caller-device"),
                &t.id("callee-user"),
                1000,
            )
            .await;

        registry
            .note_connected(&t.id("call-1"), Some(&t.id("callee-device-1")))
            .await;

        registry
            .register_user(&t.id("callee-user"), &t.id("callee-device-1"))
            .await;
        registry
            .touch_online(&t.id("callee-user"), &t.id("callee-device-1"))
            .await;

        registry
            .unregister_user(&t.id("callee-user"), &t.id("callee-device-1"))
            .await;

        let state = registry
            .call_ended_by_disconnect(&t.id("callee-user"), &t.id("callee-device-1"))
            .await;
        assert_eq!(
            state.map(|s| s.call_id),
            Some(t.id("call-1")),
            "call should end when callee's only device disconnects"
        );
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn test_call_ended_by_disconnect_callee_multi_device() {
        let (registry, t) = start_test_registry().await;

        registry
            .create_call(
                &t.id("call-1"),
                &t.id("caller-user"),
                &t.id("caller-device"),
                &t.id("callee-user"),
                1000,
            )
            .await;

        registry
            .note_connected(&t.id("call-1"), Some(&t.id("callee-device-1")))
            .await;

        registry
            .register_user(&t.id("callee-user"), &t.id("callee-device-1"))
            .await;
        registry
            .touch_online(&t.id("callee-user"), &t.id("callee-device-1"))
            .await;
        registry
            .register_user(&t.id("callee-user"), &t.id("callee-device-2"))
            .await;
        registry
            .touch_online(&t.id("callee-user"), &t.id("callee-device-2"))
            .await;

        registry
            .unregister_user(&t.id("callee-user"), &t.id("callee-device-1"))
            .await;

        let state = registry
            .call_ended_by_disconnect(&t.id("callee-user"), &t.id("callee-device-1"))
            .await;
        assert!(
            state.is_none(),
            "call should NOT end when callee has other devices online"
        );
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn test_call_ended_by_disconnect_non_participant() {
        let (registry, t) = start_test_registry().await;

        registry
            .create_call(
                &t.id("call-1"),
                &t.id("caller-user"),
                &t.id("caller-device"),
                &t.id("callee-user"),
                1000,
            )
            .await;

        registry
            .register_user(&t.id("other-user"), &t.id("other-device"))
            .await;
        registry
            .touch_online(&t.id("other-user"), &t.id("other-device"))
            .await;

        registry
            .unregister_user(&t.id("other-user"), &t.id("other-device"))
            .await;

        let state = registry
            .call_ended_by_disconnect(&t.id("other-user"), &t.id("other-device"))
            .await;
        assert!(
            state.is_none(),
            "call should NOT end when non-participant disconnects"
        );
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn test_note_connected_sets_answered() {
        let (registry, t) = start_test_registry().await;

        registry
            .create_call(
                &t.id("call-1"),
                &t.id("caller-user"),
                &t.id("caller-device"),
                &t.id("callee-user"),
                1000,
            )
            .await;

        registry.note_ringing(&t.id("call-1")).await;

        let state_before = registry.load_call_state(&t.id("call-1")).await.unwrap();
        assert!(state_before.answered_at_ms.is_none());

        registry
            .note_connected(&t.id("call-1"), Some(&t.id("callee-device-1")))
            .await;

        let state_after = registry.load_call_state(&t.id("call-1")).await.unwrap();
        assert!(
            state_after.answered_at_ms.is_some(),
            "note_connected should set answered_at_ms"
        );
        assert_eq!(
            state_after.accepted_callee_device_id,
            Some(t.id("callee-device-1"))
        );
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn test_note_connected_idempotent() {
        let (registry, t) = start_test_registry().await;

        registry
            .create_call(
                &t.id("call-1"),
                &t.id("caller-user"),
                &t.id("caller-device"),
                &t.id("callee-user"),
                1000,
            )
            .await;

        registry
            .note_connected(&t.id("call-1"), Some(&t.id("callee-device-1")))
            .await;
        let state1 = registry.load_call_state(&t.id("call-1")).await.unwrap();
        let first_answered = state1.answered_at_ms.unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        registry
            .note_connected(&t.id("call-1"), Some(&t.id("callee-device-2")))
            .await;
        let state2 = registry.load_call_state(&t.id("call-1")).await.unwrap();

        assert_eq!(
            state2.answered_at_ms.unwrap(),
            first_answered,
            "note_connected should not overwrite existing answered_at_ms"
        );
        assert_eq!(
            state2.accepted_callee_device_id,
            Some(t.id("callee-device-1")),
            "note_connected should not change accepted device"
        );
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn test_get_user_call_cleans_ghost_calls() {
        let (registry, t) = start_test_registry().await;

        registry
            .create_call(
                &t.id("call-1"),
                &t.id("caller-user"),
                &t.id("caller-device"),
                &t.id("callee-user"),
                1000,
            )
            .await;

        let call_id = registry.get_user_call(&t.id("caller-user")).await;
        assert_eq!(call_id, Some(t.id("call-1")));

        {
            let mut conn = registry.redis.clone();
            let _: Result<(), _> = redis::cmd("DEL")
                .arg(format!("call:{}", t.id("call-1")))
                .arg(format!("user:{}:active_call", t.id("caller-user")))
                .arg(format!("user:{}:active_call", t.id("callee-user")))
                .query_async(&mut conn)
                .await;
        }

        {
            let active = registry.active_calls.read().await;
            assert!(
                active.contains_key(&t.id("caller-user")),
                "in-memory cache should still have the entry"
            );
        }

        let call_id = registry.get_user_call(&t.id("caller-user")).await;
        assert!(
            call_id.is_none(),
            "get_user_call should return None when Redis key is gone"
        );

        {
            let active = registry.active_calls.read().await;
            assert!(
                !active.contains_key(&t.id("caller-user")),
                "in-memory cache should be cleaned up"
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn test_is_user_busy_after_redis_expiry() {
        let (registry, t) = start_test_registry().await;

        registry
            .create_call(
                &t.id("call-1"),
                &t.id("caller-user"),
                &t.id("caller-device"),
                &t.id("callee-user"),
                1000,
            )
            .await;

        assert!(registry.is_user_busy(&t.id("caller-user")).await);

        {
            let mut conn = registry.redis.clone();
            let _: Result<(), _> = redis::cmd("DEL")
                .arg(format!("call:{}", t.id("call-1")))
                .arg(format!("user:{}:active_call", t.id("caller-user")))
                .arg(format!("user:{}:active_call", t.id("callee-user")))
                .query_async(&mut conn)
                .await;
        }

        assert!(
            !registry.is_user_busy(&t.id("caller-user")).await,
            "user should not be busy after Redis key expires"
        );
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn test_list_active_call_ids_uses_set() {
        let (registry, t) = start_test_registry().await;

        registry
            .create_call(
                &t.id("call-1"),
                &t.id("caller-user-1"),
                &t.id("caller-device-1"),
                &t.id("callee-user-1"),
                1000,
            )
            .await;

        registry
            .create_call(
                &t.id("call-2"),
                &t.id("caller-user-2"),
                &t.id("caller-device-2"),
                &t.id("callee-user-2"),
                2000,
            )
            .await;

        // The set is shared with every other test (and anything else on this Redis): count
        // only this test's calls.
        let ours = |ids: Vec<String>| -> Vec<String> {
            ids.into_iter().filter(|id| id.ends_with(&t.0)).collect()
        };
        let call_ids = ours(registry.list_active_call_ids().await);
        assert_eq!(call_ids.len(), 2);
        assert!(call_ids.contains(&t.id("call-1")));
        assert!(call_ids.contains(&t.id("call-2")));

        registry.remove_call(&t.id("call-1")).await;

        let call_ids = ours(registry.list_active_call_ids().await);
        assert_eq!(call_ids.len(), 1);
        assert!(call_ids.contains(&t.id("call-2")));
        assert!(!call_ids.contains(&t.id("call-1")));
    }

    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn test_list_online_devices_uses_lua_script() {
        let (registry, t) = start_test_registry().await;

        registry
            .register_user(&t.id("user-1"), &t.id("device-1"))
            .await;
        registry
            .touch_online(&t.id("user-1"), &t.id("device-1"))
            .await;

        registry
            .register_user(&t.id("user-1"), &t.id("device-2"))
            .await;
        registry
            .touch_online(&t.id("user-1"), &t.id("device-2"))
            .await;

        registry
            .register_user(&t.id("user-2"), &t.id("device-3"))
            .await;
        registry
            .touch_online(&t.id("user-2"), &t.id("device-3"))
            .await;

        let devices = registry.list_online_devices(&t.id("user-1")).await;
        assert_eq!(devices.len(), 2);

        let device_ids: Vec<&str> = devices.iter().map(|(d, _)| d.as_str()).collect();
        assert!(device_ids.contains(&t.id("device-1").as_str()));
        assert!(device_ids.contains(&t.id("device-2").as_str()));

        let devices = registry.list_online_devices(&t.id("user-2")).await;
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].0, t.id("device-3"));
    }

    /// A registry in a Redis database of its own: `cleanup_pass` walks every active call there.
    async fn cleanup_registry() -> (CallRegistry, Names) {
        let url =
            std::env::var("TEST_REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
        let (scheme, rest) = url.split_once("://").expect("a Redis URL");
        let host = rest.split('/').next().expect("a host");
        let registry = CallRegistry::new(&format!("{scheme}://{host}/8"), "cleanup-test".into())
            .await
            .expect("failed to create registry");
        (registry, Names(uuid::Uuid::new_v4().simple().to_string()))
    }

    struct LiveCall {
        id: String,
        caller: broadcast::Receiver<ForwardedSignal>,
        callee: broadcast::Receiver<ForwardedSignal>,
        created_at: u64,
    }

    impl LiveCall {
        async fn start(r: &CallRegistry, t: &Names, answered: bool) -> Self {
            let caller = r.register_user(&t.id("caller"), &t.id("cd")).await;
            let callee = r.register_user(&t.id("callee"), &t.id("ed")).await;
            let id = t.id("call");
            r.create_call(
                &id,
                &t.id("caller"),
                &t.id("cd"),
                &t.id("callee"),
                unix_millis(),
            )
            .await;
            r.note_ringing(&id).await;
            if answered {
                r.note_connected(&id, Some(&t.id("ed"))).await;
            }
            let created_at = unix_seconds();
            Self {
                id,
                caller: caller.subscribe(),
                callee: callee.subscribe(),
                created_at,
            }
        }

        /// Both sides last pinged `age` seconds into the call.
        async fn pinged_at(&self, r: &CallRegistry, age: u64) {
            let mut calls = r.calls.write().await;
            let state = calls.get_mut(&self.id).expect("the call");
            state.caller_last_keepalive_at = self.created_at + age;
            state.callee_last_keepalive_at = self.created_at + age;
        }

        async fn pass_at(&self, r: &CallRegistry, age: u64) {
            let now_s = self.created_at + age;
            r.cleanup_pass(now_s, now_s as i64 * 1000).await;
        }
    }

    async fn ttl(r: &CallRegistry, key: &str) -> i64 {
        let mut conn = r.redis.clone();
        redis::cmd("TTL")
            .arg(key)
            .query_async(&mut conn)
            .await
            .expect("TTL")
    }

    /// Age is not a reason to drop a call: both sides ping, so it stays, answered or ringing.
    /// Until 2026-11 the pass removed it at 301 s and told neither side. Mutation: put the age
    /// rule back.
    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn a_call_both_sides_keep_alive_outlives_five_minutes() {
        for answered in [true, false] {
            let (r, t) = cleanup_registry().await;
            let mut call = LiveCall::start(&r, &t, answered).await;
            for age in [301, 3600] {
                call.pinged_at(&r, age - 10).await;
                call.pass_at(&r, age).await;
                assert!(
                    r.load_call_state(&call.id).await.is_some(),
                    "answered={answered} age={age}"
                );
                assert!(
                    call.caller.try_recv().is_err(),
                    "nothing sent to the caller"
                );
                assert!(
                    call.callee.try_recv().is_err(),
                    "nothing sent to the callee"
                );
            }

            // One side's silence still ends it, whatever its age, and both sides hear it.
            {
                let mut calls = r.calls.write().await;
                let state = calls.get_mut(&call.id).expect("the call");
                if answered {
                    state.callee_last_keepalive_at = call.created_at + 3650;
                } else {
                    state.caller_last_keepalive_at = call.created_at + 3650;
                }
            }
            call.pass_at(&r, 3600 - 10 + 61).await;
            for side in [&mut call.caller, &mut call.callee] {
                assert!(
                    matches!(
                        side.try_recv(),
                        Ok(ForwardedSignal::Signal(WebRtcSignal {
                            signal: Some(web_rtc_signal::Signal::Hangup(_)),
                            ..
                        }))
                    ),
                    "answered={answered}"
                );
            }
            assert!(r.load_call_state(&call.id).await.is_none());
        }
    }

    /// Every key that leads to the call lives as long as the call is kept alive. Only the hash was
    /// refreshed: after 300 s the user lookup was gone, and the call left the active set the
    /// cleanup reads unless an unrelated new call refreshed it. Mutations: drop each EXPIRE.
    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn a_keepalive_keeps_every_key_of_the_call() {
        for side in ["caller", "callee"] {
            let (r, t) = cleanup_registry().await;
            let call = LiveCall::start(&r, &t, true).await;
            let keys = [
                CallRegistry::call_key(&call.id),
                format!("user:{}:active_call", t.id("caller")),
                format!("user:{}:active_call", t.id("callee")),
                ACTIVE_CALLS_SET_KEY.to_string(),
            ];
            let mut conn = r.redis.clone();
            for key in &keys {
                let _: () = redis::cmd("EXPIRE")
                    .arg(key)
                    .arg(20)
                    .query_async(&mut conn)
                    .await
                    .expect("EXPIRE");
            }
            r.note_keepalive(&t.id(side)).await;
            for key in &keys {
                assert!(ttl(&r, key).await > 200, "{side}: {key}");
            }
            r.remove_call(&call.id).await;
        }
    }

    /// A ping that races the end of the call must not make the user busy again: it refreshes a
    /// key, it never creates one. Mutation: SETEX instead of EXPIRE.
    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn a_keepalive_does_not_bring_back_an_ended_calls_lookup() {
        let (r, t) = cleanup_registry().await;
        let call = LiveCall::start(&r, &t, true).await;
        let mut conn = r.redis.clone();
        let users = [
            format!("user:{}:active_call", t.id("caller")),
            format!("user:{}:active_call", t.id("callee")),
        ];
        let _: () = redis::cmd("DEL")
            .arg(&users)
            .query_async(&mut conn)
            .await
            .expect("DEL");
        let _: () = redis::cmd("SREM")
            .arg(ACTIVE_CALLS_SET_KEY)
            .arg(&call.id)
            .query_async(&mut conn)
            .await
            .expect("SREM");
        r.note_keepalive(&t.id("caller")).await;
        for key in &users {
            assert_eq!(ttl(&r, key).await, -2, "{key} does not exist");
        }
        assert!(!r.list_active_call_ids().await.contains(&call.id));
        r.remove_call(&call.id).await;
    }
}
