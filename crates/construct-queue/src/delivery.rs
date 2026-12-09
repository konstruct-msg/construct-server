// ============================================================================
// Message Delivery Operations
// ============================================================================
// Phase 2.8: Extracted from queue.rs for better organization
// Phase 4.6: Migrated to construct-redis for clean architecture

use anyhow::{Context, Result};
use construct_redis::{RedisClient, StreamReadOptions};
use sha2::{Digest, Sha256};
use std::{borrow::Cow, collections::HashMap, num::NonZeroUsize, sync::LazyLock};

use crate::{MESSAGE_DEDUP_TTL_SECS, MessageDedupKey};

type MailboxEntries = Vec<(String, Option<construct_message::types::MessageEnvelope>)>;

/// What one fan-out actually wrote, and whether the recipient was live when it ran.
///
/// Counts are of writes that **landed**, not of writes attempted: the caller's "nowhere to land"
/// decision (no user stream, no device stream) turns on at least one mailbox holding the message,
/// and a count of attempts would call a refused write a delivery.
pub struct MailboxWrites {
    /// The legacy user-stream write, when it was made at all.
    pub user_stream: Option<bool>,
    /// Whether this call appended the user copy (not a journal hit).
    pub appended_user: bool,
    /// Number of device copies appended on this call, excluding journal hits.
    pub appended_devices: usize,
    /// Devices whose copy landed, including copies from a previous partial attempt.
    pub written_devices: Vec<String>,
    /// The original server-assigned ID when completing a previously partial sealed send.
    pub resumed_message_id: Option<String>,
    /// The wake outbox accepted this delivery; do not also wake inline.
    pub wake_queued: bool,
    /// Who held a `MessageStream` when the fan-out ran. Read in the same pipeline, so it is
    /// observed after the writes rather than racing them.
    pub live: LiveStreams,
}

/// The recipient's live `MessageStream`s, as Redis counts their subscriptions.
///
/// A stream is live while its pub/sub subscription is: Redis forgets the subscriber when the
/// stream's task ends or its process dies, so there is no record to expire and no way for one
/// stream to clear another's. Until 2026-11-25 this was one key per account with a TTL of days,
/// deleted by whichever stream closed first (vault todo 343).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LiveStreams {
    /// The devices written to that hold a stream, in caller order.
    pub devices: Vec<String>,
    /// Any stream of the account, with or without a device in its token.
    pub account: bool,
}

/// Storage settings shared by the mailbox writer and the in-process APNs wake reader.
#[derive(Debug, Clone)]
pub struct WakeOutbox {
    stream: String,
    capacity: NonZeroUsize,
}

impl WakeOutbox {
    /// Use a separate stream per delivery namespace. Full outboxes fall back to inline wakeups.
    pub fn new(delivery_prefix: &str, capacity: NonZeroUsize) -> Self {
        Self {
            stream: format!("{delivery_prefix}:push-wake:v1"),
            capacity,
        }
    }

    /// The Redis stream read by the notification worker.
    pub fn stream(&self) -> &str {
        &self.stream
    }

    /// Add a wake job to this commit, using the existing banner policy.
    pub fn enqueue(&self, banner: WakeBanner) -> WakeEnqueue<'_> {
        WakeEnqueue {
            outbox: self,
            banner,
        }
    }
}

/// Whether an outbox wake may show a banner (subject to the recipient's preferences).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeBanner {
    /// Ordinary incoming message wake.
    Allow,
    /// A sender's copy to its own devices must not ring.
    Suppress,
}

/// One commit's request to enqueue its APNs wake, if the recipient requires it.
#[derive(Debug, Clone, Copy)]
pub struct WakeEnqueue<'outbox> {
    outbox: &'outbox WakeOutbox,
    banner: WakeBanner,
}

/// The channel every stream of an account is woken through.
pub fn wakeup_channel(user_id: &str) -> String {
    format!("inbox:wakeup:{user_id}")
}

/// The channel one device's streams are counted on. Nothing is published to it.
pub fn live_channel(user_id: &str, device_id: &str) -> String {
    format!("inbox:live:{user_id}:{device_id}")
}

/// Reads a `PUBSUB NUMSUB` reply: the count for each channel, in the order asked. Anything that
/// is not such a reply answers `None`, and the caller takes the recipient for offline — a wake
/// push too many, never one too few.
fn subscriber_counts(reply: Option<&redis::Value>, channels: usize) -> Option<Vec<i64>> {
    let redis::Value::Array(items) = reply? else {
        return None;
    };
    let counts: Vec<i64> = items
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| match pair[1] {
            redis::Value::Int(n) => Some(n),
            _ => None,
        })
        .collect::<Option<_>>()?;
    (counts.len() == channels).then_some(counts)
}

fn command_refusal(reply: Option<&redis::Value>) -> Option<Cow<'_, str>> {
    match reply? {
        // The unscoped pipeline keeps per-command errors as RESP errors.
        redis::Value::ServerError(error) => Some(Cow::Owned(error.to_string())),
        // The commit script must return refusals as data, not nested RESP errors.
        redis::Value::Array(fields) => match fields.as_slice() {
            [redis::Value::BulkString(reason)] => Some(String::from_utf8_lossy(reason)),
            _ => None,
        },
        _ => None,
    }
}

fn live_streams(reply: Option<&redis::Value>, device_ids: &[String]) -> Option<LiveStreams> {
    let counts = subscriber_counts(reply, 1 + device_ids.len())?;
    Some(LiveStreams {
        account: counts[0] > 0,
        devices: device_ids
            .iter()
            .zip(&counts[1..])
            .filter(|(_, streams)| **streams > 0)
            .map(|(device, _)| device.clone())
            .collect(),
    })
}

/// Refresh the subscription snapshot before handing a queued wake to APNs.
///
/// # Errors
///
/// Fails if Redis cannot supply the live subscription counts.
pub async fn read_live_streams(
    conn: &mut redis::aio::ConnectionManager,
    user_id: &str,
    devices: &[String],
) -> Result<LiveStreams> {
    let mut command = redis::cmd("PUBSUB");
    command.arg("NUMSUB").arg(wakeup_channel(user_id));
    for device in devices {
        command.arg(live_channel(user_id, device));
    }
    let reply: redis::Value = command.query_async(conn).await?;
    live_streams(Some(&reply), devices).context("invalid live subscription counts")
}

#[derive(Clone, Copy)]
struct MailboxWriteKeys<'a> {
    user: &'a str,
    /// One per device, in caller order.
    live: &'a [String],
    wakeup: &'a str,
}

/// The same RESP commands, with capacity derived from their actual bytes. Each XADD must own
/// its wire arguments, but temporary key buffers need not be retained per destination.
fn mailbox_write_pipeline(
    keys: MailboxWriteKeys<'_>,
    device_ids: &[String],
    write_user: bool,
    max_len: i64,
    message_id: &str,
    payload: &[u8],
) -> redis::Pipeline {
    let mut pipe = redis::Pipeline::with_capacity(usize::from(write_user) + device_ids.len() + 2);
    pipe.ignore_errors();
    let xadd = |pipe: &mut redis::Pipeline, key: &str| {
        // Ten arguments: 29 fixed bytes plus at most 20 bytes for an i64 MAXLEN.
        let mut cmd =
            redis::Cmd::with_capacity(10, key.len() + message_id.len() + payload.len() + 49);
        cmd.arg("XADD")
            .arg(key)
            .arg("MAXLEN")
            .arg("~")
            .arg(max_len)
            .arg("*")
            .arg("message_id")
            .arg(message_id)
            .arg("payload")
            .arg(payload);
        pipe.add_command(cmd);
    };
    if write_user {
        xadd(&mut pipe, keys.user);
    }
    if let Some(max_device_len) = device_ids.iter().map(String::len).max() {
        let mut device_key = String::with_capacity(keys.user.len() + 1 + max_device_len);
        device_key.push_str(keys.user);
        device_key.push(':');
        let base_len = device_key.len();
        for device in device_ids {
            device_key.truncate(base_len);
            device_key.push_str(device);
            xadd(&mut pipe, &device_key);
        }
    }
    pipe.cmd("PUBSUB")
        .arg("NUMSUB")
        .arg(keys.wakeup)
        .arg(keys.live);
    pipe.cmd("PUBLISH").arg(keys.wakeup).arg("1");
    pipe
}

static COMMIT_MAILBOX: LazyLock<redis::Script> =
    LazyLock::new(|| redis::Script::new(include_str!("commit_mailbox.lua")));

/// A sealed delivery tag binds the existing replay windows and the partial-write journal.
/// The binding separates a retry of the same ciphertext from a different use of that tag.
#[derive(Clone, Copy)]
pub struct SealedMailboxScope {
    tag_hash: [u8; 32],
    binding: [u8; 32],
}

impl SealedMailboxScope {
    /// Returns no scope for legacy clients that do not provide a delivery tag.
    pub fn new(tag: &[u8], binding: [u8; 32]) -> Option<Self> {
        (!tag.is_empty()).then(|| Self {
            tag_hash: Sha256::digest(tag).into(),
            binding,
        })
    }
}

impl std::fmt::Debug for SealedMailboxScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedMailboxScope").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ReceiptScope<'a> {
    Identified(&'a MessageDedupKey),
    Sealed(SealedMailboxScope),
}

async fn commit_mailbox(
    conn: &mut redis::aio::ConnectionManager,
    keys: MailboxWriteKeys<'_>,
    receipt: ReceiptScope<'_>,
    entry: &MailboxEntry<'_>,
) -> redis::RedisResult<redis::Value> {
    let mut script = COMMIT_MAILBOX.prepare_invoke();
    let sealed_hash;
    let (scope, ttl, recent_ttl, binding): (_, _, _, &[u8]) = match &receipt {
        ReceiptScope::Identified(key) => {
            script.key(key.as_str()).key(key.as_str());
            (key.scope_hex(), MESSAGE_DEDUP_TTL_SECS, 0, &[])
        }
        ReceiptScope::Sealed(sealed) => {
            const RECENT_TTL_SECS: u64 = 5 * 60;
            const SEEN_TTL_SECS: u64 = 24 * 60 * 60;
            sealed_hash = hex::encode(sealed.tag_hash);
            script
                .key(format!("sealed:seen:{sealed_hash}"))
                .key(format!("sealed:exact:{sealed_hash}"));
            (
                sealed_hash.as_str(),
                SEEN_TTL_SECS,
                RECENT_TTL_SECS,
                &sealed.binding,
            )
        }
    };
    let namespace = match receipt {
        ReceiptScope::Identified(_) => "msg:partial:v1",
        ReceiptScope::Sealed(_) => "sealed:partial:v1",
    };
    script.key(format!("{namespace}:{scope}"));
    script.key(entry.wake.map_or(keys.user, |wake| wake.outbox.stream()));
    let mut fingerprints =
        Vec::with_capacity(entry.device_ids.len() + usize::from(entry.write_user));
    let mut add_stream = |stream: &str| {
        let mut hash = Sha256::new();
        hash.update(namespace);
        hash.update(scope); // fixed-width hash of the operation
        hash.update(stream);
        fingerprints.push(<[u8; 32]>::from(hash.finalize()));
        script.key(stream);
    };
    if entry.write_user {
        add_stream(keys.user);
    }
    let mut stream = format!("{}:", keys.user);
    let base_len = stream.len();
    for device in entry.device_ids {
        stream.truncate(base_len);
        stream.push_str(device);
        add_stream(&stream);
    }
    script
        .arg(ttl)
        .arg(recent_ttl)
        .arg(u8::from(entry.write_user))
        .arg(entry.max_len)
        .arg(entry.message_id)
        .arg(entry.payload)
        .arg(keys.wakeup)
        .arg(binding)
        .arg(entry.user_id)
        .arg(entry.wake.map_or(0, |wake| wake.outbox.capacity.get()))
        .arg(u8::from(
            entry
                .wake
                .is_some_and(|wake| wake.banner == WakeBanner::Allow),
        ))
        .arg(keys.live)
        .arg(entry.device_ids);
    for fingerprint in &fingerprints {
        script.arg(fingerprint.as_slice());
    }
    script.invoke_async(conn).await
}

struct MailboxEntry<'a> {
    user_id: &'a str,
    wake: Option<WakeEnqueue<'a>>,
    device_ids: &'a [String],
    write_user: bool,
    max_len: i64,
    message_id: &'a str,
    payload: &'a [u8],
}

pub(crate) struct DeliveryManager<'a> {
    client: &'a mut RedisClient,
    delivery_queue_prefix: &'a str,
    /// Approximate MAXLEN for every mailbox XADD. Server retention, not a per-sender quota.
    mailbox_maxlen: i64,
}

impl<'a> DeliveryManager<'a> {
    pub(crate) fn new(
        client: &'a mut RedisClient,
        delivery_queue_prefix: &'a str,
        mailbox_maxlen: i64,
    ) -> Self {
        Self {
            client,
            delivery_queue_prefix,
            mailbox_maxlen,
        }
    }

    /// Read messages from Redis Stream for a user
    ///
    /// Reads from user-based stream: {delivery_queue_prefix}:offline:{user_id}
    ///
    /// Legacy carrier for device-less readers and the dual-read merge. The stream
    /// belongs to the account; its address does not depend on a server instance.
    pub(crate) async fn read_user_messages_from_stream(
        &mut self,
        user_id: &str,
        since_id: Option<&str>,
        count: usize,
    ) -> Result<Vec<(String, Option<construct_message::types::MessageEnvelope>)>> {
        // Always read from user-based stream
        let stream_key = format!("{}:offline:{}", self.delivery_queue_prefix, user_id);

        let messages = self
            .read_stream_messages(&stream_key, since_id, count)
            .await?;

        Ok(Self::parse_stream_entries(messages, user_id, None))
    }

    /// Read messages from a Redis Stream using XREAD
    async fn read_stream_messages(
        &mut self,
        stream_key: &str,
        since_id: Option<&str>,
        count: usize,
    ) -> Result<Vec<(String, HashMap<String, Vec<u8>>)>> {
        let start_id = Self::stream_start_id(since_id);

        // Use construct-redis xread_binary for binary data (MessagePack)
        let options = StreamReadOptions {
            block: None,
            count: Some(count as u64),
        };

        let entries = match self
            .client
            .xread_binary(&[(stream_key, start_id.as_ref())], options)
            .await
        {
            Ok(entries) => entries,
            Err(e) => {
                // Check if it's a "stream doesn't exist" error
                if Self::empty_stream_error(&e) {
                    // Stream doesn't exist or is empty
                    return Ok(vec![]);
                } else {
                    return Err(anyhow::anyhow!("Failed to read stream: {}", e));
                }
            }
        };

        // NOTE: reads are intentionally side-effect free. Mailbox deletion is retention
        // only (XADD MAXLEN ~ + age sweep) — never by the server's read/send position
        // and never by a client-asserted since_cursor (silent-loss class; see
        // construct-docs decisions/minimal-server-delivery.md).

        if entries.is_empty() {
            return Ok(vec![]);
        }

        // Convert StreamEntryBinary to Vec<(String, HashMap<String, Vec<u8>>)>
        let messages: Vec<(String, HashMap<String, Vec<u8>>)> = entries
            .into_iter()
            .map(|entry| (entry.id, entry.fields))
            .collect();

        Ok(messages)
    }

    // `trim_offline_stream` (XTRIM MINID from a client-asserted cursor) was deleted with
    // minimal-server-delivery step 2. It is not "kept for ops": it is the exact operation
    // that produced the 2026-08-18 offline loss, and an unreachable copy of it is a
    // loaded gun that the next reader will assume is safe because it compiles. Mailbox
    // deletion is retention only — `MAXLEN ~` on XADD plus `trim_streams_by_age`.

    /// Validate Redis Stream ID format: {timestamp}-{sequence}
    /// Examples: "0", "1707584371151-0", "1707584371151-42"
    fn is_valid_stream_id(id: &str) -> bool {
        // Special IDs
        if id == "0" || id == "$" || id == "*" {
            return true;
        }

        // Check format: {timestamp}-{sequence}
        let Some((timestamp, sequence)) = id.split_once('-') else {
            return false;
        };
        timestamp.parse::<u64>().is_ok() && sequence.parse::<u64>().is_ok()
    }

    /// Keep the existing cursor normalization, borrowing already-valid offsets.
    pub(crate) fn stream_start_id(since_id: Option<&str>) -> Cow<'_, str> {
        let Some(id) = since_id else {
            return Cow::Borrowed("0");
        };
        if Self::is_valid_stream_id(id) {
            return Cow::Borrowed(id);
        }
        if id.parse::<u64>().is_ok() {
            return Cow::Owned(format!("{id}-0"));
        }
        tracing::warn!(
            invalid_cursor = %id,
            "Invalid Redis Stream ID format - expected '{{timestamp}}-{{sequence}}', resetting to '0'",
        );
        Cow::Borrowed("0")
    }

    fn empty_stream_error(error: &redis::RedisError) -> bool {
        let text = error.to_string();
        text.contains("no such key") || text.contains("WRONGTYPE")
    }

    /// Preserve source identity and independent offsets in one nonblocking XREAD. A wrong-type
    /// source used to be empty without hiding the healthy source, so retry separately on that
    /// exceptional path; a multi-stream XREAD cannot report per-source errors.
    pub(crate) async fn read_mailbox_streams(
        &mut self,
        user_id: &str,
        device_id: &str,
        since_id: Option<&str>,
        user_since_id: Option<&str>,
        count: usize,
    ) -> Result<(MailboxEntries, MailboxEntries)> {
        let user_key = format!("{}:offline:{user_id}", self.delivery_queue_prefix);
        let device_key = format!("{user_key}:{device_id}");
        let device_start = Self::stream_start_id(since_id);
        let user_start = Self::stream_start_id(user_since_id);
        let reply = self
            .client
            .xread_binary_grouped(
                &[
                    (&device_key, device_start.as_ref()),
                    (&user_key, user_start.as_ref()),
                ],
                StreamReadOptions {
                    block: None,
                    count: Some(count as u64),
                },
            )
            .await;
        let streams = match reply {
            Ok(streams) => streams,
            Err(e) if Self::empty_stream_error(&e) => {
                let device = self
                    .read_device_messages_from_stream(
                        user_id,
                        device_id,
                        Some(device_start.as_ref()),
                        count,
                    )
                    .await?;
                let user = self
                    .read_user_messages_from_stream(user_id, Some(user_start.as_ref()), count)
                    .await?;
                return Ok((device, user));
            }
            Err(e) => anyhow::bail!("Failed to read stream: {e}"),
        };
        let (mut device, mut user) = (Vec::new(), Vec::new());
        for stream in streams {
            let (target, device_id) = if stream.key == device_key {
                (&mut device, Some(device_id))
            } else if stream.key == user_key {
                (&mut user, None)
            } else {
                anyhow::bail!("Unexpected source in mailbox XREAD reply");
            };
            *target = Self::parse_stream_entries(
                stream.entries.into_iter().map(|e| (e.id, e.fields)),
                user_id,
                device_id,
            );
        }
        Ok((device, user))
    }

    fn parse_stream_entries(
        entries: impl IntoIterator<Item = (String, HashMap<String, Vec<u8>>)>,
        user_id: &str,
        device_id: Option<&str>,
    ) -> MailboxEntries {
        entries.into_iter().map(|(id, fields)| {
            let envelope = match Self::parse_stream_message(fields, user_id) {
                Ok(envelope) => envelope,
                Err(e) => {
                    if let Some(device_id) = device_id {
                        tracing::debug!(stream_id = %id, user_id, device_id, error = %e,
                            "Skipping unparseable entry in device stream");
                    } else {
                        tracing::warn!(
                            stream_id = %id,
                            user_hash = %construct_config::log_id(user_id),
                            error = %e,
                            "Skipping unparseable Redis stream entry (re-send message or DEL stream if written with broken to_vec)",
                        );
                    }
                    None
                }
            };
            (id, envelope)
        }).collect()
    }

    /// Parse stream message fields into MessageEnvelope
    /// Filters by recipient_id to ensure user only gets their messages
    fn parse_stream_message(
        fields: HashMap<String, Vec<u8>>,
        user_id: &str,
    ) -> Result<Option<construct_message::types::MessageEnvelope>> {
        // Extract message_id and payload from fields
        let message_id_bytes = fields
            .get("message_id")
            .ok_or_else(|| anyhow::anyhow!("Missing message_id in stream message"))?;
        std::str::from_utf8(message_id_bytes).context("Invalid UTF-8 in message_id")?;

        let payload = fields
            .get("payload")
            .ok_or_else(|| anyhow::anyhow!("Missing payload in stream message"))?;

        // Deserialize MessageEnvelope from MessagePack
        let envelope: construct_message::types::MessageEnvelope = rmp_serde::from_slice(payload)
            .context("Failed to deserialize MessageEnvelope from stream")?;

        // SECURITY: Filter by recipient_id - only return messages for this user
        if envelope.recipient_id != user_id {
            return Ok(None);
        }

        Ok(Some(envelope))
    }

    /// Write one envelope to every mailbox the recipient has, in one round trip.
    ///
    /// ── Why one round trip ──────────────────────────────────────────────────────────
    /// The mailbox fan-out is the last thing a send does before it answers, and it used to be
    /// 1 + d commands, each awaited: one per device, one for the legacy user stream, then a `GET`
    /// for presence and a `PUBLISH` for the wakeup. On a three-device account that is five round
    /// trips on the send path; every one of them is pushed into a pipeline here, so the client
    /// makes one.
    ///
    /// The payload is encoded **once**. It is the same bytes in every mailbox, and encoding it per
    /// stream was the same envelope serialized 1 + d times for one message.
    ///
    /// ── What must not change ────────────────────────────────────────────────────────
    /// - **Order.** Redis executes a pipeline in the order it was sent, so every `XADD` still
    ///   lands before the `inbox:wakeup` publish. That ordering is the whole point of the wakeup:
    ///   publishing first let a live `MessageStream` poll an empty mailbox (2026-09-18).
    /// - **One device's failure is that device's loss.** `ignore_errors` turns each command's
    ///   error into a value instead of failing the batch, so a stream key of the wrong type costs
    ///   its own copy and nothing else — the other mailboxes still get theirs, and the caller gets
    ///   the count of writes that landed to make its "nowhere to land" decision on.
    /// - **Presence is read after the writes, as before**, from the same pipeline: the subscription
    ///   a live stream holds is what the push decision turns on, and it is not a separate trip.
    ///
    /// The count of landed writes, not of attempted ones: see [`MailboxWrites`].
    pub(crate) async fn write_message_to_mailboxes(
        &mut self,
        user_id: &str,
        device_ids: &[String],
        write_user: bool,
        envelope: &construct_message::types::MessageEnvelope,
        receipt: Option<ReceiptScope<'_>>,
        wake: Option<WakeEnqueue<'_>>,
    ) -> Result<Option<MailboxWrites>> {
        let mut envelope = Cow::Borrowed(envelope);
        // Recipient-stream retention — one cap for every writer. Sender trust must never feed
        // MAXLEN: Redis trims the whole inbox, not "this sender's entries". New-account volume is
        // hourly_limit_*, not a smaller MAXLEN on someone else's mailbox.
        let max_len = self.mailbox_maxlen;
        let user_stream_key = format!("{}:offline:{}", self.delivery_queue_prefix, user_id);
        let wakeup_channel = wakeup_channel(user_id);
        let live_channels: Vec<String> = device_ids
            .iter()
            .map(|device| live_channel(user_id, device))
            .collect();

        let keys = MailboxWriteKeys {
            user: &user_stream_key,
            live: &live_channels,
            wakeup: &wakeup_channel,
        };
        let conn = self.client.connection_mut();
        let replies = loop {
            // Match the reader's MessagePack representation and encode once per attempt.
            let payload = rmp_serde::encode::to_vec_named(envelope.as_ref())
                .context("Failed to serialize MessageEnvelope to MessagePack")?;
            let Some(receipt) = receipt else {
                let pipe = mailbox_write_pipeline(
                    keys,
                    device_ids,
                    write_user,
                    max_len,
                    &envelope.message_id,
                    &payload,
                );
                drop(payload);
                break pipe
                    .query_async(conn)
                    .await
                    .context("Failed to write the message to its mailboxes")?;
            };
            let reply = commit_mailbox(
                conn,
                keys,
                receipt,
                &MailboxEntry {
                    user_id,
                    wake,
                    device_ids,
                    write_user,
                    max_len,
                    message_id: &envelope.message_id,
                    payload: &payload,
                },
            )
            .await
            .context("Failed to write the message to its mailboxes")?;
            match reply {
                redis::Value::Array(slots) => break slots,
                redis::Value::Nil => return Ok(None),
                redis::Value::BulkString(id)
                    if matches!(receipt, ReceiptScope::Sealed(_))
                        && matches!(envelope, Cow::Borrowed(_)) =>
                {
                    let id =
                        String::from_utf8(id).context("Invalid message ID in mailbox journal")?;
                    let inner = envelope
                        .sealed_inner
                        .clone()
                        .context("No sealed payload to resume")?;
                    // Recompute the outer hash from the original delivery ID and the new
                    // admitted carrier. Bytes inside SealedInner remain opaque and intact.
                    envelope = Cow::Owned(construct_message::MessageEnvelope::from_sealed_sender(
                        id,
                        envelope.recipient_id.clone(),
                        envelope.recipient_device.clone(),
                        inner,
                    ));
                }
                _ => anyhow::bail!("Unexpected mailbox commit reply"),
            }
        };
        // Both replies name user first when enabled, then devices, then presence.
        let user_slot = write_user.then_some(0usize);
        let first_device_slot = usize::from(write_user);
        let presence_slot = first_device_slot + device_ids.len();

        // A reply that is an error, or is missing, is a write that did not land.
        let landed = |slot: usize| {
            let reply = replies.get(slot);
            if let Some(e) = command_refusal(reply) {
                // Which kind of mailbox, not its name: the name carries the account and device.
                let mailbox = if user_slot == Some(slot) {
                    "user"
                } else {
                    "device"
                };
                tracing::warn!(
                    error = %e,
                    mailbox,
                    user_hash = %construct_config::log_id(user_id),
                    "Failed to write to a mailbox stream — the other copies are unaffected",
                );
            }
            matches!(
                reply,
                Some(redis::Value::BulkString(_) | redis::Value::Int(1))
            )
        };
        let appended = |slot: usize| matches!(replies.get(slot), Some(redis::Value::BulkString(_)));
        let user_stream = user_slot.map(landed);
        let written_devices: Vec<_> = (first_device_slot..presence_slot)
            .zip(device_ids)
            .filter(|(slot, _)| landed(*slot))
            .map(|(_, device)| device.clone())
            .collect();

        let live = match live_streams(replies.get(presence_slot), device_ids) {
            Some(live) => live,
            None => {
                tracing::debug!(
                    user_id = %user_id,
                    "Failed to count the recipient's streams — will send wake push"
                );
                LiveStreams::default()
            }
        };

        // The stream id of the user-stream write is the only thing that ties a dispatched message
        // to a position a later read can be checked against (2026-08-18: two messages were
        // "dispatched", no entry could be found eleven seconds later, and deciding whether they had
        // ever been written took hours because this line had been filtered out in production).
        if let Some(redis::Value::BulkString(id)) = user_slot.and_then(|slot| replies.get(slot)) {
            tracing::debug!(
                stream_id = %String::from_utf8_lossy(id),
                "Wrote message to offline stream",
            );
        }
        tracing::debug!(
            user_id = %user_id,
            message_id = %envelope.message_id,
            device_streams = written_devices.len(),
            devices = device_ids.len(),
            "Wrote message to per-device streams"
        );

        let wake_reply = wake.and_then(|_| replies.get(presence_slot + 1));
        if let Some(error) = command_refusal(wake_reply) {
            tracing::warn!(%error, "Wake outbox could not record the job; falling back to inline wake");
        }
        let wake_queued = matches!(wake_reply, Some(redis::Value::BulkString(_)));
        Ok(Some(MailboxWrites {
            user_stream,
            wake_queued,
            appended_user: user_slot.is_some_and(appended),
            appended_devices: (first_device_slot..presence_slot)
                .filter(|slot| appended(*slot))
                .count(),
            written_devices,
            resumed_message_id: match envelope {
                Cow::Owned(envelope) => Some(envelope.message_id),
                Cow::Borrowed(_) => None,
            },
            live,
        }))
    }

    /// Read messages from a per-device Redis stream.
    ///
    /// Reads from: {delivery_queue_prefix}:offline:{user_id}:{device_id}
    /// Used by multi-device-aware clients that pass `x-device-id`.
    pub(crate) async fn read_device_messages_from_stream(
        &mut self,
        user_id: &str,
        device_id: &str,
        since_id: Option<&str>,
        count: usize,
    ) -> Result<Vec<(String, Option<construct_message::types::MessageEnvelope>)>> {
        let stream_key = format!(
            "{}:offline:{}:{}",
            self.delivery_queue_prefix, user_id, device_id
        );

        let messages = self
            .read_stream_messages(&stream_key, since_id, count)
            .await?;

        Ok(Self::parse_stream_entries(
            messages,
            user_id,
            Some(device_id),
        ))
    }

    /// Delete `user_id`'s user stream and every `{user_id}:{device}` stream.
    /// Returns the number of keys removed.
    pub(crate) async fn delete_mailbox(&mut self, user_id: &str) -> Result<u64> {
        let mut keys = vec![format!(
            "{}:offline:{}",
            self.delivery_queue_prefix, user_id
        )];
        let pattern = format!("{}:offline:{}:*", self.delivery_queue_prefix, user_id);
        let mut cursor: u64 = 0;
        loop {
            let (next_cursor, found): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(100u64)
                .query_async(self.client.connection_mut())
                .await
                .context("SCAN failed during delete_mailbox")?;
            keys.extend(found);
            cursor = next_cursor;
            if cursor == 0 {
                break;
            }
        }
        let deleted: u64 = redis::cmd("DEL")
            .arg(&keys)
            .query_async(self.client.connection_mut())
            .await
            .context("DEL failed during delete_mailbox")?;
        Ok(deleted)
    }

    /// Trim all offline message streams to remove entries older than `max_age_seconds`.
    ///
    /// Uses Redis SCAN to find all stream keys matching the offline queue pattern,
    /// then applies XTRIM MINID for time-based expiry.
    /// This is O(N) over total message count — run periodically (e.g., every 1 hour).
    pub(crate) async fn trim_streams_by_age(&mut self, max_age_seconds: u64) -> Result<u64> {
        use std::time::{SystemTime, UNIX_EPOCH};

        let cutoff_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("System time error")?
            .as_millis()
            .saturating_sub(max_age_seconds as u128 * 1000) as u64;

        // MINID format: "{milliseconds_timestamp}-0"
        let minid = format!("{}-0", cutoff_ms);
        let pattern = format!("{}:offline:*", self.delivery_queue_prefix);

        let mut cursor: u64 = 0;
        let mut total_trimmed: u64 = 0;

        loop {
            let (next_cursor, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(100u64)
                .query_async(self.client.connection_mut())
                .await
                .context("SCAN failed")?;

            for key in keys {
                // The newest entry this trim removes, read first: XTRIM does not move the
                // stream's `max-deleted-entry-id` (only XDEL does), and that mark is how a
                // reader learns it lost messages (`mailbox_gap`).
                let newest_removed: Option<String> = redis::cmd("XREVRANGE")
                    .arg(&key)
                    .arg(format!("({minid}"))
                    .arg("-")
                    .arg("COUNT")
                    .arg(1u64)
                    .query_async::<redis::Value>(self.client.connection_mut())
                    .await
                    .ok()
                    .and_then(|v| crate::gap::first_entry_id(&v));
                let trimmed: i64 = redis::cmd("XTRIM")
                    .arg(&key)
                    .arg("MINID")
                    .arg(&minid)
                    .query_async(self.client.connection_mut())
                    .await
                    .unwrap_or(0);
                total_trimmed += trimmed as u64;
                if trimmed > 0
                    && let Some(removed) = newest_removed
                    && let Err(e) = self.record_deleted(&key, &removed).await
                {
                    tracing::warn!(
                        error = %e,
                        "mailbox trim not recorded — a gap there goes unreported",
                    );
                }
            }

            cursor = next_cursor;
            if cursor == 0 {
                break;
            }
        }

        Ok(total_trimmed)
    }

    /// Raise the stream's `max-deleted-entry-id` to `removed` (never lower it) with `XSETID`,
    /// which needs the current last id: read just before, retried once if an XADD landed between.
    async fn record_deleted(&mut self, key: &str, removed: &str) -> Result<()> {
        for _ in 0..2 {
            let info: redis::Value = redis::cmd("XINFO")
                .arg("STREAM")
                .arg(key)
                .query_async(self.client.connection_mut())
                .await
                .context("XINFO STREAM failed")?;
            let stream = crate::gap::parse_xinfo_stream(&info);
            let Some(last) = stream.last_generated else {
                return Ok(());
            };
            let already = stream
                .max_deleted
                .as_deref()
                .and_then(crate::gap::stream_id);
            if already >= crate::gap::stream_id(removed) {
                return Ok(());
            }
            let set: redis::RedisResult<()> = redis::cmd("XSETID")
                .arg(key)
                .arg(&last)
                .arg("MAXDELETEDID")
                .arg(removed)
                .query_async(self.client.connection_mut())
                .await;
            if set.is_ok() {
                return Ok(());
            }
        }
        anyhow::bail!("XSETID did not take")
    }

    /// Purge all messages from `sender_id` out of `recipient_id`'s Redis streams.
    ///
    /// Scans the user-level stream and all per-device streams for `recipient_id`,
    /// deserialises each MessagePack payload, and XDEL entries where the envelope
    /// `sender_id` matches.  Sealed-sender entries (empty `sender_id`) are skipped.
    ///
    /// Returns the total number of entries deleted.
    pub(crate) async fn purge_messages_from_sender(
        &mut self,
        recipient_id: &str,
        sender_id: &str,
    ) -> Result<u64> {
        let mut total: u64 = 0;

        // 1. User-level stream: {prefix}:offline:{recipient_id}
        let user_key = format!("{}:offline:{}", self.delivery_queue_prefix, recipient_id);
        total += self
            .purge_sender_from_one_stream(&user_key, sender_id)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "purge_messages_from_sender: failed on user stream");
                0
            });

        // 2. Per-device streams: {prefix}:offline:{recipient_id}:*
        let pattern = format!("{}:offline:{}:*", self.delivery_queue_prefix, recipient_id);
        let mut cursor: u64 = 0;
        loop {
            let (next_cursor, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(100u64)
                .query_async(self.client.connection_mut())
                .await
                .context("SCAN failed during purge_messages_from_sender")?;

            for key in keys {
                total += self
                    .purge_sender_from_one_stream(&key, sender_id)
                    .await
                    .unwrap_or_else(|e| {
                        tracing::warn!(
                            error = %e,
                            "purge_messages_from_sender: failed on device stream",
                        );
                        0
                    });
            }

            cursor = next_cursor;
            if cursor == 0 {
                break;
            }
        }

        Ok(total)
    }

    /// Scan a single stream and XDEL all entries whose `payload` decodes to an
    /// envelope with `sender_id` matching `target_sender_id`.
    async fn purge_sender_from_one_stream(
        &mut self,
        stream_key: &str,
        target_sender_id: &str,
    ) -> Result<u64> {
        use construct_message::types::MessageEnvelope;

        let entries = self
            .client
            .xrange_binary(stream_key, "-", "+")
            .await
            .context("XRANGE failed")?;

        if entries.is_empty() {
            return Ok(0);
        }

        let ids_to_delete: Vec<String> = entries
            .into_iter()
            .filter_map(|entry| {
                let payload = entry.fields.get("payload")?;
                let envelope: MessageEnvelope = rmp_serde::from_slice(payload).ok()?;
                // Skip sealed-sender entries — sender is intentionally hidden.
                if envelope.is_sealed_sender || envelope.sender_id.is_empty() {
                    return None;
                }
                if envelope.sender_id == target_sender_id {
                    Some(entry.id)
                } else {
                    None
                }
            })
            .collect();

        if ids_to_delete.is_empty() {
            return Ok(0);
        }

        let count = ids_to_delete.len() as u64;
        let mut cmd = redis::cmd("XDEL");
        cmd.arg(stream_key);
        for id in &ids_to_delete {
            cmd.arg(id.as_str());
        }
        let _: i64 = cmd
            .query_async(self.client.connection_mut())
            .await
            .context("XDEL failed")?;

        tracing::info!(
            sender_hash = %construct_config::log_id(target_sender_id),
            deleted = count,
            "Purged queued messages from blocked sender",
        );
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use construct_message::MessageEnvelope;

    /// Mutation: take a short, foreign or failed reply for counts — a live answer invented from it
    /// withholds a push.
    #[test]
    fn only_a_whole_numsub_reply_is_an_answer() {
        use redis::Value::{Array, BulkString, Int, Nil};
        let pair = |name: &str, n| [BulkString(name.as_bytes().to_vec()), Int(n)];
        let reply = Array([pair("a", 2), pair("b", 0)].concat());
        assert_eq!(subscriber_counts(Some(&reply), 2), Some(vec![2, 0]));
        assert_eq!(subscriber_counts(Some(&reply), 3), None);
        assert_eq!(subscriber_counts(Some(&reply), 1), None);
        assert_eq!(subscriber_counts(None, 0), None);
        assert_eq!(subscriber_counts(Some(&Nil), 1), None);
        let odd = Array(vec![BulkString(b"a".to_vec()), BulkString(b"2".to_vec())]);
        assert_eq!(subscriber_counts(Some(&odd), 1), None);
    }

    #[test]
    fn reserved_mailbox_pipeline_keeps_the_legacy_resp_bytes() {
        for devices in [
            Vec::<String>::new(),
            vec!["one".into()],
            vec![
                "first".into(),
                "".into(),
                "a-much-longer-device-id".into(),
                "设备".into(),
            ],
        ] {
            for write_user in [true, false] {
                for maxlen in [1, 10_000, i64::MAX] {
                    for payload in [Vec::new(), vec![0, 255, 128], vec![255; 65_536]] {
                        let live: Vec<String> = devices
                            .iter()
                            .map(|device| live_channel("account", device))
                            .collect();
                        let keys = MailboxWriteKeys {
                            user: "custom:queue:offline:account",
                            live: &live,
                            wakeup: "inbox:wakeup:account",
                        };
                        let id = "méssage:\0id";
                        let mut legacy = redis::pipe();
                        legacy.ignore_errors();
                        let mut names = Vec::new();
                        if write_user {
                            names.push(keys.user.to_string());
                        }
                        names.extend(
                            devices
                                .iter()
                                .map(|device| format!("{}:{device}", keys.user)),
                        );
                        for name in names {
                            legacy
                                .cmd("XADD")
                                .arg(name)
                                .arg("MAXLEN")
                                .arg("~")
                                .arg(maxlen)
                                .arg("*")
                                .arg("message_id")
                                .arg(id)
                                .arg("payload")
                                .arg(&payload);
                        }
                        let mut numsub = redis::cmd("PUBSUB");
                        numsub.arg("NUMSUB").arg(keys.wakeup);
                        for channel in keys.live {
                            numsub.arg(channel);
                        }
                        legacy.add_command(numsub);
                        legacy.cmd("PUBLISH").arg(keys.wakeup).arg("1");
                        let payload_len = payload.len();
                        let planned = mailbox_write_pipeline(
                            keys, &devices, write_user, maxlen, id, &payload,
                        );
                        drop(payload); // The pipeline must own the bytes before the source is freed.
                        assert_eq!(planned.len(), usize::from(write_user) + devices.len() + 2);
                        assert_eq!(
                            planned.get_packed_pipeline(),
                            legacy.get_packed_pipeline(),
                            "user={write_user}, devices={}, payload={}, maxlen={maxlen}",
                            devices.len(),
                            payload_len
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn borrowed_message_id_validation_keeps_the_parser_contract() {
        let mut envelope = MessageEnvelope::new_key_sync("alice".into(), "bob".into());
        envelope.message_id = "envelope-id".into();
        envelope.encrypted_payload = vec![0, 255, 128];
        let payload = rmp_serde::encode::to_vec_named(&envelope).unwrap();
        let fields = |id: &[u8]| {
            HashMap::from([
                ("message_id".into(), id.to_vec()),
                ("payload".into(), payload.clone()),
            ])
        };
        // This field was validated, not used as the E2E/envelope identity. Empty UTF-8 stays valid.
        for id in [b"different-transport-id".as_slice(), b""] {
            let parsed = DeliveryManager::parse_stream_message(fields(id), "bob")
                .unwrap()
                .unwrap();
            assert_eq!(parsed.message_id, "envelope-id");
            assert_eq!(parsed.encrypted_payload, [0, 255, 128]);
        }
        assert!(DeliveryManager::parse_stream_message(fields(&[255]), "bob").is_err());
        assert!(DeliveryManager::parse_stream_message(HashMap::new(), "bob").is_err());
        assert!(
            DeliveryManager::parse_stream_message(
                HashMap::from([("message_id".into(), b"id".to_vec()),]),
                "bob"
            )
            .is_err()
        );
        assert!(
            DeliveryManager::parse_stream_message(
                HashMap::from([
                    ("message_id".into(), b"id".to_vec()),
                    ("payload".into(), vec![255]),
                ]),
                "bob"
            )
            .is_err()
        );
        assert!(
            DeliveryManager::parse_stream_message(fields(b"id"), "someone-else")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn normalized_read_offsets_keep_special_and_invalid_id_behavior() {
        for id in ["0", "$", "*", "100-0", "100-42"] {
            let normalized = DeliveryManager::stream_start_id(Some(id));
            assert_eq!(normalized, id);
            assert!(matches!(normalized, Cow::Borrowed(_)));
        }
        assert_eq!(DeliveryManager::stream_start_id(Some("100")), "100-0");
        for invalid in ["", "not-an-id", "1-2-3", "-1", "1-", "18446744073709551616"] {
            assert_eq!(DeliveryManager::stream_start_id(Some(invalid)), "0");
        }
        assert_eq!(DeliveryManager::stream_start_id(None), "0");
    }
}
