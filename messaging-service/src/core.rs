use std::sync::Arc;

use uuid::Uuid;

use crate::context::MessagingServiceContext;
use crate::notification_context::NotificationServiceContext;
use crate::notification_core::WakePush;
use anyhow::Context;
use construct_message::MessageEnvelope;
use construct_metrics::{
    MESSAGE_DELIVERY_TIME, MESSAGES_SENT_TOTAL, MSG_DELIVERY_ROUTING_TOTAL,
    MSG_MAILBOX_WRITE_TOTAL, MSG_PUSH_SKIPPED_ONLINE_TOTAL, record_abuse_fail_open,
};

/// The wake push for one dispatched envelope, or `None` when nobody needs one.
///
/// A device with a live MessageStream is delivered to through Redis `inbox:wakeup`; a push there
/// is redundant and has made iOS force-reconnect on every message, re-reading the whole backlog.
/// A device the envelope was not written to has nothing to fetch: the copies a person's devices
/// send each other used to push every phone of the account, the sending one included.
///
/// `active` empty is a failed lookup or an account with no devices — indistinguishable, so every
/// token row is unaddressed and the account's presence decides, as it did for all of them.
pub(crate) fn wake_push(
    active: &[String],
    written: &[String],
    live: &construct_queue::LiveStreams,
) -> Option<WakePush> {
    let offline: Vec<String> = written
        .iter()
        .filter(|d| !live.devices.contains(d))
        .cloned()
        .collect();
    let unaddressed = !live.account;
    (unaddressed || !offline.is_empty())
        .then(|| WakePush::new(active.to_vec(), offline, unaddressed))
}

/// The recipient's active devices, for the fan-out.
///
/// A failed read is not an account without devices. While the account mailbox is written
/// (`MSG_MAILBOX_USER_WRITE`) the send goes on with no devices and that mailbox holds the message.
/// Without it there is nowhere to write, so the sender is asked to send again
/// ([`construct_queue::MailboxUnavailable`]). An id that is not a UUID names nobody.
pub(crate) async fn recipient_devices(
    ctx: &MessagingServiceContext,
    recipient_id: &str,
) -> anyhow::Result<Vec<String>> {
    let Ok(uid) = Uuid::parse_str(recipient_id) else {
        return Ok(Vec::new());
    };
    match construct_db::get_active_device_ids(&ctx.db_pool, &uid).await {
        Ok(devices) => Ok(devices),
        Err(e) if ctx.config.messaging.mailbox_user_write => {
            tracing::warn!(
                error = %e,
                recipient_hash = %construct_config::log_id(recipient_id),
                "Failed to fetch recipient devices for fan-out",
            );
            Ok(Vec::new())
        }
        Err(e) => Err(e.context(construct_queue::MailboxUnavailable)),
    }
}

/// Which device mailboxes a send is addressed by, and whether the caller already had to read them.
///
/// A sealed send reads the recipient's active devices anyway: to answer its sender
/// (`SendMessageResponse.recipient_active_devices`) and to decide whether a key-addressed envelope
/// names one of them. Dispatch needs exactly that list to route. Asking a second time was a second
/// identical query inside one request — the same account, the same `is_active` filter, a few
/// milliseconds apart — so the caller that holds the answer hands it over instead.
///
/// A sender could name a device that this list does not have (revoked or re-registered between the
/// bundle fetch and the send). That case is unchanged and still lands on
/// [`select_target_devices`]'s `unknown_device` fallback: what is handed over is a fresher reading
/// of the same account, not a cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DeviceTargets {
    /// Nobody has read them: dispatch asks.
    LookUp,
    /// The devices the caller just read for its own answer, in this same request.
    Known(Vec<String>),
}

impl DeviceTargets {
    /// The routing set: what the caller knew, or one read of the account's active devices.
    pub(crate) async fn resolve(
        self,
        ctx: &MessagingServiceContext,
        recipient_id: &str,
    ) -> anyhow::Result<Vec<String>> {
        match self {
            Self::Known(devices) => Ok(devices),
            Self::LookUp => recipient_devices(ctx, recipient_id).await,
        }
    }
}

/// Whether a send is addressed to the sender's own account: a copy to a sibling device. Ids
/// compare as UUIDs, because a client's spelling of its own id is not the point.
pub(crate) fn is_own_copy(sender_id: &str, recipient_id: &str) -> bool {
    match (
        uuid::Uuid::parse_str(sender_id),
        uuid::Uuid::parse_str(recipient_id),
    ) {
        (Ok(sender), Ok(recipient)) => sender == recipient,
        _ => false,
    }
}

/// The Sentinel answer for one send, the same on both transports.
pub(crate) async fn send_permission(
    sentinel: &crate::sentinel::SentinelCore,
    sender_device: &str,
    target_device: &str,
    sender_id: &str,
    recipient_id: &str,
) -> anyhow::Result<crate::sentinel::SendPermission> {
    if is_own_copy(sender_id, recipient_id) {
        return sentinel
            .check_own_copy_permission(sender_device, sender_id)
            .await;
    }
    sentinel
        .check_send_permission(sender_device, target_device, Some(sender_id))
        .await
}

/// What `SendMessageResponse.recipient_active_devices` says for a sealed send.
///
/// **A recipient addressed by key is told about only when the envelope names one of its devices.**
/// That door answers the same whether or not the address has an account, and a key alone must not
/// change that: the set would say which addresses have accounts. Every copy a client sends names
/// its device, so this is the normal case for a contact made from an invite. A sender who can name
/// a device already knows the account id or holds the invite, because device ids come from there;
/// what it can check here is that the key and the account are the same one. For an account id the
/// answer repeats what `GetPreKeyBundles` tells any caller.
///
/// Sorted because the lookup orders by `registered_at`, and which device is newest is not part of
/// the answer. An empty lookup stays empty: it can mean a failed read, and the field then says
/// nothing rather than "no devices".
pub(crate) fn reported_active_devices(
    addressed_by_key: bool,
    names_a_device_of_recipient: bool,
    mut active_devices: Vec<String>,
) -> Vec<String> {
    if addressed_by_key && !names_a_device_of_recipient {
        return Vec::new();
    }
    active_devices.sort_unstable();
    active_devices
}

/// Whether `named` is a device of this account, signed out or not.
///
/// **A signed-out device counts.** A sender whose only known device has been replaced, as after a
/// recovery, names that device, and it is the one sender that most needs the answer: its copy can
/// reach nobody who can open it. Rows of signed-out devices are kept for this reason among others;
/// only account deletion removes them, and then the key no longer resolves. A failed read says no,
/// and the field says nothing.
pub(crate) async fn names_a_device_of(
    db_pool: &construct_db::DbPool,
    recipient_id: &str,
    named: Option<&str>,
    active_devices: &[String],
) -> bool {
    let Some(named) = named else {
        return false;
    };
    if active_devices.iter().any(|d| d == named) {
        return true;
    }
    let Ok(recipient) = Uuid::parse_str(recipient_id) else {
        return false;
    };
    match construct_db::get_device_by_id(db_pool, named).await {
        Ok(Some(device)) => device.user_id == Some(recipient),
        Ok(None) => false,
        Err(e) => {
            tracing::warn!(error = %e, "Failed to read a named device for the send answer");
            false
        }
    }
}

/// Turn a wire device id into the internal `Option<String>`, in one place.
///
/// **An empty id is the same as no id.** Both wire spellings of "no device" —
/// an absent `Envelope.recipient_device` message and a present-but-empty
/// `SealedInner.recipient_device` string — become `None` here, so the internal
/// envelope only ever holds "a device" or "no device". `Some("")` would be a
/// third state that every later reader would have to know about, and the two
/// sealed and unsealed ingress paths would each have had to invent the same
/// rule; the second copy of one rule is where they stop agreeing.
///
/// Callers below this do not re-normalise. `select_target_devices` still guards
/// its own input because it is a total function over whatever it is handed, but
/// it is not where the decision is made.
pub(crate) fn normalize_device_id(device_id: &str) -> Option<String> {
    Some(device_id)
        .filter(|d| !d.is_empty())
        .map(str::to_string)
}

/// The device a proto envelope names, or `None` when it names none.
///
/// Takes the field rather than the envelope: by this point in `send_message` the
/// envelope is partially moved, and a whole-struct borrow does not compile.
pub(crate) fn named_recipient_device(
    recipient_device: Option<&construct_server_shared::shared::proto::core::v1::DeviceId>,
) -> Option<String> {
    recipient_device.and_then(|d| normalize_device_id(&d.device_id))
}

/// Which mailboxes an envelope is written to, and under which label.
///
/// The whole of §A's first step is this function. Before it, `recipient_device`
/// had exactly one reader — the Sentinel block in `grpc.rs` — so a sender that
/// had encrypted for one device was answered by a copy in every device's mailbox,
/// and every *other* device then tried to decrypt ciphertext that was never for
/// it. See `construct-docs/decisions/multidevice-gate-three-asymmetries.md`.
///
/// **An unknown device falls back to every device; it is never dropped.** A named
/// device can be absent from the active set for reasons that are none of the
/// sender's fault — the device was revoked or re-registered between the bundle
/// fetch and the send, or the lookup itself failed and returned an empty list,
/// which is indistinguishable here from an account with no devices. Dropping on
/// that would be a silent loss of ciphertext decided by a stale cache, which is
/// the failure this whole line of work exists to remove. The disagreement is
/// counted instead, and that count is the evidence for whether the sender has to
/// be *told* (the 409/410-shaped answer in §A.3) rather than quietly corrected.
pub(crate) fn select_target_devices(
    active_devices: &[String],
    named_device: Option<&str>,
) -> (Vec<String>, &'static str) {
    let Some(named) = named_device.filter(|d| !d.is_empty()) else {
        return (active_devices.to_vec(), "unnamed");
    };
    if active_devices.iter().any(|d| d == named) {
        (vec![named.to_string()], "named")
    } else {
        (active_devices.to_vec(), "unknown_device")
    }
}

/// The last order position this process handed out; see [`stamp_order_position`].
static LAST_ORDER_POSITION: std::sync::Mutex<Option<construct_message::OrderPosition>> =
    std::sync::Mutex::new(None);

/// The next order position: the server clock now, never at or before the one handed out last.
///
/// Per process. Production runs one messaging instance (ops/docker-compose.prod.yml), so this is
/// one order for everything the server accepts. A second instance would need a shared clock: two
/// instances can hand out the same millisecond, and clients then break the tie by message id, as
/// they do for any equal key.
pub(crate) fn stamp_order_position() -> construct_message::OrderPosition {
    let mut last = LAST_ORDER_POSITION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let position =
        construct_message::OrderPosition::next_after(*last, chrono::Utc::now().timestamp_millis());
    *last = Some(position);
    position
}

/// The position a dispatch is answered with, from what the dedup marker says about an earlier one:
/// the stored position for a retry, so the sender keeps the place the first send was given; `None`
/// when nothing was committed and this dispatch takes a new one. A marker written before markers
/// held positions has none to give: the retry gets a new one, as every retry did before.
pub(crate) fn position_for_retry(
    dispatched: construct_queue::Dispatched,
) -> Option<construct_message::OrderPosition> {
    match dispatched {
        construct_queue::Dispatched::No => None,
        construct_queue::Dispatched::Yes(stored) => {
            Some(stored.unwrap_or_else(stamp_order_position))
        }
    }
}

/// Dispatch a pre-built MessageEnvelope to the recipient's Redis offline stream.
///
/// Used by the gRPC path where the envelope is constructed without going
/// through `EncryptedMessage` deserialization.
///
/// `targets` says whether the caller already read the recipient's active devices for its own
/// answer; see [`DeviceTargets`].
///
/// Returns the message's order position: stamped here once, written into every mailbox copy, and
/// the one value the sender's acknowledgement carries. A retry of a committed delivery gets the
/// position the first dispatch was given; a message dropped because its sender is blocked gets one
/// too, so the sender's answer does not tell it apart from a delivery.
pub async fn dispatch_envelope(
    app_context: &MessagingServiceContext,
    mut envelope: MessageEnvelope,
    notification_context: Option<Arc<NotificationServiceContext>>,
    targets: DeviceTargets,
) -> anyhow::Result<construct_message::OrderPosition> {
    let t_start = std::time::Instant::now();
    let redactor = &app_context.config.logging.redactor;
    let message_id = &envelope.message_id;
    let sender_id = &envelope.sender_id;
    let recipient_id = &envelope.recipient_id;

    // Idempotency: reject duplicate message_ids (client retry with same UUID; a sealed copy's id
    // comes from its sender's tag). Receipt and control envelopes are excluded — they are
    // server-generated.
    use construct_message::MessageType;
    let is_user_message = matches!(
        envelope.message_type,
        MessageType::DirectMessage
            | MessageType::MLSMessage
            | MessageType::SenderSync
            | MessageType::SealedSender
    );
    let dedup_key = construct_queue::MessageDedupKey::new(
        sender_id,
        recipient_id,
        envelope.recipient_device.as_deref(),
        message_id,
    );

    // Dedup EXISTS is a fast path only. The SETEX that makes a retry a no-op
    // happens *after* the mailbox XADD — marking first turned a write failure
    // into an idempotent success (ACK without a stream entry).
    if is_user_message {
        let mut conn = app_context.redis_conn.clone();
        match construct_queue::dispatched_position(&mut conn, &dedup_key).await {
            Ok(dispatched) => {
                if let Some(position) = position_for_retry(dispatched) {
                    tracing::debug!(
                        message_id = %message_id,
                        "Duplicate message_id — skipping (idempotent retry)",
                    );
                    let path = if envelope.is_sealed_sender {
                        "sealed"
                    } else {
                        "dispatch"
                    };
                    construct_metrics::MSG_DEDUP_HIT_TOTAL
                        .with_label_values(&[path])
                        .inc();
                    // Anyone holding the bytes can repeat a sealed send, and the first position
                    // is older than any a delivery is answered with now: it would tell them the
                    // copy had been delivered. They get a new one.
                    return Ok(if envelope.is_sealed_sender {
                        stamp_order_position()
                    } else {
                        position
                    });
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "Failed to check dedup key — proceeding anyway");
                record_abuse_fail_open("dispatch_dedup");
            }
        }
    }

    let position = stamp_order_position();
    envelope.order_position = Some(position);

    // Block check is Postgres — do not hold the Redis queue Mutex across it.
    if is_user_message
        && let (Ok(sender_uuid), Ok(recipient_uuid)) =
            (Uuid::parse_str(sender_id), Uuid::parse_str(recipient_id))
    {
        match construct_db::is_blocked_by(&app_context.db_pool, &recipient_uuid, &sender_uuid).await
        {
            Ok(true) => {
                tracing::debug!(
                    sender_hash = %redactor.id(sender_id),
                    recipient_hash = %redactor.id(recipient_id),
                    "Message silently dropped — sender is blocked by recipient"
                );
                return Ok(position);
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "Failed to check user_blocks — proceeding with delivery",
                );
            }
        }
    }

    let active_devices = targets.resolve(app_context, recipient_id).await?;
    let (device_ids, routing) =
        select_target_devices(&active_devices, envelope.recipient_device.as_deref());
    MSG_DELIVERY_ROUTING_TOTAL
        .with_label_values(&[routing])
        .inc();
    if routing == "unknown_device" {
        tracing::warn!(
            recipient_hash = %redactor.id(recipient_id),
            active_devices = active_devices.len(),
            "Envelope named a device that is not active for its recipient — delivering to all              devices rather than dropping it",
        );
    }
    let t_lock = std::time::Instant::now();
    let mut queue = app_context.queue.lock().await;
    let write_user = queue.mailbox_user_write_enabled();
    // One round trip for every mailbox of this recipient, plus the presence read that used to be
    // a command of its own (see `write_message_to_mailboxes`).
    let writes = queue
        .write_message_to_device_streams(recipient_id, &device_ids, &envelope)
        .await
        .context("Failed to deliver message")?;
    if is_user_message {
        // Commit the idempotency key only after the stream entry exists. A
        // SETEX failure here can double-deliver on retry — better than
        // ACK-without-write. Log and proceed: the mailbox is the source of
        // truth.
        if let Err(e) = queue.mark_message_dispatched(&dedup_key, position).await {
            tracing::warn!(
                error = %e,
                "Failed to mark message dispatched after mailbox write — retry may duplicate",
            );
        }
    }
    if write_user {
        MSG_MAILBOX_WRITE_TOTAL.with_label_values(&["user"]).inc();
    }
    if !device_ids.is_empty() {
        MSG_MAILBOX_WRITE_TOTAL
            .with_label_values(&["device"])
            .inc_by(device_ids.len() as u64);
    }

    // Presence is read inside the fan-out pipeline, after the writes, so it observes the
    // subscription an active MessageStream holds on this (or another) instance. A failed read is
    // offline: fail-open, the wake push is still sent.
    let wake = wake_push(&active_devices, &device_ids, &writes.live);
    drop(queue);
    tracing::debug!(
        redis_ms = t_lock.elapsed().as_millis(),
        "dispatch redis batch done"
    );

    let elapsed = t_start.elapsed();
    // One line per message, naming both ends: debug only (vault task 391).
    tracing::debug!(
        elapsed_ms = elapsed.as_millis(),
        sender_hash = %redactor.id(sender_id),
        recipient_hash = %redactor.id(recipient_id),
        message_id = %message_id,
        "Message dispatched"
    );

    MESSAGES_SENT_TOTAL.inc();
    MESSAGE_DELIVERY_TIME.observe(elapsed.as_secs_f64());

    // ── Non-critical background tasks ─────────────────────────────────────────
    // APNs only for the devices this envelope was written to and that hold no live MessageStream.
    // Online devices are woken via inbox:wakeup; pushing them causes reconnect storms.
    if let Some(notif_ctx) = notification_context {
        if let Some(wake) = wake {
            let ctx = notif_ctx;
            let recipient = recipient_id.clone();
            let announce = push_announces(sender_id, recipient_id);
            tokio::spawn(async move {
                let Ok(recipient_uuid) = Uuid::parse_str(&recipient) else {
                    return;
                };
                let input = crate::notification_core::SendBlindNotificationInput {
                    user_id: recipient_uuid,
                    badge_count: None,
                    activity_type: Some("new_message".to_string()),
                    conversation_id: None,
                    announce,
                    audience: crate::notification_core::PushAudience::Wake(wake),
                };
                match crate::notification_core::send_blind_notification(&ctx, input).await {
                    Ok(_) => tracing::debug!("Blind notification sent via embedded APNs"),
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "Failed to send blind notification (non-critical)"
                        )
                    }
                }
            });
        } else {
            MSG_PUSH_SKIPPED_ONLINE_TOTAL.inc();
            tracing::debug!(
                recipient_hash = %redactor.id(recipient_id),
                message_id = %message_id,
                "Skipping push — every device written to has a live MessageStream"
            );
        }
    }

    Ok(position)
}

/// Whether a message's push may show a banner. An envelope from an account to itself is a copy
/// for its other devices — a line just sent from the Desktop, a read marker — and announcing it
/// rings the person's phone for their own words. `sender_id` is the authenticated sender (the
/// regular path rejects a mismatch), so no one else can make an envelope look like this; a
/// sealed envelope names no sender and keeps announcing.
///
/// Three questions: the server learns nothing it did not route on already (sender and recipient
/// are both read here); a sender can only quiet its own copies; no boundary moves.
fn push_announces(sender_id: &str, recipient_id: &str) -> bool {
    sender_id.is_empty() || !sender_id.eq_ignore_ascii_case(recipient_id)
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_copy_to_ones_own_devices_pushes_without_a_banner() {
        let me = "ffeeddc6-14f2-4d02-a66a-caf0d8dfeda8";
        assert!(!push_announces(me, me));
        assert!(
            !push_announces(&me.to_uppercase(), me),
            "ids compare as uuids, not bytes"
        );
        assert!(push_announces("5e493b3c-e833-4039-9f6c-1211f860e6f6", me));
        assert!(
            push_announces("", me),
            "a sealed envelope names no sender and is announced"
        );
    }
    use super::{
        normalize_device_id, push_announces, reported_active_devices, select_target_devices,
        wake_push,
    };

    #[test]
    fn an_empty_wire_device_id_is_no_device() {
        // Both wire spellings of "no device" must land on the same internal value. If an
        // empty string survived as Some(""), the envelope would carry a third state and
        // every later reader would need to know about it.
        assert_eq!(normalize_device_id(""), None);
    }

    #[test]
    fn a_present_wire_device_id_is_carried_verbatim() {
        assert_eq!(
            normalize_device_id("6f5e37ac9b1d4e2f8a0c3b5d7e9f1a2b").as_deref(),
            Some("6f5e37ac9b1d4e2f8a0c3b5d7e9f1a2b")
        );
    }

    fn devices(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn unnamed_envelope_goes_to_every_active_device() {
        let all = devices(&["dev-a", "dev-b", "dev-c"]);
        let (targets, routing) = select_target_devices(&all, None);
        assert_eq!(targets, all);
        assert_eq!(routing, "unnamed");
    }

    #[test]
    fn named_active_device_gets_the_only_copy() {
        let all = devices(&["dev-a", "dev-b", "dev-c"]);
        let (targets, routing) = select_target_devices(&all, Some("dev-b"));
        assert_eq!(targets, devices(&["dev-b"]));
        assert_eq!(routing, "named");
    }

    #[test]
    fn empty_device_name_is_the_same_as_naming_none() {
        // The field is optional on the wire; an empty string is a malformed sender,
        // and reading it as "deliver nowhere" would drop the message.
        let all = devices(&["dev-a", "dev-b"]);
        let (targets, routing) = select_target_devices(&all, Some(""));
        assert_eq!(targets, all);
        assert_eq!(routing, "unnamed");
    }

    #[test]
    fn unknown_device_falls_back_to_every_device_and_is_counted() {
        // The named device was revoked or re-registered between the sender's bundle
        // fetch and this send. Dropping here would be a silent loss of ciphertext
        // decided by a stale cache — deliver to all, and record the disagreement.
        let all = devices(&["dev-a", "dev-b"]);
        let (targets, routing) = select_target_devices(&all, Some("dev-gone"));
        assert_eq!(targets, all);
        assert_eq!(routing, "unknown_device");
    }

    #[test]
    fn the_send_answer_names_an_account_ids_devices_in_an_order_that_says_nothing() {
        // The lookup returns newest first; the answer must not say which device is the new one.
        assert_eq!(
            reported_active_devices(false, false, devices(&["dev-c", "dev-a", "dev-b"])),
            devices(&["dev-a", "dev-b", "dev-c"])
        );
    }

    #[test]
    fn the_send_answer_names_no_devices_for_a_key_alone() {
        assert!(reported_active_devices(true, false, devices(&["dev-a", "dev-b"])).is_empty());
    }

    #[test]
    fn the_send_answer_names_the_devices_for_a_key_and_one_of_its_devices() {
        assert_eq!(
            reported_active_devices(true, true, devices(&["dev-b", "dev-a"])),
            devices(&["dev-a", "dev-b"])
        );
    }

    #[test]
    fn a_named_device_never_shrinks_an_empty_active_set_into_a_delivery() {
        // While the account mailbox is written, `recipient_devices` is empty both for a DB error and
        // for a user with no devices, and the two are indistinguishable here. Neither
        // may become "deliver to the device the sender named" on the sender's word:
        // that would let a lookup failure invent a mailbox. Empty stays empty, and
        // the "nowhere to land" check downstream decides what that means.
        let (targets, routing) = select_target_devices(&[], Some("dev-a"));
        assert!(targets.is_empty());
        assert_eq!(routing, "unknown_device");
    }

    #[test]
    fn naming_the_only_device_is_still_a_narrowing_not_a_no_op() {
        // Single-device accounts are the common case and must take the `named` label,
        // otherwise the ratio the counter exists for reads as "nobody targets anything".
        let all = devices(&["dev-only"]);
        let (targets, routing) = select_target_devices(&all, Some("dev-only"));
        assert_eq!(targets, all);
        assert_eq!(routing, "named");
    }

    fn live(devices_online: &[&str], account: bool) -> construct_queue::LiveStreams {
        construct_queue::LiveStreams {
            devices: devices(devices_online),
            account,
        }
    }

    #[test]
    fn a_live_device_does_not_silence_its_sibling() {
        let all = devices(&["phone", "mac"]);
        let wake = wake_push(&all, &all, &live(&["mac"], true)).expect("the phone is offline");
        assert!(wake.reaches(Some("phone")));
        assert!(!wake.reaches(Some("mac")), "its stream already carries it");
        assert!(!wake.reaches(None), "somebody of the account is live");
    }

    #[test]
    fn a_copy_for_one_device_wakes_that_device_only() {
        let all = devices(&["phone", "mac"]);
        let wake =
            wake_push(&all, &devices(&["mac"]), &live(&[], true)).expect("the mac is offline");
        assert!(wake.reaches(Some("mac")));
        assert!(
            !wake.reaches(Some("phone")),
            "the phone sent it and has nothing to fetch"
        );
    }

    #[test]
    fn nobody_is_pushed_when_every_device_written_to_is_live() {
        let all = devices(&["phone", "mac"]);
        assert_eq!(wake_push(&all, &all, &live(&["phone", "mac"], true)), None);
        assert_eq!(
            wake_push(&all, &devices(&["mac"]), &live(&["mac"], true)),
            None
        );
    }

    #[test]
    fn a_row_that_names_no_device_of_the_account_follows_the_account() {
        let all = devices(&["phone"]);
        let quiet = wake_push(&all, &all, &live(&[], false)).expect("offline");
        assert!(quiet.reaches(Some("phone")));
        assert!(quiet.reaches(None));
        assert!(quiet.reaches(Some("a-removed-device")));

        // A device-less stream is live: the phone, which has none, still rings.
        let busy = wake_push(&all, &all, &live(&[], true)).expect("the phone is offline");
        assert!(busy.reaches(Some("phone")));
        assert!(!busy.reaches(None));
        assert!(!busy.reaches(Some("a-removed-device")));
    }

    #[test]
    fn a_failed_device_lookup_pushes_by_account() {
        let wake = wake_push(&[], &[], &live(&[], false)).expect("nobody is live");
        assert!(wake.reaches(Some("phone")));
        assert!(wake.reaches(None));
        assert_eq!(wake_push(&[], &[], &live(&[], true)), None);
    }
}
