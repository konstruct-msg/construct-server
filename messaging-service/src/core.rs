use std::sync::Arc;

use uuid::Uuid;

use crate::context::MessagingServiceContext;
use crate::notification_context::NotificationServiceContext;
use crate::notification_core::WakePush;
use construct_error::AppError;
use construct_message::MessageEnvelope;
use construct_metrics::{
    MESSAGE_DELIVERY_TIME, MESSAGES_SENT_TOTAL, MSG_DELIVERY_ROUTING_TOTAL,
    MSG_MAILBOX_WRITE_TOTAL, MSG_PUSH_SKIPPED_ONLINE_TOTAL, record_abuse_fail_open,
};
use construct_queue::{LiveStreams, MailboxCommit, MailboxReceipt, SealedMailboxScope};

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

/// Look up active device IDs for a recipient.
/// Returns an empty Vec on error so callers fall back to the user-level stream.
pub(crate) async fn fetch_recipient_device_ids_for_user(
    db_pool: &construct_db::DbPool,
    recipient_id: &str,
) -> Vec<String> {
    let Ok(uid) = Uuid::parse_str(recipient_id) else {
        return vec![];
    };
    match construct_db::get_active_device_ids(db_pool, &uid).await {
        Ok(devices) => devices,
        Err(e) => {
            tracing::warn!(
                error = %e,
                recipient_hash = %construct_config::log_id(recipient_id),
                "Failed to fetch recipient devices for fan-out",
            );
            vec![]
        }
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
        db_pool: &construct_db::DbPool,
        recipient_id: &str,
    ) -> Vec<String> {
        match self {
            Self::Known(devices) => devices,
            Self::LookUp => fetch_recipient_device_ids_for_user(db_pool, recipient_id).await,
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

/// Dispatch a pre-built MessageEnvelope to the recipient's Redis offline stream.
///
/// Used by the gRPC path where the envelope is constructed without going
/// through `EncryptedMessage` deserialization.
///
/// `targets` says whether the caller already read the recipient's active devices for its own
/// answer; see [`DeviceTargets`].
pub async fn dispatch_envelope(
    app_context: &MessagingServiceContext,
    envelope: MessageEnvelope,
    notification_context: Option<Arc<NotificationServiceContext>>,
    targets: DeviceTargets,
) -> Result<(), AppError> {
    dispatch(app_context, envelope, notification_context, targets, None)
        .await
        .map(|_| ())
}

/// Dispatch sealed ciphertext after admission, without a sender identity or a separate replay claim.
pub(crate) async fn dispatch_sealed_envelope(
    context: &MessagingServiceContext,
    envelope: MessageEnvelope,
    targets: DeviceTargets,
    scope: Option<SealedMailboxScope>,
) -> Result<String, AppError> {
    dispatch(
        context,
        envelope,
        context.notification_context.clone(),
        targets,
        scope,
    )
    .await
}

async fn dispatch(
    app_context: &MessagingServiceContext,
    envelope: MessageEnvelope,
    notification_context: Option<Arc<NotificationServiceContext>>,
    targets: DeviceTargets,
    sealed_scope: Option<SealedMailboxScope>,
) -> Result<String, AppError> {
    let t_start = std::time::Instant::now();
    let redactor = &app_context.config.logging.redactor;
    let message_id = &envelope.message_id;
    let sender_id = &envelope.sender_id;
    let recipient_id = &envelope.recipient_id;

    // Idempotency: reject duplicate message_ids (client retry with same UUID).
    // Receipt and control envelopes are excluded — they are server-generated.
    use construct_message::MessageType;
    let is_user_message = matches!(
        envelope.message_type,
        MessageType::DirectMessage | MessageType::MLSMessage | MessageType::SenderSync
    );
    let dedup_key = construct_queue::MessageDedupKey::new(
        sender_id,
        recipient_id,
        envelope.recipient_device.as_deref(),
        message_id,
    );

    // A fast path only. Redis checks again while committing the mailbox write, so concurrent
    // dispatches don't rely on this read; a written message that still owes a push is not a
    // duplicate here.
    if is_user_message {
        let mut conn = app_context.redis_conn.clone();
        match construct_queue::is_message_duplicate(&mut conn, &dedup_key).await {
            Ok(true) => {
                tracing::debug!(
                    message_id = %message_id,
                    "Duplicate message_id — skipping (idempotent retry)",
                );
                construct_metrics::MSG_DEDUP_HIT_TOTAL
                    .with_label_values(&["dispatch"])
                    .inc();
                return Ok(envelope.message_id);
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(error = %e, "Failed to check dedup key — proceeding anyway");
                record_abuse_fail_open("dispatch_dedup");
            }
        }
    }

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
                return Ok(envelope.message_id);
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

    let active_devices = targets.resolve(&app_context.db_pool, recipient_id).await;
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
    let announce = push_announces(sender_id, recipient_id);
    let receipt = match sealed_scope {
        Some(scope) => Some(MailboxReceipt::Sealed(scope)),
        None => is_user_message.then_some(MailboxReceipt::Identified(dedup_key)),
    };
    let t_lock = std::time::Instant::now();
    let mut queue = app_context.queue.lock().await;
    let commit = match &receipt {
        Some(receipt) => {
            queue
                .commit_to_device_streams(
                    recipient_id,
                    &device_ids,
                    &envelope,
                    receipt,
                    notification_context.is_some(),
                )
                .await
        }
        None => queue
            .write_message_to_device_streams(recipient_id, &device_ids, &envelope)
            .await
            .map(MailboxCommit::Written),
    }
    .map_err(|e| AppError::Internal(format!("Failed to deliver message: {e}")))?;
    drop(queue);
    let push = |wake, owed_by| {
        push_wake(
            app_context,
            notification_context,
            recipient_id,
            announce,
            wake,
            owed_by,
        );
    };
    let writes = match commit {
        MailboxCommit::Written(writes) => writes,
        MailboxCommit::Replay { push_owed } => {
            if sealed_scope.is_some() {
                tracing::debug!("sealed sender: delivery_tag replay — dropping silently");
            } else {
                construct_metrics::MSG_DEDUP_HIT_TOTAL
                    .with_label_values(&["dispatch"])
                    .inc();
            }
            if push_owed {
                // The call that wrote the message never confirmed its push: Redis lost the reply,
                // or the process died. Who is listening is asked again, not remembered.
                tracing::info!("Retry of a written message whose push was not confirmed");
                let mut conn = app_context.redis_conn.clone();
                let live = construct_queue::read_live_streams(&mut conn, recipient_id, &device_ids)
                    .await
                    .unwrap_or_else(|e| {
                        tracing::warn!(error = %e, "Presence unreadable — pushing as offline");
                        LiveStreams::default()
                    });
                push(wake_push(&active_devices, &device_ids, &live), receipt);
            }
            return Ok(envelope.message_id);
        }
    };
    let message_id = writes.resumed_message_id.as_deref().unwrap_or(message_id);
    if writes.appended_user {
        MSG_MAILBOX_WRITE_TOTAL.with_label_values(&["user"]).inc();
    }
    if writes.appended_devices != 0 {
        MSG_MAILBOX_WRITE_TOTAL
            .with_label_values(&["device"])
            .inc_by(writes.appended_devices as u64);
    }

    // Presence is read inside the fan-out pipeline, after the writes, so it observes the
    // subscription an active MessageStream holds on this (or another) instance. A failed read is
    // offline: fail-open, the wake push is still sent.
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
    let wake = wake_push(&active_devices, &writes.written_devices, &writes.live);
    if wake.is_none() {
        MSG_PUSH_SKIPPED_ONLINE_TOTAL.inc();
        tracing::debug!(
            recipient_hash = %redactor.id(recipient_id),
            message_id = %message_id,
            "Skipping push — every device written to has a live MessageStream"
        );
    }
    push(wake, receipt.filter(|_| writes.push_owed));

    Ok(writes.resumed_message_id.unwrap_or(envelope.message_id))
}

/// Push the devices that have to be woken, in the background, and settle the receipt that says
/// so. A push that could not be attempted leaves its receipt owing: the sender's retry, if there
/// is one, pushes again.
fn push_wake(
    app_context: &MessagingServiceContext,
    notification_context: Option<Arc<NotificationServiceContext>>,
    recipient_id: &str,
    announce: bool,
    wake: Option<WakePush>,
    owed_by: Option<MailboxReceipt>,
) {
    let Some(ctx) = notification_context else {
        return;
    };
    if wake.is_none() && owed_by.is_none() {
        return;
    }
    let recipient = recipient_id.to_owned();
    let mut conn = app_context.redis_conn.clone();
    tokio::spawn(async move {
        if let Some(wake) = wake {
            let Ok(user_id) = Uuid::parse_str(&recipient) else {
                return;
            };
            let input = crate::notification_core::SendBlindNotificationInput {
                user_id,
                badge_count: None,
                activity_type: Some("new_message".to_string()),
                conversation_id: None,
                announce,
                audience: crate::notification_core::PushAudience::Wake(wake),
            };
            match crate::notification_core::send_blind_notification(&ctx, input).await {
                Ok(_) => tracing::debug!("Blind notification sent via embedded APNs"),
                Err(e) => {
                    tracing::warn!(error = %e, "Failed to send blind notification (non-critical)");
                    return;
                }
            }
        }
        if let Some(receipt) = owed_by
            && let Err(e) = receipt.settle(&mut conn).await
        {
            tracing::warn!(error = %e, "Push not confirmed on its receipt — a retry pushes again");
        }
    });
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
        // `fetch_recipient_device_ids_for_user` returns an empty vec both for a DB error and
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
