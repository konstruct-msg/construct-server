use std::sync::Arc;

use crate::context::MessagingServiceContext;
use crate::core;
use crate::spent_tag::{DeliveryTagStatus, check_and_mark_delivery_tag, unmark_delivery_tag};
use construct_server_shared::shared::proto::services::v1 as proto;

/// Privacy Pass redemption rejected under `enforce` mode.
///
/// Carried as a typed error inside `anyhow::Error` so RPC handlers can downcast and
/// map it to `FAILED_PRECONDITION` with the stable message `privacy_pass:{label}`
/// instead of a blanket internal error. Clients key off that prefix to force a wallet
/// replenish and retry the sealed send once — and must NEVER downgrade to an
/// identified send (otherwise the server could deanonymize a sender on demand by
/// rejecting its tokens). See construct-docs
/// decisions/sealed-sender-anti-abuse-economics.md.
#[derive(Debug)]
pub(crate) struct TokenRejected {
    pub(crate) label: &'static str,
}

impl std::fmt::Display for TokenRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "privacy_pass:{}", self.label)
    }
}

impl std::error::Error for TokenRejected {}

/// The order position a delivered copy carries, so the recipient sorts the message where the
/// sender's acknowledgement put it. `None` for an entry stored before positions existed: the client
/// then uses its own fallback key.
///
/// Only the position: `delivery_attempts` and `processing_server_id` stay unset, as they always
/// were — nothing reads them, and the server's identity is not the client's business.
pub(crate) fn server_metadata(
    position: Option<construct_message::OrderPosition>,
) -> Option<construct_server_shared::shared::proto::core::v1::ServerMetadata> {
    position.map(
        |position| construct_server_shared::shared::proto::core::v1::ServerMetadata {
            message_number: 0,
            server_timestamp: position.server_ms,
            ..Default::default()
        },
    )
}

/// Convert MessageEnvelope to proto Envelope
pub(crate) fn convert_envelope_to_proto(
    envelope: construct_server_shared::message::types::MessageEnvelope,
) -> anyhow::Result<construct_server_shared::shared::proto::core::v1::Envelope> {
    use construct_server_shared::message::types::MessageType;
    use construct_server_shared::shared::proto::core::v1 as core;

    // Sealed sender — reconstruct SealedSenderEnvelope, hide sender from proto.
    if envelope.is_sealed_sender {
        let sealed_inner_bytes = envelope.sealed_inner.unwrap_or_default();

        return Ok(core::Envelope {
            sender: None, // anonymous — server does not know sender
            sender_device: None,
            recipient: Some(core::UserId {
                user_id: envelope.recipient_id,
                domain: None,
                display_name: None,
            }),
            recipient_device: None,
            content_type: core::ContentType::E2eeSignal.into(),
            message_id_type: Some(core::envelope::MessageIdType::MessageId(
                envelope.message_id,
            )),
            timestamp: envelope.timestamp,
            ttl: 0,
            priority: core::MessagePriority::Normal.into(),
            encrypted_payload: vec![],
            conversation_id: String::new(),
            server_metadata: server_metadata(envelope.order_position),
            client_metadata: None,
            forwarding_path: vec![],
            ephemeral_seconds: None,
            reactions: vec![],
            mentions: vec![],
            sealed_sender: Some(core::SealedSenderEnvelope {
                recipient_server: String::new(),
                sealed_inner: sealed_inner_bytes,
                forwarding_token: vec![],
                timestamp: 0,
            }),
        });
    }

    // Map MessageType → proto ContentType so clients can detect control messages
    // (SESSION_RESET, END_SESSION, KEY_SYNC) without trying to decrypt them.
    // If proto_content_type is set (new path), use it directly — preserves the exact
    // content_type the sender specified (e.g. SESSION_RESET_INIT=24, SENDER_SYNC=23).
    let content_type = if let Some(ct) = envelope.proto_content_type {
        core::ContentType::try_from(ct).unwrap_or(core::ContentType::E2eeSignal)
    } else {
        // Legacy fallback for envelopes without proto_content_type
        match envelope.message_type {
            MessageType::ControlMessage => {
                match std::str::from_utf8(&envelope.encrypted_payload).unwrap_or("") {
                    "SESSION_RESET" | "END_SESSION" => core::ContentType::SessionReset,
                    "KEY_SYNC" => core::ContentType::KeySync,
                    _ => core::ContentType::E2eeSignal,
                }
            }
            _ => core::ContentType::E2eeSignal,
        }
    };

    // For control messages, send empty payload — the ASCII type label is NOT
    // ciphertext and must not be passed to the decryption layer.
    // E2EE path: encrypted_payload is already raw ciphertext bytes (dual-deser
    // normalized legacy base64 strings on read).
    let payload_bytes = match content_type {
        core::ContentType::SessionReset | core::ContentType::KeySync => vec![],
        _ => envelope.encrypted_payload,
    };

    Ok(core::Envelope {
        sender: Some(core::UserId {
            user_id: envelope.sender_id,
            domain: None,
            display_name: None,
        }),
        sender_device: None,
        recipient: Some(core::UserId {
            user_id: envelope.recipient_id,
            domain: None,
            display_name: None,
        }),
        recipient_device: None,
        content_type: content_type.into(),
        message_id_type: Some(core::envelope::MessageIdType::MessageId(
            envelope.message_id,
        )),
        timestamp: envelope.timestamp,
        ttl: 0,
        priority: core::MessagePriority::Normal.into(),
        encrypted_payload: payload_bytes,
        // conversation_id is intentionally empty: it is server-visible metadata
        // and must not carry E2E semantics. See envelope.proto for details.
        conversation_id: String::new(),
        server_metadata: server_metadata(envelope.order_position),
        client_metadata: None,
        forwarding_path: vec![],
        ephemeral_seconds: None,
        reactions: vec![],
        mentions: vec![],
        sealed_sender: None,
    })
}

/// What the token gate does about one redemption outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenGateAction {
    /// The envelope proceeds and the outcome is what the policy expects.
    Deliver,
    /// The envelope is refused; the client replenishes and retries once.
    Reject,
    /// The envelope proceeds because the gate could not run at all. Distinct from
    /// `Deliver` so the skip is metered rather than looking like an ordinary pass.
    DeliverUnchecked,
}

/// Decide what `policy` does about `result`.
///
/// ── "Cannot check" is not "invalid" ─────────────────────────────────────────────
/// The spent-nonce set lives in Redis, and Redis is one container. Until 2026-09-13
/// `RedisError` took the same branch as a forged token, so a Redis outage refused every
/// sealed send — which is all ordinary messaging, because `StealthSendRecovery` forbids
/// falling back to an identified send and is right to: a server that can force identified
/// sends by rejecting tokens can deanonymise any sender on demand.
///
/// It was worse than an outage. Each rejection makes the client call
/// `BlindTokenService.forceReplenish()`, which clears both back-off timers and fetches a
/// new batch, so a degraded backend answered every failed send with extra load on the
/// issuer path. And it handed anyone who could degrade Redis a way to stop delivery
/// entirely, which is a larger prize than anything the token gate protects.
///
/// So unavailability degrades: the envelope is delivered, the skip is metered, and
/// `SealedDoorTokenCheckDegraded` fires. What is given up for the length of the outage is
/// real and worth naming — a token can be double-spent, and an envelope carrying none at
/// all passes. That is the cheaper half of the trade. The expensive half was handing an
/// attacker a messaging kill switch in exchange for it.
///
/// `NotConfigured` deliberately does NOT degrade: it means this instance has no issuer
/// key, which in production cannot happen past boot (`load_required_hex_secret` is
/// required there), so it is a deployment error and refusing loudly is how it is found.
pub(crate) fn token_gate_action(
    policy: construct_config::StealthTokenPolicy,
    result: crate::token_redeem::TokenRedeemResult,
) -> TokenGateAction {
    use crate::token_redeem::TokenRedeemResult as R;
    use construct_config::StealthTokenPolicy as P;

    if result.is_accept() {
        return TokenGateAction::Deliver;
    }
    match (policy, result) {
        // Off never reaches here (the caller skips the whole block), but a policy that
        // rejects under Off would be a surprising thing to leave expressible.
        (P::Off, _) => TokenGateAction::Deliver,
        (_, R::RedisError) => TokenGateAction::DeliverUnchecked,
        (P::Enforce, _) => TokenGateAction::Reject,
        (P::Warn, _) => TokenGateAction::Deliver,
    }
}

/// Route a SealedSenderEnvelope:
///  - Cross-server (recipient_server ≠ ours): forward via FederationClient
///  - Local (same server or empty): parse SealedInner → deliver to recipient_user_id
pub(crate) async fn dispatch_sealed_sender(
    context: &Arc<MessagingServiceContext>,
    sealed: construct_server_shared::shared::proto::core::v1::SealedSenderEnvelope,
) -> anyhow::Result<proto::SendMessageResponse> {
    use construct_server_shared::federation::FederationClient;
    use construct_server_shared::message::types::MessageEnvelope;
    use construct_server_shared::shared::proto::core::v1 as proto_core;
    use prost::Message;

    let our_domain = &context.config.federation.instance_domain;
    let message_id = uuid::Uuid::new_v4().to_string();

    // Cross-server: forward sealed_inner opaquely to recipient server
    if !sealed.recipient_server.is_empty() && sealed.recipient_server != *our_domain {
        let target = &sealed.recipient_server;
        let client = match &context.server_signer {
            Some(signer) => FederationClient::new_with_signer(signer.clone(), our_domain.clone()),
            None => FederationClient::new(),
        };

        client
            .send_sealed_message(target, &message_id, &sealed.sealed_inner, sealed.timestamp)
            .await
            .map_err(|e| anyhow::anyhow!("Sealed sender federation failed to {}: {}", target, e))?;

        // The recipient's server places the message for its recipient; this position orders it
        // only among the sender's own sends here.
        let position = core::stamp_order_position();
        return Ok(proto::SendMessageResponse {
            message_id,
            message_number: 0,
            server_timestamp: position.server_ms,
            success: true,
            error: None,
            attempt_id: None,
            // The recipient's server holds its tags; this one has nothing to say.
            intake_verdict: proto::IntakeVerdict::Unspecified as i32,
            // Nor does this one hold the recipient's devices.
            recipient_active_devices: Vec::new(),
        });
    }

    // Local delivery: decode SealedInner to get recipient_user_id
    let sealed_inner = proto_core::SealedInner::decode(sealed.sealed_inner.as_ref())
        .map_err(|e| anyhow::anyhow!("Failed to decode SealedInner: {}", e))?;

    let recipient_address = sealed_inner.recipient_user_id.clone();
    if recipient_address.is_empty() {
        anyhow::bail!("SealedInner.recipient_user_id is required");
    }

    use construct_config::StealthTokenPolicy;
    let policy = context.config.messaging.stealth_token_policy;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // A key address names the recipient's account by its recovery key (`RouteId::of_account`).
    // Resolve it to the internal UUID, then keep all delivery and recipient-bound credential
    // logic UUID-based.
    let addressed_by_key = recipient_address.starts_with("ed25519:");
    // A key no account here has is charged and answered as one an account has (todo/266): the
    // intake check and the token gate below run against the address itself, a keyspace nobody
    // publishes to and nobody is delivered to, and only then is the envelope dropped. Until
    // 2026-11-08 it left before the gate, so under `enforce` a send without a token was refused
    // for a key with an account and accepted for one without — whether a key has an account,
    // answered for free.
    let (recipient_id, no_account_for_key) = if addressed_by_key {
        let parsed = construct_server_shared::UserId::parse(&recipient_address)
            .map_err(|e| anyhow::anyhow!("Invalid sealed recipient address: {e}"))?;
        let Some(route_id) = parsed.route_id() else {
            anyhow::bail!("Sealed recipient address did not produce a route_id");
        };
        match construct_db::get_user_by_route_id(&context.db_pool, route_id.as_str()).await? {
            Some(recipient) => {
                construct_metrics::MSG_SEALED_KEY_ADDRESS_TOTAL
                    .with_label_values(&["resolved"])
                    .inc();
                (recipient.id.to_string(), false)
            }
            None => {
                construct_metrics::MSG_SEALED_KEY_ADDRESS_TOTAL
                    .with_label_values(&["unresolved"])
                    .inc();
                (recipient_address, true)
            }
        }
    } else {
        (recipient_address, false)
    };

    // ── Privacy Pass token redemption (stealth-sealed-sender-v2 Phase 1) ───
    // Redeem before the delivery-tag check and dispatch. The existing retry contract spends a
    // fresh token on each attempt (decisions/sealed-sender-anti-abuse-economics.md): even a
    // failed write does not refund a nonce. t2 in sealed_matrix_tests holds this ordering.
    // What the sender is told about its intake tag. Unspecified while the policy is off: no
    // check runs, and a client must not read silence as a verdict on its key.
    let mut intake_verdict = proto::IntakeVerdict::Unspecified;
    if policy != StealthTokenPolicy::Off {
        let mode_label = match policy {
            StealthTokenPolicy::Warn => "warn",
            StealthTokenPolicy::Enforce => "enforce",
            StealthTokenPolicy::Off => unreachable!(),
        };

        construct_metrics::STEALTH_SEALED_LOCAL_TOTAL.inc();

        // ── Intake credential, checked before anything is charged ─────────────
        // A token per sealed envelope charges the same for a stranger's first contact and for
        // the four-hundredth message between two people who have been talking for a year —
        // measured 2026-09-11, delivery receipts alone were 36–38% of all spend, and they are
        // spent by the person who was *written to*. An envelope carrying a credential the
        // recipient issued owes nothing, so this runs first and the whole redemption below is
        // skipped. See construct-docs/decisions/contact-traffic-is-vouched-not-purchased.md.
        //
        // Anything other than a match falls through to the token path, which is exactly what
        // the envelope would have done before this existed. A credential is a discount, never
        // a requirement, so a wrong one cannot be a delivery failure on its own.
        let intake = {
            let mut conn = context.redis_conn.clone();
            crate::intake::check_intake_credential(
                &mut conn,
                context.token_enc_static_secret.as_ref(),
                &sealed_inner.intake_tag_sealed,
                &recipient_id,
                now_unix,
            )
            .await
        };
        construct_metrics::MSG_INTAKE_CHECK_TOTAL
            .with_label_values(&[intake.as_label()])
            .inc();
        if let Some(reason) = intake.unrecognised_reason() {
            construct_metrics::MSG_INTAKE_UNRECOGNISED_TOTAL
                .with_label_values(&[reason.as_label()])
                .inc();
        }
        intake_verdict = intake.verdict();

        if intake.owes_token() {
            let has_token =
                !sealed_inner.token_nonce.is_empty() && !sealed_inner.token_bytes.is_empty();
            construct_metrics::STEALTH_TOKEN_PRESENT_TOTAL
                .with_label_values(&[if has_token { "present" } else { "absent" }])
                .inc();

            let mut conn = context.redis_conn.clone();
            // Logical-message unit: `token_spend_id` shared across multi-chunk wire
            // envelopes so one Privacy Pass token pays for the whole set (album /
            // large body), not one token per chunk. The unit is bound to
            // `recipient_user_id` so a client-chosen spend_id cannot cover
            // envelopes to other users (TOKEN_SPEND_UNIT_RECIPIENT_BINDING_SPEC).
            // Empty spend_id = legacy per-envelope redemption.
            let result = crate::token_redeem::redeem_token_checked(
                &mut conn,
                context.token_issuer_key.as_ref(),
                context.token_enc_static_secret.as_ref(),
                &sealed_inner.token_nonce,
                &sealed_inner.token_bytes,
                &sealed_inner.token_spend_id,
                &recipient_id,
            )
            .await;

            let result_label = result.as_label();
            construct_metrics::STEALTH_TOKEN_CHECK_TOTAL
                .with_label_values(&[mode_label, result_label])
                .inc();

            match token_gate_action(policy, result) {
                TokenGateAction::Reject => {
                    tracing::warn!(
                        result = result_label,
                        "sealed sender: Privacy Pass token redemption failed — rejecting (enforce mode)"
                    );
                    return Err(anyhow::Error::new(TokenRejected {
                        label: result_label,
                    }));
                }
                TokenGateAction::DeliverUnchecked => {
                    construct_metrics::record_abuse_fail_open("stealth_token");
                    tracing::error!(
                        mode = mode_label,
                        "sealed sender: Privacy Pass state store unreachable — delivering without a token check"
                    );
                }
                TokenGateAction::Deliver => {
                    if !result.is_accept() {
                        tracing::info!(
                            result = result_label,
                            "sealed sender: Privacy Pass token redemption failed — allowing (warn mode)"
                        );
                    } else if policy == StealthTokenPolicy::Warn
                        && result == crate::token_redeem::TokenRedeemResult::Ok
                    {
                        // Success-path visibility for the warn-mode validation window: confirms
                        // the client→server VOPRF round-trip works end-to-end (first redemption of
                        // a real client token). unit_covered is silent (expected for multi-chunk
                        // follow-ups).
                        tracing::info!(
                            "sealed sender: Privacy Pass token redeemed OK (warn-mode validation)"
                        );
                    }
                }
            }
        } // if intake.owes_token()
    }

    if no_account_for_key {
        // Paid for, and answered as an account with no device named would be: accepted, the
        // verdict the check above gave, no devices. Dropped: there is no mailbox to write to.
        // A position like a delivery's, from the same counter.
        let position = core::stamp_order_position();
        return Ok(proto::SendMessageResponse {
            message_id,
            message_number: 0,
            server_timestamp: position.server_ms,
            success: true,
            error: None,
            attempt_id: None,
            intake_verdict: intake_verdict as i32,
            recipient_active_devices: Vec::new(),
        });
    }

    // The one device this envelope was encrypted for, when the sender named it.
    // Empty means "every active device of the recipient", which is what every sealed
    // envelope meant before the field existed — and why a second device in one account
    // received ciphertext it could not decrypt and a certificate it could not unseal.
    // Same normaliser as the unsealed ingress path — one rule, one place.
    let recipient_device = core::normalize_device_id(&sealed_inner.recipient_device);

    // Read before the replay check: a replay must read exactly like a delivery, and past this point
    // the recipient is a UUID whether or not it was addressed by one.
    let active_devices =
        core::fetch_recipient_device_ids_for_user(&context.db_pool, &recipient_id).await;
    let names_a_device_of_recipient = addressed_by_key
        && core::names_a_device_of(
            &context.db_pool,
            &recipient_id,
            recipient_device.as_deref(),
            &active_devices,
        )
        .await;
    // Dispatch routes to this same list, so it is handed over instead of the account being asked
    // again for it a few lines later (see `DeviceTargets`). Taken before the answer consumes it.
    let dispatch_targets = core::DeviceTargets::Known(active_devices.clone());
    let recipient_active_devices = core::reported_active_devices(
        addressed_by_key,
        names_a_device_of_recipient,
        active_devices,
    );

    // ── Delivery-tag anti-replay (two-layer) ───────────────────────────────
    // SealedInner.delivery_tag is a per-message random nonce (32 bytes).
    // We check it against:
    //   • exact cache (5 min)  — no false positives, catches recent replays
    //   • seen cache  (24 h)   — long-term dedup (exact keys, not probabilistic)
    //
    // If the tag was already seen we return success without re-delivering —
    // this is intentional: legitimate retries get an idempotent "OK" and
    // replay attackers learn nothing (same response either way).
    //
    // Fail-open on Redis error so a Redis outage cannot silently drop messages.
    if !sealed_inner.delivery_tag.is_empty() {
        let mut conn = context.redis_conn.clone();
        match check_and_mark_delivery_tag(&mut conn, &sealed_inner.delivery_tag).await {
            Ok(DeliveryTagStatus::New) => {
                // First time we see this tag — proceed to delivery.
            }
            Ok(status) => {
                tracing::warn!(
                    tag_prefix = %hex::encode(&sealed_inner.delivery_tag[..4.min(sealed_inner.delivery_tag.len())]),
                    status = ?status,
                    "sealed sender: delivery_tag replay — dropping silently"
                );
                // A fresh position, not the first send's: the first one's would be older than any
                // position a delivery is answered with now, and tell the replay apart.
                let position = core::stamp_order_position();
                return Ok(proto::SendMessageResponse {
                    message_id: uuid::Uuid::new_v4().to_string(),
                    message_number: 0,
                    server_timestamp: position.server_ms,
                    success: true,
                    error: None,
                    attempt_id: None,
                    // Same answer as the first send of this envelope got: a replay must read
                    // exactly like a delivery.
                    intake_verdict: intake_verdict as i32,
                    recipient_active_devices,
                });
            }
            Err(e) => {
                // Fail-open: Redis unavailable → deliver the message, log the error.
                tracing::error!(
                    error = %e,
                    "delivery_tag cache unavailable — delivering without replay check"
                );
                construct_metrics::record_abuse_fail_open("delivery_tag");
            }
        }
    } else {
        construct_metrics::MSG_SEALED_DELIVERY_TAG_MISSING_TOTAL.inc();
    }

    // Keep the exact received bytes; the decoded view is only for routing and checks.
    let msg_envelope = MessageEnvelope::from_sealed_sender(
        message_id.clone(),
        recipient_id,
        recipient_device,
        sealed.sealed_inner,
    );

    let dispatched = core::dispatch_envelope(
        context,
        msg_envelope,
        context.notification_context.clone(),
        dispatch_targets,
    )
    .await;
    let position = match dispatched {
        Ok(position) => position,
        Err(e) => {
            if !sealed_inner.delivery_tag.is_empty() {
                let mut conn = context.redis_conn.clone();
                if let Err(unmark_err) =
                    unmark_delivery_tag(&mut conn, &sealed_inner.delivery_tag).await
                {
                    tracing::error!(
                    error = %unmark_err,
                    "delivery_tag unmark after dispatch failure failed — retry may no-op"
                    );
                }
            }
            return Err(e);
        }
    };

    Ok(proto::SendMessageResponse {
        message_id,
        message_number: 0,
        server_timestamp: position.server_ms,
        success: true,
        error: None,
        attempt_id: None,
        intake_verdict: intake_verdict as i32,
        recipient_active_devices,
    })
}

#[cfg(test)]
mod tests {
    use super::{TokenGateAction, token_gate_action};
    use crate::token_redeem::TokenRedeemResult as R;
    use construct_config::StealthTokenPolicy as P;

    const ALL_RESULTS: [R; 9] = [
        R::Ok,
        R::UnitCovered,
        R::MissingToken,
        R::DecryptFailed,
        R::InvalidToken,
        R::DoubleSpent,
        R::UnitExhausted,
        R::RedisError,
        R::NotConfigured,
    ];

    /// The whole point of this change: an unreachable state store must not read as a
    /// forged token. Before 2026-09-13 these two took the same branch, and the cost was
    /// that one Redis outage refused every sealed send in the system.
    #[test]
    fn enforce_refuses_a_bad_token_but_not_an_unreachable_redis() {
        assert_eq!(
            token_gate_action(P::Enforce, R::InvalidToken),
            TokenGateAction::Reject
        );
        assert_eq!(
            token_gate_action(P::Enforce, R::RedisError),
            TokenGateAction::DeliverUnchecked
        );
    }

    /// Every way a token can be *wrong* is still refused under enforce. Listed one by one
    /// rather than as "everything else", so adding a variant that should be refused and
    /// forgetting it here shows up as a missing line instead of passing by default.
    #[test]
    fn enforce_refuses_every_rejection_reason() {
        for result in [
            R::MissingToken,
            R::DecryptFailed,
            R::InvalidToken,
            R::DoubleSpent,
            R::UnitExhausted,
        ] {
            assert_eq!(
                token_gate_action(P::Enforce, result),
                TokenGateAction::Reject,
                "{} must still be refused under enforce",
                result.as_label()
            );
        }
    }

    /// A missing issuer key is a deployment error, not an outage — it cannot happen past
    /// boot in production, so refusing loudly is how it gets found. Degrading it would
    /// mean a deploy could silently turn the gate off for good.
    #[test]
    fn a_missing_issuer_key_is_not_treated_as_an_outage() {
        assert_eq!(
            token_gate_action(P::Enforce, R::NotConfigured),
            TokenGateAction::Reject
        );
    }

    /// Degradation is about *availability*, not about relaxing warn. Under warn nothing is
    /// refused either way, but the unavailable case must still be distinguishable, because
    /// that is what the metric and the alert are keyed on.
    #[test]
    fn warn_delivers_everything_but_still_names_the_unchecked_case() {
        for result in ALL_RESULTS {
            let action = token_gate_action(P::Warn, result);
            assert_ne!(
                action,
                TokenGateAction::Reject,
                "warn must never refuse ({})",
                result.as_label()
            );
        }
        assert_eq!(
            token_gate_action(P::Warn, R::RedisError),
            TokenGateAction::DeliverUnchecked,
            "an unchecked delivery under warn is still unchecked, and must be metered as such"
        );
    }

    /// An accepted token is an ordinary delivery under every policy — never the metered
    /// `DeliverUnchecked`, or the fail-open counter would count normal traffic and the
    /// alert built on it would be noise.
    #[test]
    fn an_accepted_token_is_never_reported_as_unchecked() {
        for policy in [P::Off, P::Warn, P::Enforce] {
            for result in [R::Ok, R::UnitCovered] {
                assert_eq!(
                    token_gate_action(policy, result),
                    TokenGateAction::Deliver,
                    "{} under {:?} must be a plain delivery",
                    result.as_label(),
                    policy
                );
            }
        }
    }

    #[test]
    fn off_refuses_nothing() {
        for result in ALL_RESULTS {
            assert_ne!(token_gate_action(P::Off, result), TokenGateAction::Reject);
        }
    }
}

#[cfg(test)]
mod order_position_tests {
    use super::convert_envelope_to_proto;
    use crate::core::position_for_retry;
    use construct_message::{MessageEnvelope, OrderPosition};
    use construct_queue::Dispatched;

    const POSITION: OrderPosition = OrderPosition {
        server_ms: 1_797_076_502_546,
    };

    fn identified() -> MessageEnvelope {
        MessageEnvelope::new_direct_message(
            "m".into(),
            uuid::Uuid::new_v4().to_string(),
            uuid::Uuid::new_v4().to_string(),
            vec![0; 32],
            0,
            b"c".to_vec(),
            String::new(),
        )
    }

    fn sealed() -> MessageEnvelope {
        MessageEnvelope::from_sealed_sender(
            "m".into(),
            uuid::Uuid::new_v4().to_string(),
            None,
            b"inner".to_vec(),
        )
    }

    /// Both delivered forms carry the stored position in `server_metadata`, the field every client
    /// reads first for its order key. Mutation: `server_metadata: None` in either builder.
    #[test]
    fn a_delivered_copy_carries_the_position_it_was_stored_with() {
        for mut envelope in [identified(), sealed()] {
            let sealed = envelope.is_sealed_sender;
            envelope.order_position = Some(POSITION);
            let metadata = convert_envelope_to_proto(envelope)
                .unwrap()
                .server_metadata
                .unwrap_or_else(|| panic!("sealed={sealed}: no server_metadata"));
            assert_eq!(
                metadata.server_timestamp, POSITION.server_ms,
                "sealed={sealed}"
            );
            assert_eq!(
                metadata.message_number, 0,
                "sealed={sealed}: no count of other messages"
            );
            assert_eq!(metadata.delivery_attempts, 0);
            assert_eq!(metadata.processing_server_id, None);
        }
    }

    /// An entry stored before positions existed is delivered without metadata, so the client
    /// falls back to its own key instead of sorting the message to the epoch.
    #[test]
    fn an_entry_without_a_position_is_delivered_without_metadata() {
        for envelope in [identified(), sealed()] {
            assert_eq!(
                convert_envelope_to_proto(envelope).unwrap().server_metadata,
                None
            );
        }
    }

    /// A retry of a committed send is answered with the first send's position, a first send with
    /// none (it takes its own), and a retry whose marker predates positions with a new one.
    /// Mutation: answer `Dispatched::Yes(Some(_))` with a fresh stamp.
    #[test]
    fn a_retry_is_answered_with_the_first_sends_position() {
        assert_eq!(position_for_retry(Dispatched::No), None);
        assert_eq!(
            position_for_retry(Dispatched::Yes(Some(POSITION))),
            Some(POSITION)
        );
        let fresh = position_for_retry(Dispatched::Yes(None)).expect("a retry is answered");
        assert!(fresh > POSITION, "a new position comes from the clock now");
    }
}
