use sha2::{Digest, Sha256};

/// Idempotency for one sender's delivery to one account/device. A client-selected message id
/// is never a reservation for other senders or for the other ciphertext copies of a message.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MessageDedupKey {
    legacy: String,
    scope: [u8; 32],
}

impl MessageDedupKey {
    /// Hash the existing routing fields with length prefixes so field boundaries are unambiguous.
    /// Empty and absent recipient devices both mean account-wide delivery.
    pub fn new(
        sender_id: &str,
        recipient_id: &str,
        recipient_device: Option<&str>,
        message_id: &str,
    ) -> Self {
        Self::from_scope(Self::scope_hash(
            sender_id,
            recipient_id,
            recipient_device,
            message_id,
        ))
    }

    fn from_scope(scope: [u8; 32]) -> Self {
        Self {
            legacy: format!("msg:dedup:v2:{}", hex::encode(scope)),
            scope,
        }
    }

    fn scope_hash(
        sender_id: &str,
        recipient_id: &str,
        recipient_device: Option<&str>,
        message_id: &str,
    ) -> [u8; 32] {
        let mut hash = Sha256::new();
        for field in [
            sender_id,
            recipient_id,
            recipient_device.unwrap_or(""),
            message_id,
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        hash.finalize().into()
    }

    /// Scoped string key for Redis before 7.4 and existing markers.
    pub fn as_str(&self) -> &str {
        &self.legacy
    }

    /// The prefix only distributes fields. No match is ever decided by a prefix.
    pub fn bucket(&self) -> String {
        format!("msg:dedup:h:{:02x}{:02x}", self.scope[0], self.scope[1])
    }

    pub fn field(&self) -> &[u8] {
        &self.scope
    }

    /// Same scope as the Redis key, without allocating its hex/string carrier for a local merge.
    pub(crate) fn scope_for_envelope(envelope: &construct_message::MessageEnvelope) -> [u8; 32] {
        Self::scope_hash(
            &envelope.sender_id,
            &envelope.recipient_id,
            envelope.recipient_device.as_deref(),
            &envelope.message_id,
        )
    }
}

/// What a committed dedup marker says about an earlier dispatch of the same scoped delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dispatched {
    /// No marker: this delivery has not been committed.
    No,
    /// A marker. The order position the first dispatch was given, so a retry is answered with the
    /// same place; `None` for a marker written before markers held positions (expires with
    /// `MESSAGE_DEDUP_TTL_SECS`).
    Yes(Option<construct_message::OrderPosition>),
}

// A hash field expires independently. Redis scripts are isolated but do not roll
// back on command errors. Check permissions before HSET and undo an unbounded
// field on expiry failure. Older Redis keeps writing the scoped string format.
static MARK: std::sync::LazyLock<redis::Script> = std::sync::LazyLock::new(|| {
    redis::Script::new(
        r#"
local field, us, ttl = ARGV[1], ARGV[2], ARGV[3]
if (redis.REDIS_VERSION_NUM or 0) < 0x70400 then
    return redis.call('SET', KEYS[2], 'us:' .. us, 'EX', ttl)
end
if not redis.acl_check_cmd('HEXPIRE', KEYS[1], ttl, 'FIELDS', 1, field)
    or not redis.acl_check_cmd('HDEL', KEYS[1], field) then
    return redis.error_reply('field expiry unavailable')
end
redis.call('HSET', KEYS[1], field, us)
local result = redis.pcall('HEXPIRE', KEYS[1], ttl, 'FIELDS', 1, field)
if result[1] ~= 1 then
    redis.call('HDEL', KEYS[1], field)
    return redis.error_reply('field expiry failed')
end
return 'OK'
"#,
    )
});

pub(super) async fn mark(
    conn: &mut redis::aio::ConnectionManager,
    key: &MessageDedupKey,
    position: construct_message::OrderPosition,
) -> anyhow::Result<()> {
    MARK.key(key.bucket())
        .key(key.as_str())
        .arg(key.field())
        .arg(position.as_micros())
        .arg(crate::MESSAGE_DEDUP_TTL_SECS)
        .invoke_async::<()>(conn)
        .await?;
    Ok(())
}

// One anonymous high-water mark per Redis primary. It survives messaging restarts and
// must be retained with the mailboxes. Even a failed dispatch can leave a gap here.
// Redis 7 preserves numeric command arguments. Lua tostring rounds epoch microseconds.
const ORDER_CLOCK: &str = "msg:order:us";
static LOOKUP: std::sync::LazyLock<redis::Script> = std::sync::LazyLock::new(|| {
    redis::Script::new(
        r#"
local function marker(index)
    local key = KEYS[index]
    if not key then return false end
    local us = redis.call('HGET', KEYS[index+1], ARGV[2])
    if us then return 'us:' .. us end
    local kind = redis.call('TYPE', key)['ok']
    if kind == 'none' then return false end
    if kind == 'string' then return redis.call('GET', key) end
    return ''
end
if ARGV[1] == 'read' then return marker(1) end

local prior = marker(2)
local t = redis.call('TIME')
local now = t[1] * 1000000 + t[2]
local last = tonumber(redis.call('GET', KEYS[1]) or '0')
local stamp = math.max(now, last + 1)
if stamp >= 9007199254740992 then return redis.error_reply('order clock overflow') end
redis.call('SET', KEYS[1], stamp)
return {prior, stamp}
"#,
    )
});

fn dispatched(marker: Option<String>) -> Dispatched {
    match marker {
        None => Dispatched::No,
        Some(marker) => Dispatched::Yes(construct_message::OrderPosition::from_marker(&marker)),
    }
}

/// Read-only unary retry check before charging quota. Any existing key counts as
/// committed, even if its type or value cannot supply the original position.
pub async fn dispatched_position(
    conn: &mut redis::aio::ConnectionManager,
    key: &MessageDedupKey,
) -> anyhow::Result<Dispatched> {
    Ok(dispatched(
        LOOKUP
            .key(key.as_str())
            .key(key.bucket())
            .arg("read")
            .arg(key.field())
            .invoke_async(conn)
            .await?,
    ))
}

/// Take a fresh position and optionally check the scoped marker in the same round trip.
/// A sealed replay needs a fresh position too. Only a confirmed mailbox write permits
/// the separate marker write. Passing no key never consults a marker.
pub async fn dispatch_position(
    conn: &mut redis::aio::ConnectionManager,
    key: Option<&MessageDedupKey>,
) -> anyhow::Result<(Dispatched, construct_message::OrderPosition)> {
    stamp(conn, ORDER_CLOCK, key).await
}

pub(super) async fn stamp(
    conn: &mut redis::aio::ConnectionManager,
    clock: &str,
    key: Option<&MessageDedupKey>,
) -> anyhow::Result<(Dispatched, construct_message::OrderPosition)> {
    let mut call = LOOKUP.key(clock);
    if let Some(key) = key {
        call.key(key.as_str())
            .key(key.bucket())
            .arg("stamp")
            .arg(key.field());
    }
    let (marker, us): (Option<String>, i64) = call.invoke_async(conn).await?;
    Ok((
        dispatched(marker),
        construct_message::OrderPosition::from_micros(us),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_merge_scope_keeps_the_existing_redis_key_bytes() {
        let mut envelope =
            construct_message::MessageEnvelope::new_key_sync("alice".into(), "bob".into());
        envelope.message_id = "message".into();
        envelope.recipient_device = Some("device".into());
        let scope = MessageDedupKey::scope_for_envelope(&envelope);
        let expected =
            "msg:dedup:v2:974bd5b58e642c745b90e4cefcc5f6ded73447dcc4f043548dce9e4a072ad2aa";
        assert_eq!(format!("msg:dedup:v2:{}", hex::encode(scope)), expected);
        assert_eq!(
            MessageDedupKey::new("alice", "bob", Some("device"), "message").as_str(),
            expected
        );
    }

    #[test]
    fn routing_fields_and_the_message_id_each_separate_deliveries() {
        let key = MessageDedupKey::new("alice", "bob", Some("device"), "message");
        for other in [
            MessageDedupKey::new("eve", "bob", Some("device"), "message"),
            MessageDedupKey::new("alice", "carol", Some("device"), "message"),
            MessageDedupKey::new("alice", "bob", Some("sibling"), "message"),
            MessageDedupKey::new("alice", "bob", None, "message"),
            MessageDedupKey::new("alice", "bob", Some("device"), "another"),
        ] {
            assert_ne!(key, other);
        }
        assert_eq!(
            MessageDedupKey::new("a", "b", None, "m"),
            MessageDedupKey::new("a", "b", Some(""), "m")
        );
        assert_ne!(
            MessageDedupKey::new("a:b", "c", None, "m"),
            MessageDedupKey::new("a", "b:c", None, "m")
        );
        assert_ne!(
            MessageDedupKey::new("ab", "c", None, "m"),
            MessageDedupKey::new("a", "bc", None, "m")
        );
    }
}

#[cfg(test)]
mod field_tests {
    use super::*;
    use construct_message::OrderPosition;

    // Colliding buckets must still behave like two independent keys. Shorten
    // one field alone and verify the other survives its expiry and a re-read.
    #[tokio::test]
    #[ignore = "requires Redis"]
    async fn dedup_fields_expire_independently() {
        let url = std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
        let mut conn = construct_redis::connect_manager(&url).await.unwrap();
        let version: u64 = redis::cmd("EVAL")
            .arg("return redis.REDIS_VERSION_NUM")
            .arg(0)
            .query_async(&mut conn)
            .await
            .unwrap();
        if version < 0x70400 {
            return;
        }
        let base = format!("field-test-{}", std::process::id());
        let a = MessageDedupKey::new(&base, "alice", None, "a");
        let mut scope = a.scope;
        scope[31] ^= 1;
        let b = MessageDedupKey::from_scope(scope);
        assert_eq!(a.bucket(), b.bucket());
        let p = OrderPosition::from_micros(1_800_000_000_000_999);
        let q = OrderPosition::from_micros(1_800_000_000_001_000);
        mark(&mut conn, &a, p).await.unwrap();
        mark(&mut conn, &b, q).await.unwrap();
        assert_eq!(
            dispatched_position(&mut conn, &a).await.unwrap(),
            Dispatched::Yes(Some(p))
        );
        let expired = redis::cmd("HEXPIRE")
            .arg(a.bucket())
            .arg(0)
            .arg("FIELDS")
            .arg(1)
            .arg(a.field())
            .query_async::<Vec<i64>>(&mut conn)
            .await
            .unwrap();
        assert_eq!(expired, vec![2]);
        assert_eq!(
            dispatched_position(&mut conn, &a).await.unwrap(),
            Dispatched::No
        );
        assert_eq!(
            dispatched_position(&mut conn, &b).await.unwrap(),
            Dispatched::Yes(Some(q))
        );
        redis::cmd("HDEL")
            .arg(b.bucket())
            .arg(b.field())
            .query_async::<()>(&mut conn)
            .await
            .unwrap();
    }
}
