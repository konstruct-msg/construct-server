// ============================================================================
// Logging Configuration
// ============================================================================
// Phase 2.8: Extracted from config.rs for better organization

use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::OnceLock;

#[derive(Clone, Debug)]
pub struct LoggingConfig {
    /// `LOG_HASH_SALT`, held only inside the handle that uses it.
    pub redactor: LogRedactor,
}

impl LoggingConfig {
    pub(crate) fn from_env(require_salt: bool) -> anyhow::Result<Self> {
        let salt = std::env::var("LOG_HASH_SALT").unwrap_or_default();
        if require_salt && (salt.trim().is_empty() || salt.trim() == "default-salt-please-change") {
            anyhow::bail!("LOG_HASH_SALT must be set to a unique, secret value");
        }
        let redactor = LogRedactor::new(salt);
        install_process_redactor(&redactor);
        Ok(Self { redactor })
    }
}

/// The redactor of this process, for [`log_id`]. Set once, by the first configuration loaded.
static PROCESS_REDACTOR: OnceLock<Option<LogRedactor>> = OnceLock::new();

/// Makes `redactor` the one [`log_id`] uses, unless one is already installed. A redactor with
/// no salt installs nothing usable: hashing without a secret would let anyone holding an id
/// find its lines, so [`log_id`] then writes no id at all.
fn install_process_redactor(redactor: &LogRedactor) {
    let _ = PROCESS_REDACTOR.set(usable(redactor));
}

/// The redactor to hash with, or `None` when it has no salt to hash with.
fn usable(redactor: &LogRedactor) -> Option<LogRedactor> {
    (!redactor.salt.trim().is_empty()).then(|| redactor.clone())
}

/// [`log_id`] for a given process slot: the hash under an installed, salted redactor, else `-`.
fn hashed(slot: Option<&Option<LogRedactor>>, id: &str) -> String {
    match slot {
        Some(Some(redactor)) => redactor.id(id),
        _ => "-".to_string(),
    }
}

/// What a log line at `info` and above may say about a person, device, group or address: a
/// short salted hash of the id and the UTC day, or `-` where this process has no salt (key,
/// group and media are not given `LOG_HASH_SALT`; see `ops/secrets-allowlist.ini`). Within a
/// day a person's lines join; across days they do not, so the log holds no pseudonym that
/// outlives a day. To find someone's lines, compute the hash for that day
/// (`scripts/log-hash.py`).
///
/// A raw id at these levels is refused by `scripts/check-log-fields.py`; this is the way past
/// it. Vault `security/server-metadata-per-message-2026-12.md`, task 391.
pub fn log_id(id: impl fmt::Display) -> String {
    hashed(PROCESS_REDACTOR.get(), &id.to_string())
}

/// Turns an identifier into a short salted hash for a log line. The salt is a secret:
/// nothing outside this type reads it, and `Debug` does not print it.
#[derive(Clone)]
pub struct LogRedactor {
    salt: String,
}

impl LogRedactor {
    pub fn new(salt: impl Into<String>) -> Self {
        Self { salt: salt.into() }
    }

    /// [`Self::id_on`] for today (UTC). Every use is a log line: nothing stores this value or
    /// keys anything by it, which is what lets it change at midnight.
    pub fn id(&self, id: &str) -> String {
        self.id_on(&utc_day(unix_now()), id)
    }

    /// First 4 bytes of `SHA-256(salt || day || "\0" || id)`, lowercase hex, `day` as
    /// `YYYY-MM-DD`. The same id gives the same hash on every service that shares the salt on
    /// the same day, so one day's lines join; the next day it is another hash. The NUL keeps
    /// `day` and `id` from sliding into each other.
    pub fn id_on(&self, day: &str, id: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.salt.as_bytes());
        hasher.update(day.as_bytes());
        hasher.update([0u8]);
        hasher.update(id.as_bytes());
        let hash = hasher.finalize();

        lower_hex(&hash[..4])
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `YYYY-MM-DD` (UTC) of a Unix time. Howard Hinnant's `civil_from_days`, so that this crate
/// needs no calendar dependency for one date.
pub(crate) fn utc_day(unix_secs: i64) -> String {
    let z = unix_secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

impl fmt::Debug for LogRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogRedactor([REDACTED])")
    }
}

// One output allocation; do not build a temporary String for every byte. Width, lowercase
// alphabet and leading zeroes are part of the existing log/rate-key representation.
fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(HEX[usize::from(byte >> 4)] as char);
        output.push(HEX[usize::from(byte & 15)] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_id_is_the_salted_hash_or_nothing() {
        let id = "ffeeddc6-14f2-4d02-a66a-caf0d8dfeda8";
        let redactor = LogRedactor::new("a-real-salt");
        let installed = usable(&redactor);
        assert_eq!(hashed(Some(&installed), id), redactor.id(id));
        assert_ne!(hashed(Some(&installed), id), id, "never the id itself");
        assert_eq!(hashed(None, id), "-", "before any configuration is loaded");
        assert_eq!(hashed(Some(&None), id), "-", "a process with no salt");
    }

    #[test]
    fn a_redactor_without_a_salt_is_not_used() {
        // Unsalted, the hash of a known id is computable by anyone: it would find that id's lines.
        assert!(usable(&LogRedactor::new("")).is_none());
        assert!(usable(&LogRedactor::new("  \t")).is_none());
        assert!(usable(&LogRedactor::new("salt")).is_some());
    }

    #[test]
    fn lower_hex_preserves_every_byte_and_leading_zero() {
        let bytes: Vec<u8> = (0..=255).collect();
        let legacy: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(lower_hex(&bytes), legacy);
        assert_eq!(lower_hex(&[]), "");
        assert_eq!(lower_hex(&[0, 1, 15, 16, 128, 255]), "00010f1080ff");
    }

    /// Fixed vectors, also computed by `scripts/log-hash.py`: the operator's tool and the
    /// services must agree, or a grep for someone's lines finds nothing.
    #[test]
    fn a_log_hash_is_pinned_by_salt_day_and_id() {
        for (salt, day, id, expected) in [
            ("salt", "2026-12-07", "alice", "720740b8"),
            ("salt", "2026-12-08", "alice", "85bacb47"),
            ("salt", "2026-12-07", "用户", "a9e97163"),
            ("🔐", "2026-12-07", "alice", "3b5936fe"),
        ] {
            assert_eq!(
                LogRedactor::new(salt).id_on(day, id),
                expected,
                "{salt} {day} {id}"
            );
        }
    }

    #[test]
    fn the_same_id_is_another_hash_the_next_day() {
        let r = LogRedactor::new("salt");
        let id = "ffeeddc6-14f2-4d02-a66a-caf0d8dfeda8";
        assert_eq!(r.id_on("2026-12-07", id), r.id_on("2026-12-07", id));
        assert_ne!(r.id_on("2026-12-07", id), r.id_on("2026-12-08", id));
        // Day and id are framed: moving a character across the boundary is another input.
        assert_ne!(r.id_on("2026-12-0", "7x"), r.id_on("2026-12-07", "x"));
    }

    #[test]
    fn a_log_line_hashes_with_today() {
        let r = LogRedactor::new("salt");
        let id = "ffeeddc6-14f2-4d02-a66a-caf0d8dfeda8";
        // Not a fixed day: a hash that never changes is the lasting pseudonym this removes.
        assert_ne!(r.id(id), r.id_on("1970-01-01", id));
        let today = utc_day(unix_now());
        let hash = r.id(id);
        // A midnight between the two calls is the only way the day can differ.
        assert!(hash == r.id_on(&today, id) || today != utc_day(unix_now()));
    }

    #[test]
    fn utc_day_is_the_calendar_date() {
        for (secs, day) in [
            (0, "1970-01-01"),
            (86_399, "1970-01-01"),
            (86_400, "1970-01-02"),
            (951_782_400, "2000-02-29"),
            (1_796_601_600, "2026-12-07"),
            (1_796_687_999, "2026-12-07"),
            (4_107_542_400, "2100-03-01"),
            (-1, "1969-12-31"),
        ] {
            assert_eq!(utc_day(secs), day, "{secs}");
        }
    }

    #[test]
    fn debug_never_prints_the_salt() {
        let salt = "a-salt-that-must-not-leak";
        let config = LoggingConfig {
            redactor: LogRedactor::new(salt),
        };
        let printed = format!("{config:?} {:?}", config.redactor);
        assert!(!printed.contains(salt), "{printed}");
        assert!(printed.contains("REDACTED"), "{printed}");
    }
}
