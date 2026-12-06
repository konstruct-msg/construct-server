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
/// short salted hash, or `-` where this process has no salt (key, group, media and signaling
/// are not given `LOG_HASH_SALT`; see `ops/secrets-allowlist.ini`). Lines are greppable by the
/// hash of an id where the salt is present and say nothing about who where it is not.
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

    /// First 4 bytes of `SHA-256(salt || id)`, lowercase hex. The same id gives the same
    /// hash on every service that shares the salt, so log lines can be joined.
    pub fn id(&self, id: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.salt.as_bytes());
        hasher.update(id.as_bytes());
        let hash = hasher.finalize();

        lower_hex(&hash[..4])
    }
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

    /// The vectors the former `construct_utils::log_safe_id(id, salt)` produced: a log
    /// line written before the handle joins one written after it.
    #[test]
    fn logging_hash_bytes_keep_their_existing_wire_and_key_meaning() {
        for (id, salt, expected) in [
            ("", "", "e3b0c442"),
            ("alice", "salt", "3baa379b"),
            ("用户", "salt", "2eca841b"),
            ("alice", "🔐", "dad47f26"),
        ] {
            assert_eq!(LogRedactor::new(salt).id(id), expected);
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
