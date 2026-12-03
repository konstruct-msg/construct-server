// ============================================================================
// Logging Configuration
// ============================================================================
// Phase 2.8: Extracted from config.rs for better organization

use sha2::{Digest, Sha256};
use std::fmt;

#[derive(Clone, Debug)]
pub struct LoggingConfig {
    pub enable_message_metadata: bool,
    pub enable_user_identifiers: bool,
    /// `LOG_HASH_SALT`, held only inside the handle that uses it.
    pub redactor: LogRedactor,
}

impl LoggingConfig {
    pub(crate) fn from_env(require_salt: bool) -> anyhow::Result<Self> {
        Ok(Self {
            enable_message_metadata: std::env::var("LOG_MESSAGE_METADATA")
                .unwrap_or_else(|_| "false".to_string())
                .parse()
                .unwrap_or(false),
            enable_user_identifiers: std::env::var("LOG_USER_IDENTIFIERS")
                .unwrap_or_else(|_| "false".to_string())
                .parse()
                .unwrap_or(false),
            redactor: {
                let salt = std::env::var("LOG_HASH_SALT").unwrap_or_default();
                if !require_salt {
                    LogRedactor::new(salt)
                } else if salt.trim().is_empty() || salt.trim() == "default-salt-please-change" {
                    anyhow::bail!("LOG_HASH_SALT must be set to a unique, secret value");
                } else {
                    LogRedactor::new(salt)
                }
            },
        })
    }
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
            enable_message_metadata: false,
            enable_user_identifiers: false,
            redactor: LogRedactor::new(salt),
        };
        let printed = format!("{config:?} {:?}", config.redactor);
        assert!(!printed.contains(salt), "{printed}");
        assert!(printed.contains("REDACTED"), "{printed}");
    }
}
