// ============================================================================
// Per-service required secrets
// ============================================================================
//
// `Config::from_env()` used to demand DATABASE_URL, REDIS_URL, the HMAC trio,
// LOG_HASH_SALT of every binary that called it. That forced
// media/gateway/quic to hold identity keys they never use.
//
// Present-but-malformed still fails everywhere (`secret_hygiene::validate`).
// Absent + not needed → empty, never the insecure default.
// Absent + needed + production → refused boot.
//
// See construct-docs decisions/secrets-are-sliced-not-shared.md

/// Which secrets this process may require at boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretNeeds {
    pub database_url: bool,
    pub redis_url: bool,
    pub username_hmac: bool,
    pub contact_hmac: bool,
    pub request_envelope: bool,
    /// Receipt-routing hash in messaging, plus the `LogRedactor` in identity's logs.
    pub log_hash_salt: bool,
}

impl SecretNeeds {
    /// Every currently consumed loader-required secret. Tests and callers of
    /// [`crate::Config::from_env`] use this set; retired CSRF has no requirement.
    pub const ALL: Self = Self {
        database_url: true,
        redis_url: true,
        username_hmac: true,
        contact_hmac: true,
        request_envelope: true,
        log_hash_salt: true,
    };

    pub const IDENTITY: Self = Self {
        database_url: true,
        redis_url: true,
        username_hmac: true,
        contact_hmac: true,
        request_envelope: true,
        log_hash_salt: true,
    };

    pub const MESSAGING: Self = Self {
        database_url: true,
        redis_url: true,
        username_hmac: false,
        contact_hmac: false,
        request_envelope: false,
        log_hash_salt: true,
    };

    pub const KEY: Self = Self {
        database_url: true,
        redis_url: true,
        username_hmac: false,
        contact_hmac: false,
        request_envelope: false,
        log_hash_salt: false,
    };

    pub const GROUP: Self = Self {
        database_url: true,
        redis_url: true,
        username_hmac: false,
        contact_hmac: false,
        request_envelope: false,
        log_hash_salt: false,
    };

    pub const MEDIA: Self = Self {
        database_url: true,
        redis_url: false,
        username_hmac: false,
        contact_hmac: false,
        request_envelope: false,
        log_hash_salt: false,
    };

    /// Signaling reads DATABASE_URL / REDIS_URL / CONTACT_HMAC itself.
    /// Config here is only for AuthManager (PASETO public keys).
    pub const SIGNALING: Self = Self {
        database_url: false,
        redis_url: false,
        username_hmac: false,
        contact_hmac: false,
        request_envelope: false,
        log_hash_salt: false,
    };

    pub const GATEWAY: Self = Self {
        database_url: false,
        redis_url: false,
        username_hmac: false,
        contact_hmac: false,
        request_envelope: false,
        log_hash_salt: false,
    };

    pub const VEIL: Self = Self {
        database_url: true,
        redis_url: false,
        username_hmac: false,
        contact_hmac: false,
        request_envelope: false,
        log_hash_salt: false,
    };
}

// Behaviour per service is pinned by `contract_tests::every_service_requires_exactly_its_own_slice`,
// in a fresh process per case, never by writing this process's environment.
