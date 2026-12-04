//! What the config loader warns about reaches this binary's log. Until 2026-12-04 `main`
//! loaded its config before it started logging, so every such warning was lost; for
//! identity that included a required secret replaced by a known development value.

use construct_config::boot_check::{PASETO_FILE_WARNING, config_load_output};
use std::time::Duration;

#[test]
fn config_warnings_reach_the_log() {
    let needles = [
        PASETO_FILE_WARNING,
        // Outside production the three secrets fall back to known development values;
        // this warning is the only sign of it.
        "USERNAME_HMAC_SECRET not set — using insecure default",
        "CONTACT_HMAC_SECRET not set — using insecure default",
        "REQUEST_ENVELOPE_KEY not set — using insecure default",
    ];
    let output = config_load_output(
        env!("CARGO_BIN_EXE_identity-service"),
        &[],
        &needles,
        Duration::from_secs(30),
    );
    for needle in needles {
        assert!(
            output.contains(needle),
            "identity-service did not log {needle:?} while loading its config; it printed:\n{output}"
        );
    }
}
