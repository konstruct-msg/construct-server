//! In production this binary logs at `debug` only with `LOG_DEBUG_UNTIL` (vault 391). Debug lines
//! name messages and both ends of them; a forgotten `RUST_LOG=debug` would write them for as long
//! as the container runs. The decision is a pure function in construct-config; this checks that
//! the binary's `main` applies it, with a control that shows the same run does print DEBUG lines
//! when it is allowed to (otherwise "no DEBUG line" would pass for a binary that never logs one).

use construct_config::boot_check::config_load_output;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WARNING: &str = "enables debug in production but LOG_DEBUG_UNTIL is not set";

fn run(extra: &[(&str, &str)], needles: &[&str]) -> String {
    let mut env = vec![("ENVIRONMENT", "production"), ("RUST_LOG", "debug")];
    env.extend_from_slice(extra);
    config_load_output(
        env!("CARGO_BIN_EXE_messaging-service"),
        &env,
        needles,
        Duration::from_secs(20),
    )
}

/// Lines at DEBUG: the level as a word once colour codes are gone. The level is coloured
/// (`\x1b[34mDEBUG\x1b[0m`), so `" DEBUG "` never matched, which the control showed; a bare
/// `contains("DEBUG")` matches `LOG_DEBUG_UNTIL` in the warning.
fn debug_lines(output: &str) -> usize {
    output
        .lines()
        .filter(|l| without_colour(l).split_whitespace().any(|w| w == "DEBUG"))
        .count()
}

fn without_colour(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn production_debug_without_a_deadline_is_info() {
    let output = run(&[], &[WARNING]);
    assert!(
        output.contains(WARNING),
        "no refusal warning; it printed:\n{output}"
    );
    assert_eq!(
        debug_lines(&output),
        0,
        "DEBUG lines without LOG_DEBUG_UNTIL:\n{output}"
    );
}

#[test]
fn production_debug_with_a_deadline_is_debug() {
    let in_an_hour = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600)
        .to_string();
    let output = run(&[("LOG_DEBUG_UNTIL", &in_an_hour)], &["DEBUG\u{1b}"]);
    assert!(
        !output.contains(WARNING),
        "refused a valid deadline:\n{output}"
    );
    assert!(
        debug_lines(&output) > 0,
        "the control printed no DEBUG line, so the other test proves nothing:\n{output}"
    );
}
