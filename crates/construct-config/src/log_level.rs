// ============================================================================
// Log level: debug in production only with an end date
// ============================================================================
//
// Every line that names a message, a call or two people at once was moved to `debug` (vault
// task 391): production runs at `info`, so those lines are never written. That holds only as
// long as nobody sets `RUST_LOG=debug` to chase a bug and forgets it. A temporary exception has
// an end date and a check (AGENTS.md rule 11): in production a filter that enables `debug` or
// `trace` anywhere is applied only with `LOG_DEBUG_UNTIL` (Unix seconds) in the future and at
// most a day ahead; otherwise each such directive is lowered to `info`. The deadline is exported
// as `construct_log_debug_until_seconds`, and `LogDebugPastDeadline` fires when a process is
// still on it after it passed (the filter is read once, at start: a restart applies `info`).

use std::sync::OnceLock;

/// The longest a production process may be told to log at `debug`.
pub const MAX_DEBUG_WINDOW_SECS: i64 = 24 * 60 * 60;

/// What [`decide`] makes of the configured filter.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Decision {
    /// The filter to apply.
    pub filter: String,
    /// When the verbose filter applied here must end; `None` when nothing verbose is applied.
    pub debug_until: Option<i64>,
    /// Why the configured filter was not applied as given, for the operator.
    pub warning: Option<String>,
}

/// `true` when a directive lets `debug` or `trace` through. A bare target (`messaging_service`)
/// means every level, and anything this cannot read is counted as verbose: lowering it to `info`
/// costs a debug session, letting it through costs the log.
fn verbose(directive: &str) -> bool {
    let level = match directive.rsplit_once('=') {
        Some((_, level)) => level,
        None => directive,
    };
    !matches!(
        level.trim().to_ascii_lowercase().as_str(),
        "off" | "error" | "warn" | "info"
    )
}

/// The directive with its level lowered to `info`.
fn lowered(directive: &str) -> String {
    match directive.rsplit_once('=') {
        Some((target, _)) => format!("{target}=info"),
        None if matches!(
            directive.trim().to_ascii_lowercase().as_str(),
            "debug" | "trace"
        ) =>
        {
            "info".to_string()
        }
        None => format!("{directive}=info"),
    }
}

/// The filter to apply, given `RUST_LOG`, whether this is production, `LOG_DEBUG_UNTIL` and the
/// current Unix time. Pure, so that each rule is a test.
pub(crate) fn decide(
    rust_log: Option<&str>,
    production: bool,
    until: Option<&str>,
    now: i64,
) -> Decision {
    let configured = rust_log
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("info");
    let directives: Vec<&str> = configured
        .split(',')
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .collect();
    if !directives.iter().any(|d| verbose(d)) {
        return Decision {
            filter: configured.to_string(),
            debug_until: None,
            warning: None,
        };
    }
    if !production {
        return Decision {
            filter: configured.to_string(),
            debug_until: None,
            warning: None,
        };
    }
    let refusal = match until.map(str::trim).filter(|s| !s.is_empty()) {
        None => Some("LOG_DEBUG_UNTIL is not set".to_string()),
        Some(raw) => match raw.parse::<i64>() {
            Err(_) => Some(format!("LOG_DEBUG_UNTIL is not Unix seconds: {raw:?}")),
            Ok(t) if t <= now => Some("LOG_DEBUG_UNTIL has passed".to_string()),
            Ok(t) if t > now + MAX_DEBUG_WINDOW_SECS => {
                Some("LOG_DEBUG_UNTIL is more than 24 hours ahead".to_string())
            }
            Ok(t) => {
                return Decision {
                    filter: configured.to_string(),
                    debug_until: Some(t),
                    warning: None,
                };
            }
        },
    };
    let filter = directives
        .iter()
        .map(|d| {
            if verbose(d) {
                lowered(d)
            } else {
                d.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    Decision {
        warning: refusal.map(|why| {
            format!(
                "RUST_LOG={configured:?} enables debug in production but {why}; applying {filter:?}. \
                 Set LOG_DEBUG_UNTIL=$(( $(date +%s) + 3600 )) (at most 24 h) to debug, and remove both after."
            )
        }),
        filter,
        debug_until: None,
    }
}

static DEBUG_UNTIL: OnceLock<Option<i64>> = OnceLock::new();

/// When this process's `debug` logging must end (Unix seconds), if it logs at `debug` in
/// production. Read by the metrics endpoint as `construct_log_debug_until_seconds`.
pub fn log_debug_until() -> Option<i64> {
    DEBUG_UNTIL.get().copied().flatten()
}

/// The log filter for a service binary, after loading `.env`: `RUST_LOG` (default `info`), with
/// `debug` and `trace` lowered to `info` in production unless `LOG_DEBUG_UNTIL` allows them.
///
/// Start logging with it before [`crate::Config::from_env_for`]. The loader warns about what it
/// falls back on (a required secret replaced by a known development value outside production, a
/// key file it cannot read), and a warning sent before a subscriber exists is lost: until
/// 2026-12-04 five binaries loaded their config first and never printed any of it. For the same
/// reason this function's own warning goes to stderr, not through `tracing`.
pub fn log_filter() -> String {
    dotenvy::dotenv().ok();
    let rust_log = std::env::var("RUST_LOG").ok();
    let until = std::env::var("LOG_DEBUG_UNTIL").ok();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let decision = decide(
        rust_log.as_deref(),
        crate::is_production_environment(),
        until.as_deref(),
        now,
    );
    let _ = DEBUG_UNTIL.set(decision.debug_until);
    if let Some(warning) = &decision.warning {
        eprintln!("WARN construct_config::log_level: {warning}");
    }
    decision.filter
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_796_601_600;

    fn prod(rust_log: &str, until: Option<&str>) -> Decision {
        decide(Some(rust_log), true, until, NOW)
    }

    #[test]
    fn info_passes_unchanged_everywhere() {
        for filter in [
            "info",
            "info,sqlx=warn",
            "warn",
            "error,messaging_service=info",
            "off",
        ] {
            let d = prod(filter, None);
            assert_eq!(
                d,
                Decision {
                    filter: filter.into(),
                    debug_until: None,
                    warning: None
                },
                "{filter}"
            );
        }
        assert_eq!(
            decide(None, true, None, NOW).filter,
            "info",
            "unset is info"
        );
        assert_eq!(
            decide(Some("  "), true, None, NOW).filter,
            "info",
            "blank is info"
        );
    }

    #[test]
    fn debug_in_production_without_a_deadline_is_lowered_to_info() {
        let d = prod("info,messaging_service=debug,sqlx=warn", None);
        assert_eq!(d.filter, "info,messaging_service=info,sqlx=warn");
        assert_eq!(d.debug_until, None);
        assert!(
            d.warning
                .as_deref()
                .unwrap()
                .contains("LOG_DEBUG_UNTIL is not set")
        );
    }

    #[test]
    fn every_verbose_spelling_is_lowered() {
        for (given, applied) in [
            ("debug", "info"),
            ("TRACE", "info"),
            ("messaging_service", "messaging_service=info"),
            ("info,tower=trace", "info,tower=info"),
            ("info,h2=DEBUG", "info,h2=info"),
            ("info,a[span]=debug", "info,a[span]=info"),
            ("info,x=verbose", "info,x=info"),
        ] {
            let d = prod(given, None);
            assert_eq!(d.filter, applied, "{given}");
            assert!(d.warning.is_some(), "{given}");
        }
    }

    #[test]
    fn a_deadline_within_a_day_allows_debug_and_is_reported() {
        let until = (NOW + 3_600).to_string();
        let d = prod("info,messaging_service=debug", Some(&until));
        assert_eq!(d.filter, "info,messaging_service=debug");
        assert_eq!(d.debug_until, Some(NOW + 3_600));
        assert_eq!(d.warning, None);
        let edge = (NOW + MAX_DEBUG_WINDOW_SECS).to_string();
        assert_eq!(
            prod("debug", Some(&edge)).debug_until,
            Some(NOW + MAX_DEBUG_WINDOW_SECS)
        );
    }

    #[test]
    fn a_passed_far_or_unreadable_deadline_is_refused() {
        for (until, why) in [
            (NOW.to_string(), "has passed"),
            ((NOW - 1).to_string(), "has passed"),
            (
                (NOW + MAX_DEBUG_WINDOW_SECS + 1).to_string(),
                "more than 24 hours",
            ),
            ("2026-12-08T00:00:00Z".to_string(), "not Unix seconds"),
            ("".to_string(), "not set"),
        ] {
            let d = prod("debug", Some(&until));
            assert_eq!(d.filter, "info", "{until}");
            assert_eq!(d.debug_until, None, "{until}");
            assert!(
                d.warning.as_deref().unwrap().contains(why),
                "{until}: {:?}",
                d.warning
            );
        }
    }

    #[test]
    fn outside_production_the_filter_is_the_developers() {
        let d = decide(Some("debug"), false, None, NOW);
        assert_eq!(
            d,
            Decision {
                filter: "debug".into(),
                debug_until: None,
                warning: None
            }
        );
    }
}
