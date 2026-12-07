//! Re-export metrics from construct-metrics crate
//!
//! This module exists for backwards compatibility during Phase 5 migration.
//! New code should import directly from `construct_metrics`.

pub use construct_metrics::*;

/// Axum handler that serves Prometheus metrics in text format.
///
/// On the first scrape automatically marks the service as healthy via
/// `gateway_service_health{service=SERVICE_NAME}` = 1.0.
/// Set `SERVICE_NAME` env var in each service's docker-compose definition.
///
/// Add to any HTTP router:
/// ```ignore
/// .route("/metrics", get(construct_server_shared::metrics::metrics_handler))
/// ```
pub async fn metrics_handler() -> axum::response::Response<String> {
    // Auto-register health on first scrape using SERVICE_NAME env var.
    static HEALTH_REGISTERED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    HEALTH_REGISTERED.get_or_init(|| {
        let name = std::env::var("SERVICE_NAME").unwrap_or_else(|_| "unknown".to_string());
        let label: &'static str = Box::leak(name.into_boxed_str());
        GATEWAY_SERVICE_HEALTH.with_label_values(&[label]).set(1.0);

        // Everything a service can report starts existing at 0 on the first
        // scrape, instead of appearing only when the event first happens and
        // vanishing again on the next deploy. Without this the dashboard reads
        // "No data" for an idle server — the same picture it would show for a
        // dead one.
        init_registry();

        // Piggy-backs on the same first-scrape hook so that adding build
        // identity did not require editing eight service mains — each of which
        // would have been a place to forget it later.
        BUILD_INFO
            .with_label_values(&[
                label,
                crate::build_info::VERSION,
                crate::build_info::GIT_SHA_SHORT,
            ])
            .set(1.0);
        record_log_debug_until();
    });
    match gather_metrics() {
        Ok(body) => axum::response::Response::builder()
            .status(200)
            .header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            .body(body)
            .unwrap(),
        Err(e) => axum::response::Response::builder()
            .status(500)
            .body(format!("Failed to gather metrics: {}", e))
            .unwrap(),
    }
}

/// Exports when this process's production `debug` logging must end (0: it logs at `info`). Called
/// on the first scrape by [`metrics_handler`]; a binary with its own metrics route calls it itself.
pub fn record_log_debug_until() {
    LOG_DEBUG_UNTIL_SECONDS.set(construct_config::log_debug_until().unwrap_or(0) as f64);
}
