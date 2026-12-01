// Auth service business logic is in crates/construct-auth-service.
// This module re-exports it and adds proto adapters that need access to the
// shared proto types (not available in the standalone crate).
//
// Client auth is gRPC-only (identity-service). REST handlers were removed.

pub use construct_auth_service::devices;

pub mod core {
    pub use construct_auth_service::core::*;

    use crate::shared::proto::services::v1 as proto_services;
    use construct_context::AppContext;
    use construct_error::AppError;
    use std::sync::Arc;

    /// Proto adapter for `RefreshToken`, which refuses every call (`refuse_refresh`).
    pub async fn refresh_tokens_proto(
        app_context: Arc<AppContext>,
        request: proto_services::RefreshTokenRequest,
    ) -> Result<proto_services::RefreshTokenResponse, AppError> {
        Err(refuse_refresh(app_context, &request.refresh_token).await)
    }
}
