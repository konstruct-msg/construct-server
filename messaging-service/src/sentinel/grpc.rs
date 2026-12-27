// SentinelService gRPC handler — embedded in messaging-service.
//
// Implements the `SentinelService` proto trait on top of the shared
// `SentinelCore` business logic. Replaces the former standalone
// `sentinel-service` binary; the gRPC contract (proto package
// `shared.proto.sentinel.v1`) is unchanged, so external clients (mobile apps,
// admin tools) hit the same methods on a different upstream (messaging:50053
// instead of sentinel:50059).

use std::env;

use tonic::{Request, Response, Status};

use super::SentinelCore;
use super::core::ReportedDevice;
use crate::internal_only::internal_only;
use construct_auth::AuthManager;
use construct_server_shared::sentinel::{self as proto, sentinel_service_server::SentinelService};

/// gRPC service wrapper around `SentinelCore`.
pub struct SentinelGrpcService {
    pub core: std::sync::Arc<SentinelCore>,
    pub auth: std::sync::Arc<AuthManager>,
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Extract and verify device_id from both `x-device-id` header and access token.
/// This prevents header forgery attacks where an attacker spoofs `x-device-id`.
fn verified_caller_device_id<T>(req: &Request<T>, auth: &AuthManager) -> Result<String, Status> {
    // Extract header device_id
    let header_device_id = req
        .metadata()
        .get("x-device-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .ok_or_else(|| Status::unauthenticated("Missing x-device-id header"))?;

    // Extract access token from authorization header
    let token = req
        .metadata()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|s| s.to_string())
        .ok_or_else(|| Status::unauthenticated("Missing Authorization header"))?;

    // Verify token and extract claims
    let claims = auth
        .verify_access(&token)
        .map_err(|e| Status::unauthenticated(format!("Invalid token: {}", e)))?;

    // Verify header device_id matches token's device_id
    auth.verify_device_id(&header_device_id, &claims)
        .map_err(|e| Status::permission_denied(format!("Device ID mismatch: {}", e)))
}

fn require_admin<T>(req: &Request<T>) -> Result<(), Status> {
    check_admin(req.metadata(), &env::var("ADMIN_TOKEN").unwrap_or_default())
}

/// Before the token: a call from the internet is refused with the right one too.
fn check_admin(metadata: &tonic::metadata::MetadataMap, expected: &str) -> Result<(), Status> {
    internal_only(metadata)?;
    if expected.is_empty() {
        return Err(Status::internal("Admin token not configured"));
    }
    let provided = metadata
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // Constant-time compare to avoid timing leaks on the admin secret.
    if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        return Err(Status::permission_denied("Invalid admin token"));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// The names `spam_reports.category` is written with. One table for both directions.
const CATEGORIES: [(proto::SpamCategory, &str); 5] = [
    (proto::SpamCategory::Unwanted, "unwanted"),
    (proto::SpamCategory::Harassment, "harassment"),
    (proto::SpamCategory::Scam, "scam"),
    (proto::SpamCategory::BotSuspected, "bot_suspected"),
    (proto::SpamCategory::Impersonation, "impersonation"),
];

fn spam_category_str(cat: i32) -> &'static str {
    CATEGORIES
        .iter()
        .find(|(category, _)| *category as i32 == cat)
        .map_or("unspecified", |(_, name)| name)
}

fn spam_category(name: &str) -> proto::SpamCategory {
    CATEGORIES
        .iter()
        .find(|(_, known)| *known == name)
        .map_or(proto::SpamCategory::Unspecified, |(category, _)| *category)
}

fn timestamp(at: chrono::DateTime<chrono::Utc>) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: at.timestamp(),
        nanos: at.timestamp_subsec_nanos() as i32,
    }
}

fn reported_device(device: ReportedDevice) -> proto::ReportedDevice {
    proto::ReportedDevice {
        device_id: device.device_id,
        reports: device.reports,
        reporters: device.reporters,
        categories: device
            .categories
            .iter()
            .zip(device.category_counts)
            .map(|(name, count)| proto::SpamCategoryCount {
                category: spam_category(name) as i32,
                count,
            })
            .collect(),
        last_reported_at: device.last_reported_at.map(timestamp),
        is_flagged: device.is_flagged,
        is_banned: device.is_banned,
        banned_at: device.banned_at.map(timestamp),
        ban_reason: device.ban_reason,
    }
}

// ─── Trait implementation ────────────────────────────────────────────────────

#[tonic::async_trait]
impl SentinelService for SentinelGrpcService {
    // ── ReportSpam ────────────────────────────────────────────────────────────

    async fn report_spam(
        &self,
        request: Request<proto::ReportSpamRequest>,
    ) -> Result<Response<proto::ReportSpamResponse>, Status> {
        let reporter = verified_caller_device_id(&request, &self.auth)?;
        let req = request.into_inner();

        if req.reported_device_id.is_empty() {
            return Err(Status::invalid_argument("reported_device_id is required"));
        }
        if reporter == req.reported_device_id {
            return Err(Status::invalid_argument("Cannot report yourself"));
        }

        let category = spam_category_str(req.category);
        let report_id = self
            .core
            .report_spam(&reporter, &req.reported_device_id, category)
            .await
            .map_err(|e| {
                if e.to_string().contains("Report rate limit") {
                    Status::resource_exhausted("Report rate limit exceeded")
                } else {
                    Status::internal(e.to_string())
                }
            })?;

        Ok(Response::new(proto::ReportSpamResponse {
            accepted: true,
            report_id,
        }))
    }

    // ── BlockDevice ───────────────────────────────────────────────────────────

    async fn block_device(
        &self,
        request: Request<proto::BlockDeviceRequest>,
    ) -> Result<Response<proto::BlockDeviceResponse>, Status> {
        let blocker = verified_caller_device_id(&request, &self.auth)?;
        let req = request.into_inner();

        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }
        if blocker == req.device_id {
            return Err(Status::invalid_argument("Cannot block yourself"));
        }

        self.core
            .block_device(&blocker, &req.device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::BlockDeviceResponse { success: true }))
    }

    // ── UnblockDevice ─────────────────────────────────────────────────────────

    async fn unblock_device(
        &self,
        request: Request<proto::UnblockDeviceRequest>,
    ) -> Result<Response<proto::UnblockDeviceResponse>, Status> {
        let blocker = verified_caller_device_id(&request, &self.auth)?;
        let req = request.into_inner();

        self.core
            .unblock_device(&blocker, &req.device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::UnblockDeviceResponse {
            success: true,
        }))
    }

    // ── GetBlockedDevices ─────────────────────────────────────────────────────

    async fn get_blocked_devices(
        &self,
        request: Request<proto::GetBlockedDevicesRequest>,
    ) -> Result<Response<proto::GetBlockedDevicesResponse>, Status> {
        let blocker = verified_caller_device_id(&request, &self.auth)?;
        let req = request.into_inner();

        let (device_ids, has_more) = self
            .core
            .get_blocked_devices(&blocker, req.page, req.page_size)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::GetBlockedDevicesResponse {
            device_ids,
            has_more,
        }))
    }

    // ── GetTrustStatus ────────────────────────────────────────────────────────

    async fn get_trust_status(
        &self,
        request: Request<proto::GetTrustStatusRequest>,
    ) -> Result<Response<proto::GetTrustStatusResponse>, Status> {
        use super::core::TrustLevel;

        let device_id = verified_caller_device_id(&request, &self.auth)?;
        let trust = self
            .core
            .trust_level(&device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        let (msgs_remaining, _) = self
            .core
            .msg_quota(&device_id, trust)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let (rcpt_remaining, _) = self
            .core
            .recipient_quota(&device_id, trust)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        let trust_level_val = match trust {
            TrustLevel::New => 1,
            TrustLevel::Warming => 2,
            TrustLevel::Trusted => 3,
            TrustLevel::Flagged => 5,
            TrustLevel::Banned => 6,
        };

        Ok(Response::new(proto::GetTrustStatusResponse {
            trust_level: trust_level_val,
            messages_remaining_hour: msgs_remaining,
            new_recipients_remaining_day: rcpt_remaining,
            group_messages_remaining_day: trust.group_msg_limit_day(),
            restriction_expires_at: None,
            restriction_reason: None,
        }))
    }

    // ── CheckSendPermission ───────────────────────────────────────────────────

    async fn check_send_permission(
        &self,
        request: Request<proto::CheckSendPermissionRequest>,
    ) -> Result<Response<proto::CheckSendPermissionResponse>, Status> {
        let caller = verified_caller_device_id(&request, &self.auth)?;
        let req = request.into_inner();

        if req.target_device_id.is_empty() {
            return Err(Status::invalid_argument("target_device_id is required"));
        }

        let sender_user_id = if req.sender_user_id.is_empty() {
            None
        } else {
            Some(req.sender_user_id.as_str())
        };

        let perm = self
            .core
            .check_send_permission(&caller, &req.target_device_id, sender_user_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::CheckSendPermissionResponse {
            allowed: perm.allowed,
            denial_reason: perm.denial_reason,
            retry_after_seconds: perm.retry_after_seconds,
        }))
    }

    // ── GetProtectionStats (admin) ────────────────────────────────────────────

    async fn get_protection_stats(
        &self,
        request: Request<proto::GetProtectionStatsRequest>,
    ) -> Result<Response<proto::GetProtectionStatsResponse>, Status> {
        require_admin(&request)?;

        let stats = self
            .core
            .protection_stats()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::GetProtectionStatsResponse {
            spam_reports_24h: stats.spam_reports_24h,
            devices_flagged_24h: stats.devices_flagged_24h,
            devices_banned_7d: stats.devices_banned_7d,
            rate_limit_violations_24h: stats.rate_limit_violations_24h,
            blocks_created_24h: stats.blocks_created_24h,
        }))
    }

    // ── AdminListReportedDevices ──────────────────────────────────────────────

    async fn admin_list_reported_devices(
        &self,
        request: Request<proto::AdminListReportedDevicesRequest>,
    ) -> Result<Response<proto::AdminListReportedDevicesResponse>, Status> {
        require_admin(&request)?;
        let req = request.into_inner();

        let (devices, has_more) = self
            .core
            .reported_devices(req.page, req.page_size)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(proto::AdminListReportedDevicesResponse {
            devices: devices.into_iter().map(reported_device).collect(),
            has_more,
        }))
    }

    // ── AdminBanDevice ────────────────────────────────────────────────────────

    async fn admin_ban_device(
        &self,
        request: Request<proto::AdminBanDeviceRequest>,
    ) -> Result<Response<proto::AdminBanDeviceResponse>, Status> {
        require_admin(&request)?;
        let req = request.into_inner();

        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }

        self.core
            .set_banned(&req.device_id, &req.reason)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        tracing::info!(
            device_hash = %construct_config::log_id(&req.device_id),
            reason = %req.reason,
            "admin banned device",
        );

        Ok(Response::new(proto::AdminBanDeviceResponse {
            success: true,
        }))
    }

    // ── AdminUnbanDevice ──────────────────────────────────────────────────────

    async fn admin_unban_device(
        &self,
        request: Request<proto::AdminUnbanDeviceRequest>,
    ) -> Result<Response<proto::AdminUnbanDeviceResponse>, Status> {
        require_admin(&request)?;
        let req = request.into_inner();

        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }

        self.core
            .clear_ban(&req.device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        tracing::info!(
            device_hash = %construct_config::log_id(&req.device_id),
            "admin unbanned device",
        );

        Ok(Response::new(proto::AdminUnbanDeviceResponse {
            success: true,
        }))
    }

    // ── AdminClearFlag ────────────────────────────────────────────────────────

    async fn admin_clear_flag(
        &self,
        request: Request<proto::AdminClearFlagRequest>,
    ) -> Result<Response<proto::AdminClearFlagResponse>, Status> {
        require_admin(&request)?;
        let req = request.into_inner();

        if req.device_id.is_empty() {
            return Err(Status::invalid_argument("device_id is required"));
        }

        self.core
            .clear_flag(&req.device_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        tracing::info!(
            device_hash = %construct_config::log_id(&req.device_id),
            "admin cleared flag",
        );

        Ok(Response::new(proto::AdminClearFlagResponse {
            success: true,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::metadata::MetadataMap;

    fn metadata(pairs: &[(&'static str, &str)]) -> MetadataMap {
        let mut metadata = MetadataMap::new();
        for (key, value) in pairs {
            metadata.insert(*key, value.parse().unwrap());
        }
        metadata
    }

    #[test]
    fn the_operator_passes_with_the_token() {
        assert!(check_admin(&metadata(&[("x-admin-token", "secret")]), "secret").is_ok());
        for wrong in [metadata(&[("x-admin-token", "secreT")]), metadata(&[])] {
            let status = check_admin(&wrong, "secret").unwrap_err();
            assert_eq!(status.code(), tonic::Code::PermissionDenied);
        }
    }

    /// Mutation: drop `internal_only` — the right token passes from the internet.
    #[test]
    fn the_right_token_through_the_edge_is_refused() {
        let call = metadata(&[
            ("x-admin-token", "secret"),
            ("x-forwarded-for", "203.0.113.7"),
        ]);
        let status = check_admin(&call, "secret").unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
    }

    /// Mutation: drop the empty check — an unset token is matched by a call that sends none.
    #[test]
    fn a_server_without_a_token_lets_nobody_in() {
        assert!(check_admin(&metadata(&[]), "").is_err());
        assert!(check_admin(&metadata(&[("x-admin-token", "")]), "").is_err());
    }

    /// Every category an app can send is listed under its own name.
    #[test]
    fn a_category_reads_back_as_it_was_written() {
        let stored = [
            "unwanted",
            "harassment",
            "scam",
            "bot_suspected",
            "impersonation",
        ];
        for (wire, name) in (1..).zip(stored) {
            assert_eq!(spam_category_str(wire), name);
            assert_eq!(spam_category(name) as i32, wire);
        }
        assert_eq!(spam_category_str(0), "unspecified");
        assert_eq!(spam_category_str(99), "unspecified");
        assert_eq!(
            spam_category("unspecified"),
            proto::SpamCategory::Unspecified
        );
    }
}
