use construct_db::mls as db_mls;
use construct_server_shared::shared::proto::services::v1::{self as proto};
use tonic::{Request, Response, Status};
use tracing::info;
use uuid::Uuid;

use crate::helpers::{
    check_group_admin, check_group_member, extract_device_id, get_group_dissolved_at,
    get_group_epoch, get_group_member_count, verify_admin_proof,
};
use crate::service::GroupServiceImpl;

pub(crate) async fn leave_group(
    svc: &GroupServiceImpl,
    request: Request<proto::LeaveGroupRequest>,
) -> Result<Response<proto::LeaveGroupResponse>, Status> {
    let device_id = extract_device_id(svc, request.metadata())?;
    let req = request.into_inner();

    let group_id =
        Uuid::parse_str(&req.group_id).map_err(|_| Status::invalid_argument("Invalid group_id"))?;

    if get_group_dissolved_at(svc.db.as_ref(), group_id)
        .await?
        .is_some()
    {
        return Err(Status::not_found("Group dissolved"));
    }

    let is_member = check_group_member(svc.db.as_ref(), group_id, &device_id).await?;
    if !is_member {
        return Err(Status::permission_denied("NOT_MEMBER"));
    }

    let (is_creator, _) = check_group_admin(svc.db.as_ref(), group_id, &device_id).await?;
    if is_creator {
        return Err(Status::failed_precondition(
            "Creator cannot leave group; use DissolveGroup instead",
        ));
    }

    if req.mls_remove_proposal.is_empty() {
        return Err(Status::invalid_argument(
            "mls_remove_proposal is required; clients must submit a signed Remove Proposal",
        ));
    }

    let now = chrono::Utc::now();

    db_mls::remove_group_member(svc.db.as_ref(), group_id, &device_id)
        .await
        .map_err(|e| Status::internal(format!("Failed to remove member: {}", e)))?;
    svc.hub.remove_member(group_id, &device_id);

    db_mls::remove_group_admin_role(svc.db.as_ref(), group_id, &device_id)
        .await
        .map_err(|e| Status::internal(format!("Failed to remove admin role: {}", e)))?;

    info!(
        group_hash = %construct_config::log_id(group_id),
        device_hash = %construct_config::log_id(&device_id),
        "Member left group",
    );

    let remaining = get_group_member_count(svc.db.as_ref(), group_id).await?;
    crate::metrics::observe_group_size(remaining as u64);

    Ok(Response::new(proto::LeaveGroupResponse {
        success: true,
        left_at: now.timestamp(),
    }))
}

pub(crate) async fn remove_member(
    svc: &GroupServiceImpl,
    request: Request<proto::RemoveMemberRequest>,
) -> Result<Response<proto::RemoveMemberResponse>, Status> {
    let device_id = extract_device_id(svc, request.metadata())?;
    let req = request.into_inner();

    let group_id =
        Uuid::parse_str(&req.group_id).map_err(|_| Status::invalid_argument("Invalid group_id"))?;

    let (is_creator, is_admin) = check_group_admin(svc.db.as_ref(), group_id, &device_id).await?;

    if !is_creator && !is_admin {
        return Err(Status::permission_denied("NOT_ADMIN"));
    }

    let signature_timestamp = req.signature_timestamp;
    let message = format!(
        "CONSTRUCT_REMOVE_MEMBER:{}:{}:{}",
        req.group_id, req.target_device_id, signature_timestamp
    );

    verify_admin_proof(
        svc.db.as_ref(),
        &device_id,
        "CONSTRUCT_REMOVE_MEMBER",
        &req.admin_proof,
        signature_timestamp,
        &message,
    )
    .await?;

    if get_group_dissolved_at(svc.db.as_ref(), group_id)
        .await?
        .is_some()
    {
        return Err(Status::not_found("Group dissolved"));
    }

    let target_is_member =
        check_group_member(svc.db.as_ref(), group_id, &req.target_device_id).await?;

    if !target_is_member {
        return Err(Status::not_found("Target is not a member of this group"));
    }

    let (target_is_creator, _) =
        check_group_admin(svc.db.as_ref(), group_id, &req.target_device_id).await?;

    if target_is_creator {
        return Err(Status::failed_precondition("Cannot remove group creator"));
    }

    if req.mls_remove_proposal.is_empty() {
        return Err(Status::invalid_argument(
            "mls_remove_proposal is required; admin must supply a signed Remove Proposal",
        ));
    }

    let now = chrono::Utc::now();

    db_mls::remove_group_member(svc.db.as_ref(), group_id, &req.target_device_id)
        .await
        .map_err(|e| Status::internal(format!("Failed to remove member: {}", e)))?;
    svc.hub.remove_member(group_id, &req.target_device_id);

    db_mls::remove_group_admin_role(svc.db.as_ref(), group_id, &req.target_device_id)
        .await
        .map_err(|e| Status::internal(format!("Failed to remove admin role: {}", e)))?;

    let current_epoch = get_group_epoch(svc.db.as_ref(), group_id).await?;

    info!(
        group_hash = %construct_config::log_id(group_id),
        epoch = current_epoch,
        "Member removed from group",
    );

    let remaining = get_group_member_count(svc.db.as_ref(), group_id).await?;
    crate::metrics::observe_group_size(remaining as u64);

    Ok(Response::new(proto::RemoveMemberResponse {
        success: true,
        new_epoch: current_epoch as u64,
        removed_at: now.timestamp(),
    }))
}
