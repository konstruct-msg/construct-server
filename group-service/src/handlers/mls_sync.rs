use construct_db::mls as db_mls;
use construct_server_shared::shared::proto::services::v1::{self as proto};
use futures_util::stream::iter;
use tonic::{Request, Response, Status};
use tracing::info;
use uuid::Uuid;

use super::added_devices::{self, AddedDevice};
use crate::helpers::{
    check_group_member, extract_device_id, extract_user_id, get_group_dissolved_at,
};
use crate::service::GroupServiceImpl;

pub(crate) type FetchCommitsStream = tonic::codegen::BoxStream<proto::CommitEnvelope>;

pub(crate) async fn submit_commit(
    svc: &GroupServiceImpl,
    request: Request<proto::SubmitCommitRequest>,
) -> Result<Response<proto::SubmitCommitResponse>, Status> {
    let device_id = extract_device_id(svc, request.metadata())?;
    let user_id = extract_user_id(svc, request.metadata())?;
    let req = request.into_inner();

    let group_id =
        Uuid::parse_str(&req.group_id).map_err(|_| Status::invalid_argument("Invalid group_id"))?;

    let is_member = check_group_member(svc.db.as_ref(), group_id, &device_id).await?;
    if !is_member {
        return Err(Status::permission_denied("NOT_MEMBER"));
    }

    if req.mls_commit.is_empty() {
        return Err(Status::invalid_argument("mls_commit is required"));
    }

    if req.new_ratchet_tree.is_empty() {
        return Err(Status::invalid_argument("new_ratchet_tree is required"));
    }

    if get_group_dissolved_at(svc.db.as_ref(), group_id)
        .await?
        .is_some()
    {
        return Err(Status::not_found("Group dissolved"));
    }

    if req.added.is_empty() != req.mls_welcome.is_empty() {
        return Err(Status::invalid_argument(
            "mls_welcome and added go together",
        ));
    }
    let added: Vec<AddedDevice> =
        added_devices::check(svc.db.as_ref(), group_id, &device_id, user_id, &req.added).await?;

    let now = chrono::Utc::now();
    let mut tx = svc
        .db
        .begin()
        .await
        .map_err(|e| Status::internal(format!("Failed to start transaction: {}", e)))?;

    let current_epoch = db_mls::lock_group_epoch_for_update(&mut tx, group_id)
        .await
        .map_err(|e| Status::internal(format!("Failed to lock group epoch: {}", e)))?;

    if req.epoch != current_epoch as u64 {
        crate::metrics::inc_epoch_mismatches();
        tx.rollback().await.ok();
        return Err(Status::aborted("EPOCH_MISMATCH"));
    }

    let new_epoch = current_epoch + 1;

    let commit_expires = now + chrono::Duration::days(30);

    db_mls::insert_group_commit(
        &mut tx,
        db_mls::NewGroupCommit {
            group_id,
            epoch_from: current_epoch,
            epoch_to: new_epoch,
            mls_commit: &req.mls_commit,
            ratchet_tree_snapshot: &req.new_ratchet_tree,
            mls_welcome: (!req.mls_welcome.is_empty()).then_some(req.mls_welcome.as_slice()),
            committed_at: now,
            expires_at: commit_expires,
        },
    )
    .await
    .map_err(|e| Status::internal(format!("Failed to store commit: {}", e)))?;

    db_mls::update_group_epoch_and_ratchet_tree(
        &mut tx,
        group_id,
        &req.new_ratchet_tree,
        new_epoch,
    )
    .await
    .map_err(|e| Status::internal(format!("Failed to update group state: {}", e)))?;

    added_devices::write(&mut tx, group_id, new_epoch, now, &added).await?;

    tx.commit()
        .await
        .map_err(|e| Status::internal(format!("Failed to commit: {}", e)))?;

    info!(
        group_hash = %construct_config::log_id(group_id),
        device_hash = %construct_config::log_id(&device_id),
        old_epoch = current_epoch,
        new_epoch = new_epoch,
        "Commit submitted",
    );
    crate::metrics::inc_commits_submitted();
    if !added.is_empty() {
        crate::metrics::inc_group_devices_added(added.len() as u64);
        added_devices::wake(svc, group_id, added);
    }

    Ok(Response::new(proto::SubmitCommitResponse {
        success: true,
        new_epoch: new_epoch as u64,
        committed_at: now.timestamp(),
    }))
}

pub(crate) async fn fetch_commits(
    svc: &GroupServiceImpl,
    request: Request<proto::FetchCommitsRequest>,
) -> Result<Response<FetchCommitsStream>, Status> {
    let device_id = extract_device_id(svc, request.metadata())?;
    let req = request.into_inner();

    let group_id =
        Uuid::parse_str(&req.group_id).map_err(|_| Status::invalid_argument("Invalid group_id"))?;

    let is_member = check_group_member(svc.db.as_ref(), group_id, &device_id).await?;
    if !is_member {
        return Err(Status::permission_denied("NOT_MEMBER"));
    }

    if get_group_dissolved_at(svc.db.as_ref(), group_id)
        .await?
        .is_some()
    {
        return Err(Status::not_found("Group dissolved"));
    }

    let since_epoch = req.since_epoch as i64;

    let commits =
        db_mls::get_group_commits_since(svc.db.as_ref(), group_id, &device_id, since_epoch)
            .await
            .map_err(|e| Status::internal(format!("Failed to fetch commits: {}", e)))?;

    let envelopes: Vec<Result<proto::CommitEnvelope, Status>> = commits
        .into_iter()
        .map(|commit| {
            Ok(proto::CommitEnvelope {
                group_id: group_id.to_string(),
                epoch_from: commit.epoch_from as u64,
                epoch_to: commit.epoch_to as u64,
                mls_commit: commit.mls_commit,
                ratchet_tree: commit.ratchet_tree_snapshot,
                mls_welcome: commit.mls_welcome,
                committed_at: commit.committed_at.timestamp(),
            })
        })
        .collect();

    info!(
        group_hash = %construct_config::log_id(group_id),
        device_hash = %construct_config::log_id(&device_id),
        since_epoch = since_epoch,
        commits_count = envelopes.len(),
        "FetchCommits completed",
    );

    Ok(Response::new(Box::pin(iter(envelopes))))
}
