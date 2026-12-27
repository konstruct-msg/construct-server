use chrono::Utc;
use ed25519_dalek::Signer;
use tonic::Request;

use super::test_helpers::{
    create_metadata, create_test_device, create_test_group_in_db, get_test_db, get_test_redis,
};
use crate::service::GroupServiceImpl;
use construct_server_shared::shared::proto::services::v1::{
    self as proto, mls_service_server::MlsService,
};

#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn test_leave_group_success() {
    let db = get_test_db().await;
    let (_admin_user_id, admin_device_id, _) = create_test_device(&db).await;
    let group_id = create_test_group_in_db(&db, &admin_device_id).await;

    let (member_user_id, member_device_id, _) = create_test_device(&db).await;
    sqlx::query(
        "INSERT INTO group_members (group_id, device_id, leaf_index, joined_at) VALUES ($1, $2, 1, $3)",
    )
    .bind(group_id)
    .bind(&member_device_id)
    .bind(Utc::now())
    .execute(db.as_ref())
    .await
    .expect("Failed to add member");

    let service = GroupServiceImpl {
        db: db.clone(),
        hub: crate::service::GroupHub::new(),
        notification_client: None,
        redis: get_test_redis().await,
        auth: super::test_helpers::TEST_AUTH.clone(),
    };
    let meta = create_metadata(&member_user_id, &member_device_id);

    let request = Request::from_parts(
        meta,
        tonic::Extensions::default(),
        proto::LeaveGroupRequest {
            group_id: group_id.to_string(),
            mls_remove_proposal: vec![1, 2, 3],
        },
    );

    let response = service
        .leave_group(request)
        .await
        .expect("LeaveGroup should succeed");
    assert!(response.into_inner().success);

    let is_member: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM group_members WHERE group_id = $1 AND device_id = $2)",
    )
    .bind(group_id)
    .bind(&member_device_id)
    .fetch_optional(db.as_ref())
    .await
    .expect("Failed to query")
    .flatten()
    .unwrap_or(false);

    assert!(!is_member);
}

#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn test_leave_group_creator_cannot_leave() {
    let db = get_test_db().await;
    let (admin_user_id, admin_device_id, _) = create_test_device(&db).await;
    let group_id = create_test_group_in_db(&db, &admin_device_id).await;

    let service = GroupServiceImpl {
        db,
        hub: crate::service::GroupHub::new(),
        notification_client: None,
        redis: get_test_redis().await,
        auth: super::test_helpers::TEST_AUTH.clone(),
    };
    let meta = create_metadata(&admin_user_id, &admin_device_id);

    let request = Request::from_parts(
        meta,
        tonic::Extensions::default(),
        proto::LeaveGroupRequest {
            group_id: group_id.to_string(),
            mls_remove_proposal: vec![],
        },
    );

    let result = service.leave_group(request).await;
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().code(), tonic::Code::FailedPrecondition);
}

#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn test_remove_member_success() {
    let db = get_test_db().await;
    let (_admin_user_id, admin_device_id, admin_signing_key) = create_test_device(&db).await;
    let group_id = create_test_group_in_db(&db, &admin_device_id).await;

    let (_member_user_id, member_device_id, _) = create_test_device(&db).await;
    sqlx::query(
        "INSERT INTO group_members (group_id, device_id, leaf_index, joined_at) VALUES ($1, $2, 1, $3)",
    )
    .bind(group_id)
    .bind(&member_device_id)
    .bind(Utc::now())
    .execute(db.as_ref())
    .await
    .expect("Failed to add member");

    let service = GroupServiceImpl {
        db: db.clone(),
        hub: crate::service::GroupHub::new(),
        notification_client: None,
        redis: get_test_redis().await,
        auth: super::test_helpers::TEST_AUTH.clone(),
    };
    let meta = create_metadata(&_admin_user_id, &admin_device_id);

    let timestamp = Utc::now().timestamp();
    let message = format!(
        "CONSTRUCT_REMOVE_MEMBER:{}:{}:{}",
        group_id, member_device_id, timestamp
    );
    let signature = admin_signing_key.sign(message.as_bytes());

    let request = Request::from_parts(
        meta,
        tonic::Extensions::default(),
        proto::RemoveMemberRequest {
            group_id: group_id.to_string(),
            target_device_id: member_device_id.clone(),
            mls_remove_proposal: vec![1, 2, 3],
            admin_proof: signature.to_bytes().to_vec(),
            signature_timestamp: timestamp,
            encrypted_reason: None,
        },
    );

    let response = service
        .remove_member(request)
        .await
        .expect("RemoveMember should succeed");
    assert!(response.into_inner().success);

    let is_member: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM group_members WHERE group_id = $1 AND device_id = $2)",
    )
    .bind(group_id)
    .bind(&member_device_id)
    .fetch_optional(db.as_ref())
    .await
    .expect("Failed to query")
    .flatten()
    .unwrap_or(false);

    assert!(!is_member);
}

#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn test_remove_member_cannot_remove_creator() {
    let db = get_test_db().await;
    let (_admin_user_id, admin_device_id, _) = create_test_device(&db).await;
    let group_id = create_test_group_in_db(&db, &admin_device_id).await;

    let (other_admin_user_id, other_admin_device_id, other_admin_signing_key) =
        create_test_device(&db).await;
    sqlx::query(
        "INSERT INTO group_members (group_id, device_id, leaf_index, joined_at) VALUES ($1, $2, 1, $3)",
    )
    .bind(group_id)
    .bind(&other_admin_device_id)
    .bind(Utc::now())
    .execute(db.as_ref())
    .await
    .expect("Failed to add other admin as member");

    sqlx::query(
        "INSERT INTO group_admins (group_id, device_id, role, is_creator, granted_at) VALUES ($1, $2, 1, false, $3)",
    )
    .bind(group_id)
    .bind(&other_admin_device_id)
    .bind(Utc::now())
    .execute(db.as_ref())
    .await
    .expect("Failed to add other admin");

    let service = GroupServiceImpl {
        db,
        hub: crate::service::GroupHub::new(),
        notification_client: None,
        redis: get_test_redis().await,
        auth: super::test_helpers::TEST_AUTH.clone(),
    };
    let meta = create_metadata(&other_admin_user_id, &other_admin_device_id);

    let timestamp = Utc::now().timestamp();
    let message = format!(
        "CONSTRUCT_REMOVE_MEMBER:{}:{}:{}",
        group_id, admin_device_id, timestamp
    );
    let signature = other_admin_signing_key.sign(message.as_bytes());

    let request = Request::from_parts(
        meta,
        tonic::Extensions::default(),
        proto::RemoveMemberRequest {
            group_id: group_id.to_string(),
            target_device_id: admin_device_id.clone(),
            mls_remove_proposal: vec![],
            admin_proof: signature.to_bytes().to_vec(),
            signature_timestamp: timestamp,
            encrypted_reason: None,
        },
    );

    let result = service.remove_member(request).await;
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().code(), tonic::Code::FailedPrecondition);
}
