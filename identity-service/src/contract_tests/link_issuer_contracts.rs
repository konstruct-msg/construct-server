//! A new device is let in by a device of the account, for as long as that one is a device of it.
use super::*;

/// The code on a phone that was then stolen, or lost, or sold: the account took the phone off, and
/// the code goes with it.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn a_code_dies_with_the_device_that_showed_it() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let (primary, _, _) = f.device(user).await;
    let (other, _, _) = f.device(user).await;
    f.keys.push(format!("revoked_device:{other}"));
    construct_db::set_primary_device(f.service.context.db_pool.as_ref(), &user, &primary)
        .await
        .unwrap();
    let mut codes = Vec::new();
    for device in [&primary, &other] {
        let code = f
            .service
            .initiate_device_link(f.request(
                user,
                Some(device),
                proto::InitiateDeviceLinkRequest::default(),
            ))
            .await
            .unwrap()
            .into_inner()
            .link_token;
        f.keys.extend([
            format!("device_link:{code}"),
            format!("device_link_result:{code}"),
        ]);
        codes.push(code);
    }
    f.service
        .revoke_device(f.request(
            user,
            Some(&primary),
            proto::RevokeDeviceRequest {
                device_id: other.clone(),
            },
        ))
        .await
        .unwrap();

    let mut answers = Vec::new();
    for code in &codes {
        answers.push(
            f.service
                .confirm_device_link(Request::new(confirm(code)))
                .await
                .map_or_else(|e| e.code(), |_| Code::Ok),
        );
    }
    f.cleanup().await;
    assert_eq!(answers, [Code::Ok, Code::Unauthenticated]);
}

/// Its token was read before it was taken off, and its approval came after.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn a_device_taken_off_lets_nobody_in() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let stranger = f.user().await;
    let (gone, _, _) = f.device(user).await;
    let (foreign, _, _) = f.device(stranger).await;
    f.take_off(user, &gone).await;
    let mut outcomes = Vec::new();
    for by in [&gone, &foreign] {
        let pending = f.join().await;
        let body = proto::ApproveJoinRequestRequest {
            pending_device_id: pending.clone(),
            crypto_suite: String::new(),
            approver_proof: Vec::new(),
        };
        let code = f
            .service
            .approve_join_request(f.request(user, Some(by), body))
            .await
            .map_or_else(|e| e.code(), |_| Code::Ok);
        let joined = construct_db::device_exists(f.service.context.db_pool.as_ref(), &pending)
            .await
            .unwrap();
        outcomes.push((code, joined));
    }
    f.cleanup().await;
    assert_eq!(outcomes, [(Code::PermissionDenied, false); 2]);
}
