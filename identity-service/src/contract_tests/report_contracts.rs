//! "Report spam" on a contact request reaches the operator; declining one does not.
use super::*;
use construct_server_shared::metrics::{ReportSource, USER_REPORTS_TOTAL};
use proto::ContactRequestAction as Action;

fn reports() -> u64 {
    USER_REPORTS_TOTAL
        .with_label_values(&[ReportSource::ContactRequest.label()])
        .get()
}

/// (reporter, reported) of every stored report on the account's devices, sorted.
async fn stored(pool: &DbPool, reported: Uuid) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT r.reporter_device_id, r.reported_device_id FROM spam_reports r
         JOIN devices d ON d.device_id = r.reported_device_id
         WHERE d.user_id = $1 AND r.category = 'unwanted' ORDER BY 2",
    )
    .bind(reported)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Mutations: count every refusal; count none; store on a decline; store the removed
/// device; store nothing.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn only_a_spam_report_on_a_request_is_counted_and_stored() {
    let mut f = Fixture::new().await;
    let recipient = f.user().await;
    let (phone, _, _) = f.device(recipient).await;
    let mut counted = Vec::new();
    for action in [Action::DeclineBlock, Action::SpamBlock] {
        let sender = f.user().await;
        let mut devices = [f.device(sender).await.0, f.device(sender).await.0];
        devices.sort();
        let (removed, _, _) = f.device(sender).await;
        sqlx::query("UPDATE devices SET is_active = FALSE WHERE device_id = $1")
            .bind(&removed)
            .execute(f.service.context.db_pool.as_ref())
            .await
            .unwrap();
        let sec = &f.service.context.config.security;
        let pool = f.service.context.db_pool.as_ref();
        let construct_db::CreateContactRequestOutcome::Created(id) =
            construct_db::create_contact_request(
                pool,
                sender,
                recipient,
                &sec.contact_hmac_secret,
                &sec.request_envelope_key,
                None,
            )
            .await
            .unwrap()
        else {
            panic!("two new accounts have no earlier request");
        };
        let before = reports();
        let respond = || {
            f.service.respond_to_contact_request(f.request(
                recipient,
                Some(&phone),
                proto::RespondToContactRequestRequest {
                    request_id: id.to_string(),
                    action: action as i32,
                },
            ))
        };
        let answer = respond().await;
        // The answer was lost and the app asks again: the request is gone, nothing is added.
        let again = respond().await;
        let blocked = construct_db::is_blocked_by(pool, &recipient, &sender).await;
        let rows = stored(pool, sender).await;
        let expected: Vec<_> = devices.map(|d| (phone.clone(), d)).into();
        counted.push((
            answer.is_ok(),
            again.is_err(),
            blocked.unwrap(),
            reports() - before,
            rows.len(),
            rows == expected,
        ));
    }
    f.cleanup().await;
    assert_eq!(
        counted,
        [
            (true, true, true, 0, 0, false),
            (true, true, true, 1, 2, true)
        ]
    );
}
