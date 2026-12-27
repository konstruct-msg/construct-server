//! "Report spam" on a contact request reaches the operator; declining one does not.
use super::*;
use construct_server_shared::metrics::{ReportSource, USER_REPORTS_TOTAL};
use proto::ContactRequestAction as Action;

fn reports() -> u64 {
    USER_REPORTS_TOTAL
        .with_label_values(&[ReportSource::ContactRequest.label()])
        .get()
}

/// Mutations: count every refusal; count none.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn only_a_spam_report_on_a_request_is_counted() {
    let mut f = Fixture::new().await;
    let recipient = f.user().await;
    let mut counted = Vec::new();
    for action in [Action::DeclineBlock, Action::SpamBlock] {
        let sender = f.user().await;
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
        let answer = f
            .service
            .respond_to_contact_request(f.request(
                recipient,
                None,
                proto::RespondToContactRequestRequest {
                    request_id: id.to_string(),
                    action: action as i32,
                },
            ))
            .await;
        let blocked = construct_db::is_blocked_by(pool, &recipient, &sender).await;
        counted.push((answer.is_ok(), blocked.unwrap(), reports() - before));
    }
    f.cleanup().await;
    assert_eq!(counted, [(true, true, 0), (true, true, 1)]);
}
