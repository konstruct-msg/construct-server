//! Fixtures for the tests that need Postgres with the migrations applied.

use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use crate::{CreateContactRequestOutcome, DbPool, create_contact_request};

pub(crate) const SECRET: &[u8] = b"deletion-test-contact-hmac-secret";

pub(crate) async fn pool() -> DbPool {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("connect")
}

pub(crate) async fn user(pool: &DbPool) -> Uuid {
    sqlx::query_scalar("INSERT INTO users DEFAULT VALUES RETURNING id")
        .fetch_one(pool)
        .await
        .expect("insert user")
}

pub(crate) const ENVELOPE_KEY: &[u8] = &[7u8; 32];

pub(crate) async fn request(pool: &DbPool, from: &Uuid, to: &Uuid) -> Uuid {
    match create_contact_request(pool, *from, *to, SECRET, ENVELOPE_KEY, Some(b"snapshot"))
        .await
        .expect("create request")
    {
        CreateContactRequestOutcome::Created(id) => id,
        CreateContactRequestOutcome::AlreadyPending(id) => id,
    }
}

pub(crate) async fn request_exists(pool: &DbPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM contact_requests WHERE id = $1)")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("exists")
}
