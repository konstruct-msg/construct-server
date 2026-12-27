//! What the operator sees and can undo: the list of reports, a ban, a flag. Live Redis and
//! Postgres, as in `own_copy_limit_tests`: the verdict lives in both.

use serial_test::serial;

use super::SentinelCore;
use super::core::{ReportedDevice, TrustLevel};
use crate::own_copy_limit_tests::sentinel;
use crate::sealed_matrix_tests::{account_with_two_devices, random_bytes32};

/// Accounts of two devices each, gone with their reports and flags when the test calls `forget`.
struct People {
    accounts: Vec<uuid::Uuid>,
    devices: Vec<String>,
}

impl People {
    async fn new(s: &SentinelCore, accounts: usize) -> Self {
        let mut people = Self {
            accounts: vec![],
            devices: vec![],
        };
        for _ in 0..accounts {
            let (account, devices) = account_with_two_devices(&s.db, &random_bytes32()).await;
            people.accounts.push(account);
            people.devices.extend(devices);
        }
        people
    }

    async fn forget(self, s: &SentinelCore) {
        sqlx::query("DELETE FROM users WHERE id = ANY($1)")
            .bind(&self.accounts)
            .execute(&s.db)
            .await
            .unwrap();
    }
}

async fn report(s: &SentinelCore, reporters: &[String], reported: &str, category: &str) {
    for reporter in reporters {
        s.report_spam(reporter, reported, category).await.unwrap();
    }
}

async fn level(s: &SentinelCore, device: &str) -> TrustLevel {
    s.trust_level(device).await.unwrap()
}

/// What was counted before the operator's decision does not help a report made after it. One
/// person reports as often as they like: alone they reach neither threshold.
/// Mutation: keep `sentinel:reporters` — one person does it alone, counted with everyone who
/// reported before.
#[tokio::test]
#[serial]
async fn one_person_does_not_bring_back_what_was_lifted() {
    let Some((s, _)) = sentinel().await else {
        return;
    };
    let people = People::new(&s, 4).await;
    let (banned, flagged) = (&people.devices[0], &people.devices[1]);
    let reporters = &people.devices[2..];

    report(&s, &reporters[..5], banned, "scam").await;
    let before = level(&s, banned).await;
    s.clear_ban(banned).await.unwrap();
    for _ in 0..5 {
        report(&s, &reporters[..1], banned, "scam").await;
    }
    let after = level(&s, banned).await;

    report(&s, &reporters[..3], flagged, "scam").await;
    let flag_before = level(&s, flagged).await;
    s.clear_flag(flagged).await.unwrap();
    for _ in 0..5 {
        report(&s, &reporters[1..2], flagged, "scam").await;
    }
    let flag_after = level(&s, flagged).await;

    people.forget(&s).await;
    // The flag of the third report is its own verdict, lifted by its own action.
    assert_eq!((before, after), (TrustLevel::Banned, TrustLevel::Flagged));
    assert_eq!(
        (flag_before, flag_after),
        (TrustLevel::Flagged, TrustLevel::New)
    );
}

/// The threshold starts over and is not switched off: four reports are not enough, the fifth is.
/// Mutation: keep `sentinel:reports` — three people are enough, one report each.
#[tokio::test]
#[serial]
async fn a_lifted_ban_can_be_earned_again() {
    let Some((s, _)) = sentinel().await else {
        return;
    };
    let people = People::new(&s, 4).await;
    let device = &people.devices[0];
    let reporters = &people.devices[2..7];

    report(&s, reporters, device, "scam").await;
    s.clear_ban(device).await.unwrap();
    report(&s, &reporters[..4], device, "scam").await;
    let four = level(&s, device).await;
    report(&s, &reporters[4..], device, "scam").await;
    let five = level(&s, device).await;

    people.forget(&s).await;
    assert_eq!((four, five), (TrustLevel::Flagged, TrustLevel::Banned));
}

/// Mutation: write the cache before Postgres — the ban of a device that does not exist is refused
/// and stays in the cache.
#[tokio::test]
#[serial]
async fn a_mistyped_ban_leaves_nothing_behind() {
    let Some((s, _)) = sentinel().await else {
        return;
    };
    let nobody = hex::encode(&random_bytes32()[..16]);
    assert!(s.set_banned(&nobody, "typo").await.is_err());
    assert_eq!(level(&s, &nobody).await, TrustLevel::New);
}

async fn listed(s: &SentinelCore, device: &str) -> Option<ReportedDevice> {
    let mut page = 0;
    loop {
        let (devices, has_more) = s.reported_devices(page, 100).await.unwrap();
        if let Some(found) = devices.into_iter().find(|d| d.device_id == device) {
            return Some(found);
        }
        if !has_more {
            return None;
        }
        page += 1;
    }
}

/// Mutations: count reports as reporters; drop the category order; keep the reason of a lifted
/// ban; leave out a device with no reports; show a ban that has run out.
#[tokio::test]
#[serial]
async fn the_list_says_what_was_reported_and_what_was_done() {
    let Some((s, _)) = sentinel().await else {
        return;
    };
    let people = People::new(&s, 3).await;
    let [reported, by_hand, expired, quiet, a, b] = &people.devices[..] else {
        unreachable!()
    };
    let (a, b) = (std::slice::from_ref(a), std::slice::from_ref(b));

    report(&s, a, reported, "harassment").await;
    report(&s, a, reported, "scam").await;
    report(&s, b, reported, "scam").await;
    s.set_banned(reported, "threats").await.unwrap();
    s.set_banned(by_hand, "by hand").await.unwrap();
    s.set_banned(expired, "for a day").await.unwrap();
    sqlx::query(
        "UPDATE device_flags SET ban_expires_at = NOW() - INTERVAL '1 minute' WHERE device_id = $1",
    )
    .bind(expired)
    .execute(&s.db)
    .await
    .unwrap();

    let banned = listed(&s, reported).await;
    let hand = listed(&s, by_hand).await;
    let run_out = listed(&s, expired).await;
    let untouched = listed(&s, quiet).await;
    // One a page: the last ban, then the one before; neither twice, neither lost.
    let first = s.reported_devices(0, 1).await.unwrap();
    let second = s.reported_devices(1, 1).await.unwrap();

    s.clear_ban(reported).await.unwrap();
    s.clear_ban(by_hand).await.unwrap();
    let lifted = listed(&s, reported).await;
    let hand_lifted = listed(&s, by_hand).await;
    people.devices.iter().for_each(|d| assert_eq!(d.len(), 32));
    let (reported, by_hand) = (reported.clone(), by_hand.clone());
    people.forget(&s).await;

    let banned = banned.expect("reported and banned");
    assert_eq!((banned.reports, banned.reporters), (3, 2));
    assert_eq!(banned.categories, ["scam", "harassment"]);
    assert_eq!(banned.category_counts, [2, 1]);
    assert!(banned.last_reported_at.is_some());
    assert!(banned.is_banned && banned.is_flagged && banned.banned_at.is_some());
    assert_eq!(banned.ban_reason.as_deref(), Some("threats"));

    let hand = hand.expect("a ban without a report can be found and lifted");
    assert_eq!((hand.reports, hand.reporters), (0, 0));
    assert!(hand.is_banned && !hand.is_flagged && hand.last_reported_at.is_none());

    assert!(run_out.is_none(), "a ban that ran out restricts nobody");
    assert!(untouched.is_none());

    let ids = |page: &(Vec<ReportedDevice>, bool)| {
        let ids: Vec<_> = page.0.iter().map(|d| d.device_id.clone()).collect();
        (ids, page.1)
    };
    assert_eq!(ids(&first), (vec![by_hand], true));
    assert_eq!(ids(&second).0, [reported]);

    let lifted = lifted.expect("the reports stay");
    assert_eq!(lifted.reports, 3);
    assert!(!lifted.is_banned && lifted.banned_at.is_none() && lifted.ban_reason.is_none());
    assert!(hand_lifted.is_none());
}
