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

/// However many report a device, it is flagged and not banned: only the operator bans.
/// Mutation: ban on a count of reports again.
#[tokio::test]
#[serial]
async fn no_number_of_reports_bans() {
    let Some((s, _)) = sentinel().await else {
        return;
    };
    let people = People::new(&s, 5).await;
    let device = &people.devices[0];
    for _ in 0..3 {
        report(&s, &people.devices[2..], device, "scam").await;
    }
    let after = level(&s, device).await;
    people.forget(&s).await;
    assert_eq!(after, TrustLevel::Flagged);
}

/// What was counted before the flag was lifted does not help a report made after it. One person
/// reports as often as they like: alone they do not reach the threshold.
/// Mutation: keep `sentinel:reporters` — one person does it alone, counted with everyone who
/// reported before.
#[tokio::test]
#[serial]
async fn one_person_does_not_bring_back_what_was_lifted() {
    let Some((s, _)) = sentinel().await else {
        return;
    };
    let people = People::new(&s, 3).await;
    let device = &people.devices[0];
    let reporters = &people.devices[2..];

    report(&s, &reporters[..3], device, "scam").await;
    let before = level(&s, device).await;
    s.clear_flag(device).await.unwrap();
    for _ in 0..5 {
        report(&s, &reporters[1..2], device, "scam").await;
    }
    let after = level(&s, device).await;

    people.forget(&s).await;
    assert_eq!((before, after), (TrustLevel::Flagged, TrustLevel::New));
}

/// The threshold starts over and is not switched off: two reports are not enough, the third is.
/// Mutation: keep `sentinel:reports` — two people are enough, one report each.
#[tokio::test]
#[serial]
async fn a_lifted_flag_can_be_earned_again() {
    let Some((s, _)) = sentinel().await else {
        return;
    };
    let people = People::new(&s, 3).await;
    let device = &people.devices[0];
    let reporters = &people.devices[2..5];

    report(&s, reporters, device, "scam").await;
    s.clear_flag(device).await.unwrap();
    report(&s, &reporters[..2], device, "scam").await;
    let two = level(&s, device).await;
    report(&s, &reporters[2..], device, "scam").await;
    let three = level(&s, device).await;

    people.forget(&s).await;
    assert_eq!((two, three), (TrustLevel::New, TrustLevel::Flagged));
}

/// The ban names one device, and the account's other one is as banned, also where it was already
/// remembered as flagged. So is a device linked after the ban, which no cache has heard of. Lifting
/// it through any of them frees all. Mutations: write the cache for the named device only; ask the
/// cache only; lift the named device's row only; clear its cache only.
#[tokio::test]
#[serial]
async fn a_ban_and_its_lifting_cover_the_account() {
    let Some((s, _)) = sentinel().await else {
        return;
    };
    let people = People::new(&s, 4).await;
    let (named, sibling, linked) = (&people.devices[0], &people.devices[1], &people.devices[6]);

    report(&s, &people.devices[2..5], sibling, "scam").await;
    let flagged = level(&s, sibling).await;
    s.set_banned(named, "threats").await.unwrap();
    let banned = (level(&s, named).await, level(&s, sibling).await);
    let row = listed(&s, sibling).await;
    sqlx::query("UPDATE devices SET user_id = $1 WHERE device_id = $2")
        .bind(people.accounts[0])
        .bind(linked)
        .execute(&s.db)
        .await
        .unwrap();
    let linked_later = level(&s, linked).await;

    s.clear_ban(sibling).await.unwrap();
    let lifted = (level(&s, named).await, level(&s, sibling).await);
    let linked_after = level(&s, linked).await;
    let named_after = listed(&s, named).await;

    people.forget(&s).await;
    assert_eq!(flagged, TrustLevel::Flagged);
    assert_eq!(banned, (TrustLevel::Banned, TrustLevel::Banned));
    assert_eq!(linked_later, TrustLevel::Banned);
    assert_eq!(linked_after, TrustLevel::New);
    let row = row.expect("the sibling has reports of its own");
    assert!(row.is_banned && row.banned_at.is_some());
    assert_eq!(row.ban_reason.as_deref(), Some("threats"));
    assert_eq!(
        lifted,
        (TrustLevel::New, TrustLevel::Flagged),
        "the flag is a verdict of its own"
    );
    assert!(named_after.is_none(), "no ban left to lift");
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
    // Each on an account of its own: a ban covers the account.
    let people = People::new(&s, 6).await;
    let [reported, by_hand, expired, quiet, a, b] =
        std::array::from_fn(|account| &people.devices[2 * account]);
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
