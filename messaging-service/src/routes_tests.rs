use super::*;

const PHONE: &str = "phone";
const MAC: &str = "mac";

fn heard(capacity: usize) -> Known {
    let mut known = Known::new(capacity);
    known.hearing(true);
    known
}

fn keep(known: &mut Known, account: Uuid, key: Option<&str>, devices: &[&str]) {
    let devices: Vec<String> = devices.iter().map(|d| d.to_string()).collect();
    let begun = known.begin();
    known.remember(begun, account, key, &devices);
}

#[test]
fn an_account_is_found_by_id_and_by_address_until_it_is_announced() {
    let (mut known, account, other) = (heard(8), Uuid::new_v4(), Uuid::new_v4());
    keep(&mut known, account, Some("key"), &[PHONE]);
    // Read again by id, which does not know the address. Mutation: drop the known address.
    keep(&mut known, account, None, &[MAC, PHONE]);
    keep(&mut known, other, Some("other"), &[MAC]);
    let devices = vec![MAC.to_string(), PHONE.to_string()];
    assert_eq!(known.by_key("key", None), Some((account, devices.clone())));
    assert_eq!(known.devices(&account, Some(PHONE)), Some(devices));

    known.announced(&account.to_string());
    assert_eq!(known.by_key("key", None), None);
    assert_eq!(known.devices(&account, None), None);
    assert!(known.by_key("other", None).is_some(), "only that account");

    // Something announced that cannot be read could have been about anyone.
    known.announced("?");
    assert!(known.accounts.is_empty() && known.keys.is_empty());
}

/// Mutation: drop the epoch comparison in `remember`.
#[test]
fn a_read_that_began_before_an_announcement_is_not_remembered() {
    let (mut known, account) = (heard(8), Uuid::new_v4());
    let begun = known.begin();
    known.announced(&account.to_string());
    known.remember(begun, account, None, &[PHONE.into()]);
    assert_eq!(known.devices(&account, None), None);
}

/// Mutations: remember without hearing; keep the accounts when the hearing is lost.
#[test]
fn nothing_is_remembered_while_announcements_are_not_heard() {
    let (mut known, account) = (Known::new(8), Uuid::new_v4());
    keep(&mut known, account, None, &[PHONE]);
    assert_eq!(known.devices(&account, None), None, "not heard yet");

    known.hearing(true);
    let begun = known.begin();
    keep(&mut known, account, Some("key"), &[PHONE]);
    known.hearing(false);
    assert_eq!(known.by_key("key", None), None, "lost");
    // Lost and heard again while a read was under way: a change in between was not announced here.
    known.hearing(true);
    known.remember(begun, account, None, &[PHONE.into()]);
    assert_eq!(known.devices(&account, None), None);
}

/// Mutation: answer whatever the send names.
#[test]
fn a_device_not_in_the_list_is_not_answered_from_memory() {
    let (mut known, account) = (heard(8), Uuid::new_v4());
    keep(&mut known, account, Some("key"), &[PHONE]);
    assert_eq!(known.by_key("key", Some(MAC)), None);
    assert_eq!(known.devices(&account, Some(MAC)), None);
    assert!(known.devices(&account, Some(PHONE)).is_some());
}

/// Mutations: no eviction; an eviction that leaves the address behind; remember empty lists.
#[test]
fn the_cache_is_bounded_and_holds_only_accounts_with_a_device() {
    let mut known = heard(2);
    keep(&mut known, Uuid::new_v4(), Some("nobody"), &[]);
    assert!(known.accounts.is_empty() && known.keys.is_empty());

    let accounts: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();
    for (i, account) in accounts.iter().enumerate() {
        keep(&mut known, *account, Some(&format!("key{i}")), &[PHONE]);
        // The first one stays in use, so the second is the one to go.
        assert!(known.by_key("key0", None).is_some());
    }
    assert_eq!((known.accounts.len(), known.keys.len()), (2, 2));
    assert_eq!(known.by_key("key1", None), None);
}
