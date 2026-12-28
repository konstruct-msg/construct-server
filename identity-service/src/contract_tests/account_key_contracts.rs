//! The account's key as the server takes it: once, signed on both sides, and changed by the words.
use super::faulty_redis::FaultyRedis;
use super::*;
use construct_crypto::pqc::hybrid::{hybrid_sign, hybrid_signature_keypair_from_seeds};
use construct_crypto::server_trust::account_key as signed;
use construct_server_shared::shared::proto::core::v1 as core;

struct Pair {
    private: Vec<u8>,
    public: Vec<u8>,
}

impl Pair {
    fn new() -> Self {
        let (private, public) =
            hybrid_signature_keypair_from_seeds(&rand::random(), &rand::random());
        Self { private, public }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        hybrid_sign(&self.private, message).unwrap()
    }
}

/// A device with the key it signs with.
struct Phone {
    id: String,
    keys: proto::DevicePublicKeys,
    hybrid: Pair,
}

/// An account and the key somebody makes for it.
struct Maker {
    user: Uuid,
    generation: u32,
    key: Pair,
}

impl Maker {
    fn new(user: Uuid, generation: u32) -> Self {
        Self {
            user,
            generation,
            key: Pair::new(),
        }
    }

    fn over(&self, phone: &Phone) -> proto::AccountKeySignature {
        let message = signed::device_signable(
            &self.user.to_string(),
            self.generation,
            phone.keys.identity_public.as_slice().try_into().unwrap(),
            phone.keys.verifying_key.as_slice().try_into().unwrap(),
            &phone.hybrid.public,
        )
        .unwrap();
        proto::AccountKeySignature {
            device_id: phone.id.clone(),
            signature: self.key.sign(&message),
        }
    }

    fn by(&self, phone: &Phone) -> Vec<u8> {
        let id: [u8; 16] = hex::decode(&phone.id).unwrap().try_into().unwrap();
        let message = signed::membership_signable(
            &self.user.to_string(),
            self.generation,
            &signed::fingerprint(&self.key.public),
            &id,
        )
        .unwrap();
        phone.hybrid.sign(&message)
    }

    fn root(&self, phrase: &Phrase) -> core::AccountKeyRoot {
        let message =
            signed::root_signable(&self.user.to_string(), self.generation, &self.key.public)
                .unwrap();
        core::AccountKeyRoot {
            recovery_public: phrase.public.clone(),
            signature: hybrid_sign(&phrase.private, &message).unwrap(),
        }
    }

    /// What `caller` uploads: the key over `phones`, and its own signature over the key.
    fn upload(
        &self,
        caller: &Phone,
        phones: &[&Phone],
        phrase: Option<&Phrase>,
    ) -> proto::AccountKeyUpload {
        proto::AccountKeyUpload {
            key: Some(core::AccountKey {
                generation: self.generation,
                public_key: self.key.public.clone(),
                root: phrase.map(|phrase| self.root(phrase)),
            }),
            devices: phones.iter().map(|phone| self.over(phone)).collect(),
            membership: Some(self.by(caller)),
        }
    }
}

/// `(id, signed by the account, signs the account)`, signatures by their first bytes.
type Signed = (String, Option<Vec<u8>>, Option<Vec<u8>>);

/// Everything of the account an upload may change.
#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    key: Option<(i32, Vec<u8>, bool)>,
    primary: Option<String>,
    /// The active ones.
    devices: Vec<Signed>,
}

impl State {
    fn generation(&self) -> Option<i32> {
        self.key.as_ref().map(|(generation, _, _)| *generation)
    }

    /// `(signed by the account, signs the account)` for a device that is active.
    fn of(&self, phone: &Phone) -> Option<(bool, bool)> {
        self.devices
            .iter()
            .find(|(id, _, _)| *id == phone.id)
            .map(|(_, by, signs)| (by.is_some(), signs.is_some()))
    }
}

impl Fixture {
    async fn phone(&mut self, user: Uuid) -> Phone {
        let (id, _, keys) = self.device(user).await;
        self.keys.push(format!("revoked_device:{id}"));
        let hybrid = Pair::new();
        sqlx::query("UPDATE devices SET hybrid_identity_key = $2 WHERE device_id = $1")
            .bind(&id)
            .bind(&hybrid.public)
            .execute(self.service.context.db_pool.as_ref())
            .await
            .unwrap();
        Phone { id, keys, hybrid }
    }

    async fn primary(&self, user: Uuid, phone: &Phone) {
        construct_db::set_primary_device(self.service.context.db_pool.as_ref(), &user, &phone.id)
            .await
            .unwrap();
    }

    async fn state(&self, user: Uuid) -> State {
        let db = self.service.context.db_pool.as_ref();
        State {
            key: sqlx::query_as(
                "SELECT generation, public_key, root_signature IS NOT NULL \
                 FROM account_keys WHERE user_id = $1",
            )
            .bind(user)
            .fetch_optional(db)
            .await
            .unwrap(),
            primary: sqlx::query_scalar("SELECT primary_device_id FROM users WHERE id = $1")
                .bind(user)
                .fetch_one(db)
                .await
                .unwrap(),
            devices: sqlx::query_as(
                "SELECT device_id, substr(signed_by_account, 1, 8), substr(signs_account, 1, 8) \
                 FROM devices WHERE user_id = $1 AND is_active ORDER BY 1",
            )
            .bind(user)
            .fetch_all(db)
            .await
            .unwrap(),
        }
    }

    async fn publish(&self, user: Uuid, caller: &Phone, upload: proto::AccountKeyUpload) -> Code {
        let body = proto::PublishAccountKeyRequest {
            upload: Some(upload),
        };
        self.service
            .publish_account_key(self.request(user, Some(&caller.id), body))
            .await
            .map_or_else(|e| e.code(), |_| Code::Ok)
    }

    async fn replace(&self, user: Uuid, caller: &Phone, upload: proto::AccountKeyUpload) -> Code {
        let body = proto::ReplaceAccountKeyRequest {
            upload: Some(upload),
        };
        self.service
            .replace_account_key(self.request(user, Some(&caller.id), body))
            .await
            .map_or_else(|e| e.code(), |_| Code::Ok)
    }

    async fn marked(&self, phone: &Phone) -> bool {
        let mut queue = self.service.context.queue.lock().await;
        queue.is_device_revoked(&phone.id).await.unwrap()
    }
}

/// The first key is taken once, from a device that signed and is signed, and its siblings add to it.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn the_first_key_is_taken_once_and_added_to() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let (a, b) = (f.phone(user).await, f.phone(user).await);
    let made = Maker::new(user, 1);
    let first = made.upload(&a, &[&a, &b], None);

    let skipped = Maker::new(user, 2);
    let mut codes = vec![
        f.publish(user, &a, skipped.upload(&a, &[&a], None)).await,
        f.publish(user, &a, first.clone()).await,
    ];
    let one_side = f.state(user).await;
    // The sibling has the key now and says so; then the answer is lost and it says so again.
    let said = proto::AccountKeyUpload {
        devices: vec![],
        ..made.upload(&b, &[], None)
    };
    codes.push(f.publish(user, &b, said.clone()).await);
    let both = f.state(user).await;
    codes.push(f.publish(user, &b, said).await);
    codes.push(f.publish(user, &a, first).await);
    // The one that came late, and the same number with another key by a thief of the token.
    let late = Maker::new(user, 1);
    codes.push(f.publish(user, &b, late.upload(&b, &[&a, &b], None)).await);
    let after = f.state(user).await;
    f.cleanup().await;

    assert_eq!(
        codes,
        [
            Code::FailedPrecondition,
            Code::Ok,
            Code::Ok,
            Code::Ok,
            Code::Ok,
            Code::AlreadyExists
        ]
    );
    assert_eq!(one_side.key, Some((1, made.key.public.clone(), false)));
    assert_eq!(
        (one_side.of(&a), one_side.of(&b)),
        (Some((true, true)), Some((true, false)))
    );
    assert_eq!(both.of(&b), Some((true, true)));
    // ML-DSA signs with fresh randomness, Ed25519 does not: the first bytes are of the latter.
    assert_eq!(after, both);
}

/// Whatever is wrong with an upload, nothing of it is kept.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn an_upload_with_anything_wrong_in_it_leaves_no_trace() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let stranger = f.user().await;
    let (a, b, gone) = (
        f.phone(user).await,
        f.phone(user).await,
        f.phone(user).await,
    );
    let foreign = f.phone(stranger).await;
    f.take_off(user, &gone.id).await;
    let phrase = Phrase::of(&f, user).await;
    let other_phrase = Phrase::of(&f, stranger).await;
    let made = Maker::new(user, 1);
    let of_stranger = Maker {
        user: stranger,
        generation: 1,
        key: Pair {
            private: made.key.private.clone(),
            public: made.key.public.clone(),
        },
    };
    let good = || made.upload(&a, &[&a, &b], None);
    let before = f.state(user).await;

    let with = |change: &dyn Fn(&mut proto::AccountKeyUpload)| {
        let mut upload = good();
        change(&mut upload);
        upload
    };
    let swapped = proto::AccountKeySignature {
        device_id: b.id.clone(),
        signature: made.over(&a).signature,
    };
    let mut wrong_root = made.root(&phrase);
    wrong_root.signature = Maker::new(user, 1).root(&phrase).signature;
    let cases = [
        ("no key", with(&|u| u.key = None), Code::InvalidArgument),
        (
            "not signed by its maker",
            with(&|u| u.membership = None),
            Code::InvalidArgument,
        ),
        (
            "its maker is not among the signed",
            with(&|u| {
                u.devices.remove(0);
            }),
            Code::InvalidArgument,
        ),
        (
            "signed by the other device",
            with(&|u| u.membership = Some(made.by(&b))),
            Code::InvalidArgument,
        ),
        (
            "signed for another account",
            with(&|u| u.membership = Some(of_stranger.by(&a))),
            Code::InvalidArgument,
        ),
        (
            "one device's signature given for another",
            with(&|u| u.devices[1] = swapped.clone()),
            Code::InvalidArgument,
        ),
        (
            "a device named twice",
            with(&|u| u.devices.push(made.over(&a))),
            Code::InvalidArgument,
        ),
        (
            "a device of somebody else",
            with(&|u| u.devices.push(made.over(&foreign))),
            Code::FailedPrecondition,
        ),
        (
            "a device taken off",
            with(&|u| u.devices.push(made.over(&gone))),
            Code::FailedPrecondition,
        ),
        (
            "a key of another length",
            with(&|u| {
                u.key.as_mut().unwrap().public_key.pop();
            }),
            Code::InvalidArgument,
        ),
        (
            "another phrase",
            with(&|u| u.key.as_mut().unwrap().root = Some(made.root(&other_phrase))),
            Code::PermissionDenied,
        ),
        (
            "the phrase over another key",
            with(&|u| u.key.as_mut().unwrap().root = Some(wrong_root.clone())),
            Code::PermissionDenied,
        ),
    ];
    let mut wrong = Vec::new();
    for (case, upload, expected) in cases {
        let code = f.publish(user, &a, upload).await;
        let state = f.state(user).await;
        if code != expected || state != before {
            wrong.push((case, code, state));
        }
    }
    let by_gone = f
        .publish(user, &gone, made.upload(&gone, &[&a], None))
        .await;
    let untouched = f.state(user).await;
    let taken = f.publish(user, &a, good()).await;
    f.cleanup().await;
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(by_gone, Code::FailedPrecondition);
    assert_eq!(untouched, before);
    assert_eq!(taken, Code::Ok, "the case they all start from");
}

/// The words come later than the key. An account that has the Ed25519 half of its recovery key only
/// gets the other half with them, as a recovery would give it.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn the_phrase_signs_the_key_there_is() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let a = f.phone(user).await;
    let made = Maker::new(user, 1);
    f.publish(user, &a, made.upload(&a, &[&a], None)).await;
    let half = |f: &Fixture| {
        let db = f.service.context.db_pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<i32>>(
                "SELECT octet_length(recovery_mldsa_public_key) FROM users WHERE id = $1",
            )
            .bind(user)
            .fetch_one(db.as_ref())
            .await
            .unwrap()
        }
    };

    let unset = Phrase::unset();
    let signed = |phrase: &Phrase| proto::AccountKeyUpload {
        key: Some(core::AccountKey {
            generation: 1,
            public_key: made.key.public.clone(),
            root: Some(made.root(phrase)),
        }),
        ..Default::default()
    };
    let without_recovery = f.publish(user, &a, signed(&unset)).await;
    sqlx::query("UPDATE users SET recovery_public_key = $2 WHERE id = $1")
        .bind(user)
        .bind(&unset.public[..32])
        .execute(f.service.context.db_pool.as_ref())
        .await
        .unwrap();
    // The right address under another ML-DSA key: the signature does not hold.
    let mut forged = signed(&unset);
    let root = forged.key.as_mut().unwrap().root.as_mut().unwrap();
    root.recovery_public = [&unset.public[..32], &Phrase::unset().public[32..]].concat();
    let forged = f.publish(user, &a, forged).await;
    // Another phrase, whose signature holds: nothing but the address tells it apart here.
    let another = f.publish(user, &a, signed(&Phrase::unset())).await;
    let before = (f.state(user).await.key.unwrap().2, half(&f).await);
    let taken = f.publish(user, &a, signed(&unset)).await;
    let after = f.state(user).await;
    let completed = half(&f).await;
    f.cleanup().await;

    assert_eq!(
        (without_recovery, forged, another, taken),
        (
            Code::FailedPrecondition,
            Code::PermissionDenied,
            Code::PermissionDenied,
            Code::Ok
        )
    );
    assert_eq!(before, (false, None));
    assert_eq!(after.key, Some((1, made.key.public.clone(), true)));
    assert_eq!(after.of(&a), Some((true, true)), "the rest stays");
    assert_eq!(completed, Some(1952));
}

/// The phone was stolen; the Mac has the words. The phone goes, though the account was the phone's,
/// and so does everything the key before had signed.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn the_next_key_takes_off_every_device_it_does_not_name() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let (stolen, mac, tablet) = (
        f.phone(user).await,
        f.phone(user).await,
        f.phone(user).await,
    );
    f.primary(user, &stolen).await;
    let phrase = Phrase::of(&f, user).await;
    let first = Maker::new(user, 1);
    f.publish(
        user,
        &stolen,
        first.upload(&stolen, &[&stolen, &mac, &tablet], None),
    )
    .await;
    f.publish(user, &tablet, first.upload(&tablet, &[], None))
        .await;
    let next = Maker::new(user, 2);
    let upload = next.upload(&mac, &[&mac, &tablet], Some(&phrase));
    let before = f.state(user).await;

    // Refused: nothing happens to anybody.
    let without_words = next.upload(&mac, &[&mac, &tablet], None);
    let mut words_for_another = upload.clone();
    words_for_another.key.as_mut().unwrap().root = Some(first.root(&phrase));
    let too_far = Maker::new(user, 3);
    let same_number = Maker::new(user, 1);
    let mut refused = Vec::new();
    for upload in [
        without_words,
        words_for_another,
        too_far.upload(&mac, &[&mac], Some(&phrase)),
        same_number.upload(&mac, &[&mac], Some(&phrase)),
        // Its maker is not among those that stay.
        next.upload(&mac, &[&tablet], Some(&phrase)),
    ] {
        refused.push(f.replace(user, &mac, upload).await);
    }
    // The other door does not take it either, whoever signed.
    refused.push(f.publish(user, &mac, upload.clone()).await);
    let untouched = f.state(user).await;
    let marked_early = f.marked(&stolen).await;

    let done = f.replace(user, &mac, upload.clone()).await;
    let after = f.state(user).await;
    let marks = [
        f.marked(&stolen).await,
        f.marked(&mac).await,
        f.marked(&tablet).await,
    ];
    let again = f.replace(user, &mac, upload).await;
    let still = f.state(user).await;
    // The thief kept the first key and the phone, and the phrase had signed that key too.
    let by_thief = f
        .publish(user, &stolen, first.upload(&stolen, &[&stolen], None))
        .await;
    let back = f
        .replace(user, &mac, first.upload(&mac, &[&mac], Some(&phrase)))
        .await;
    let last = f.state(user).await;
    f.cleanup().await;

    assert_eq!(
        refused,
        [
            Code::InvalidArgument,
            Code::PermissionDenied,
            Code::FailedPrecondition,
            Code::FailedPrecondition,
            Code::InvalidArgument,
            Code::AlreadyExists,
        ]
    );
    assert_eq!((untouched, marked_early), (before, false));
    assert_eq!(done, Code::Ok);
    assert_eq!(after.key, Some((2, next.key.public.clone(), true)));
    assert_eq!(after.primary.as_deref(), Some(mac.id.as_str()));
    assert_eq!(after.of(&stolen), None);
    assert_eq!(after.of(&mac), Some((true, true)));
    assert_eq!(
        after.of(&tablet),
        Some((true, false)),
        "what the tablet signed was the key before"
    );
    assert_eq!(marks, [true, false, false]);
    assert_eq!((again, still), (Code::Ok, after.clone()));
    assert_eq!(
        (by_thief, back),
        (Code::FailedPrecondition, Code::FailedPrecondition)
    );
    assert_eq!(last, after);
}

/// The phone stays: the account stays the phone's. And an account that never had a key gets its
/// first one by the words too.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn a_primary_device_that_stays_is_the_primary_device() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let (phone, mac, lost) = (
        f.phone(user).await,
        f.phone(user).await,
        f.phone(user).await,
    );
    f.primary(user, &phone).await;
    let phrase = Phrase::of(&f, user).await;
    let made = Maker::new(user, 1);
    let done = f
        .replace(
            user,
            &mac,
            made.upload(&mac, &[&mac, &phone], Some(&phrase)),
        )
        .await;
    let after = f.state(user).await;
    f.cleanup().await;
    assert_eq!(done, Code::Ok);
    assert_eq!(after.generation(), Some(1));
    assert_eq!(after.primary, Some(phone.id.clone()));
    assert_eq!((after.of(&lost), after.devices.len()), (None, 2));
}

/// The marker cannot be written: the phone stays in the account and the words work again.
#[tokio::test]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn a_replacement_the_store_interrupts_can_be_tried_again() {
    let mut config = test_config::config();
    let proxy = FaultyRedis::start(&config.redis_url).await;
    config.redis_url = proxy.url.clone();
    let mut f = Fixture::on(config).await;
    let user = f.user().await;
    let (stolen, mac) = (f.phone(user).await, f.phone(user).await);
    let phrase = Phrase::of(&f, user).await;
    let made = Maker::new(user, 1);
    let upload = made.upload(&mac, &[&mac], Some(&phrase));
    let before = f.state(user).await;

    proxy.fail_commands_naming("revoked_device:");
    let failed = f.replace(user, &mac, upload.clone()).await;
    proxy.recover();
    let between = f.state(user).await;
    let done = f.replace(user, &mac, upload).await;
    let after = f.state(user).await;
    let marked = f.marked(&stolen).await;
    f.cleanup().await;
    assert_eq!((failed, between), (Code::Internal, before));
    assert_eq!((done, after.of(&stolen), marked), (Code::Ok, None, true));
}

/// Two devices make the first key at once, or replace the same one: the account has one key, and it
/// is the one whose maker was told it was taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Redis and migrated PostgreSQL"]
async fn of_two_keys_at_once_the_account_has_one() {
    for replacing in [false, true] {
        let mut f = Fixture::new().await;
        let user = f.user().await;
        let phones = [f.phone(user).await, f.phone(user).await];
        let phrase = Phrase::of(&f, user).await;
        let all = [&phones[0], &phones[1]];
        let start = Arc::new(tokio::sync::Barrier::new(2));
        let mut calls = Vec::new();
        for phone in all {
            let made = Maker::new(user, 1);
            let upload = made.upload(phone, &all, replacing.then_some(&phrase));
            let id = phone.id.clone();
            let (other, start) = (Fixture::new().await, start.clone());
            calls.push(tokio::spawn(async move {
                start.wait().await;
                let device = Some(id.as_str());
                let code = if replacing {
                    let body = proto::ReplaceAccountKeyRequest {
                        upload: Some(upload),
                    };
                    let answer = other
                        .service
                        .replace_account_key(other.request(user, device, body));
                    answer.await.map_or_else(|e| e.code(), |_| Code::Ok)
                } else {
                    let body = proto::PublishAccountKeyRequest {
                        upload: Some(upload),
                    };
                    let answer = other
                        .service
                        .publish_account_key(other.request(user, device, body));
                    answer.await.map_or_else(|e| e.code(), |_| Code::Ok)
                };
                (code, made.key.public)
            }));
        }
        let mut codes = Vec::new();
        let mut told = Vec::new();
        for call in calls {
            let (code, public) = call.await.unwrap();
            if code == Code::Ok {
                told.push(public);
            }
            codes.push(code);
        }
        let state = f.state(user).await;
        f.cleanup().await;
        let lost = if replacing {
            Code::FailedPrecondition
        } else {
            Code::AlreadyExists
        };
        codes.sort_by_key(|code| *code as i32);
        assert_eq!(codes, [Code::Ok, lost], "replacing: {replacing}");
        assert_eq!(Some(&told[0]), state.key.as_ref().map(|(_, key, _)| key));
    }
}
