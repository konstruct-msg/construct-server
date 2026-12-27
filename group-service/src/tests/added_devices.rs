//! Joining a group: the commit, its members and their Welcome are one write (vault 463).
use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use tonic::{Code, Request, Status};
use uuid::Uuid;

use super::test_helpers::{
    create_metadata, create_test_device, create_test_group_in_db, get_test_db, make_test_service,
    sha256_bytes,
};
use crate::handlers::added_devices::consent_message;
use crate::service::GroupServiceImpl;
use construct_server_shared::shared::proto::services::v1::{
    self as proto, mls_service_server::MlsService,
};
use futures_util::StreamExt;

struct Device {
    user: Uuid,
    id: String,
    key: SigningKey,
}

async fn device(db: &sqlx::PgPool) -> Device {
    let (user, id, key) = create_test_device(db).await;
    Device { user, id, key }
}

struct Group {
    db: Arc<sqlx::PgPool>,
    service: GroupServiceImpl,
    id: Uuid,
    owner: Device,
}

impl Group {
    async fn new() -> Self {
        let db = get_test_db().await;
        let owner = device(&db).await;
        let id = create_test_group_in_db(&db, &owner.id).await;
        let service = make_test_service(db.clone()).await;
        Self {
            db,
            service,
            id,
            owner,
        }
    }

    async fn submit(
        &self,
        by: &Device,
        epoch: u64,
        name: &str,
        added: Vec<proto::AddedDevice>,
    ) -> Result<u64, Status> {
        let mls_welcome = if added.is_empty() {
            vec![]
        } else {
            format!("welcome:{name}").into_bytes()
        };
        self.service
            .submit_commit(request(
                by,
                proto::SubmitCommitRequest {
                    group_id: self.id.to_string(),
                    epoch,
                    mls_commit: format!("commit:{name}").into_bytes(),
                    new_ratchet_tree: b"tree".to_vec(),
                    mls_welcome,
                    added,
                },
            ))
            .await
            .map(|r| r.into_inner().new_epoch)
    }

    /// `(commit, welcome)` as the device receives them, from the very beginning.
    async fn commits(&self, by: &Device) -> Result<Vec<(String, Option<String>)>, Status> {
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        let stream = self
            .service
            .fetch_commits(request(
                by,
                proto::FetchCommitsRequest {
                    group_id: self.id.to_string(),
                    since_epoch: 0,
                },
            ))
            .await?
            .into_inner();
        Ok(stream
            .map(|c| c.unwrap())
            .map(|c| (text(c.mls_commit), c.mls_welcome.map(text)))
            .collect()
            .await)
    }

    /// What a refused commit must leave as it was: epoch, commits, members, used invites.
    async fn state(&self) -> (i64, i64, i64, i64) {
        sqlx::query_as(
            "SELECT epoch,
                    (SELECT COUNT(*) FROM group_commits WHERE group_id = $1),
                    (SELECT COUNT(*) FROM group_members WHERE group_id = $1),
                    (SELECT COUNT(*) FROM group_used_invites WHERE group_id = $1)
             FROM mls_groups WHERE group_id = $1",
        )
        .bind(self.id)
        .fetch_one(self.db.as_ref())
        .await
        .unwrap()
    }
}

fn request<T>(by: &Device, message: T) -> Request<T> {
    Request::from_parts(
        create_metadata(&by.user, &by.id),
        tonic::Extensions::default(),
        message,
    )
}

fn consent(device: &Device, group: Uuid, invite: Uuid) -> proto::AddedDevice {
    let key_package_ref = sha256_bytes(device.id.as_bytes());
    let message = consent_message(group, invite, &key_package_ref);
    proto::AddedDevice {
        device_id: device.id.clone(),
        invite_id: invite.to_string(),
        consent_signature: device.key.sign(message.as_bytes()).to_bytes().to_vec(),
        key_package_ref,
    }
}

fn own_device(device: &Device, key_package_ref: Vec<u8>) -> proto::AddedDevice {
    proto::AddedDevice {
        device_id: device.id.clone(),
        key_package_ref,
        invite_id: String::new(),
        consent_signature: vec![],
    }
}

/// The bytes other clients sign: written out, not built by the function under test.
#[test]
fn the_consent_names_the_group_the_invite_and_the_key_package() {
    let group = Uuid::parse_str("0A000000-0000-4000-8000-000000000001").unwrap();
    let invite = Uuid::parse_str("0b000000-0000-4000-8000-000000000002").unwrap();
    assert_eq!(
        consent_message(group, invite, &[0xAB, 0x01]),
        "CONSTRUCT_GROUP_CONSENT:0a000000-0000-4000-8000-000000000001:\
         0b000000-0000-4000-8000-000000000002:ab01"
    );
}

/// The defect of 463: whoever answered second got EPOCH_MISMATCH and no way to come in.
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn three_people_invited_at_once_all_come_in_in_any_order() {
    let g = Group::new().await;
    let people = [
        device(&g.db).await,
        device(&g.db).await,
        device(&g.db).await,
    ];
    let consents: Vec<_> = people
        .iter()
        .map(|p| consent(p, g.id, Uuid::new_v4()))
        .collect();

    // All three Adds were made from epoch 0; the last invited answers first.
    let first = g
        .submit(&g.owner, 0, "2", vec![consents[2].clone()])
        .await
        .unwrap();
    assert_eq!(first, 1);
    let before = g.state().await;
    let stale = g
        .submit(&g.owner, 0, "0", vec![consents[0].clone()])
        .await
        .unwrap_err();
    assert_eq!(
        (stale.code(), stale.message()),
        (Code::Aborted, "EPOCH_MISMATCH")
    );
    assert_eq!(g.state().await, before, "a stale commit writes nothing");
    assert_eq!(
        g.commits(&people[0]).await.unwrap_err().code(),
        Code::PermissionDenied,
        "and nobody becomes a member without a commit"
    );

    // The same consents again, from the current epoch.
    g.submit(&g.owner, 1, "0", vec![consents[0].clone()])
        .await
        .unwrap();
    g.submit(&g.owner, 2, "1", vec![consents[1].clone()])
        .await
        .unwrap();

    let row = |name: &str, welcome: bool| {
        (
            format!("commit:{name}"),
            welcome.then(|| format!("welcome:{name}")),
        )
    };
    assert_eq!(
        g.commits(&people[2]).await.unwrap(),
        [row("2", true), row("0", false), row("1", false)]
    );
    assert_eq!(
        g.commits(&people[0]).await.unwrap(),
        [row("0", true), row("1", false)],
        "nothing from before the device came in"
    );
    assert_eq!(g.commits(&people[1]).await.unwrap(), [row("1", true)]);
    assert_eq!(
        g.commits(&g.owner).await.unwrap(),
        [row("2", false), row("0", false), row("1", false)]
    );
}

#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn two_people_come_in_by_one_commit() {
    let g = Group::new().await;
    let (a, b) = (device(&g.db).await, device(&g.db).await);
    let added = vec![
        consent(&a, g.id, Uuid::new_v4()),
        consent(&b, g.id, Uuid::new_v4()),
    ];
    g.submit(&g.owner, 0, "both", added).await.unwrap();
    let both = [("commit:both".into(), Some("welcome:both".into()))];
    assert_eq!(g.commits(&a).await.unwrap(), both);
    assert_eq!(g.commits(&b).await.unwrap(), both);
}

/// Each case differs from an accepted one in one thing, and leaves the group as it was.
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn a_commit_adding_someone_who_did_not_agree_is_refused_whole() {
    let g = Group::new().await;
    let (member, person, stranger) = (
        device(&g.db).await,
        device(&g.db).await,
        device(&g.db).await,
    );
    let used = Uuid::new_v4();
    g.submit(&g.owner, 0, "member", vec![consent(&member, g.id, used)])
        .await
        .unwrap();
    let invite = Uuid::new_v4();
    let good = consent(&person, g.id, invite);
    let changed = |change: &dyn Fn(&mut proto::AddedDevice)| {
        let mut c = good.clone();
        change(&mut c);
        vec![c]
    };
    let gone = device(&g.db).await;
    sqlx::query("UPDATE devices SET is_active = FALSE WHERE device_id = $1")
        .bind(&gone.id)
        .execute(g.db.as_ref())
        .await
        .unwrap();

    let cases: Vec<(&str, &Device, Vec<proto::AddedDevice>, Code, &str)> = vec![
        (
            "signed by another device",
            &g.owner,
            changed(&|c| c.consent_signature = consent(&stranger, g.id, invite).consent_signature),
            Code::PermissionDenied,
            "NO_CONSENT",
        ),
        (
            "signed for another group",
            &g.owner,
            vec![consent(&person, Uuid::new_v4(), invite)],
            Code::PermissionDenied,
            "NO_CONSENT",
        ),
        (
            "signed for another invite",
            &g.owner,
            changed(&|c| c.invite_id = Uuid::new_v4().to_string()),
            Code::PermissionDenied,
            "NO_CONSENT",
        ),
        (
            "signed for another KeyPackage",
            &g.owner,
            changed(&|c| c.key_package_ref[0] ^= 1),
            Code::PermissionDenied,
            "NO_CONSENT",
        ),
        (
            "not signed",
            &g.owner,
            changed(&|c| c.consent_signature.clear()),
            Code::PermissionDenied,
            "NO_CONSENT",
        ),
        (
            "another account's device, as if it were one's own",
            &g.owner,
            vec![own_device(&person, good.key_package_ref.clone())],
            Code::InvalidArgument,
            "Invalid invite_id",
        ),
        (
            "added by a member who is not an admin",
            &member,
            vec![good.clone()],
            Code::PermissionDenied,
            "NOT_ADMIN",
        ),
        (
            "added by somebody outside the group",
            &stranger,
            vec![good.clone()],
            Code::PermissionDenied,
            "NOT_MEMBER",
        ),
        (
            "an invite this group has used",
            &g.owner,
            vec![consent(&person, g.id, used)],
            Code::AlreadyExists,
            "INVITE_USED",
        ),
        (
            "already a member",
            &g.owner,
            vec![consent(&member, g.id, Uuid::new_v4())],
            Code::AlreadyExists,
            "ALREADY_MEMBER",
        ),
        (
            "one good and one refused",
            &g.owner,
            vec![good.clone(), consent(&member, g.id, Uuid::new_v4())],
            Code::AlreadyExists,
            "ALREADY_MEMBER",
        ),
        (
            "the same device twice",
            &g.owner,
            vec![good.clone(), consent(&person, g.id, Uuid::new_v4())],
            Code::InvalidArgument,
            "A device is added twice",
        ),
        (
            "a device out of service",
            &g.owner,
            vec![consent(&gone, g.id, Uuid::new_v4())],
            Code::NotFound,
            "DEVICE_NOT_FOUND",
        ),
    ];
    let before = g.state().await;
    for (what, by, added, code, message) in cases {
        let refused = g.submit(by, 1, "refused", added).await.unwrap_err();
        assert_eq!(
            (refused.code(), refused.message()),
            (code, message),
            "{what}"
        );
        assert_eq!(g.state().await, before, "{what}");
    }

    // Nothing above spent the consent itself.
    assert_eq!(g.submit(&g.owner, 1, "good", vec![good]).await.unwrap(), 2);
}

#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn a_group_takes_no_more_than_it_has_room_for() {
    let g = Group::new().await;
    sqlx::query("UPDATE mls_groups SET max_members = 2 WHERE group_id = $1")
        .bind(g.id)
        .execute(g.db.as_ref())
        .await
        .unwrap();
    let (a, b) = (device(&g.db).await, device(&g.db).await);
    let (a, b) = (
        consent(&a, g.id, Uuid::new_v4()),
        consent(&b, g.id, Uuid::new_v4()),
    );
    let full = g
        .submit(&g.owner, 0, "both", vec![a.clone(), b])
        .await
        .unwrap_err();
    assert_eq!(full.code(), Code::ResourceExhausted);
    assert_eq!(g.submit(&g.owner, 0, "a", vec![a]).await.unwrap(), 1);
}

#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn a_welcome_goes_with_the_devices_it_is_for() {
    let g = Group::new().await;
    let person = device(&g.db).await;
    for (mls_welcome, added) in [
        (b"welcome".to_vec(), vec![]),
        (vec![], vec![consent(&person, g.id, Uuid::new_v4())]),
    ] {
        let refused = g
            .service
            .submit_commit(request(
                &g.owner,
                proto::SubmitCommitRequest {
                    group_id: g.id.to_string(),
                    epoch: 0,
                    mls_commit: b"commit".to_vec(),
                    new_ratchet_tree: b"tree".to_vec(),
                    mls_welcome,
                    added,
                },
            ))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), Code::InvalidArgument);
    }
    assert_eq!(g.state().await, (0, 0, 1, 0));
}

/// A member who is not an admin brings in the other device of the same account, with a KeyPackage
/// from the server. Nobody else can take that KeyPackage.
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn a_member_adds_a_device_of_the_same_account_without_an_admin() {
    let g = Group::new().await;
    let (phone, mut laptop) = (device(&g.db).await, device(&g.db).await);
    sqlx::query("UPDATE devices SET user_id = $1 WHERE device_id = $2")
        .bind(phone.user)
        .bind(&laptop.id)
        .execute(g.db.as_ref())
        .await
        .unwrap();
    laptop.user = phone.user;
    g.submit(
        &g.owner,
        0,
        "phone",
        vec![consent(&phone, g.id, Uuid::new_v4())],
    )
    .await
    .unwrap();

    let key_package = format!("kp:{}", laptop.id).into_bytes();
    g.service
        .publish_key_package(request(
            &laptop,
            proto::PublishKeyPackageRequest {
                device_id: laptop.id.clone(),
                key_packages: vec![key_package.clone()],
            },
        ))
        .await
        .unwrap();
    let consume = |by: &Device| {
        g.service.consume_key_package(request(
            by,
            proto::ConsumeKeyPackageRequest {
                preferred_device_id: Some(laptop.id.clone()),
            },
        ))
    };
    assert_eq!(
        consume(&g.owner).await.unwrap_err().code(),
        Code::NotFound,
        "another account finds none, even naming the device"
    );
    let taken = consume(&phone).await.unwrap().into_inner();
    assert_eq!(taken.key_package, key_package);

    g.submit(
        &phone,
        1,
        "laptop",
        vec![own_device(&laptop, taken.key_package_ref)],
    )
    .await
    .unwrap();
    assert_eq!(
        g.commits(&laptop).await.unwrap(),
        [("commit:laptop".into(), Some("welcome:laptop".into()))]
    );
}
