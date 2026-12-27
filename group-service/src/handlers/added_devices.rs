//! The devices a commit adds: who may add them, and what each one signed.
//!
//! The commit is opaque here, so the server cannot see whom it adds. It refuses to write a member
//! who did not consent; that the Add itself is the consented one is checked by the members, from
//! the KeyPackage in it (vault: decisions/a-group-invite-travels-in-the-chat.md).

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use construct_db::mls as db_mls;
use construct_server_shared::shared::proto::services::v1::{self as proto};
use ed25519_dalek::{Signature, VerifyingKey};
use sqlx::{PgPool, Postgres, Transaction};
use tonic::Status;
use uuid::Uuid;

use crate::helpers::check_group_admin;
use crate::service::GroupServiceImpl;

pub(crate) struct AddedDevice {
    pub(crate) device_id: String,
    /// `None`: a device of the adder's own account.
    consent: Option<Consent>,
}

struct Consent {
    invite_id: Uuid,
    signature: Vec<u8>,
}

/// What an invited device signs. UUIDs and hex are in lower case whatever the request spelled.
pub(crate) fn consent_message(group_id: Uuid, invite_id: Uuid, key_package_ref: &[u8]) -> String {
    format!(
        "CONSTRUCT_GROUP_CONSENT:{group_id}:{invite_id}:{}",
        hex::encode(key_package_ref)
    )
}

fn consent_is_signed(
    verifying_key: &[u8],
    signature: &[u8],
    group_id: Uuid,
    invite_id: Uuid,
    key_package_ref: &[u8],
) -> bool {
    let Ok(key) = <[u8; 32]>::try_from(verifying_key) else {
        return false;
    };
    let (Ok(key), Ok(signature)) = (
        VerifyingKey::from_bytes(&key),
        Signature::from_slice(signature),
    ) else {
        return false;
    };
    key.verify_strict(
        consent_message(group_id, invite_id, key_package_ref).as_bytes(),
        &signature,
    )
    .is_ok()
}

/// Everything that can be refused without the group's row. Reads only.
pub(crate) async fn check(
    db: &PgPool,
    group_id: Uuid,
    adder_device: &str,
    adder_account: Uuid,
    added: &[proto::AddedDevice],
) -> Result<Vec<AddedDevice>, Status> {
    let mut seen = HashSet::new();
    let mut checked = Vec::with_capacity(added.len());
    let mut adder_is_admin = None;

    for device in added {
        if device.key_package_ref.len() != 32 {
            return Err(Status::invalid_argument(
                "key_package_ref must be 32 bytes (SHA-256)",
            ));
        }
        if !seen.insert(device.device_id.as_str()) {
            return Err(Status::invalid_argument("A device is added twice"));
        }

        let (verifying_key, account) = db_mls::get_active_device(db, &device.device_id)
            .await
            .map_err(|e| Status::internal(format!("Failed to load added device: {e}")))?
            .ok_or_else(|| Status::not_found("DEVICE_NOT_FOUND"))?;

        if device.invite_id.is_empty() && account == Some(adder_account) {
            checked.push(AddedDevice {
                device_id: device.device_id.clone(),
                consent: None,
            });
            continue;
        }

        let is_admin = match adder_is_admin {
            Some(known) => known,
            None => {
                let (is_creator, is_full_admin) =
                    check_group_admin(db, group_id, adder_device).await?;
                *adder_is_admin.insert(is_creator || is_full_admin)
            }
        };
        if !is_admin {
            return Err(Status::permission_denied("NOT_ADMIN"));
        }

        let invite_id = Uuid::parse_str(&device.invite_id)
            .map_err(|_| Status::invalid_argument("Invalid invite_id"))?;
        if !consent_is_signed(
            &verifying_key,
            &device.consent_signature,
            group_id,
            invite_id,
            &device.key_package_ref,
        ) {
            return Err(Status::permission_denied("NO_CONSENT"));
        }
        checked.push(AddedDevice {
            device_id: device.device_id.clone(),
            consent: Some(Consent {
                invite_id,
                signature: device.consent_signature.clone(),
            }),
        });
    }
    Ok(checked)
}

/// Writes the members inside the transaction that stores their commit. It holds the group's row,
/// so room, membership and invites cannot change under it.
pub(crate) async fn write(
    tx: &mut Transaction<'_, Postgres>,
    group_id: Uuid,
    joined_epoch: i64,
    now: DateTime<Utc>,
    added: &[AddedDevice],
) -> Result<(), Status> {
    if added.is_empty() {
        return Ok(());
    }
    let internal = |e: anyhow::Error| Status::internal(format!("Failed to add a member: {e}"));

    let (members, max_members) = db_mls::group_room(tx, group_id).await.map_err(internal)?;
    if members + added.len() as i64 > max_members {
        return Err(Status::resource_exhausted(
            "GROUP_FULL: max_members reached",
        ));
    }

    for device in added {
        if db_mls::is_group_member_in_tx(tx, group_id, &device.device_id)
            .await
            .map_err(internal)?
        {
            return Err(Status::already_exists("ALREADY_MEMBER"));
        }
        if let Some(consent) = &device.consent
            && !db_mls::use_group_invite(tx, group_id, consent.invite_id)
                .await
                .map_err(internal)?
        {
            return Err(Status::already_exists("INVITE_USED"));
        }
        let leaf_index = db_mls::get_next_group_leaf_index(&mut **tx, group_id)
            .await
            .map_err(internal)?;
        db_mls::insert_group_member(
            &mut **tx,
            db_mls::NewGroupMember {
                group_id,
                device_id: &device.device_id,
                leaf_index,
                joined_epoch,
                acceptance_signature: device.consent.as_ref().map(|c| c.signature.as_slice()),
                joined_at: now,
            },
        )
        .await
        .map_err(internal)?;
    }
    Ok(())
}

/// A push, so that the new device comes for its Welcome.
pub(crate) fn wake(svc: &GroupServiceImpl, group_id: Uuid, added: Vec<AddedDevice>) {
    let Some(ref notification_client) = svc.notification_client else {
        return;
    };
    let client = notification_client.clone();
    let db = svc.db.clone();
    tokio::spawn(async move {
        let mut woken = HashSet::new();
        for device in added {
            if let Ok(Some(user_id)) = db_mls::get_user_id_for_device(&db, &device.device_id).await
                && woken.insert(user_id)
            {
                let _ = client
                    .get()
                    .send_blind_notification(proto::SendBlindNotificationRequest {
                        user_id: user_id.to_string(),
                        badge_count: None,
                        activity_type: Some("group_welcome".to_string()),
                        conversation_id: Some(group_id.to_string()),
                    })
                    .await;
            }
        }
    });
}
