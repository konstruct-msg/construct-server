//! What the server accepts as an account's key, and as said about it.
//!
//! Whom to believe is decided by the clients: a reader checks every signature again and takes nothing
//! from here on trust. The checks below keep out what no reader could use. A first key is made once
//! and the next one takes the words, so an upload with a signature that does not hold, from a broken
//! app or a stolen device, would leave the account to be repaired by its phrase.
//!
//! construct-docs `decisions/the-account-key-is-made-passed-and-replaced.md`.

use construct_crypto::pqc::hybrid::verify_hybrid_signature;
use construct_crypto::server_trust::account_key as signed;
use construct_db::{AccountKey, DeviceToSign};
use construct_server_shared::shared::proto::core::v1 as core;
use construct_server_shared::shared::proto::services::v1 as proto;
use sqlx::PgConnection;
use tonic::Status;
use uuid::Uuid;

use crate::recovery::{PhraseSigned, phrase_signed};

/// Why an upload was not taken. Nothing of it is stored then.
#[derive(Debug)]
pub(crate) enum Refused {
    /// The account has a key and it is not this one.
    AnotherKey,
    /// Neither the account's key nor the one after it.
    NotNext,
    /// Not an active device of the account.
    NoSuchDevice,
    /// Something the request must carry is not there, or a signature in it does not hold.
    Invalid(&'static str),
    /// Signed by another phrase than the account's.
    Phrase,
    /// There is no phrase to sign with: the account has no recovery key.
    NoRecoveryKey,
    Store(anyhow::Error),
}

impl From<anyhow::Error> for Refused {
    fn from(e: anyhow::Error) -> Self {
        Self::Store(e)
    }
}

impl From<Refused> for Status {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::AnotherKey => Status::already_exists("the account has another key"),
            Refused::NotNext => {
                Status::failed_precondition("not the generation that follows the account's key")
            }
            Refused::NoSuchDevice => {
                Status::failed_precondition("not an active device of this account")
            }
            Refused::Invalid(what) => Status::invalid_argument(what),
            Refused::Phrase => Status::permission_denied("signed by another recovery phrase"),
            Refused::NoRecoveryKey => {
                Status::failed_precondition("the account has no recovery key")
            }
            Refused::Store(e) => {
                tracing::error!(error = %format!("{e:#}"), "account key: store failed");
                Status::internal("Internal server error")
            }
        }
    }
}

/// The account's first key, or more of what belongs to the key it has.
pub(crate) async fn publish(
    conn: &mut PgConnection,
    user_id: Uuid,
    caller: &str,
    upload: &proto::AccountKeyUpload,
) -> Result<(), Refused> {
    let offer = Offer::read(user_id, caller, upload)?;
    let account = Account::hold(conn, user_id, caller).await?;
    let first = match &account.key {
        Some(key) if offer.is(key) => false,
        Some(_) => return Err(Refused::AnotherKey),
        None if offer.generation == signed::FIRST_GENERATION => true,
        None => return Err(Refused::NotNext),
    };
    if first {
        offer.names_its_maker()?;
    }
    offer.check_devices(&account)?;
    let root = offer.check_root(conn).await?;
    if first {
        construct_db::put_account_key(conn, &user_id, &offer.key(root)?).await?;
    } else if let Some(root) = root {
        construct_db::set_account_key_root(conn, &user_id, root).await?;
    }
    offer.store_signatures(conn).await
}

/// The next key, by the phrase, with the devices that stay. Returns the ones taken off the account.
pub(crate) async fn replace(
    conn: &mut PgConnection,
    user_id: Uuid,
    caller: &str,
    upload: &proto::AccountKeyUpload,
) -> Result<Vec<String>, Refused> {
    let offer = Offer::read(user_id, caller, upload)?;
    let account = Account::hold(conn, user_id, caller).await?;
    let held = match &account.key {
        // Sent again because the answer was lost: it was done.
        Some(key) if offer.is(key) => return Ok(Vec::new()),
        Some(key) => key.generation as u32,
        None => 0,
    };
    if offer.generation != held + 1 {
        return Err(Refused::NotNext);
    }
    offer.names_its_maker()?;
    offer.check_devices(&account)?;
    let root = offer.check_root(conn).await?;
    if root.is_none() {
        return Err(Refused::Invalid("the phrase has not signed the key"));
    }
    let staying: Vec<&str> = offer.devices.iter().map(|(id, _)| *id).collect();
    let removed = construct_db::keep_only_devices(conn, &user_id, &staying, caller).await?;
    construct_db::put_account_key(conn, &user_id, &offer.key(root)?).await?;
    offer.store_signatures(conn).await?;
    Ok(removed)
}

/// The account as it is while its row is held.
struct Account {
    key: Option<AccountKey>,
    devices: Vec<DeviceToSign>,
}

impl Account {
    /// The caller is asked for again under the lock: another device may have taken it off since its
    /// token was checked.
    async fn hold(conn: &mut PgConnection, user_id: Uuid, caller: &str) -> Result<Self, Refused> {
        if !construct_db::lock_account(conn, &user_id).await? {
            return Err(Refused::NoSuchDevice);
        }
        let account = Self {
            key: construct_db::account_key(conn, &user_id).await?,
            devices: construct_db::active_devices_to_sign(conn, &user_id).await?,
        };
        account.device(caller)?;
        Ok(account)
    }

    fn device(&self, id: &str) -> Result<&DeviceToSign, Refused> {
        self.devices
            .iter()
            .find(|device| device.device_id == id)
            .ok_or(Refused::NoSuchDevice)
    }
}

/// An upload, read.
struct Offer<'a> {
    user_id: Uuid,
    /// As it is signed.
    account_id: String,
    caller: &'a str,
    generation: u32,
    public: &'a [u8],
    root: Option<&'a core::AccountKeyRoot>,
    devices: Vec<(&'a str, &'a [u8])>,
    membership: Option<&'a [u8]>,
}

impl<'a> Offer<'a> {
    fn read(
        user_id: Uuid,
        caller: &'a str,
        upload: &'a proto::AccountKeyUpload,
    ) -> Result<Self, Refused> {
        let key = upload
            .key
            .as_ref()
            .ok_or(Refused::Invalid("key is required"))?;
        let devices: Vec<(&str, &[u8])> = upload
            .devices
            .iter()
            .map(|d| (d.device_id.as_str(), d.signature.as_slice()))
            .collect();
        for (at, (id, _)) in devices.iter().enumerate() {
            if devices[..at].iter().any(|(earlier, _)| earlier == id) {
                return Err(Refused::Invalid("a device is named twice"));
            }
        }
        Ok(Self {
            user_id,
            account_id: user_id.to_string(),
            caller,
            generation: key.generation,
            public: &key.public_key,
            root: key.root.as_ref(),
            devices,
            membership: upload.membership.as_deref(),
        })
    }

    fn is(&self, key: &AccountKey) -> bool {
        i64::from(self.generation) == i64::from(key.generation) && self.public == key.public_key
    }

    /// A new key comes with both signatures between it and the device that made it: without them
    /// nobody could tell it from one this server made.
    fn names_its_maker(&self) -> Result<(), Refused> {
        if self.membership.is_none() || !self.devices.iter().any(|(id, _)| *id == self.caller) {
            return Err(Refused::Invalid(
                "a new key must sign the calling device and be signed by it",
            ));
        }
        Ok(())
    }

    /// Every signature between the key and a device, over the keys the device has here.
    fn check_devices(&self, account: &Account) -> Result<(), Refused> {
        // Known devices first: no signature is checked for a request that is refused anyway, and
        // there are never more than the account has devices.
        let named = self
            .devices
            .iter()
            .map(|(id, signature)| Ok((account.device(id)?, *signature)))
            .collect::<Result<Vec<_>, Refused>>()?;
        for (device, signature) in named {
            let hybrid = device.hybrid_identity_key.as_deref().unwrap_or_default();
            let message = signed::device_signable(
                &self.account_id,
                self.generation,
                &key32(&device.identity_public)?,
                &key32(&device.verifying_key)?,
                hybrid,
            )
            .map_err(|_| Refused::Invalid("this device's keys cannot be signed"))?;
            verify_hybrid_signature(self.public, &message, signature)
                .map_err(|_| Refused::Invalid("the key did not sign this device"))?;
        }
        if let Some(signature) = self.membership {
            let caller = account.device(self.caller)?;
            let id = hex::decode(self.caller)
                .ok()
                .and_then(|id| <[u8; 16]>::try_from(id).ok())
                .ok_or(Refused::Invalid("not a device id"))?;
            let message = signed::membership_signable(
                &self.account_id,
                self.generation,
                &signed::fingerprint(self.public),
                &id,
            )
            .map_err(|_| Refused::Invalid("not an account key"))?;
            let hybrid = caller.hybrid_identity_key.as_deref().unwrap_or_default();
            verify_hybrid_signature(hybrid, &message, signature)
                .map_err(|_| Refused::Invalid("the calling device did not sign the key"))?;
        }
        Ok(())
    }

    /// The phrase's signature, checked, when there is one.
    async fn check_root(&self, conn: &mut PgConnection) -> Result<Option<&'a [u8]>, Refused> {
        let Some(root) = self.root else {
            return Ok(None);
        };
        let message = signed::root_signable(&self.account_id, self.generation, self.public)
            .map_err(|_| Refused::Invalid("not an account key"))?;
        match phrase_signed(
            conn,
            self.user_id,
            &root.recovery_public,
            &message,
            &root.signature,
        )
        .await?
        {
            PhraseSigned::Yes => Ok(Some(&root.signature)),
            PhraseSigned::No => Err(Refused::Phrase),
            PhraseSigned::NotSetUp => Err(Refused::NoRecoveryKey),
        }
    }

    fn key(&self, root: Option<&[u8]>) -> Result<AccountKey, Refused> {
        Ok(AccountKey {
            generation: i32::try_from(self.generation).map_err(|_| Refused::NotNext)?,
            public_key: self.public.to_vec(),
            root_signature: root.map(<[u8]>::to_vec),
        })
    }

    async fn store_signatures(&self, conn: &mut PgConnection) -> Result<(), Refused> {
        for (id, signature) in &self.devices {
            construct_db::set_signed_by_account(conn, id, signature).await?;
        }
        if let Some(signature) = self.membership {
            construct_db::set_signs_account(conn, self.caller, signature).await?;
        }
        Ok(())
    }
}

fn key32(key: &[u8]) -> Result<[u8; 32], Refused> {
    key.try_into()
        .map_err(|_| Refused::Invalid("this device's keys cannot be signed"))
}
