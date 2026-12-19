//! Test accounts through the RPCs a client calls: a PoW challenge, its solution, RegisterDevice.

use crate::services::{
    ConfirmDeviceLinkRequest, DevicePublicKeys, GetPowChallengeRequest, InitiateDeviceLinkRequest,
    PowSolution, RegisterDeviceRequest, auth_service_client::AuthServiceClient,
    device_link_service_client::DeviceLinkServiceClient,
    device_service_client::DeviceServiceClient,
};
use crate::{Account, authed};
use anyhow::{Context, Result, ensure};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tonic::transport::Channel;

pub async fn accounts(
    channels: &[Channel],
    count: usize,
    concurrency: usize,
    devices_per_account: usize,
) -> Result<Vec<Account>> {
    let permits = Arc::new(Semaphore::new(concurrency));
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..count {
        let channel = channels[i % channels.len()].clone();
        let permits = permits.clone();
        tasks.spawn(async move {
            let _permit = permits.acquire_owned().await.expect("semaphore open");
            let primary = one(channel.clone()).await?;
            let mut devices = Vec::with_capacity(devices_per_account);
            for _ in 1..devices_per_account {
                devices.push(link(channel.clone(), &primary).await?);
            }
            devices.insert(0, primary);
            Ok::<_, anyhow::Error>(devices)
        });
    }
    let mut accounts = Vec::with_capacity(count * devices_per_account);
    while let Some(joined) = tasks.join_next().await {
        accounts.extend(joined.context("registration task")??);
    }
    Ok(accounts)
}

async fn link(channel: Channel, primary: &Account) -> Result<Account> {
    let invitation = DeviceServiceClient::new(channel.clone())
        .initiate_device_link(authed(InitiateDeviceLinkRequest {}, primary))
        .await
        .context("InitiateDeviceLink")?
        .into_inner();
    let (_, public_keys) = device_keys();
    let device_id = hex::encode(&Sha256::digest(&public_keys.identity_public)[..16]);
    let tokens = DeviceLinkServiceClient::new(channel)
        .confirm_device_link(ConfirmDeviceLinkRequest {
            link_token: invitation.link_token,
            device_id: device_id.clone(),
            public_keys: Some(public_keys),
            ..Default::default()
        })
        .await
        .context("ConfirmDeviceLink")?
        .into_inner()
        .tokens
        .context("ConfirmDeviceLink returned no tokens")?;
    ensure!(
        tokens.user_id == primary.user_id,
        "linked device belongs to another account"
    );
    Ok(Account {
        user_id: tokens.user_id,
        device_id,
        access_token: tokens.access_token,
    })
}

pub async fn one(channel: Channel) -> Result<Account> {
    let mut auth = AuthServiceClient::new(channel);
    let challenge = auth
        .get_pow_challenge(GetPowChallengeRequest::default())
        .await
        .context("GetPowChallenge")?
        .into_inner();
    let solution = {
        let (challenge, difficulty) = (challenge.challenge.clone(), challenge.difficulty);
        tokio::task::spawn_blocking(move || solve(&challenge, difficulty)).await?
    };
    let (key, public) = device_keys();
    let device_id = hex::encode(&Sha256::digest(&public.identity_public)[..16]);
    let tokens = auth
        .register_device(RegisterDeviceRequest {
            device_id: device_id.clone(),
            public_keys: Some(public),
            pow_solution: Some(solution),
            ..Default::default()
        })
        .await
        .context("RegisterDevice")?
        .into_inner()
        .tokens
        .context("RegisterDevice returned no tokens")?;
    drop(key);
    Ok(Account {
        user_id: tokens.user_id,
        device_id,
        access_token: tokens.access_token,
    })
}

/// A device identity the server accepts: an Ed25519 key and a signed prekey signed by it.
fn device_keys() -> (SigningKey, DevicePublicKeys) {
    let seed: [u8; 32] = rand::random();
    let key = SigningKey::from_bytes(&seed);
    let spk: Vec<u8> = rand::random::<[u8; 32]>().to_vec();
    let mut body = b"KonstruktX3DH-v1\x00\x01".to_vec();
    body.extend_from_slice(&spk);
    let public = DevicePublicKeys {
        verifying_key: key.verifying_key().to_bytes().to_vec(),
        identity_public: seed.to_vec(),
        signed_prekey_public: spk,
        signed_prekey_signature: key.sign(&body).to_bytes().to_vec(),
        crypto_suite: "Curve25519+Ed25519".into(),
        ..Default::default()
    };
    (key, public)
}

/// The client's side of the registration puzzle: Argon2id(32 MiB, t=2) with leading zero bits.
fn solve(challenge: &str, difficulty: u32) -> PowSolution {
    use argon2::{Algorithm, Argon2, Params, Version};
    let salt = format!("kpow2:{}", &challenge[..16.min(challenge.len())]);
    let argon = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(32 * 1024, 2, 1, Some(32)).expect("valid parameters"),
    );
    (0u64..)
        .map(|nonce| {
            let mut out = [0u8; 32];
            argon
                .hash_password_into(
                    format!("{challenge}{nonce}").as_bytes(),
                    salt.as_bytes(),
                    &mut out,
                )
                .expect("argon2 on fixed parameters");
            (nonce, out)
        })
        .find(|(_, hash)| zero_bits(hash) >= difficulty)
        .map(|(nonce, hash)| PowSolution {
            challenge: challenge.to_string(),
            nonce,
            hash: hex::encode(hash),
        })
        .expect("an unbounded search ends")
}

fn zero_bits(hash: &[u8]) -> u32 {
    let first = hash.iter().position(|b| *b != 0).unwrap_or(hash.len());
    first as u32 * 8 + hash.get(first).map_or(0, |b| b.leading_zeros())
}
