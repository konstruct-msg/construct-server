// Key Transparency — server-side Merkle tree operations
//
// Implements RFC 6962 §2 Merkle Tree Hash for the kt_leaves log.
// Algorithm matches construct-core's key_transparency.rs exactly:
//   Leaf hash  : SHA-256(0x00 || device_id_utf8 || identity_key_raw)
//   Node hash  : SHA-256(0x01 || left_hash || right_hash)
//
// The server always holds all leaves and computes proofs on demand.
// This is correct for current scale; a cached incremental tree can be added later.

use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

// ────────────────────────────────────────────────────────────────────────────
// Hashing primitives
// ────────────────────────────────────────────────────────────────────────────

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// H(0x00 || device_id_utf8 || identity_key_raw)
pub fn leaf_hash(device_id: &str, identity_key_raw: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + device_id.len() + identity_key_raw.len());
    buf.push(0x00u8);
    buf.extend_from_slice(device_id.as_bytes());
    buf.extend_from_slice(identity_key_raw);
    sha256(&buf)
}

/// H(0x02 || device_id_utf8 || hybrid_identity_key)
/// Domain byte 0x02 separates the hybrid leaf from the identity leaf (0x00) and the
/// internal node hash (0x01). Used for KT leaf kind 1.
pub fn hybrid_leaf_hash(device_id: &str, hybrid_identity_key: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + device_id.len() + hybrid_identity_key.len());
    buf.push(0x02u8);
    buf.extend_from_slice(device_id.as_bytes());
    buf.extend_from_slice(hybrid_identity_key);
    sha256(&buf)
}

/// KT leaf kinds. Both kinds live in the same Merkle tree (ordered by id).
pub const LEAF_KIND_IDENTITY: i16 = 0;
pub const LEAF_KIND_HYBRID: i16 = 1;

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256(&buf)
}

// ────────────────────────────────────────────────────────────────────────────
// RFC 6962 Merkle Tree Hash
// ────────────────────────────────────────────────────────────────────────────

/// Largest power of 2 strictly less than `n` (n >= 2).
fn split(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut k = 1usize;
    while k < n {
        k <<= 1;
    }
    k >> 1
}

/// Recursively compute the Merkle root of `leaves`.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => sha256(b""),
        1 => leaves[0],
        n => {
            let k = split(n);
            let left = merkle_root(&leaves[..k]);
            let right = merkle_root(&leaves[k..]);
            node_hash(&left, &right)
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Inclusion proof
// ────────────────────────────────────────────────────────────────────────────

/// Generate an RFC 6962 inclusion proof for the leaf at `index` in `leaves`.
/// Returns `(proof_hashes, root_hash)`.
/// Proof elements are ordered leaf-to-root (innermost sibling first).
pub fn generate_inclusion_proof(
    leaves: &[[u8; 32]],
    index: usize,
) -> Option<(Vec<[u8; 32]>, [u8; 32])> {
    if leaves.is_empty() || index >= leaves.len() {
        return None;
    }
    let proof = inclusion_proof_inner(leaves, index);
    let root = merkle_root(leaves);
    Some((proof, root))
}

fn inclusion_proof_inner(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if n == 1 {
        return vec![];
    }
    let k = split(n);
    if index < k {
        let mut proof = inclusion_proof_inner(&leaves[..k], index);
        proof.push(merkle_root(&leaves[k..]));
        proof
    } else {
        let mut proof = inclusion_proof_inner(&leaves[k..], index - k);
        proof.push(merkle_root(&leaves[..k]));
        proof
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Inclusion proof verification (used in integration tests)
// ────────────────────────────────────────────────────────────────────────────

/// Verify an inclusion proof. Returns `true` iff the proof is valid.
#[cfg(test)]
pub fn verify_inclusion(
    leaf: &[u8; 32],
    proof: &[[u8; 32]],
    index: usize,
    tree_size: usize,
    root: &[u8; 32],
) -> bool {
    if tree_size == 0 || index >= tree_size {
        return false;
    }
    inclusion_reconstruct(leaf, proof, index, tree_size) == Some(*root)
}

#[cfg(test)]
fn inclusion_reconstruct(
    leaf: &[u8; 32],
    proof: &[[u8; 32]],
    index: usize,
    size: usize,
) -> Option<[u8; 32]> {
    if proof.is_empty() {
        return if size == 1 && index == 0 {
            Some(*leaf)
        } else {
            None
        };
    }
    let k = split(size);
    let sibling = proof[proof.len() - 1];
    let inner = &proof[..proof.len() - 1];
    if index < k {
        let left = inclusion_reconstruct(leaf, inner, index, k)?;
        Some(node_hash(&left, &sibling))
    } else {
        let right = inclusion_reconstruct(leaf, inner, index - k, size - k)?;
        Some(node_hash(&sibling, &right))
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Signed Tree Head helper
// ────────────────────────────────────────────────────────────────────────────

/// Canonical bytes for Ed25519 STH signature:
/// `"ConstructKT-v1" || tree_size (8 bytes BE) || root_hash (32 bytes)`
pub fn tree_head_signable(tree_size: u64, root: &[u8; 32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(54);
    buf.extend_from_slice(b"ConstructKT-v1");
    buf.extend_from_slice(&tree_size.to_be_bytes());
    buf.extend_from_slice(root);
    buf
}

// ────────────────────────────────────────────────────────────────────────────
// Database helpers
// ────────────────────────────────────────────────────────────────────────────

/// Advisory lock taken by every append, so the next `tree_index` is read and written by one
/// writer at a time (the bytes spell "KTLEAF").
const KT_APPEND_LOCK: i64 = 0x4b54_4c45_4146;

/// Append a leaf for `device_id` if the identity key has changed since the last entry.
///
/// Behaviour:
/// - First registration: inserts the leaf, returns its 0-based index.
/// - Same key seen again: idempotent — returns the existing index without inserting.
/// - Key rotation: appends a **new** row so the rotation is permanently recorded in
///   the append-only log, then returns the new 0-based index.
///
/// `leaf_kind` selects the identity (0) or hybrid (1) leaf series for this device; both kinds
/// coexist in the same Merkle tree. The returned index is the leaf's stored `tree_index`
/// (migration 073), the same column `db_get_all_leaves` orders the tree by. Until 2026-10-13 it
/// was `id - 1`, which stops naming the leaf's position at the first hole in the `id` sequence;
/// every later leaf was then proved at a position holding another leaf.
///
/// One transaction under `KT_APPEND_LOCK`: the next position is `max + 1`, which two concurrent
/// appends would otherwise both take, and the "is this key already the latest leaf" check runs
/// inside the lock so two first fetches of a new device append it once.
pub async fn db_ensure_leaf(
    db: &PgPool,
    device_id: &str,
    leaf_kind: i16,
    lhash: [u8; 32],
) -> Result<u64> {
    let mut tx = db.begin().await.context("kt_ensure_leaf: begin failed")?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(KT_APPEND_LOCK)
        .execute(&mut *tx)
        .await
        .context("kt_ensure_leaf: lock failed")?;

    // Find the most recent leaf of this kind for this device (if any).
    let latest: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT tree_index, leaf_hash FROM kt_leaves WHERE device_id = $1 AND leaf_kind = $2 ORDER BY tree_index DESC LIMIT 1",
    )
    .bind(device_id)
    .bind(leaf_kind)
    .fetch_optional(&mut *tx)
    .await
    .context("kt_ensure_leaf: fetch latest failed")?;

    if let Some((existing_index, existing_hash)) = latest {
        if existing_hash.as_slice() == lhash.as_slice() {
            // Same key — idempotent, return existing index.
            tx.commit().await.context("kt_ensure_leaf: commit failed")?;
            return Ok(existing_index as u64);
        }
        // Hash differs — key rotated; append new leaf and log the event.
        tracing::warn!(
            device_hash = %construct_config::log_id(device_id),
            leaf_kind,
            "KT: key rotation detected — appending new leaf",
        );
    }

    // Insert new leaf (either first registration or key rotation) at the next position.
    let (index,): (i64,) = sqlx::query_as(
        "INSERT INTO kt_leaves (device_id, leaf_hash, leaf_kind, tree_index) \
         VALUES ($1, $2, $3, (SELECT COALESCE(MAX(tree_index), -1) + 1 FROM kt_leaves)) \
         RETURNING tree_index",
    )
    .bind(device_id)
    .bind(lhash.as_slice())
    .bind(leaf_kind)
    .fetch_one(&mut *tx)
    .await
    .context("kt_ensure_leaf: insert failed")?;
    tx.commit().await.context("kt_ensure_leaf: commit failed")?;

    Ok(index as u64)
}

/// Load all leaves in tree order (`tree_index` ASC) — the order the proofs index into.
/// Returns `Vec<[u8; 32]>`.
pub async fn db_get_all_leaves(db: &PgPool) -> Result<Vec<[u8; 32]>> {
    let rows: Vec<(Vec<u8>,)> =
        sqlx::query_as("SELECT leaf_hash FROM kt_leaves ORDER BY tree_index ASC")
            .fetch_all(db)
            .await
            .context("kt_get_all_leaves: fetch failed")?;

    rows.into_iter()
        .map(|(h,)| {
            h.try_into()
                .map_err(|_| anyhow::anyhow!("leaf_hash is not 32 bytes"))
        })
        .collect()
}

// ────────────────────────────────────────────────────────────────────────────
// Build KtProof for a device
// ────────────────────────────────────────────────────────────────────────────

/// The proofs a bundle carries and the one tree head they are relative to.
#[derive(Debug, Clone)]
pub struct KtProofs {
    pub identity: KtProof,
    /// `None` when the device has no hybrid identity key.
    pub hybrid: Option<KtProof>,
    /// The head signed by the delegated hybrid key; `None` without one (or if it cannot sign).
    pub head: Option<SignedTreeHead>,
}

/// A tree head signed by a key the offline root delegated (`SignedTreeHead` in key_service.proto).
#[derive(Debug, Clone)]
pub struct SignedTreeHead {
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    pub kid: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Build both proofs for a device from **one** snapshot of the log, and sign its head.
///
/// 1. Ensures the identity leaf and, when present, the hybrid leaf exist (idempotent).
/// 2. Loads the tree once, so both proofs are relative to the same size and root — until
///    2026-10-03 each proof ensured its leaf and loaded the tree on its own, so a hybrid leaf
///    appended by the second call gave the two proofs different heads.
/// 3. Signs that head with the Ed25519 bundle key (in both proofs, as before) and, with a
///    delegated key, once more as a `SignedTreeHead`
///    (decisions/server-keys-rooted-offline-and-hybrid.md).
pub async fn build_kt_proofs(
    db: &PgPool,
    device_id: &str,
    identity_key: &[u8],
    hybrid_identity_key: Option<&[u8]>,
    signing_key: &SigningKey,
    head_signer: Option<&construct_crypto::server_trust::DelegatedSigner>,
    now: i64,
) -> Result<KtProofs> {
    let identity_index = db_ensure_leaf(
        db,
        device_id,
        LEAF_KIND_IDENTITY,
        leaf_hash(device_id, identity_key),
    )
    .await?;
    let hybrid_index = match hybrid_identity_key {
        Some(key) => Some(
            db_ensure_leaf(
                db,
                device_id,
                LEAF_KIND_HYBRID,
                hybrid_leaf_hash(device_id, key),
            )
            .await?,
        ),
        None => None,
    };
    let all_leaves = db_get_all_leaves(db).await?;
    proofs_from_snapshot(
        &all_leaves,
        identity_index,
        hybrid_index,
        signing_key,
        head_signer,
        now,
    )
}

/// The pure half of `build_kt_proofs`: proofs and heads over a loaded tree.
pub fn proofs_from_snapshot(
    all_leaves: &[[u8; 32]],
    identity_index: u64,
    hybrid_index: Option<u64>,
    signing_key: &SigningKey,
    head_signer: Option<&construct_crypto::server_trust::DelegatedSigner>,
    now: i64,
) -> Result<KtProofs> {
    use ed25519_dalek::Signer;

    let tree_size = all_leaves.len() as u64;
    let proof_at = |index: u64| -> Result<(Vec<Vec<u8>>, [u8; 32])> {
        let (hashes, root) =
            generate_inclusion_proof(all_leaves, index as usize).ok_or_else(|| {
                anyhow::anyhow!("inclusion proof generation failed for index {index}")
            })?;
        Ok((hashes.into_iter().map(|h| h.to_vec()).collect(), root))
    };

    let (identity_hashes, root) = proof_at(identity_index)?;
    let ed25519_head = signing_key
        .sign(&tree_head_signable(tree_size, &root))
        .to_bytes()
        .to_vec();
    let proof = |leaf_index: u64, proof_hashes: Vec<Vec<u8>>| KtProof {
        leaf_index,
        tree_size,
        root_hash: root.to_vec(),
        proof_hashes,
        tree_head_signature: ed25519_head.clone(),
    };

    let hybrid = match hybrid_index {
        Some(index) => {
            let (hashes, hybrid_root) = proof_at(index)?;
            debug_assert_eq!(hybrid_root, root, "one snapshot, one root");
            Some(proof(index, hashes))
        }
        None => None,
    };

    let head = head_signer.and_then(|signer| {
        let body = construct_crypto::server_trust::kt_head_body(tree_size, &root);
        match signer.sign(&body, now) {
            Ok(signature) => Some(SignedTreeHead {
                tree_size,
                root_hash: root,
                kid: signer.kid().to_vec(),
                signature,
            }),
            Err(e) => {
                tracing::error!(
                    error = %format!("{e:#}"),
                    "hybrid tree head signature failed — Ed25519 head only",
                );
                None
            }
        }
    });

    Ok(KtProofs {
        identity: proof(identity_index, identity_hashes),
        hybrid,
        head,
    })
}

// ────────────────────────────────────────────────────────────────────────────
// KtProof — the inclusion proof struct returned with bundles
// ────────────────────────────────────────────────────────────────────────────

/// Inclusion proof to attach to a `GetPreKeyBundleResponse`.
#[derive(Debug, Clone)]
pub struct KtProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub root_hash: Vec<u8>,           // 32 bytes
    pub proof_hashes: Vec<Vec<u8>>,   // each 32 bytes, leaf-to-root order
    pub tree_head_signature: Vec<u8>, // Ed25519 signature over tree_head_signable()
}

// ────────────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<[u8; 32]> {
        (0..n)
            .map(|i| {
                let id = format!("dev-{i}");
                let key = [i as u8; 32];
                leaf_hash(&id, &key)
            })
            .collect()
    }

    #[test]
    fn test_inclusion_all_positions() {
        for n in [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17] {
            let ls = leaves(n);
            let root = merkle_root(&ls);
            for i in 0..n {
                let (proof, proof_root) = generate_inclusion_proof(&ls, i).unwrap();
                assert_eq!(root, proof_root, "n={n} i={i}");
                assert!(verify_inclusion(&ls[i], &proof, i, n, &root), "n={n} i={i}");
            }
        }
    }

    #[test]
    fn test_wrong_leaf_rejected() {
        let ls = leaves(4);
        let root = merkle_root(&ls);
        let (proof, _) = generate_inclusion_proof(&ls, 0).unwrap();
        assert!(!verify_inclusion(&ls[1], &proof, 0, 4, &root));
    }

    #[test]
    fn test_tree_head_signable_length() {
        let root = [0u8; 32];
        let bytes = tree_head_signable(42, &root);
        assert_eq!(bytes.len(), 54); // 14 + 8 + 32
        assert!(bytes.starts_with(b"ConstructKT-v1"));
    }

    #[test]
    fn test_hybrid_leaf_domain_separated() {
        // Same device_id + same key bytes must hash differently for identity vs hybrid leaves
        // (domain bytes 0x00 vs 0x02), so a key can never be confused across leaf kinds.
        let device = "device-abc";
        let key = [0x42u8; 64];
        assert_ne!(leaf_hash(device, &key), hybrid_leaf_hash(device, &key));
    }

    #[test]
    fn test_mixed_kind_leaves_share_one_tree() {
        // Identity and hybrid leaves coexist in the same Merkle tree; every leaf still has a
        // valid inclusion proof regardless of kind.
        let ls = vec![
            leaf_hash("dev-0", &[0u8; 32]),
            hybrid_leaf_hash("dev-0", &[9u8; 1984]),
            leaf_hash("dev-1", &[1u8; 32]),
            hybrid_leaf_hash("dev-1", &[7u8; 1984]),
        ];
        let root = merkle_root(&ls);
        for i in 0..ls.len() {
            let (proof, proof_root) = generate_inclusion_proof(&ls, i).unwrap();
            assert_eq!(root, proof_root);
            assert!(
                verify_inclusion(&ls[i], &proof, i, ls.len(), &root),
                "i={i}"
            );
        }
    }

    // ── One snapshot, one head (decisions/server-keys-rooted-offline-and-hybrid.md) ──────────

    fn head_signer() -> (construct_crypto::server_trust::DelegatedSigner, Vec<u8>) {
        use construct_crypto::pqc::hybrid::{hybrid_sign, hybrid_signature_keypair_from_seeds};
        use construct_crypto::server_trust::{DelegatedSigner, Delegation, Purpose};
        let (root_sk, root_pk) = hybrid_signature_keypair_from_seeds(&[1; 32], &[2; 32]);
        let (_, key) = hybrid_signature_keypair_from_seeds(&[5; 32], &[5; 32]);
        let mut d = Delegation {
            purpose: Purpose::KtHead,
            not_before: 1_000,
            not_after: 2_000,
            public_key: key.clone(),
            root_signature: Vec::new(),
        };
        d.root_signature = hybrid_sign(&root_sk, &d.signable()).unwrap();
        let signer = DelegatedSigner::new(Purpose::KtHead, &[5; 64], &[d], &[root_pk]).unwrap();
        (signer, key)
    }

    fn as_arrays(v: &[Vec<u8>]) -> Vec<[u8; 32]> {
        v.iter().map(|h| h.as_slice().try_into().unwrap()).collect()
    }

    #[test]
    fn both_proofs_and_the_head_share_one_snapshot() {
        let tree = leaves(11);
        let ed = SigningKey::from_bytes(&[9; 32]);
        let (signer, key) = head_signer();
        let p = proofs_from_snapshot(&tree, 3, Some(10), &ed, Some(&signer), 1_500).unwrap();
        let hybrid = p.hybrid.as_ref().unwrap();
        let head = p.head.as_ref().unwrap();
        let root: [u8; 32] = p.identity.root_hash.as_slice().try_into().unwrap();

        assert_eq!(p.identity.tree_size, 11);
        assert_eq!(hybrid.tree_size, 11);
        assert_eq!(hybrid.root_hash, p.identity.root_hash);
        assert_eq!(head.tree_size, 11);
        assert_eq!(head.root_hash, root);
        assert_eq!(p.identity.tree_head_signature, hybrid.tree_head_signature);
        assert!(verify_inclusion(
            &tree[3],
            &as_arrays(&p.identity.proof_hashes),
            3,
            11,
            &root
        ));
        assert!(verify_inclusion(
            &tree[10],
            &as_arrays(&hybrid.proof_hashes),
            10,
            11,
            &root
        ));

        let signed = construct_crypto::server_trust::server_signable(
            construct_crypto::server_trust::Purpose::KtHead,
            &construct_crypto::server_trust::kid_of(&key),
            &construct_crypto::server_trust::kt_head_body(11, &root),
        );
        assert_eq!(
            head.kid,
            construct_crypto::server_trust::kid_of(&key).to_vec()
        );
        assert!(
            construct_crypto::pqc::hybrid::verify_hybrid_signature(&key, &signed, &head.signature)
                .is_ok()
        );
    }

    #[test]
    fn without_a_signer_or_inside_no_window_there_is_no_hybrid_head() {
        let tree = leaves(4);
        let ed = SigningKey::from_bytes(&[9; 32]);
        let p = proofs_from_snapshot(&tree, 0, None, &ed, None, 1_500).unwrap();
        assert!(p.head.is_none() && p.hybrid.is_none());
        let (signer, _) = head_signer();
        let late = proofs_from_snapshot(&tree, 0, None, &ed, Some(&signer), 2_001).unwrap();
        assert!(late.head.is_none(), "a lapsed delegation must not sign");
    }
}
