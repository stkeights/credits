// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Post-lattice pure-hash few-time signature scheme (`FORS-SHA256-32x8`, `ForsFewTime*`).
//!
//! Built strictly from `SHA-256` and `SHAKE256` (`K = 32` binary preimage trees of height `8`),
//! surviving even a hypothetical algebraic break of both Curve25519 and Module-LWE (`ML-DSA-65`).

use alloc::vec::Vec;
use xcr_primitives::Hash32;

use crate::{Shake256, ct_eq_slice, domain_hash, domain_hash_shake256_256, zeroize_bytes};

/// Hash suite selecting legacy SHA-256 (`V1`) vs century-hardened SHAKE256 (`V2`, `[E-06]`) for
/// [`ForsFewTimeKeypair`] / [`ForsFewTimePublicKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ForsHashSuite {
    /// Legacy V1 `FORS-SHA256-32x8` (SHA-256 leaves/nodes/root, SHAKE256 message indices).
    Sha256V1 = 1,
    /// Post-SHA-256 V2 `FORS-SHAKE256-32x8` (100% SHAKE256 throughout; immune to a Year-150
    /// SHA-256 collision break).
    Shake256V2 = 2,
}

impl ForsHashSuite {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Sha256V1),
            2 => Some(Self::Shake256V2),
            _ => None,
        }
    }
}

/// Encoded byte length of a version-tagged [`ForsFewTimeSignature`]: `suite (1) || sig (9,248)`.
pub const FORS_VERSIONED_SIGNATURE_BYTES: usize = 1 + FORS_SIGNATURE_BYTES;

/// Number of independent binary preimage trees in `ForsFewTime` (`32`).
pub const FORS_TREES: usize = 32;
/// Height of each binary preimage tree (`8` -> `256` leaves per tree).
pub const FORS_TREE_HEIGHT: usize = 8;
/// Leaves per tree (`2^8 = 256`).
pub const FORS_LEAVES_PER_TREE: usize = 1 << FORS_TREE_HEIGHT;
/// Encoded byte length of a [`ForsFewTimeSignature`]:
/// `32B pub_seed + 32 * (32B leaf_secret + 8 * 32B auth_path) = 9,248 bytes`.
pub const FORS_SIGNATURE_BYTES: usize = 32 + FORS_TREES * (32 + FORS_TREE_HEIGHT * 32);
/// Recommended maximum signatures under one [`ForsFewTimeKeypair`] for full ~128-bit post-quantum
/// security (`r = 1`: `(1/256)^32 = 2^-256` classical, `~2^-128` quantum via Grover).
pub const MAX_FORS_SAFE_PQ_SIGNATURES: u32 = 1;
/// Hard cap on distinct escape signatures enforced by [`ForsFewTimeKeypair::sign`]
/// (`FORS-SHA256-32x8` is a few-time emergency escape primitive; at `r = 8`, classical forgery
/// probability is `<= (8/256)^32 = 2^-160` and quantum is `~2^-80`. Prefer
/// [`MAX_FORS_SAFE_PQ_SIGNATURES`] (`1`) for 128-bit PQ security and rotate immediately after).
pub const MAX_FORS_ESCAPE_SIGNATURES: u32 = 8;

/// Error returned by [`ForsFewTimeKeypair::sign`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForsError {
    /// The keypair has already produced [`MAX_FORS_ESCAPE_SIGNATURES`] signatures; refusing to
    /// sign further to prevent catastrophic FORS forgery.
    Exhausted { max: u32 },
}

impl core::fmt::Display for ForsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Exhausted { max } => write!(
                f,
                "FORS few-time keypair exhausted ({max} signatures already issued)"
            ),
        }
    }
}

impl core::error::Error for ForsError {}

const FORS_PUB_SEED_DOMAIN: &str = "XCR.FORS.PUB_SEED.V1";
const FORS_SK_LEAF_DOMAIN: &str = "XCR.FORS.SK_LEAF.V1";
const FORS_LEAF_HASH_DOMAIN: &str = "XCR.FORS.LEAF.V1";
const FORS_NODE_HASH_DOMAIN: &str = "XCR.FORS.NODE.V1";
const FORS_ROOT_HASH_DOMAIN: &str = "XCR.FORS.ROOT.V1";
const FORS_MSG_INDEX_DOMAIN: &[u8] = b"XCR.FORS.MSG_INDEX.V1";

const FORS_SHAKE256_PUB_SEED_DOMAIN: &str = "XCR.FORS.SHAKE256.PUB_SEED.V1";
const FORS_SHAKE256_SK_LEAF_DOMAIN: &str = "XCR.FORS.SHAKE256.SK_LEAF.V1";
const FORS_SHAKE256_LEAF_HASH_DOMAIN: &str = "XCR.FORS.SHAKE256.LEAF.V1";
const FORS_SHAKE256_NODE_HASH_DOMAIN: &str = "XCR.FORS.SHAKE256.NODE.V1";
const FORS_SHAKE256_ROOT_HASH_DOMAIN: &str = "XCR.FORS.SHAKE256.ROOT.V1";
const FORS_SHAKE256_MSG_INDEX_DOMAIN: &[u8] = b"XCR.FORS.SHAKE256.MSG_INDEX.V1";
const FORS_LEAF_NULLIFIER_DOMAIN: &str = "XCR.FORS.LEAF_NULLIFIER.V1";
const FORS_ESCAPE_USE_NULLIFIER_DOMAIN: &str = "XCR.FORS.ESCAPE_USE_NULLIFIER.V1";

#[inline]
fn fors_pub_seed(suite: ForsHashSuite, master_seed: &[u8; 32]) -> [u8; 32] {
    match suite {
        ForsHashSuite::Sha256V1 => domain_hash(FORS_PUB_SEED_DOMAIN, &[master_seed]).0,
        ForsHashSuite::Shake256V2 => {
            domain_hash_shake256_256(FORS_SHAKE256_PUB_SEED_DOMAIN, &[master_seed]).0
        }
    }
}

#[inline]
fn fors_secret_leaf(
    suite: ForsHashSuite,
    sk_seed: &[u8; 32],
    pub_seed: &[u8; 32],
    tree: u8,
    leaf_idx: u8,
) -> [u8; 32] {
    match suite {
        ForsHashSuite::Sha256V1 => {
            domain_hash(FORS_SK_LEAF_DOMAIN, &[sk_seed, pub_seed, &[tree, leaf_idx]]).0
        }
        ForsHashSuite::Shake256V2 => {
            domain_hash_shake256_256(
                FORS_SHAKE256_SK_LEAF_DOMAIN,
                &[sk_seed, pub_seed, &[tree, leaf_idx]],
            )
            .0
        }
    }
}

#[inline]
fn fors_leaf_node(
    suite: ForsHashSuite,
    pub_seed: &[u8; 32],
    tree: u8,
    leaf_idx: u8,
    secret_leaf: &[u8; 32],
) -> Hash32 {
    match suite {
        ForsHashSuite::Sha256V1 => domain_hash(
            FORS_LEAF_HASH_DOMAIN,
            &[pub_seed, &[tree, leaf_idx], secret_leaf],
        ),
        ForsHashSuite::Shake256V2 => domain_hash_shake256_256(
            FORS_SHAKE256_LEAF_HASH_DOMAIN,
            &[pub_seed, &[tree, leaf_idx], secret_leaf],
        ),
    }
}

#[inline]
fn fors_branch_node(
    suite: ForsHashSuite,
    pub_seed: &[u8; 32],
    tree: u8,
    level: u8,
    left: &Hash32,
    right: &Hash32,
) -> Hash32 {
    match suite {
        ForsHashSuite::Sha256V1 => domain_hash(
            FORS_NODE_HASH_DOMAIN,
            &[pub_seed, &[tree, level], left.as_bytes(), right.as_bytes()],
        ),
        ForsHashSuite::Shake256V2 => domain_hash_shake256_256(
            FORS_SHAKE256_NODE_HASH_DOMAIN,
            &[pub_seed, &[tree, level], left.as_bytes(), right.as_bytes()],
        ),
    }
}

#[inline]
fn fors_root_hash(suite: ForsHashSuite, root_bytes: &[u8]) -> Hash32 {
    match suite {
        ForsHashSuite::Sha256V1 => domain_hash(FORS_ROOT_HASH_DOMAIN, &[root_bytes]),
        ForsHashSuite::Shake256V2 => {
            domain_hash_shake256_256(FORS_SHAKE256_ROOT_HASH_DOMAIN, &[root_bytes])
        }
    }
}

fn fors_message_indices(
    suite: ForsHashSuite,
    pk_root: &Hash32,
    pub_seed: &[u8; 32],
    message: &[u8],
) -> [u8; FORS_TREES] {
    let domain = match suite {
        ForsHashSuite::Sha256V1 => FORS_MSG_INDEX_DOMAIN,
        ForsHashSuite::Shake256V2 => FORS_SHAKE256_MSG_INDEX_DOMAIN,
    };
    let mut xof = Shake256::new();
    xof.update(&(domain.len() as u32).to_le_bytes());
    xof.update(domain);
    xof.update(pk_root.as_bytes());
    xof.update(pub_seed);
    xof.update(&(message.len() as u64).to_le_bytes());
    xof.update(message);
    let mut reader = xof.finalize_xof();
    let mut indices = [0u8; FORS_TREES];
    reader.squeeze(&mut indices);
    indices
}

/// Computes a deterministic SHAKE256 one-time leaf nullifier for `(pubkey_or_root, leaf_index,
/// tree_id)` (`[C-05]`).
///
/// Used by `MultisigEscapePolicy` and on-chain escape verifiers to strictly track and block FORS
/// leaf/key reuse across escape attempts, surviving even a Year-150 SHA-256 break.
#[inline]
#[must_use]
pub fn fors_signature_nullifier(pubkey_or_root: &Hash32, leaf_index: u32, tree_id: u16) -> Hash32 {
    domain_hash_shake256_256(
        FORS_LEAF_NULLIFIER_DOMAIN,
        &[
            pubkey_or_root.as_bytes(),
            &leaf_index.to_le_bytes(),
            &tree_id.to_le_bytes(),
        ],
    )
}

/// Returns the `FORS_TREES` (`32`) leaf indices revealed when `pk_root` signs `message` under
/// `suite` with `pub_seed`.
#[inline]
#[must_use]
pub fn fors_revealed_leaf_indices(
    pk_root: &Hash32,
    pub_seed: &[u8; 32],
    message: &[u8],
    suite: ForsHashSuite,
) -> [u8; FORS_TREES] {
    fors_message_indices(suite, pk_root, pub_seed, message)
}

/// Computes all `FORS_TREES` (`32`) per-tree leaf nullifiers via [`fors_signature_nullifier`] for
/// a FORS signature over `message`.
#[must_use]
pub fn fors_signature_leaf_nullifiers(
    pk_root: &Hash32,
    pub_seed: &[u8; 32],
    message: &[u8],
    suite: ForsHashSuite,
) -> [Hash32; FORS_TREES] {
    let indices = fors_revealed_leaf_indices(pk_root, pub_seed, message, suite);
    let mut out = [Hash32::ZERO; FORS_TREES];
    for (tree_id, (&leaf_idx, slot)) in indices.iter().zip(out.iter_mut()).enumerate() {
        *slot = fors_signature_nullifier(pk_root, u32::from(leaf_idx), tree_id as u16);
    }
    out
}

/// Computes the single deterministic SHAKE256 escape-use nullifier binding a FORS escape
/// signature `(pk_root, pub_seed, message, suite)` to prevent replayed or duplicate escape uses
/// (`[C-05]`).
#[inline]
#[must_use]
pub fn fors_escape_use_nullifier(
    pk_root: &Hash32,
    pub_seed: &[u8; 32],
    message: &[u8],
    suite: ForsHashSuite,
) -> Hash32 {
    let indices = fors_revealed_leaf_indices(pk_root, pub_seed, message, suite);
    domain_hash_shake256_256(
        FORS_ESCAPE_USE_NULLIFIER_DOMAIN,
        &[
            &[suite as u8],
            pk_root.as_bytes(),
            pub_seed,
            &indices,
            message,
        ],
    )
}

/// Compact 32-byte commitment to a pure-hash `ForsFewTime` public key (`pk_root`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForsFewTimePublicKey {
    pub root: Hash32,
}

/// Pure-hash `FORS-SHA256-32x8` signature (`9,248` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForsFewTimeSignature {
    pub pub_seed: [u8; 32],
    pub trees: Vec<([u8; 32], [Hash32; FORS_TREE_HEIGHT])>,
}

impl ForsFewTimeSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FORS_SIGNATURE_BYTES);
        out.extend_from_slice(&self.pub_seed);
        for (sk_leaf, path) in &self.trees {
            out.extend_from_slice(sk_leaf);
            for sib in path {
                out.extend_from_slice(sib.as_bytes());
            }
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != FORS_SIGNATURE_BYTES {
            return None;
        }
        let mut pub_seed = [0u8; 32];
        pub_seed.copy_from_slice(&bytes[..32]);
        let mut pos = 32usize;
        let mut trees = Vec::with_capacity(FORS_TREES);
        for _ in 0..FORS_TREES {
            let mut sk_leaf = [0u8; 32];
            sk_leaf.copy_from_slice(&bytes[pos..pos + 32]);
            pos += 32;
            let mut path = [Hash32::ZERO; FORS_TREE_HEIGHT];
            for sib in &mut path {
                *sib = Hash32::from_bytes(bytes[pos..pos + 32].try_into().ok()?);
                pos += 32;
            }
            trees.push((sk_leaf, path));
        }
        Some(Self { pub_seed, trees })
    }

    /// Encodes `suite (1) || signature (9,248)` (`9,249` bytes) for suite-agile escape paths.
    pub fn to_versioned_bytes(&self, suite: ForsHashSuite) -> Vec<u8> {
        let mut out = Vec::with_capacity(FORS_VERSIONED_SIGNATURE_BYTES);
        out.push(suite as u8);
        out.extend_from_slice(&self.to_bytes());
        out
    }

    /// Parses a suite-tagged encoding produced by [`Self::to_versioned_bytes`].
    pub fn from_versioned_bytes(bytes: &[u8]) -> Option<(ForsHashSuite, Self)> {
        if bytes.len() != FORS_VERSIONED_SIGNATURE_BYTES {
            return None;
        }
        let suite = ForsHashSuite::from_u8(bytes[0])?;
        let sig = Self::from_bytes(&bytes[1..])?;
        Some((suite, sig))
    }
}

/// Pure-hash post-lattice few-time emergency escape-hatch keypair (`FORS-SHA256-32x8` V1 or
/// `FORS-SHAKE256-32x8` V2).
///
/// Intentionally does **not** implement `Clone` so callers cannot duplicate its signature counter.
/// Enforces at most [`MAX_FORS_ESCAPE_SIGNATURES`] signatures per instance; prefer strictly
/// [`MAX_FORS_SAFE_PQ_SIGNATURES`] (`1`) per registered escape root for 128-bit PQ security.
pub struct ForsFewTimeKeypair {
    suite: ForsHashSuite,
    sk_seed: [u8; 32],
    pub_seed: [u8; 32],
    /// Cached 9 levels (`256 -> 128 -> ... -> 1`) for each of the 32 trees so signing is `< 50 µs`.
    tree_levels: Vec<Vec<Vec<Hash32>>>,
    public: ForsFewTimePublicKey,
    used_signatures: u32,
}

impl Drop for ForsFewTimeKeypair {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.sk_seed);
    }
}

impl ForsFewTimeKeypair {
    /// Builds a legacy V1 (`ForsHashSuite::Sha256V1`) FORS keypair (preserves existing vectors).
    pub fn from_seed(master_seed: [u8; 32]) -> Self {
        Self::from_seed_with_suite(master_seed, ForsHashSuite::Sha256V1)
    }

    /// Builds a century-hardened V2 (`ForsHashSuite::Shake256V2`) FORS keypair resilient against
    /// a Year-150 SHA-256 collision break (`[E-06]`).
    pub fn from_seed_shake256(master_seed: [u8; 32]) -> Self {
        Self::from_seed_with_suite(master_seed, ForsHashSuite::Shake256V2)
    }

    /// Builds a FORS keypair under an explicit [`ForsHashSuite`].
    pub fn from_seed_with_suite(master_seed: [u8; 32], suite: ForsHashSuite) -> Self {
        let pub_seed = fors_pub_seed(suite, &master_seed);
        let mut tree_levels = Vec::with_capacity(FORS_TREES);
        let mut root_bytes = Vec::with_capacity(32 + FORS_TREES * 32);
        root_bytes.extend_from_slice(&pub_seed);

        for t in 0..FORS_TREES {
            let mut lvl0 = Vec::with_capacity(FORS_LEAVES_PER_TREE);
            for idx in 0..FORS_LEAVES_PER_TREE {
                let mut sk_leaf =
                    fors_secret_leaf(suite, &master_seed, &pub_seed, t as u8, idx as u8);
                let leaf_h = fors_leaf_node(suite, &pub_seed, t as u8, idx as u8, &sk_leaf);
                zeroize_bytes(&mut sk_leaf);
                lvl0.push(leaf_h);
            }
            let mut levels = Vec::with_capacity(FORS_TREE_HEIGHT + 1);
            levels.push(lvl0);
            for h in 0..FORS_TREE_HEIGHT {
                let prev = levels.last().unwrap();
                let mut next = Vec::with_capacity(prev.len() / 2);
                for pair in prev.as_chunks::<2>().0 {
                    next.push(fors_branch_node(
                        suite, &pub_seed, t as u8, h as u8, &pair[0], &pair[1],
                    ));
                }
                levels.push(next);
            }
            root_bytes.extend_from_slice(levels[FORS_TREE_HEIGHT][0].as_bytes());
            tree_levels.push(levels);
        }

        let root = fors_root_hash(suite, &root_bytes);
        Self {
            suite,
            sk_seed: master_seed,
            pub_seed,
            tree_levels,
            public: ForsFewTimePublicKey { root },
            used_signatures: 0,
        }
    }

    /// Restores a V1 keypair with a previously persisted `used_signatures` count.
    pub fn from_seed_with_used(master_seed: [u8; 32], used_signatures: u32) -> Self {
        Self::from_seed_with_used_and_suite(master_seed, used_signatures, ForsHashSuite::Sha256V1)
    }

    /// Restores a keypair under `suite` with a previously persisted `used_signatures` count.
    pub fn from_seed_with_used_and_suite(
        master_seed: [u8; 32],
        used_signatures: u32,
        suite: ForsHashSuite,
    ) -> Self {
        let mut kp = Self::from_seed_with_suite(master_seed, suite);
        kp.used_signatures = used_signatures;
        kp
    }

    /// Returns the hash suite backing this keypair.
    #[inline]
    pub const fn hash_suite(&self) -> ForsHashSuite {
        self.suite
    }

    #[inline]
    pub const fn public_key(&self) -> ForsFewTimePublicKey {
        self.public
    }

    /// Number of signatures issued by this keypair instance.
    #[inline]
    pub const fn used_signatures(&self) -> u32 {
        self.used_signatures
    }

    /// Signs `message`, refusing once [`MAX_FORS_ESCAPE_SIGNATURES`] have been issued.
    pub fn sign(&mut self, message: &[u8]) -> Result<ForsFewTimeSignature, ForsError> {
        if self.used_signatures >= MAX_FORS_ESCAPE_SIGNATURES {
            return Err(ForsError::Exhausted {
                max: MAX_FORS_ESCAPE_SIGNATURES,
            });
        }
        self.used_signatures += 1;
        let indices = fors_message_indices(self.suite, &self.public.root, &self.pub_seed, message);
        let mut trees = Vec::with_capacity(FORS_TREES);
        for (t, &leaf_idx) in indices.iter().enumerate() {
            let sk_leaf =
                fors_secret_leaf(self.suite, &self.sk_seed, &self.pub_seed, t as u8, leaf_idx);
            let mut path = [Hash32::ZERO; FORS_TREE_HEIGHT];
            let mut idx = leaf_idx as usize;
            for (h, sib_slot) in path.iter_mut().enumerate() {
                *sib_slot = self.tree_levels[t][h][idx ^ 1];
                idx >>= 1;
            }
            trees.push((sk_leaf, path));
        }
        Ok(ForsFewTimeSignature {
            pub_seed: self.pub_seed,
            trees,
        })
    }
}

impl ForsFewTimePublicKey {
    /// Verifies a V1 (`ForsHashSuite::Sha256V1`) FORS signature.
    pub fn verify(&self, message: &[u8], sig: &ForsFewTimeSignature) -> bool {
        self.verify_with_suite(ForsHashSuite::Sha256V1, message, sig)
    }

    /// Verifies a century-hardened V2 (`ForsHashSuite::Shake256V2`) FORS signature (`[E-06]`).
    pub fn verify_shake256(&self, message: &[u8], sig: &ForsFewTimeSignature) -> bool {
        self.verify_with_suite(ForsHashSuite::Shake256V2, message, sig)
    }

    /// Verifies `sig` over `message` under the explicit `suite`.
    pub fn verify_with_suite(
        &self,
        suite: ForsHashSuite,
        message: &[u8],
        sig: &ForsFewTimeSignature,
    ) -> bool {
        if sig.trees.len() != FORS_TREES {
            return false;
        }
        let indices = fors_message_indices(suite, &self.root, &sig.pub_seed, message);
        let mut root_bytes = Vec::with_capacity(32 + FORS_TREES * 32);
        root_bytes.extend_from_slice(&sig.pub_seed);

        for (t, ((sk_leaf, path), &leaf_idx)) in sig.trees.iter().zip(indices.iter()).enumerate() {
            let mut cur = fors_leaf_node(suite, &sig.pub_seed, t as u8, leaf_idx, sk_leaf);
            let mut idx = leaf_idx as usize;
            for (h, sib) in path.iter().enumerate() {
                cur = if (idx & 1) == 0 {
                    fors_branch_node(suite, &sig.pub_seed, t as u8, h as u8, &cur, sib)
                } else {
                    fors_branch_node(suite, &sig.pub_seed, t as u8, h as u8, sib, &cur)
                };
                idx >>= 1;
            }
            root_bytes.extend_from_slice(cur.as_bytes());
        }
        let expected = fors_root_hash(suite, &root_bytes);
        ct_eq_slice(expected.as_bytes(), self.root.as_bytes())
    }
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `ForsFewTimePublicKey` (docs/NAMING_MIGRATION.md)"
)]
pub type ForsStatelessPublicKey = ForsFewTimePublicKey;
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `ForsFewTimeSignature` (docs/NAMING_MIGRATION.md)"
)]
pub type ForsStatelessSignature = ForsFewTimeSignature;
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "FORS is few-time (NOT stateless); renamed to `ForsFewTimeKeypair` (docs/NAMING_MIGRATION.md)"
)]
pub type ForsStatelessKeypair = ForsFewTimeKeypair;
// xcr-rename: keep-end

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fors_pure_hash_few_time_signature_roundtrip_and_tamper_rejection() {
        let mut escape_kp = ForsFewTimeKeypair::from_seed([0x42; 32]);
        let pk = escape_kp.public_key();
        let sig = escape_kp.sign(b"century-escape-payload").unwrap();
        assert_eq!(escape_kp.used_signatures(), 1);
        let encoded = sig.to_bytes();
        assert_eq!(encoded.len(), FORS_SIGNATURE_BYTES);
        let decoded = ForsFewTimeSignature::from_bytes(&encoded).unwrap();
        assert!(pk.verify(b"century-escape-payload", &decoded));
        assert!(!pk.verify(b"tampered-payload", &decoded));
    }

    #[test]
    fn fors_enforces_hard_signature_cap() {
        let mut kp = ForsFewTimeKeypair::from_seed([0x99; 32]);
        for i in 0..MAX_FORS_ESCAPE_SIGNATURES {
            assert!(kp.sign(&i.to_le_bytes()).is_ok());
        }
        assert_eq!(kp.used_signatures(), MAX_FORS_ESCAPE_SIGNATURES);
        assert_eq!(
            kp.sign(b"one-too-many"),
            Err(ForsError::Exhausted {
                max: MAX_FORS_ESCAPE_SIGNATURES
            })
        );
    }

    #[test]
    fn fors_shake256_v2_round_trips_separates_from_v1_and_derives_deterministic_nullifiers() {
        let mut kp_v1 = ForsFewTimeKeypair::from_seed([0x42; 32]);
        let mut kp_v2 = ForsFewTimeKeypair::from_seed_shake256([0x42; 32]);
        assert_eq!(kp_v1.hash_suite(), ForsHashSuite::Sha256V1);
        assert_eq!(kp_v2.hash_suite(), ForsHashSuite::Shake256V2);
        assert_ne!(kp_v1.public_key().root, kp_v2.public_key().root);

        let sig_v1 = kp_v1.sign(b"escape-v2-check").unwrap();
        let sig_v2 = kp_v2.sign(b"escape-v2-check").unwrap();
        assert!(
            kp_v2
                .public_key()
                .verify_shake256(b"escape-v2-check", &sig_v2)
        );
        assert!(!kp_v2.public_key().verify(b"escape-v2-check", &sig_v2));
        assert!(
            !kp_v1
                .public_key()
                .verify_shake256(b"escape-v2-check", &sig_v1)
        );
        assert!(!kp_v2.public_key().verify_shake256(b"tampered", &sig_v2));

        let enc = sig_v2.to_versioned_bytes(ForsHashSuite::Shake256V2);
        assert_eq!(enc.len(), FORS_VERSIONED_SIGNATURE_BYTES);
        assert_eq!(
            ForsFewTimeSignature::from_versioned_bytes(&enc),
            Some((ForsHashSuite::Shake256V2, sig_v2.clone()))
        );

        // [C-05] Deterministic one-time leaf nullifier & escape-use nullifier:
        let root = kp_v2.public_key().root;
        let nf_a = fors_signature_nullifier(&root, 7, 3);
        let nf_b = fors_signature_nullifier(&root, 7, 3);
        assert_eq!(nf_a, nf_b);
        assert_ne!(nf_a, fors_signature_nullifier(&root, 8, 3));
        assert_ne!(nf_a, fors_signature_nullifier(&root, 7, 4));
        assert_ne!(
            nf_a,
            fors_signature_nullifier(&kp_v1.public_key().root, 7, 3)
        );

        let leaf_nfs = fors_signature_leaf_nullifiers(
            &root,
            &sig_v2.pub_seed,
            b"escape-v2-check",
            ForsHashSuite::Shake256V2,
        );
        let indices = fors_revealed_leaf_indices(
            &root,
            &sig_v2.pub_seed,
            b"escape-v2-check",
            ForsHashSuite::Shake256V2,
        );
        for (t, (&idx, &nf)) in indices.iter().zip(leaf_nfs.iter()).enumerate() {
            assert_eq!(
                nf,
                fors_signature_nullifier(&root, u32::from(idx), t as u16)
            );
        }

        let use_nf_1 = fors_escape_use_nullifier(
            &root,
            &sig_v2.pub_seed,
            b"escape-v2-check",
            ForsHashSuite::Shake256V2,
        );
        let use_nf_2 = fors_escape_use_nullifier(
            &root,
            &sig_v2.pub_seed,
            b"escape-v2-check-2",
            ForsHashSuite::Shake256V2,
        );
        assert_ne!(use_nf_1, use_nf_2);
    }
}
