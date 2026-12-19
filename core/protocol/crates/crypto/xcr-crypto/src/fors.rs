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

use crate::{Shake256, ct_eq_slice, domain_hash, zeroize_bytes};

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

#[inline]
fn fors_secret_leaf(sk_seed: &[u8; 32], pub_seed: &[u8; 32], tree: u8, leaf_idx: u8) -> [u8; 32] {
    domain_hash(FORS_SK_LEAF_DOMAIN, &[sk_seed, pub_seed, &[tree, leaf_idx]]).0
}

#[inline]
fn fors_leaf_node(pub_seed: &[u8; 32], tree: u8, leaf_idx: u8, secret_leaf: &[u8; 32]) -> Hash32 {
    domain_hash(
        FORS_LEAF_HASH_DOMAIN,
        &[pub_seed, &[tree, leaf_idx], secret_leaf],
    )
}

#[inline]
fn fors_branch_node(
    pub_seed: &[u8; 32],
    tree: u8,
    level: u8,
    left: &Hash32,
    right: &Hash32,
) -> Hash32 {
    domain_hash(
        FORS_NODE_HASH_DOMAIN,
        &[pub_seed, &[tree, level], left.as_bytes(), right.as_bytes()],
    )
}

fn fors_message_indices(pk_root: &Hash32, pub_seed: &[u8; 32], message: &[u8]) -> [u8; FORS_TREES] {
    let mut xof = Shake256::new();
    xof.update(&(FORS_MSG_INDEX_DOMAIN.len() as u32).to_le_bytes());
    xof.update(FORS_MSG_INDEX_DOMAIN);
    xof.update(pk_root.as_bytes());
    xof.update(pub_seed);
    xof.update(&(message.len() as u64).to_le_bytes());
    xof.update(message);
    let mut reader = xof.finalize_xof();
    let mut indices = [0u8; FORS_TREES];
    reader.squeeze(&mut indices);
    indices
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
}

/// Pure-hash post-lattice few-time emergency escape-hatch keypair (`FORS-SHA256-32x8`).
///
/// Intentionally does **not** implement `Clone` so callers cannot duplicate its signature counter.
/// Enforces at most [`MAX_FORS_ESCAPE_SIGNATURES`] signatures per instance; prefer strictly
/// [`MAX_FORS_SAFE_PQ_SIGNATURES`] (`1`) per registered escape root for 128-bit PQ security.
pub struct ForsFewTimeKeypair {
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
    pub fn from_seed(master_seed: [u8; 32]) -> Self {
        let pub_seed = domain_hash(FORS_PUB_SEED_DOMAIN, &[&master_seed]).0;
        let mut tree_levels = Vec::with_capacity(FORS_TREES);
        let mut root_bytes = Vec::with_capacity(32 + FORS_TREES * 32);
        root_bytes.extend_from_slice(&pub_seed);

        for t in 0..FORS_TREES {
            let mut lvl0 = Vec::with_capacity(FORS_LEAVES_PER_TREE);
            for idx in 0..FORS_LEAVES_PER_TREE {
                let mut sk_leaf = fors_secret_leaf(&master_seed, &pub_seed, t as u8, idx as u8);
                let leaf_h = fors_leaf_node(&pub_seed, t as u8, idx as u8, &sk_leaf);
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
                        &pub_seed, t as u8, h as u8, &pair[0], &pair[1],
                    ));
                }
                levels.push(next);
            }
            root_bytes.extend_from_slice(levels[FORS_TREE_HEIGHT][0].as_bytes());
            tree_levels.push(levels);
        }

        let root = domain_hash(FORS_ROOT_HASH_DOMAIN, &[&root_bytes]);
        Self {
            sk_seed: master_seed,
            pub_seed,
            tree_levels,
            public: ForsFewTimePublicKey { root },
            used_signatures: 0,
        }
    }

    /// Restores a keypair with a previously persisted `used_signatures` count.
    pub fn from_seed_with_used(master_seed: [u8; 32], used_signatures: u32) -> Self {
        let mut kp = Self::from_seed(master_seed);
        kp.used_signatures = used_signatures;
        kp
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
        let indices = fors_message_indices(&self.public.root, &self.pub_seed, message);
        let mut trees = Vec::with_capacity(FORS_TREES);
        for (t, &leaf_idx) in indices.iter().enumerate() {
            let sk_leaf = fors_secret_leaf(&self.sk_seed, &self.pub_seed, t as u8, leaf_idx);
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
    pub fn verify(&self, message: &[u8], sig: &ForsFewTimeSignature) -> bool {
        if sig.trees.len() != FORS_TREES {
            return false;
        }
        let indices = fors_message_indices(&self.root, &sig.pub_seed, message);
        let mut root_bytes = Vec::with_capacity(32 + FORS_TREES * 32);
        root_bytes.extend_from_slice(&sig.pub_seed);

        for (t, ((sk_leaf, path), &leaf_idx)) in sig.trees.iter().zip(indices.iter()).enumerate() {
            let mut cur = fors_leaf_node(&sig.pub_seed, t as u8, leaf_idx, sk_leaf);
            let mut idx = leaf_idx as usize;
            for (h, sib) in path.iter().enumerate() {
                cur = if (idx & 1) == 0 {
                    fors_branch_node(&sig.pub_seed, t as u8, h as u8, &cur, sib)
                } else {
                    fors_branch_node(&sig.pub_seed, t as u8, h as u8, sib, &cur)
                };
                idx >>= 1;
            }
            root_bytes.extend_from_slice(cur.as_bytes());
        }
        let expected = domain_hash(FORS_ROOT_HASH_DOMAIN, &[&root_bytes]);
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
}
