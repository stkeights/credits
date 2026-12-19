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

//! **Shielded-Pool Emergency Exit & Turnstile Sunset Valve (`[E-06]`)** over **Backup Proof Suite
//! `0x03`** (`M31/QM31` + `SHAKE256-384` FRI STARK).
//!
//! Ensures shielded-pool holders can **always** prove note ownership and withdraw exact value
//! transparently to an L1 [`Address`] even if Goldilocks (64-bit) or RPO-256 weakens in Year 200+,
//! without ever inflating the turnstile:
//! - Uses a 100% Goldilocks-free, RPO-free, SHA-256-free **`M31` Poseidon-style permutation**
//!   (width `16`, bijective $x^5$ S-box over $p = 2^{31} - 1$, Plonky3 external diffusion layer,
//!   `24` full rounds) proved inside [`xcr_stark::m31_suite`] (Suite `0x03`, `QM31` 124-bit
//!   challenges + `SHAKE256-384` Merkle/Fiat-Shamir).
//! - Supports BOTH:
//!   1. [`EmergencyExitMode::Suite03BackupRoot`]: pure `SHAKE256-384` Merkle commitment tree
//!      ([`BackupNoteTree384`], `u64` positions up to depth `48`) + Suite-`0x03` M31 STARK proving
//!      knowledge of `(ask_m31, nk_m31)` and deriving the unique `exit_nullifier_m31`.
//!   2. [`EmergencyExitMode::TransparentRpoSunsetOpening`]: transparent note-commitment opening
//!      against a frozen RPO-256 `note_root` (ZERO Goldilocks STARK/FRI verification needed)
//!      paired with a Suite-`0x03` M31 STARK ownership & destination-binding proof.

use alloc::vec;
use alloc::vec::Vec;

use xcr_crypto::zeroize_slice;
use xcr_primitives::{Address, Hash32};
use xcr_stark::field::Fp;
use xcr_stark::m31_suite::{
    DigestShake384, M31, M31_BACKUP_PARAMS, M31Air, M31BoundaryConstraint, M31FieldElement, P_M31,
    StarkProofM31, prove_m31, shake256_384, verify_m31,
};
use xcr_stark::rpo::Digest;
use xcr_stark::{
    PROOF_SUITE_BACKUP_M31_SHAKE256_V1, ProofEnvelope, StarkError, StarkParams, VerifyError,
};

use super::keys::owner_of;
use super::note_tree::{MAX_NOTE_TREE_DEPTH, TREE_DEPTH, root_from_path_u64};
use super::notes::{
    MAX_NOTE_VALUE, digest_bytes, note_commitment_with_asset, split_global_position,
};

/// AIR identifier for [`EmergencyExitM31Air`].
pub const EMERGENCY_EXIT_M31_AIR_ID: &str = "xcr-pool-emergency-exit-m31-v1";

/// Width of the Mersenne-31 algebraic hash state (`8` rate + `8` capacity = `248`-bit digest).
pub const M31_HASH_WIDTH: usize = 16;
/// Output digest width in [`M31`] elements (`8 * 31 = 248` bits).
pub const M31_DIGEST_ELEMS: usize = 8;
/// Full S-box rounds per `M31` permutation.
pub const M31_PERM_ROUNDS: usize = 24;
/// Rows per `M31` permutation cycle in [`EmergencyExitM31Air`].
const M31_CYCLE: usize = M31_PERM_ROUNDS + 1;

/// Domain tags for `M31` emergency-exit algebraic hashes (placed in `state[8]`).
pub const M31_DOMAIN_OWNER: u32 = 0x1001;
pub const M31_DOMAIN_EXIT_NF: u32 = 0x1002;
pub const M31_DOMAIN_BIND: u32 = 0x1003;

const BACKUP_CM_TAG: &str = "XCR.POOL.EMERGENCY.BACKUP_CM.SHAKE256.V1";
const BACKUP_LEAF_TAG: &str = "XCR.POOL.EMERGENCY.TREE.LEAF.SHAKE256.V1";
const BACKUP_NODE_TAG: &str = "XCR.POOL.EMERGENCY.TREE.NODE.SHAKE256.V1";
const BACKUP_KEY_TAG: &str = "XCR.POOL.EMERGENCY.M31_KEY.SHAKE256.V1";
const M31_RC_TAG: &str = "XCR.POOL.EMERGENCY.M31_RC.SHAKE256.V1";

/// 8-element (`248`-bit) Mersenne-31 digest.
pub type M31Digest = [M31; M31_DIGEST_ELEMS];

// ============================================================================================== //
// 1. Mersenne-31 Algebraic Permutation (`x^5` S-box + Plonky3 16-width MDS Diffusion)            //
// ============================================================================================== //

/// Deterministic `SHAKE256`-derived round constants for round `r in 0..M31_PERM_ROUNDS`.
pub fn m31_round_constants(round: usize) -> [M31; M31_HASH_WIDTH] {
    let mut out = [M31::ZERO; M31_HASH_WIDTH];
    let mut idx = 0usize;
    let mut ctr = 0u32;
    while idx < M31_HASH_WIDTH {
        let block = shake256_384(
            M31_RC_TAG,
            &[&(round as u32).to_le_bytes(), &ctr.to_le_bytes()],
        );
        ctr += 1;
        for chunk in block.as_chunks::<4>().0 {
            let v = u32::from_le_bytes(*chunk) & P_M31;
            if v < P_M31 && idx < M31_HASH_WIDTH {
                out[idx] = M31::new(v);
                idx += 1;
            }
        }
    }
    out
}

/// Invertible 4x4 circulant MDS block `[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]` over any
/// [`M31FieldElement`].
#[inline]
fn mds4<E: M31FieldElement>(x: [E; 4]) -> [E; 4] {
    let two = M31::new(2);
    let three = M31::new(3);
    [
        x[0].mul_m31(two) + x[1].mul_m31(three) + x[2] + x[3],
        x[0] + x[1].mul_m31(two) + x[2].mul_m31(three) + x[3],
        x[0] + x[1] + x[2].mul_m31(two) + x[3].mul_m31(three),
        x[0].mul_m31(three) + x[1] + x[2] + x[3].mul_m31(two),
    ]
}

/// Full 16-element invertible linear layer: block-wise `mds4` + cross-quarter sum mixing.
#[inline]
pub fn m31_linear_layer<E: M31FieldElement>(state: &[E; M31_HASH_WIDTH]) -> [E; M31_HASH_WIDTH] {
    let mut y = [E::ZERO; M31_HASH_WIDTH];
    for q in 0..4 {
        let b = q * 4;
        let m = mds4([state[b], state[b + 1], state[b + 2], state[b + 3]]);
        y[b..b + 4].copy_from_slice(&m);
    }
    let mut t = [E::ZERO; 4];
    for r in 0..4 {
        t[r] = y[r] + y[4 + r] + y[8 + r] + y[12 + r];
    }
    for q in 0..4 {
        for r in 0..4 {
            y[q * 4 + r] += t[r];
        }
    }
    y
}

/// One full round of the `M31` permutation: add round constants, `x^5` S-box, linear layer.
#[inline]
pub fn m31_apply_round(state: &mut [M31; M31_HASH_WIDTH], rc: &[M31; M31_HASH_WIDTH]) {
    let mut s = *state;
    for (x, &c) in s.iter_mut().zip(rc) {
        let a = *x + c;
        let a2 = a * a;
        let a4 = a2 * a2;
        *x = a4 * a;
    }
    *state = m31_linear_layer(&s);
}

/// Full 24-round `M31` permutation.
pub fn m31_permute(state: &mut [M31; M31_HASH_WIDTH]) {
    for r in 0..M31_PERM_ROUNDS {
        let rc = m31_round_constants(r);
        m31_apply_round(state, &rc);
    }
}

/// Two-to-one domain-separated `M31` compression (`8 + 8` inputs -> `8`-element `248`-bit digest).
#[must_use]
pub fn m31_compress(left: &M31Digest, right: &M31Digest, domain: u32) -> M31Digest {
    let mut state = [M31::ZERO; M31_HASH_WIDTH];
    state[0..8].copy_from_slice(left);
    state[8] = M31::new(domain);
    m31_permute(&mut state);
    for j in 0..8 {
        state[j] += right[j];
    }
    m31_permute(&mut state);
    let mut out = [M31::ZERO; M31_DIGEST_ELEMS];
    out.copy_from_slice(&state[0..8]);
    out
}

/// Derives deterministic `M31` emergency-exit keys `(ask_m31, nk_m31)` from a 32-byte wallet seed
/// via `SHAKE256-384` (zero Goldilocks / SHA-256 / RPO-256 involvement).
#[must_use]
pub fn derive_emergency_m31_keys(wallet_seed: &[u8; 32]) -> (M31Digest, M31Digest) {
    let sample = |role: &[u8]| -> M31Digest {
        let mut out = [M31::ZERO; M31_DIGEST_ELEMS];
        let mut idx = 0usize;
        let mut ctr = 0u32;
        while idx < M31_DIGEST_ELEMS {
            let block = shake256_384(BACKUP_KEY_TAG, &[role, wallet_seed, &ctr.to_le_bytes()]);
            ctr += 1;
            for chunk in block.as_chunks::<4>().0 {
                let v = u32::from_le_bytes(*chunk) & P_M31;
                if v < P_M31 && idx < M31_DIGEST_ELEMS {
                    out[idx] = M31::new(v);
                    idx += 1;
                }
            }
        }
        out
    };
    (sample(b"ASK"), sample(b"NK"))
}

/// Computes the `248`-bit `M31` owner commitment `owner_m31 = m31_compress(ask_m31, nk_m31, OWNER)`.
#[must_use]
pub fn m31_owner_commitment(ask_m31: &M31Digest, nk_m31: &M31Digest) -> M31Digest {
    m31_compress(ask_m31, nk_m31, M31_DOMAIN_OWNER)
}

/// Encodes `(global_position, value, asset_id)` canonically into an 8-element `M31` block.
#[must_use]
pub fn encode_exit_context_m31(global_position: u64, value: u64, asset_id: &Hash32) -> M31Digest {
    let asset_h = shake256_384(M31_RC_TAG, &[b"ASSET", asset_id.as_bytes()]);
    let a0 = u32::from_le_bytes(asset_h[0..4].try_into().expect("4 bytes")) & 0x3fff_ffff;
    let a1 = u32::from_le_bytes(asset_h[4..8].try_into().expect("4 bytes")) & 0x3fff_ffff;
    [
        M31::new((global_position & 0x3fff_ffff) as u32),
        M31::new(((global_position >> 30) & 0x3fff_ffff) as u32),
        M31::new((global_position >> 60) as u32),
        M31::new((value & 0x3fff_ffff) as u32),
        M31::new(((value >> 30) & 0x3fff_ffff) as u32),
        M31::new((value >> 60) as u32),
        M31::new(a0),
        M31::new(a1),
    ]
}

/// Computes the unique `M31` emergency-exit nullifier binding `(nk_m31, global_position, value,
/// asset_id)` inside [`EmergencyExitM31Air`].
#[must_use]
pub fn m31_exit_nullifier(
    nk_m31: &M31Digest,
    global_position: u64,
    value: u64,
    asset_id: &Hash32,
) -> M31Digest {
    let ctx = encode_exit_context_m31(global_position, value, asset_id);
    m31_compress(nk_m31, &ctx, M31_DOMAIN_EXIT_NF)
}

/// Serializes an [`M31Digest`] as 32 little-endian bytes (`8 * 4`).
#[must_use]
pub fn m31_digest_to_bytes(d: &M31Digest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &e) in d.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&e.value().to_le_bytes());
    }
    out
}

/// Parses a 32-byte canonical [`M31Digest`], rejecting any limb `>= P_M31`.
#[must_use]
pub fn m31_digest_from_bytes(bytes: &[u8]) -> Option<M31Digest> {
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [M31::ZERO; M31_DIGEST_ELEMS];
    for (i, slot) in out.iter_mut().enumerate() {
        let raw = u32::from_le_bytes(bytes[i * 4..(i + 1) * 4].try_into().ok()?);
        *slot = M31::from_canonical(raw)?;
    }
    Some(out)
}

// ============================================================================================== //
// 2. SHAKE256-384 Backup Note Commitment & Depth-48 Tree (100% Goldilocks/RPO-free)              //
// ============================================================================================== //

/// Computes the `SHAKE256-384` backup note commitment (immune to Goldilocks and RPO-256 breaks).
#[must_use]
pub fn backup_note_commitment(
    owner_m31: &M31Digest,
    value: u64,
    backup_salt: &[u8; 32],
    asset_id: &Hash32,
) -> DigestShake384 {
    shake256_384(
        BACKUP_CM_TAG,
        &[
            &m31_digest_to_bytes(owner_m31),
            &value.to_le_bytes(),
            backup_salt,
            asset_id.as_bytes(),
        ],
    )
}

fn backup_empty_roots(depth: usize) -> Vec<DigestShake384> {
    let mut e = vec![[0u8; 48]; depth + 1];
    for d in 0..depth {
        e[d + 1] = shake256_384(BACKUP_NODE_TAG, &[&e[d], &e[d]]);
    }
    e
}

/// Recomputes a `SHAKE256-384` backup note-tree root from `backup_cm`, 64-bit `global_position`,
/// and `path`.
#[must_use]
pub fn backup_root_from_path_u64(
    backup_cm: &DigestShake384,
    global_position: u64,
    path: &[DigestShake384],
) -> DigestShake384 {
    let mut node = shake256_384(BACKUP_LEAF_TAG, &[backup_cm]);
    for (d, sib) in path.iter().enumerate() {
        node = if d < 64 && (global_position >> d) & 1 == 1 {
            shake256_384(BACKUP_NODE_TAG, &[sib, &node])
        } else {
            shake256_384(BACKUP_NODE_TAG, &[&node, sib])
        };
    }
    node
}

/// Append-only `SHAKE256-384` backup note commitment tree supporting `u64` positions up to depth
/// [`MAX_NOTE_TREE_DEPTH`] (`60`).
#[derive(Clone, Debug)]
pub struct BackupNoteTree384 {
    depth: usize,
    leaves: Vec<DigestShake384>,
}

impl BackupNoteTree384 {
    pub fn with_depth(depth: usize) -> Self {
        assert!(
            (1..=MAX_NOTE_TREE_DEPTH).contains(&depth),
            "backup tree depth must be in 1..={MAX_NOTE_TREE_DEPTH}"
        );
        Self {
            depth,
            leaves: Vec::new(),
        }
    }

    #[inline]
    pub fn depth(&self) -> usize {
        self.depth
    }

    #[inline]
    pub fn len(&self) -> u64 {
        self.leaves.len() as u64
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Appends a backup note commitment and returns its 64-bit global position.
    pub fn append(&mut self, backup_cm: DigestShake384) -> Option<u64> {
        let pos = self.leaves.len() as u64;
        if pos >= (1u64 << self.depth) {
            return None;
        }
        self.leaves
            .push(shake256_384(BACKUP_LEAF_TAG, &[&backup_cm]));
        Some(pos)
    }

    /// Computes the current 48-byte `SHAKE256-384` root.
    #[must_use]
    pub fn root(&self) -> DigestShake384 {
        let empty = backup_empty_roots(self.depth);
        if self.leaves.is_empty() {
            return empty[self.depth];
        }
        let mut level = self.leaves.clone();
        for empty_d in empty.iter().take(self.depth) {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for j in 0..level.len().div_ceil(2) {
                let left = &level[2 * j];
                let right = level.get(2 * j + 1).unwrap_or(empty_d);
                next.push(shake256_384(BACKUP_NODE_TAG, &[left, right]));
            }
            level = next;
        }
        level[0]
    }

    /// Returns the `SHAKE256-384` Merkle sibling path for 64-bit `position`.
    #[must_use]
    pub fn path(&self, position: u64) -> Option<Vec<DigestShake384>> {
        let p = usize::try_from(position).ok()?;
        if p >= self.leaves.len() {
            return None;
        }
        let empty = backup_empty_roots(self.depth);
        let mut level = self.leaves.clone();
        let mut out = Vec::with_capacity(self.depth);
        let mut idx = p;
        for empty_d in empty.iter().take(self.depth) {
            let sib = *level.get(idx ^ 1).unwrap_or(empty_d);
            out.push(sib);
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for j in 0..level.len().div_ceil(2) {
                let left = &level[2 * j];
                let right = level.get(2 * j + 1).unwrap_or(empty_d);
                next.push(shake256_384(BACKUP_NODE_TAG, &[left, right]));
            }
            level = next;
            idx >>= 1;
        }
        Some(out)
    }
}

// ============================================================================================== //
// 3. Turnstile Sunset Condition & Emergency Exit Statement / Modes                               //
// ============================================================================================== //

/// Deterministic condition authorizing an L1 emergency shielded-pool exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SunsetTrigger {
    /// Cryptographic sunset epoch reached (e.g., Goldilocks/RPO-256 retirement).
    CryptographicSunset = 1,
    /// User-chosen Suite `0x03` exit to transparent L1.
    UserSuite03Exit = 2,
    /// Turnstile emergency freeze triggered by consensus circuit-breaker.
    EmergencyTurnstileFreeze = 3,
}

impl SunsetTrigger {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::CryptographicSunset),
            2 => Some(Self::UserSuite03Exit),
            3 => Some(Self::EmergencyTurnstileFreeze),
            _ => None,
        }
    }
}

/// Snapshot of the turnstile state under which an emergency exit is verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TurnstileSunsetCondition {
    pub trigger: SunsetTrigger,
    pub sunset_epoch: u64,
    pub frozen_pool_balance: u128,
    pub frozen_total_notes: u64,
    pub frozen_rpo_root: Digest,
    pub frozen_backup_root: DigestShake384,
}

/// Commitment opening carried by an [`EmergencyExitProof`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmergencyExitOpening {
    /// 100% Goldilocks/RPO-free exit against `TurnstileSunsetCondition::frozen_backup_root`.
    Suite03BackupRoot {
        backup_salt: [u8; 32],
        backup_merkle_path: Vec<DigestShake384>,
    },
    /// Transparent RPO-256 commitment opening against `frozen_rpo_root` (no Goldilocks FRI needed),
    /// paired with the Suite-`0x03` M31 STARK ownership proof.
    TransparentRpoSunsetOpening {
        ak_rpo: Digest,
        nkc_rpo: Digest,
        r_rpo: [Fp; 3],
        note_merkle_path: Vec<Digest>,
        spend_nullifier_rpo: Digest,
    },
}

/// Public statement of a Shielded-Pool Emergency Exit verified without Goldilocks STARKs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmergencyExitStatement {
    pub sunset: TurnstileSunsetCondition,
    /// 64-bit global note position (`u64`, supports Era 1+ positions `> u32::MAX` natively).
    pub global_position: u64,
    /// Exact transparent withdrawal value (`<= MAX_NOTE_VALUE`, `<= sunset.frozen_pool_balance`).
    pub value: u64,
    /// L1 asset identifier (`Hash32::ZERO` = native XCR).
    pub asset_id: Hash32,
    /// Transparent L1 recipient address receiving the exited funds.
    pub recipient: Address,
    /// Public `248`-bit `M31` owner commitment proven inside [`EmergencyExitM31Air`].
    pub owner_m31: M31Digest,
    /// Unique `248`-bit `M31` exit nullifier preventing double-exit.
    pub exit_nullifier_m31: M31Digest,
    /// Transparent commitment opening (verified directly against frozen backup or RPO root).
    pub opening: EmergencyExitOpening,
    /// 32-byte chain / tx binding absorbed into the Suite-`0x03` `SHAKE256-384` transcript.
    pub binding: [u8; 32],
}

impl EmergencyExitStatement {
    /// Checks non-STARK structural, turnstile-cap, and Merkle-root inclusion invariants.
    pub fn verify_opening(&self) -> bool {
        if self.value == 0
            || self.value > MAX_NOTE_VALUE
            || u128::from(self.value) > self.sunset.frozen_pool_balance
            || self.global_position >= self.sunset.frozen_total_notes
        {
            return false;
        }
        match &self.opening {
            EmergencyExitOpening::Suite03BackupRoot {
                backup_salt,
                backup_merkle_path,
            } => {
                if backup_merkle_path.is_empty()
                    || backup_merkle_path.len() > MAX_NOTE_TREE_DEPTH
                    || (backup_merkle_path.len() < 64
                        && (self.global_position >> backup_merkle_path.len()) != 0)
                {
                    return false;
                }
                let cm = backup_note_commitment(
                    &self.owner_m31,
                    self.value,
                    backup_salt,
                    &self.asset_id,
                );
                let root = backup_root_from_path_u64(&cm, self.global_position, backup_merkle_path);
                root == self.sunset.frozen_backup_root
            }
            EmergencyExitOpening::TransparentRpoSunsetOpening {
                ak_rpo,
                nkc_rpo,
                r_rpo,
                note_merkle_path,
                spend_nullifier_rpo: _,
            } => {
                if note_merkle_path.len() != TREE_DEPTH {
                    return false;
                }
                let Some((_era, local_pos)) = split_global_position(self.global_position) else {
                    return false;
                };
                let owner_rpo = owner_of(ak_rpo, nkc_rpo);
                let cm = note_commitment_with_asset(&owner_rpo, self.value, r_rpo, &self.asset_id);
                let root = root_from_path_u64(&cm, u64::from(local_pos), note_merkle_path);
                root == self.sunset.frozen_rpo_root
            }
        }
    }

    /// Canonical statement digest bound into the Suite-`0x03` `SHAKE256-384` Fiat-Shamir transcript.
    #[must_use]
    pub fn transcript_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.push(self.sunset.trigger as u8);
        out.extend_from_slice(&self.sunset.sunset_epoch.to_le_bytes());
        out.extend_from_slice(&self.sunset.frozen_pool_balance.to_le_bytes());
        out.extend_from_slice(&self.sunset.frozen_total_notes.to_le_bytes());
        out.extend_from_slice(&digest_bytes(&self.sunset.frozen_rpo_root));
        out.extend_from_slice(&self.sunset.frozen_backup_root);
        out.extend_from_slice(&self.global_position.to_le_bytes());
        out.extend_from_slice(&self.value.to_le_bytes());
        out.extend_from_slice(self.asset_id.as_bytes());
        out.extend_from_slice(self.recipient.as_bytes());
        out.extend_from_slice(&m31_digest_to_bytes(&self.owner_m31));
        out.extend_from_slice(&m31_digest_to_bytes(&self.exit_nullifier_m31));
        match &self.opening {
            EmergencyExitOpening::Suite03BackupRoot { backup_salt, .. } => {
                out.push(1);
                out.extend_from_slice(backup_salt);
            }
            EmergencyExitOpening::TransparentRpoSunsetOpening {
                ak_rpo,
                nkc_rpo,
                spend_nullifier_rpo,
                ..
            } => {
                out.push(2);
                out.extend_from_slice(&digest_bytes(ak_rpo));
                out.extend_from_slice(&digest_bytes(nkc_rpo));
                out.extend_from_slice(&digest_bytes(spend_nullifier_rpo));
            }
        }
        out.extend_from_slice(&self.binding);
        out
    }
}

/// Private Suite-`0x03` witness for an emergency shielded-pool exit. Zeroized on `Drop`.
#[derive(Clone)]
pub struct EmergencyExitWitness {
    pub ask_m31: M31Digest,
    pub nk_m31: M31Digest,
}

impl core::fmt::Debug for EmergencyExitWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EmergencyExitWitness")
            .field("ask_m31", &"[REDACTED]")
            .field("nk_m31", &"[REDACTED]")
            .finish()
    }
}

impl Drop for EmergencyExitWitness {
    fn drop(&mut self) {
        zeroize_slice(&mut self.ask_m31);
        zeroize_slice(&mut self.nk_m31);
    }
}

/// Complete Suite-`0x03` (`M31/QM31` + `SHAKE256-384`) Shielded-Pool Emergency Exit Proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmergencyExitProof {
    pub envelope: ProofEnvelope,
}

impl EmergencyExitProof {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.envelope.encode()
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let envelope = ProofEnvelope::decode(bytes)?;
        if envelope.suite_id != PROOF_SUITE_BACKUP_M31_SHAKE256_V1 {
            return None;
        }
        Some(Self { envelope })
    }
}

// ============================================================================================== //
// 4. EmergencyExitM31Air (24 trace columns, 4 M31 permutation cycles, degree 6)                  //
// ============================================================================================== //
//
// Proves in Suite `0x03` (`M31/QM31` + `SHAKE256-384`) without revealing `ask_m31` or `nk_m31`:
// - Cycle 0 (rows 0..25):   perm(ask_m31 || [OWNER, 0..0])
// - Cycle 1 (rows 25..50):  absorb `nk_m31` into rate -> perm -> output == `owner_m31`!
// - Cycle 2 (rows 50..75):  perm(nk_m31  || [EXIT_NF, 0..0])
// - Cycle 3 (rows 75..100): absorb `ctx_m31(global_position, value, asset_id)` -> perm ->
//                           output == `exit_nullifier_m31`!
// Columns 0..16: M31 permutation state; Columns 16..24: constant `NK_M31` register (held across
// all rows so the SAME `nk_m31` enters both `owner_m31` and `exit_nullifier_m31`!).

const COL_STATE: usize = 0; // 16
const COL_NK_M31: usize = 16; // 8
const M31_AIR_WIDTH: usize = 24;
const M31_AIR_ROWS: usize = 4 * M31_CYCLE; // 100 rows -> n = 256

// Periodic columns:
// 0: `p_round` (1 on round rows `0..24` of each 25-row cycle)
// 1..17: `rc[0..16]` (round constants for round `r`)
// 17: `p_c0_to_c1` (1 at row 24: absorb NK into rate, carry cap)
// 18: `p_c1_to_c2` (1 at row 49: load NK into rate, `[EXIT_NF, 0..0]` into cap)
// 19: `p_c2_to_c3` (1 at row 74: absorb public `ctx_m31` into rate, carry cap)
const P_ROUND: usize = 0;
const P_RC_START: usize = 1;
const P_C0_TO_C1: usize = 17;
const P_C1_TO_C2: usize = 18;
const P_C2_TO_C3: usize = 19;

/// Suite-`0x03` `M31Air` proving knowledge of `(ask_m31, nk_m31)` opening `owner_m31` and
/// deriving `exit_nullifier_m31` bound to `(global_position, value, asset_id, recipient, binding)`.
pub struct EmergencyExitM31Air {
    pub statement: EmergencyExitStatement,
    ctx_m31: M31Digest,
}

impl EmergencyExitM31Air {
    #[must_use]
    pub fn new(statement: EmergencyExitStatement) -> Option<Self> {
        if !statement.verify_opening() {
            return None;
        }
        let ctx_m31 = encode_exit_context_m31(
            statement.global_position,
            statement.value,
            &statement.asset_id,
        );
        Some(Self { statement, ctx_m31 })
    }

    pub fn build_trace(&self, witness: &EmergencyExitWitness) -> Result<Vec<Vec<M31>>, StarkError> {
        let derived_owner = m31_owner_commitment(&witness.ask_m31, &witness.nk_m31);
        let derived_nf = m31_exit_nullifier(
            &witness.nk_m31,
            self.statement.global_position,
            self.statement.value,
            &self.statement.asset_id,
        );
        if derived_owner != self.statement.owner_m31
            || derived_nf != self.statement.exit_nullifier_m31
        {
            return Err(StarkError::ConstraintsNotSatisfied);
        }

        let rcs: Vec<[M31; M31_HASH_WIDTH]> =
            (0..M31_PERM_ROUNDS).map(m31_round_constants).collect();
        let mut t = vec![vec![M31::ZERO; M31_AIR_ROWS]; M31_AIR_WIDTH];
        for (j, &nk_val) in witness.nk_m31.iter().enumerate() {
            t[COL_NK_M31 + j].fill(nk_val);
        }

        let mut emit_perm = |start_row: usize, state: &mut [M31; M31_HASH_WIDTH]| {
            for r in 0..M31_CYCLE {
                let row = start_row + r;
                for j in 0..M31_HASH_WIDTH {
                    t[COL_STATE + j][row] = state[j];
                }
                if let Some(rc) = rcs.get(r) {
                    m31_apply_round(state, rc);
                }
            }
        };

        // Cycle 0: perm(ask_m31 || [OWNER, 0..0])
        let mut st = [M31::ZERO; M31_HASH_WIDTH];
        st[0..8].copy_from_slice(&witness.ask_m31);
        st[8] = M31::new(M31_DOMAIN_OWNER);
        emit_perm(0, &mut st);

        // Cycle 1: absorb nk_m31 into rate -> perm -> owner_m31
        for j in 0..8 {
            st[j] += witness.nk_m31[j];
        }
        emit_perm(M31_CYCLE, &mut st);
        debug_assert_eq!(&st[0..8], &self.statement.owner_m31);

        // Cycle 2: perm(nk_m31 || [EXIT_NF, 0..0])
        st = [M31::ZERO; M31_HASH_WIDTH];
        st[0..8].copy_from_slice(&witness.nk_m31);
        st[8] = M31::new(M31_DOMAIN_EXIT_NF);
        emit_perm(2 * M31_CYCLE, &mut st);

        // Cycle 3: absorb ctx_m31 into rate -> perm -> exit_nullifier_m31
        for j in 0..8 {
            st[j] += self.ctx_m31[j];
        }
        emit_perm(3 * M31_CYCLE, &mut st);
        debug_assert_eq!(&st[0..8], &self.statement.exit_nullifier_m31);

        Ok(t)
    }
}

impl M31Air for EmergencyExitM31Air {
    fn id(&self) -> &'static str {
        EMERGENCY_EXIT_M31_AIR_ID
    }
    fn width(&self) -> usize {
        M31_AIR_WIDTH
    }
    fn trace_rows(&self) -> usize {
        M31_AIR_ROWS
    }
    fn constraint_degree(&self) -> usize {
        // Periodic flag (deg 1) * x^5 S-box (deg 5) = 6.
        6
    }
    fn num_constraints(&self) -> usize {
        M31_HASH_WIDTH + M31_DIGEST_ELEMS // 24
    }

    fn periodic_columns(&self) -> Vec<Vec<M31>> {
        let len = M31_AIR_ROWS.next_power_of_two(); // 128
        let rcs: Vec<[M31; M31_HASH_WIDTH]> =
            (0..M31_PERM_ROUNDS).map(m31_round_constants).collect();
        let mut cols = vec![vec![M31::ZERO; len]; 20];
        for cycle in 0..4 {
            let base = cycle * M31_CYCLE;
            for r in 0..M31_PERM_ROUNDS {
                cols[P_ROUND][base + r] = M31::ONE;
                for j in 0..M31_HASH_WIDTH {
                    cols[P_RC_START + j][base + r] = rcs[r][j];
                }
            }
        }
        cols[P_C0_TO_C1][M31_CYCLE - 1] = M31::ONE;
        cols[P_C1_TO_C2][2 * M31_CYCLE - 1] = M31::ONE;
        cols[P_C2_TO_C3][3 * M31_CYCLE - 1] = M31::ONE;
        cols
    }

    fn evaluate<E: M31FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        let p_round = per[P_ROUND];
        let p01 = per[P_C0_TO_C1];
        let p12 = per[P_C1_TO_C2];
        let p23 = per[P_C2_TO_C3];

        // Round transition: `next = linear_layer((cur + rc)^5)`
        let mut sbox_out = [E::ZERO; M31_HASH_WIDTH];
        for j in 0..M31_HASH_WIDTH {
            let a = cur[j] + per[P_RC_START + j];
            let a2 = a * a;
            let a4 = a2 * a2;
            sbox_out[j] = a4 * a;
        }
        let lin = m31_linear_layer(&sbox_out);

        for j in 0..M31_HASH_WIDTH {
            let round_err = next[j] - lin[j];
            let c01_err = if j < 8 {
                next[j] - (cur[j] + cur[COL_NK_M31 + j])
            } else {
                next[j] - cur[j]
            };
            let c12_err = if j < 8 {
                next[j] - cur[COL_NK_M31 + j]
            } else if j == 8 {
                next[j] - E::from(M31::new(M31_DOMAIN_EXIT_NF))
            } else {
                next[j]
            };
            let c23_err = if j < 8 {
                next[j] - (cur[j] + E::from(self.ctx_m31[j]))
            } else {
                next[j] - cur[j]
            };
            out[j] = p_round * round_err + p01 * c01_err + p12 * c12_err + p23 * c23_err;
        }

        // Hold `NK_M31` constant across every row.
        for j in 0..M31_DIGEST_ELEMS {
            out[M31_HASH_WIDTH + j] = next[COL_NK_M31 + j] - cur[COL_NK_M31 + j];
        }
    }

    fn boundaries(&self) -> Vec<M31BoundaryConstraint> {
        let mut b = Vec::with_capacity(8 + 8 + 8);
        // Row 0 capacity = `[M31_DOMAIN_OWNER, 0, ..., 0]`
        for j in 8..M31_HASH_WIDTH {
            b.push(M31BoundaryConstraint {
                column: COL_STATE + j,
                row: 0,
                value: if j == 8 {
                    M31::new(M31_DOMAIN_OWNER)
                } else {
                    M31::ZERO
                },
            });
        }
        // End of Cycle 1 (row `2 * M31_CYCLE - 1` = 49): `state[0..8] == owner_m31`
        for (j, &val) in self.statement.owner_m31.iter().enumerate() {
            b.push(M31BoundaryConstraint {
                column: COL_STATE + j,
                row: 2 * M31_CYCLE - 1,
                value: val,
            });
        }
        // End of Cycle 3 (row `4 * M31_CYCLE - 1` = 99): `state[0..8] == exit_nullifier_m31`
        for (j, &val) in self.statement.exit_nullifier_m31.iter().enumerate() {
            b.push(M31BoundaryConstraint {
                column: COL_STATE + j,
                row: 4 * M31_CYCLE - 1,
                value: val,
            });
        }
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        self.statement.transcript_bytes()
    }
}

// ============================================================================================== //
// 5. Prover & Verifier Entrypoints                                                               //
// ============================================================================================== //

/// Proves a Shielded-Pool Emergency Exit under Backup Proof Suite `0x03` ([`M31_BACKUP_PARAMS`]).
pub fn prove_emergency_exit(
    statement: &EmergencyExitStatement,
    witness: &EmergencyExitWitness,
    seed: [u8; 32],
) -> Result<EmergencyExitProof, StarkError> {
    prove_emergency_exit_with_params(statement, witness, &M31_BACKUP_PARAMS, seed)
}

/// Proves a Shielded-Pool Emergency Exit under explicit Suite `0x03` `params`.
pub fn prove_emergency_exit_with_params(
    statement: &EmergencyExitStatement,
    witness: &EmergencyExitWitness,
    params: &StarkParams,
    seed: [u8; 32],
) -> Result<EmergencyExitProof, StarkError> {
    let air = EmergencyExitM31Air::new(statement.clone()).ok_or(StarkError::InvalidTrace(
        "emergency exit opening or cap check failed",
    ))?;
    let trace = air.build_trace(witness)?;
    let stark = prove_m31(&air, &trace, params, seed)?;
    Ok(EmergencyExitProof {
        envelope: ProofEnvelope::from_stark_proof_m31(&stark),
    })
}

/// Verifies a Shielded-Pool Emergency Exit proof under [`M31_BACKUP_PARAMS`], enforcing
/// turnstile balance caps, Merkle membership, and Suite `0x03` (`M31/QM31` + `SHAKE256-384`)
/// STARK verification (ZERO Goldilocks/RPO-256 STARK reliance).
pub fn verify_emergency_exit(
    statement: &EmergencyExitStatement,
    proof: &EmergencyExitProof,
) -> Result<(), VerifyError> {
    verify_emergency_exit_with_params(statement, proof, &M31_BACKUP_PARAMS)
}

/// Verifies a Shielded-Pool Emergency Exit proof under explicit `params` (enforcing
/// [`xcr_stark::MIN_VERIFIER_QUERIES`] and [`xcr_stark::MIN_VERIFIER_BLOWUP`]).
pub fn verify_emergency_exit_with_params(
    statement: &EmergencyExitStatement,
    proof: &EmergencyExitProof,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    if proof.envelope.suite_id != PROOF_SUITE_BACKUP_M31_SHAKE256_V1 {
        return Err(VerifyError::BadStatement);
    }
    let air = EmergencyExitM31Air::new(statement.clone()).ok_or(VerifyError::BadStatement)?;
    let stark = StarkProofM31::from_bytes(&proof.envelope.payload).ok_or(VerifyError::Malformed)?;
    verify_m31(&air, &stark, params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::{
        NoteTree, SpendingKey, create_note, global_position, nullifier_global,
        nullifier_key_commitment, spend_auth_key,
    };

    fn test_m31_params() -> StarkParams {
        StarkParams {
            blowup: 16,
            queries: 32,
            grinding_bits: 4,
            fri_arity: 2,
            remainder_degree: 8,
        }
    }

    #[test]
    fn emergency_exit_suite03_backup_root_and_transparent_sunset_prove_verify_and_reject_forgeries()
    {
        let params = test_m31_params();
        let wallet_seed = [0x3c; 32];
        let (ask_m31, nk_m31) = derive_emergency_m31_keys(&wallet_seed);
        let owner_m31 = m31_owner_commitment(&ask_m31, &nk_m31);
        let recipient = Address([0xee; 32]);
        let value = 250_000u64;
        let salt = [0x91; 32];

        // 1. Mode A: Pure Suite-0x03 SHAKE256-384 Backup Root exit (zero Goldilocks/RPO-256!)
        let mut btree = BackupNoteTree384::with_depth(16);
        let cm = backup_note_commitment(&owner_m31, value, &salt, &Hash32::ZERO);
        let pos = btree.append(cm).unwrap();
        let path = btree.path(pos).unwrap();
        let nf_m31 = m31_exit_nullifier(&nk_m31, pos, value, &Hash32::ZERO);

        let sunset = TurnstileSunsetCondition {
            trigger: SunsetTrigger::CryptographicSunset,
            sunset_epoch: 105_120_000, // Year 200
            frozen_pool_balance: 1_000_000,
            frozen_total_notes: 10,
            frozen_rpo_root: [Fp::ZERO; 4],
            frozen_backup_root: btree.root(),
        };
        let stmt = EmergencyExitStatement {
            sunset,
            global_position: pos,
            value,
            asset_id: Hash32::ZERO,
            recipient,
            owner_m31,
            exit_nullifier_m31: nf_m31,
            opening: EmergencyExitOpening::Suite03BackupRoot {
                backup_salt: salt,
                backup_merkle_path: path,
            },
            binding: [0xaa; 32],
        };
        let witness = EmergencyExitWitness { ask_m31, nk_m31 };

        let proof = prove_emergency_exit_with_params(&stmt, &witness, &params, [0x41; 32]).unwrap();
        assert_eq!(proof.envelope.suite_id, PROOF_SUITE_BACKUP_M31_SHAKE256_V1);
        assert_eq!(
            verify_emergency_exit_with_params(&stmt, &proof, &params),
            Ok(())
        );
        assert_eq!(
            EmergencyExitProof::from_bytes(&proof.to_bytes()),
            Some(proof.clone())
        );

        // Reject wrong value (inflation attempt):
        let mut bad_val = stmt.clone();
        bad_val.value += 1;
        assert!(verify_emergency_exit_with_params(&bad_val, &proof, &params).is_err());

        // Reject exceeding frozen_pool_balance (turnstile inflation guard):
        let mut over_cap = stmt.clone();
        over_cap.sunset.frozen_pool_balance = u128::from(value - 1);
        assert!(verify_emergency_exit_with_params(&over_cap, &proof, &params).is_err());

        // Reject recipient swap:
        let mut bad_recip = stmt.clone();
        bad_recip.recipient = Address([0xff; 32]);
        assert!(verify_emergency_exit_with_params(&bad_recip, &proof, &params).is_err());

        // Reject wrong secret key:
        let (wrong_ask, wrong_nk) = derive_emergency_m31_keys(&[0x99; 32]);
        let bad_witness = EmergencyExitWitness {
            ask_m31: wrong_ask,
            nk_m31: wrong_nk,
        };
        assert!(
            prove_emergency_exit_with_params(&stmt, &bad_witness, &params, [0x42; 32]).is_err()
        );

        // 2. Mode B: Transparent RPO-256 Sunset Opening at global_position > u32::MAX (Era 1: 5_000_000_000)!
        let sk = SpendingKey::from_seed(&wallet_seed);
        let (note, _) = create_note(&sk.address(), 88_888, b"legacy-rpo", &[0x55; 32]).unwrap();
        let mut rpo_tree = NoteTree::new();
        let local_idx = rpo_tree.append(note.commitment()).unwrap() as u32;
        let era1_global = global_position(1, local_idx);
        assert!(era1_global > u64::from(u32::MAX));
        let rpo_nf = nullifier_global(&note.commitment(), &sk.nk, era1_global).unwrap();
        let nf_m31_b = m31_exit_nullifier(&nk_m31, era1_global, note.value, &Hash32::ZERO);

        let sunset_b = TurnstileSunsetCondition {
            trigger: SunsetTrigger::EmergencyTurnstileFreeze,
            sunset_epoch: 105_120_001,
            frozen_pool_balance: 1_000_000,
            frozen_total_notes: era1_global + 1,
            frozen_rpo_root: rpo_tree.root(),
            frozen_backup_root: [0u8; 48],
        };
        let stmt_b = EmergencyExitStatement {
            sunset: sunset_b,
            global_position: era1_global,
            value: note.value,
            asset_id: Hash32::ZERO,
            recipient,
            owner_m31,
            exit_nullifier_m31: nf_m31_b,
            opening: EmergencyExitOpening::TransparentRpoSunsetOpening {
                ak_rpo: spend_auth_key(&sk.ask),
                nkc_rpo: nullifier_key_commitment(&sk.nk),
                r_rpo: note.r,
                note_merkle_path: rpo_tree.path(u64::from(local_idx)).unwrap(),
                spend_nullifier_rpo: rpo_nf,
            },
            binding: [0xbb; 32],
        };
        let proof_b =
            prove_emergency_exit_with_params(&stmt_b, &witness, &params, [0x43; 32]).unwrap();
        assert_eq!(
            verify_emergency_exit_with_params(&stmt_b, &proof_b, &params),
            Ok(())
        );

        // Tampered RPO commitment opening rejected:
        let mut bad_rpo = stmt_b.clone();
        if let EmergencyExitOpening::TransparentRpoSunsetOpening { ref mut r_rpo, .. } =
            bad_rpo.opening
        {
            r_rpo[0] += Fp::ONE;
        }
        assert!(verify_emergency_exit_with_params(&bad_rpo, &proof_b, &params).is_err());
    }
}
