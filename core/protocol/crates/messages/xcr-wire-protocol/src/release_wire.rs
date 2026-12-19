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

//! Pure, zero-I/O release-authority verification, signed manifest codecs (`XCR_NODE_RELEASE_V1`,
//! `XCR_RELEASE_POLICY_ROTATION_V1`, `XCR_RELEASE_SIGNAL_V1`, `XCR_ARCHIVES_V1`,
//! `XCR_UPDATE_V1`), `32 KiB` binary chunk Merkle trees, compute-supermajority signal tallies,
//! and PE Authenticode-stripping reproducible build hashing.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Pinned classical/post-quantum release authority keys, manifest text
//!   grammars, signing digests, chunk Merkle hashing, rotation thresholds, and PE Authenticode
//!   stripping are verified by deployed binaries; incompatible edits break trust in future updates.

use alloc::borrow::{Cow, ToOwned};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::hex::{hex_decode, hex_decode_array, hex_encode, hex_encode_into};
use xcr_consensus::{Activation, NetworkProfile, RuleEntry, RuleSchedule};
use xcr_crypto::{
    EdwardsPoint, HYBRID_SIGNATURE_WITH_KEY_BYTES, Keypair, MAX_MULTISIG_MEMBERS,
    MAX_MULTISIG_SIGNATURE_BYTES, MultisigPolicy, PublicKey, Scalar, Signature, SignatureScheme,
    ct_eq_slice, domain_hash, schnorr_sign, schnorr_verify, sha256,
};
use xcr_primitives::{Address, EpochId, Hash32};

// ── Hex Helpers ─────────────────────────────────────────────────────────────────────────────────

pub fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    hex_decode_array::<32>(hex)
}

pub fn decode_hex_64(hex: &str) -> Option<[u8; 64]> {
    hex_decode_array::<64>(hex)
}

/// Decodes a hex string only after verifying its length maps to `[min_bytes, max_bytes]`
/// decoded bytes, preventing oversized hex fields from triggering unbounded heap allocations.
pub fn decode_hex_bounded(hex: &str, min_bytes: usize, max_bytes: usize) -> Option<Vec<u8>> {
    let min_hex = min_bytes.checked_mul(2)?;
    let max_hex = max_bytes.checked_mul(2)?;
    let len = hex.len();
    if len < min_hex || len > max_hex || !len.is_multiple_of(2) {
        return None;
    }
    hex_decode(hex)
}

/// Decodes a hex string only after verifying it encodes exactly `exact_bytes` bytes.
pub fn decode_hex_exact(hex: &str, exact_bytes: usize) -> Option<Vec<u8>> {
    decode_hex_bounded(hex, exact_bytes, exact_bytes)
}

// ── Release Authority & Key Derivation ──────────────────────────────────────────────────────────

/// The Curve25519 half of the launch key from `xcr-operator-keys launch-key` (64 hex).
pub const OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX: &str =
    "595bf972fe2a4284ec08efe0715245a8d94ad00857c6e0cb352937ba4508cff9";

/// The quantum-safe half of the same `xcr-operator-keys launch-key` line (66 hex). Empty
/// until that half is copied here. A later `k`-of-`n` release key starts with `05`.
pub const OFFICIAL_RELEASE_AUTHORITY_KEY_HEX: &str = "";

/// Most signatures a `k`-of-`n` release policy may require.
pub const MAX_RELEASE_POLICY_THRESHOLD: usize = 6;

/// Most member signers a `k`-of-`n` release policy may name.
pub const MAX_RELEASE_POLICY_SIGNERS: usize = MAX_MULTISIG_MEMBERS;

/// Largest canonical byte encoding of a [`MultisigPolicy`].
pub const MAX_MULTISIG_POLICY_BYTES: usize = 2 + 33 * MAX_RELEASE_POLICY_SIGNERS;

/// Domain tag for deriving the Curve25519 classical release-signing scalar from a 32-byte seed.
pub const RELEASE_SIGNING_KEY_DOMAIN: &str = "XCR.RELEASE.SIGNING_KEY.V1";
/// Domain tag for deriving the post-quantum `HybridSchnorr25519MlDsa65` release keypair sub-seed.
pub const RELEASE_HYBRID_KEY_DOMAIN: &str = "XCR.RELEASE.HYBRID_KEY.V1";

/// Derives the deterministic Curve25519 release-signing `(Scalar, pubkey_bytes32)` from a 32-byte seed.
pub fn derive_release_signing_keypair(master_seed: &[u8; 32]) -> (Scalar, [u8; 32]) {
    let secret = Scalar::hash_from_parts(RELEASE_SIGNING_KEY_DOMAIN, &[master_seed]);
    let pub_bytes = EdwardsPoint::mul_basepoint_ct(&secret).to_bytes();
    (secret, pub_bytes)
}

/// Derives the deterministic post-quantum `HybridSchnorr25519MlDsa65` release-signing keypair
/// and 32-byte key-bundle commitment from a 32-byte seed.
pub fn derive_hybrid_release_keypair(master_seed: &[u8; 32]) -> (Keypair, [u8; 32]) {
    let mut sub_seed = domain_hash(RELEASE_HYBRID_KEY_DOMAIN, &[master_seed]).0;
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, sub_seed);
    xcr_crypto::zeroize_bytes(&mut sub_seed);
    let commitment = kp.public_key().merkle_root.0;
    (kp, commitment)
}

/// The pair of keys an updated version must be signed with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseAuthority {
    classical_pubkey: [u8; 32],
    quantum_safe_key: PublicKey,
}

impl ReleaseAuthority {
    /// `None` unless `classical_pubkey` is a valid curve point and `quantum_safe_key` is a hybrid
    /// key or a multisig of hybrid keys.
    pub fn new(classical_pubkey: [u8; 32], quantum_safe_key: PublicKey) -> Option<Self> {
        (EdwardsPoint::from_bytes(&classical_pubkey).is_some()
            && quantum_safe_key.scheme.is_quantum_safe_account())
        .then_some(Self {
            classical_pubkey,
            quantum_safe_key,
        })
    }

    /// The authority compiled into this build.
    pub fn official() -> Self {
        if let Some(authority) = Self::from_hex(
            OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX,
            OFFICIAL_RELEASE_AUTHORITY_KEY_HEX,
        ) {
            return authority;
        }
        let classical_pubkey = hex_decode_array::<32>(OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX)
            .expect("the launch key is 64 hex");
        Self::new(
            classical_pubkey,
            PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32([0u8; 32]),
            },
        )
        .expect("the launch key is a curve point")
    }

    /// The authority of a single signer holding `master_seed`.
    pub fn single_signer(master_seed: &[u8; 32]) -> Self {
        let (_, classical_pubkey) = derive_release_signing_keypair(master_seed);
        let (keypair, _) = derive_hybrid_release_keypair(master_seed);
        Self {
            classical_pubkey,
            quantum_safe_key: keypair.public_key(),
        }
    }

    /// The authority of a `k`-of-`n` policy, with `classical_pubkey` for the classical signature.
    pub fn threshold(classical_pubkey: [u8; 32], policy: &MultisigPolicy) -> Option<Self> {
        if usize::from(policy.threshold()) > MAX_RELEASE_POLICY_THRESHOLD
            || policy.members().len() > MAX_RELEASE_POLICY_SIGNERS
        {
            return None;
        }
        Self::new(classical_pubkey, policy.account_public_key())
    }

    /// Parses the two pinned values: 64 hex for the classical key, 66 hex for the quantum-safe
    /// key (scheme byte, then commitment).
    pub fn from_hex(classical_pubkey_hex: &str, authority_key_hex: &str) -> Option<Self> {
        let classical_pubkey = hex_decode_array::<32>(classical_pubkey_hex.trim())?;
        let raw = hex_decode_array::<33>(authority_key_hex.trim())?;
        let quantum_safe_key = PublicKey {
            scheme: SignatureScheme::from_u8(raw[0])?,
            merkle_root: Hash32(raw[1..].try_into().ok()?),
        };
        Self::new(classical_pubkey, quantum_safe_key)
    }

    #[inline]
    pub const fn classical_pubkey(&self) -> &[u8; 32] {
        &self.classical_pubkey
    }

    #[inline]
    pub const fn quantum_safe_key(&self) -> &PublicKey {
        &self.quantum_safe_key
    }

    #[inline]
    pub const fn commitment(&self) -> &[u8; 32] {
        &self.quantum_safe_key.merkle_root.0
    }

    #[inline]
    pub fn is_threshold(&self) -> bool {
        self.quantum_safe_key.scheme == SignatureScheme::HybridMultisig
    }

    #[inline]
    pub fn is_pinned(&self) -> bool {
        self.commitment() != &[0u8; 32]
    }

    #[inline]
    pub fn is_mainnet_ready(&self) -> bool {
        self.is_pinned()
    }

    pub fn classical_pubkey_hex(&self) -> String {
        hex_encode(&self.classical_pubkey)
    }

    pub fn authority_key_hex(&self) -> String {
        if self.commitment() == &[0u8; 32] {
            return String::new();
        }
        let mut raw = [0u8; 33];
        raw[0] = self.quantum_safe_key.scheme as u8;
        raw[1..].copy_from_slice(self.commitment());
        hex_encode(&raw)
    }

    pub fn verify_classical(&self, message: &[u8], sig64: &[u8; 64]) -> bool {
        schnorr_verify(&self.classical_pubkey, message, sig64)
    }

    pub fn verify_quantum_safe(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() > MAX_MULTISIG_SIGNATURE_BYTES
            || signature.first() != Some(&(self.quantum_safe_key.scheme as u8))
        {
            return false;
        }
        let Some(sig) = Signature::from_bytes(signature) else {
            return false;
        };
        if let Signature::Multisig { policy, .. } = &sig
            && (usize::from(policy.threshold()) > MAX_RELEASE_POLICY_THRESHOLD
                || policy.members().len() > MAX_RELEASE_POLICY_SIGNERS)
        {
            return false;
        }
        self.quantum_safe_key.verify(message, &sig)
    }

    /// Like [`Self::verify_quantum_safe`], but for threshold policies requires **exact**
    /// `required_shares` sorted, distinct valid member shares.
    pub fn verify_quantum_safe_at(
        &self,
        message: &[u8],
        signature: &[u8],
        required_shares: u8,
    ) -> bool {
        if signature.len() > MAX_MULTISIG_SIGNATURE_BYTES
            || signature.first() != Some(&(self.quantum_safe_key.scheme as u8))
        {
            return false;
        }
        let Some(sig) = Signature::from_bytes(signature) else {
            return false;
        };
        let Signature::Multisig { policy, shares } = &sig else {
            return self.quantum_safe_key.verify(message, &sig);
        };
        usize::from(policy.threshold()) <= MAX_RELEASE_POLICY_THRESHOLD
            && policy.members().len() <= MAX_RELEASE_POLICY_SIGNERS
            && required_shares >= policy.threshold()
            && usize::from(required_shares) <= policy.members().len()
            && self.quantum_safe_key.scheme == SignatureScheme::HybridMultisig
            && policy.commitment() == self.quantum_safe_key.merkle_root
            && shares.len() == usize::from(required_shares)
            && shares.windows(2).all(|w| w[0].0 < w[1].0)
            && shares
                .iter()
                .all(|(index, share)| policy.verify_share(*index, share, message))
    }
}

// ── Node Release Manifest (XCR_NODE_RELEASE_V1) & 32 KiB Binary Merkle Chunker ──────────────────

pub const NODE_RELEASE_MANIFEST_FORMAT: &str = "XCR_NODE_RELEASE_V1";
pub const NODE_RELEASE_CHUNK_BYTES: usize = 32 * 1024;
pub const MAX_NODE_RELEASE_BINARY_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_NODE_RELEASE_MANIFEST_BYTES: usize = 88 * 1024;
/// Canonical hard byte limit for parsed `XCR_NODE_RELEASE_V1` manifests.
pub const MAX_RELEASE_MANIFEST_BYTES: usize = MAX_NODE_RELEASE_MANIFEST_BYTES;
/// Maximum non-empty key=value lines (and comment lines) accepted in a release manifest.
pub const MAX_RELEASE_MANIFEST_LINES: usize = 128;
/// Maximum byte length of a release version string.
pub const MAX_RELEASE_VERSION_BYTES: usize = 128;
/// Maximum byte length of release notes in a manifest.
pub const MAX_RELEASE_NOTES_BYTES: usize = 4 * 1024;
/// Maximum byte length of an HTTPS artifact URL in a manifest.
pub const MAX_RELEASE_URL_BYTES: usize = 1_024;
const MANIFEST_BODY_RESERVE_BYTES: usize = 8 * 1024;
const _: () = assert!(
    MANIFEST_BODY_RESERVE_BYTES
        + 2 * HYBRID_SIGNATURE_WITH_KEY_BYTES
        + 2 * (2
            + (2 + 33 * xcr_crypto::MAX_MULTISIG_MEMBERS)
            + MAX_RELEASE_POLICY_THRESHOLD * (3 + HYBRID_SIGNATURE_WITH_KEY_BYTES))
        <= MAX_NODE_RELEASE_MANIFEST_BYTES
);

pub const CHUNK_LEAF_DOMAIN: &str = "XCR.NODE_RELEASE.CHUNK.V1";
pub const CHUNK_NODE_DOMAIN: &str = "XCR.NODE_RELEASE.NODE.V1";
pub const MANIFEST_SIGN_V1_DOMAIN: &str = "XCR.NODE_RELEASE.MANIFEST.V1";
pub const MANIFEST_SIGN_HYBRID_DOMAIN: &str = "XCR.NODE_RELEASE.MANIFEST.HYBRID.V1";
pub const BUILD_HASH_DOMAIN: &str = "XCR.NODE_RELEASE.BUILD_HASH.V1";
pub const ROLLOUT_SLOT_DOMAIN: &str = "XCR.NODE_RELEASE.ROLLOUT_SLOT.V1";

/// Epochs (`10 years` = `5,256,000` 1-minute epochs) after which a single founder release key
/// is no longer accepted.
pub const FOUNDER_RELEASE_KEY_SUNSET_EPOCHS: u64 = 5_256_000;

/// Emergency security patch notice window (`24 hours` = `1,440` 1-minute epochs).
pub const EMERGENCY_PATCH_GRACE_EPOCHS: u64 = 1_440;

/// Custodian-extinction dead-man sunset (`5 years` = `2,628,000` 1-minute epochs).
pub const CUSTODIAN_INACTIVITY_SUNSET_EPOCHS: u64 = 2_628_000;

/// Share of the window's compute (`85.00% = 8,500 bps`) required to back a build.
pub const REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS: u64 = 8_500;

/// Canonical OS + CPU target labels for prebuilt `xcr-console` node binaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformTarget {
    LinuxX86_64,
    LinuxAarch64,
    WindowsX86_64,
    MacosArm64,
    MacosX86_64,
}

impl PlatformTarget {
    pub const ALL: [Self; 5] = [
        Self::LinuxX86_64,
        Self::LinuxAarch64,
        Self::WindowsX86_64,
        Self::MacosArm64,
        Self::MacosX86_64,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "linux-x86_64",
            Self::LinuxAarch64 => "linux-aarch64",
            Self::WindowsX86_64 => "windows-x86_64",
            Self::MacosArm64 => "macos-arm64",
            Self::MacosX86_64 => "macos-x86_64",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "linux-x86_64" => Some(Self::LinuxX86_64),
            "linux-aarch64" => Some(Self::LinuxAarch64),
            "windows-x86_64" => Some(Self::WindowsX86_64),
            "macos-arm64" => Some(Self::MacosArm64),
            "macos-x86_64" => Some(Self::MacosX86_64),
            _ => None,
        }
    }

    pub const fn current() -> Option<Self> {
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            Some(Self::LinuxX86_64)
        } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
            Some(Self::LinuxAarch64)
        } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
            Some(Self::WindowsX86_64)
        } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            Some(Self::MacosArm64)
        } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            Some(Self::MacosX86_64)
        } else {
            None
        }
    }
}

/// Binary Merkle tree over fixed `32 KiB` slices of a release binary.
#[derive(Clone, Debug)]
pub struct BinaryChunkTree {
    levels: Vec<Vec<Hash32>>,
    total_chunks: u32,
    root: Hash32,
}

impl BinaryChunkTree {
    pub fn build(binary_bytes: &[u8]) -> Option<Self> {
        if binary_bytes.is_empty() || binary_bytes.len() > MAX_NODE_RELEASE_BINARY_BYTES {
            return None;
        }
        let leaves: Vec<Hash32> = binary_bytes
            .chunks(NODE_RELEASE_CHUNK_BYTES)
            .enumerate()
            .map(|(idx, slice)| chunk_leaf_hash(idx as u32, slice))
            .collect();
        let total_chunks = leaves.len() as u32;
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let cur = levels.last().unwrap();
            let mut next = Vec::with_capacity(cur.len().div_ceil(2));
            for pair in cur.chunks(2) {
                let left = pair[0];
                let right = if pair.len() == 2 { pair[1] } else { pair[0] };
                next.push(chunk_parent_hash(&left, &right));
            }
            levels.push(next);
        }
        let root = levels.last().unwrap()[0];
        Some(Self {
            levels,
            total_chunks,
            root,
        })
    }

    pub const fn root(&self) -> Hash32 {
        self.root
    }

    pub const fn total_chunks(&self) -> u32 {
        self.total_chunks
    }

    pub fn prove(&self, chunk_index: u32) -> Option<Vec<Hash32>> {
        if chunk_index >= self.total_chunks {
            return None;
        }
        let mut idx = chunk_index as usize;
        let mut path = Vec::with_capacity(self.levels.len().saturating_sub(1));
        for level in &self.levels[..self.levels.len() - 1] {
            let sib_idx = if idx.is_multiple_of(2) {
                idx.saturating_add(1).min(level.len().saturating_sub(1))
            } else {
                idx - 1
            };
            path.push(level[sib_idx]);
            idx /= 2;
        }
        Some(path)
    }
}

#[inline]
pub fn chunk_leaf_hash(chunk_index: u32, chunk_bytes: &[u8]) -> Hash32 {
    domain_hash(
        CHUNK_LEAF_DOMAIN,
        &[&chunk_index.to_le_bytes(), chunk_bytes],
    )
}

#[inline]
fn chunk_parent_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(CHUNK_NODE_DOMAIN, &[left.as_bytes(), right.as_bytes()])
}

/// Verifies a single `32 KiB` (or final tail) chunk against the signed `expected_root`.
pub fn verify_binary_chunk(
    chunk_index: u32,
    total_chunks: u32,
    chunk_bytes: &[u8],
    proof: &[Hash32],
    expected_root: &Hash32,
) -> bool {
    if total_chunks == 0
        || chunk_index >= total_chunks
        || chunk_bytes.is_empty()
        || chunk_bytes.len() > NODE_RELEASE_CHUNK_BYTES
        || proof.len() > 16
    {
        return false;
    }
    if chunk_index < total_chunks - 1 && chunk_bytes.len() != NODE_RELEASE_CHUNK_BYTES {
        return false;
    }
    let expected_depth = if total_chunks <= 1 {
        0
    } else {
        (total_chunks - 1).ilog2() as usize + 1
    };
    if proof.len() != expected_depth {
        return false;
    }
    let mut cur = chunk_leaf_hash(chunk_index, chunk_bytes);
    let mut idx = chunk_index as usize;
    let mut level_len = total_chunks as usize;
    for sib in proof {
        if idx.is_multiple_of(2) {
            if idx.saturating_add(1) >= level_len && sib != &cur {
                return false;
            }
            cur = chunk_parent_hash(&cur, sib);
        } else {
            cur = chunk_parent_hash(sib, &cur);
        }
        idx /= 2;
        level_len = level_len.div_ceil(2);
    }
    ct_eq_slice(cur.as_bytes(), expected_root.as_bytes())
}

/// Signed metadata for one platform's `xcr-console` node binary inside a [`NodeReleaseManifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeBinaryArtifact {
    pub target: PlatformTarget,
    pub byte_len: u64,
    pub sha256: [u8; 32],
    pub chunk_merkle_root: Hash32,
    pub https_url: Option<String>,
}

impl NodeBinaryArtifact {
    pub fn from_binary(
        target: PlatformTarget,
        binary_bytes: &[u8],
        https_url: Option<String>,
    ) -> Option<Self> {
        let tree = BinaryChunkTree::build(binary_bytes)?;
        Some(Self {
            target,
            byte_len: binary_bytes.len() as u64,
            sha256: sha256(binary_bytes),
            chunk_merkle_root: tree.root(),
            https_url: https_url
                .map(|u| u.trim().to_owned())
                .filter(|u| !u.is_empty() && u != "-"),
        })
    }

    pub fn total_chunks(&self) -> u32 {
        if self.byte_len == 0 {
            0
        } else {
            u32::try_from(self.byte_len.div_ceil(NODE_RELEASE_CHUNK_BYTES as u64))
                .unwrap_or(u32::MAX)
        }
    }

    pub fn verify_complete_binary(&self, binary_bytes: &[u8]) -> bool {
        if binary_bytes.len() as u64 != self.byte_len {
            return false;
        }
        let got_sha = sha256(binary_bytes);
        if !ct_eq_slice(&got_sha, &self.sha256) {
            return false;
        }
        let Some(tree) = BinaryChunkTree::build(binary_bytes) else {
            return false;
        };
        ct_eq_slice(tree.root().as_bytes(), self.chunk_merkle_root.as_bytes())
    }
}

/// Which rollout cohort a node belongs to for a given `build_number`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanaryWave {
    CanaryOnePercent,
    EarlyNinePercent,
    MainRollingWave,
}

/// Signed multi-platform release manifest gossiped across the `xcr-console` P2P mesh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeReleaseManifest {
    pub version: String,
    pub build_number: u64,
    pub protocol_version: u16,
    pub practice_network_run: u32,
    pub required_by_epoch: Option<u64>,
    pub rollout_window_epochs: u64,
    pub notes: String,
    pub artifacts: BTreeMap<PlatformTarget, NodeBinaryArtifact>,
    pub schnorr_sig: [u8; 64],
    pub hybrid_commitment: [u8; 32],
    pub hybrid_sig: Vec<u8>,
    pub multisig_policy_root: Option<Hash32>,
    pub multisig_sig: Option<Vec<u8>>,
}

impl NodeReleaseManifest {
    pub fn protocol(&self) -> ReleaseProtocol {
        ReleaseProtocol {
            protocol_version: self.protocol_version,
            required_by_epoch: self.required_by_epoch,
        }
    }

    fn canonical_body_bytes(&self) -> Vec<u8> {
        let mut raw =
            Vec::with_capacity(256usize.saturating_add(self.artifacts.len().saturating_mul(128)));
        raw.extend_from_slice(&(self.version.len() as u32).to_le_bytes());
        raw.extend_from_slice(self.version.as_bytes());
        raw.extend_from_slice(&self.build_number.to_le_bytes());
        raw.extend_from_slice(&self.protocol_version.to_le_bytes());
        raw.extend_from_slice(&self.practice_network_run.to_le_bytes());
        match self.required_by_epoch {
            Some(ep) => {
                raw.push(1);
                raw.extend_from_slice(&ep.to_le_bytes());
            }
            None => raw.push(0),
        }
        raw.extend_from_slice(&self.rollout_window_epochs.to_le_bytes());
        raw.extend_from_slice(&(self.notes.len() as u32).to_le_bytes());
        raw.extend_from_slice(self.notes.as_bytes());
        raw.extend_from_slice(&(self.artifacts.len() as u32).to_le_bytes());
        for (target, art) in &self.artifacts {
            let t_bytes = target.as_str().as_bytes();
            raw.extend_from_slice(&(t_bytes.len() as u32).to_le_bytes());
            raw.extend_from_slice(t_bytes);
            raw.extend_from_slice(&art.byte_len.to_le_bytes());
            raw.extend_from_slice(&art.sha256);
            raw.extend_from_slice(art.chunk_merkle_root.as_bytes());
            let url_s = art.https_url.as_deref().unwrap_or("");
            raw.extend_from_slice(&(url_s.len() as u32).to_le_bytes());
            raw.extend_from_slice(url_s.as_bytes());
        }
        raw
    }

    pub fn reproducible_build_hash(&self) -> Hash32 {
        domain_hash(BUILD_HASH_DOMAIN, &[&self.canonical_body_bytes()])
    }

    pub fn signing_digest(&self) -> Hash32 {
        let body = self.canonical_body_bytes();
        domain_hash(MANIFEST_SIGN_V1_DOMAIN, &[&body])
    }

    pub fn hybrid_signing_digest(&self) -> Hash32 {
        let body = self.canonical_body_bytes();
        domain_hash(
            MANIFEST_SIGN_HYBRID_DOMAIN,
            &[&body, &self.hybrid_commitment],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        protocol_version: u16,
        practice_network_run: u32,
        required_by_epoch: Option<u64>,
        rollout_window_epochs: u64,
        notes: impl Into<String>,
        artifacts: Vec<NodeBinaryArtifact>,
    ) -> Option<(Self, ReleaseAuthority)> {
        if artifacts.is_empty() {
            return None;
        }
        let mut map = BTreeMap::new();
        for a in artifacts {
            map.insert(a.target, a);
        }
        let clean_notes = notes.into().replace(['\r', '\n'], " ").trim().to_owned();
        let (secret, classical_pk) = derive_release_signing_keypair(master_seed);
        let (mut hybrid_kp, hybrid_commitment) = derive_hybrid_release_keypair(master_seed);
        let mut manifest = Self {
            version: version.into().trim().to_owned(),
            build_number,
            protocol_version: protocol_version.max(DEFAULT_PROTOCOL_VERSION),
            practice_network_run: practice_network_run.max(1),
            required_by_epoch,
            rollout_window_epochs,
            notes: clean_notes,
            artifacts: map,
            schnorr_sig: [0u8; 64],
            hybrid_commitment,
            hybrid_sig: Vec::new(),
            multisig_policy_root: None,
            multisig_sig: None,
        };
        let d_v1 = manifest.signing_digest();
        manifest.schnorr_sig = schnorr_sign(&secret, &classical_pk, d_v1.as_bytes());
        let d_hyb = manifest.hybrid_signing_digest();
        manifest.hybrid_sig = hybrid_kp
            .sign_publishing_key_bundle(d_hyb.as_bytes())?
            .to_bytes();
        Some((manifest, ReleaseAuthority::single_signer(master_seed)))
    }

    pub fn authority_signing_digest(&self) -> Hash32 {
        self.signing_digest()
    }

    pub fn attach_authority_signature(
        &mut self,
        authority: &ReleaseAuthority,
        signature: &Signature,
    ) -> bool {
        if !authority.is_threshold() {
            return false;
        }
        let mut signed = self.clone();
        signed.multisig_policy_root = Some(authority.quantum_safe_key().merkle_root);
        signed.multisig_sig = Some(signature.to_bytes());
        if !signed.verify_signatures(authority) {
            return false;
        }
        *self = signed;
        true
    }

    fn verify_base_signatures(&self, authority: &ReleaseAuthority) -> bool {
        if self.artifacts.is_empty()
            || self.version.is_empty()
            || self.hybrid_sig.len() != HYBRID_SIGNATURE_WITH_KEY_BYTES
        {
            return false;
        }
        if !authority.verify_classical(self.signing_digest().as_bytes(), &self.schnorr_sig) {
            return false;
        }
        let Some(hyb_sig) = Signature::from_bytes(&self.hybrid_sig) else {
            return false;
        };
        let hyb_pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32(self.hybrid_commitment),
        };
        hyb_pk.verify(self.hybrid_signing_digest().as_bytes(), &hyb_sig)
    }

    fn verify_unanimous_multisig_inner(
        authority: &ReleaseAuthority,
        digest: &[u8],
        ms_bytes: &[u8],
    ) -> bool {
        if ms_bytes.len() > MAX_MULTISIG_SIGNATURE_BYTES
            || ms_bytes.first() != Some(&(SignatureScheme::HybridMultisig as u8))
        {
            return false;
        }
        let Some(Signature::Multisig { policy, shares }) = Signature::from_bytes(ms_bytes) else {
            return false;
        };
        let Ok(member_count) = u8::try_from(policy.members().len()) else {
            return false;
        };
        member_count >= 2
            && policy.members().len() <= MAX_RELEASE_POLICY_SIGNERS
            && shares.len() == usize::from(member_count)
            && authority.verify_quantum_safe_at(digest, ms_bytes, member_count)
    }

    pub fn verify_signatures(&self, authority: &ReleaseAuthority) -> bool {
        if !self.verify_base_signatures(authority) {
            return false;
        }
        if authority.is_threshold() {
            let (Some(got_root), Some(ms_bytes)) = (&self.multisig_policy_root, &self.multisig_sig)
            else {
                return false;
            };
            if !ct_eq_slice(got_root.as_bytes(), authority.commitment()) {
                return false;
            }
            let digest = self.authority_signing_digest();
            authority.verify_quantum_safe(digest.as_bytes(), ms_bytes)
                || Self::verify_unanimous_multisig_inner(authority, digest.as_bytes(), ms_bytes)
        } else {
            ct_eq_slice(&self.hybrid_commitment, authority.commitment())
        }
    }

    pub fn verify_unanimous_threshold_signatures(&self, authority: &ReleaseAuthority) -> bool {
        if !authority.is_threshold() || !self.verify_base_signatures(authority) {
            return false;
        }
        let (Some(got_root), Some(ms_bytes)) = (&self.multisig_policy_root, &self.multisig_sig)
        else {
            return false;
        };
        ct_eq_slice(got_root.as_bytes(), authority.commitment())
            && Self::verify_unanimous_multisig_inner(
                authority,
                self.authority_signing_digest().as_bytes(),
                ms_bytes,
            )
    }

    pub fn rollout_schedule_for_node(
        &self,
        node_id: &Address,
        first_seen_epoch: u64,
    ) -> (CanaryWave, u64) {
        let h = domain_hash(
            ROLLOUT_SLOT_DOMAIN,
            &[node_id.as_bytes(), &self.build_number.to_le_bytes()],
        );
        let slot_bps = u64::from_le_bytes(h.0[..8].try_into().unwrap()) % 10_000;
        let window = self.rollout_window_epochs;
        let (wave, raw_delay) = if window == 0 || slot_bps < 100 {
            (CanaryWave::CanaryOnePercent, 0)
        } else if slot_bps < 1_000 {
            (CanaryWave::EarlyNinePercent, (window / 4).max(1))
        } else {
            let early = (window / 4).max(1);
            let span = window.saturating_sub(early).max(1);
            let offset = ((u128::from(slot_bps - 1_000) * u128::from(span)) / 9_000) as u64;
            (CanaryWave::MainRollingWave, early.saturating_add(offset))
        };
        let mut unlock = first_seen_epoch.saturating_add(raw_delay);
        if let Some(deadline) = self.required_by_epoch {
            unlock = unlock.min(deadline.saturating_sub(1));
        }
        (wave, unlock)
    }

    pub fn to_manifest_text(&self) -> String {
        let mut out = String::with_capacity(12_000);
        out.push_str(&format!("format={NODE_RELEASE_MANIFEST_FORMAT}\n"));
        out.push_str(&format!("version={}\n", self.version));
        out.push_str(&format!("build_number={}\n", self.build_number));
        out.push_str(&format!("protocol_version={}\n", self.protocol_version));
        out.push_str(&format!(
            "practice_network_run={}\n",
            self.practice_network_run
        ));
        if let Some(req) = self.required_by_epoch {
            out.push_str(&format!("required_by_epoch={req}\n"));
        }
        out.push_str(&format!(
            "rollout_window_epochs={}\n",
            self.rollout_window_epochs
        ));
        out.push_str(&format!("notes={}\n", self.notes));
        for (target, art) in &self.artifacts {
            let url = art.https_url.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "artifact={}|{}|{}|{}|{}\n",
                target.as_str(),
                art.byte_len,
                hex_encode(&art.sha256),
                art.chunk_merkle_root.to_hex(),
                url
            ));
        }
        out.push_str(&format!("schnorr_sig={}\n", hex_encode(&self.schnorr_sig)));
        out.push_str(&format!(
            "hybrid_commitment={}\n",
            hex_encode(&self.hybrid_commitment)
        ));
        out.push_str(&format!("hybrid_sig={}\n", hex_encode(&self.hybrid_sig)));
        if let (Some(root), Some(ms)) = (&self.multisig_policy_root, &self.multisig_sig) {
            out.push_str(&format!("multisig_policy_root={}\n", root.to_hex()));
            out.push_str(&format!("multisig_sig={}\n", hex_encode(ms)));
        }
        out
    }

    pub fn from_manifest_text(text: &str) -> Option<Self> {
        if text.len() > MAX_RELEASE_MANIFEST_BYTES {
            return None;
        }
        let mut format_ok = false;
        let mut version = None;
        let mut build_number = None;
        let mut protocol_version = DEFAULT_PROTOCOL_VERSION;
        let mut practice_network_run = 1u32;
        let mut required_by_epoch = None;
        let mut rollout_window_epochs = 0u64;
        let mut notes = String::new();
        let mut artifacts = BTreeMap::new();
        let mut schnorr_sig = None;
        let mut hybrid_commitment = None;
        let mut hybrid_sig = None;
        let mut multisig_policy_root = None;
        let mut multisig_sig = None;

        let mut seen = BTreeSet::new();
        let mut field_lines = 0usize;
        let mut comment_lines = 0usize;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('#') {
                comment_lines = comment_lines.checked_add(1)?;
                if comment_lines > MAX_RELEASE_MANIFEST_LINES {
                    return None;
                }
                continue;
            }
            field_lines = field_lines.checked_add(1)?;
            if field_lines > MAX_RELEASE_MANIFEST_LINES {
                return None;
            }
            let (k, v) = trimmed.split_once('=')?;
            let key = k.trim();
            let val = v.trim();
            if key != "artifact" && !seen.insert(key) {
                return None;
            }
            match key {
                "format" => {
                    if val != NODE_RELEASE_MANIFEST_FORMAT {
                        return None;
                    }
                    format_ok = true;
                }
                "version" => {
                    if val.is_empty() || val.len() > MAX_RELEASE_VERSION_BYTES {
                        return None;
                    }
                    version = Some(val.to_owned());
                }
                "build_number" => build_number = Some(val.parse::<u64>().ok()?),
                "protocol_version" => protocol_version = val.parse::<u16>().ok()?.max(1),
                "practice_network_run" => practice_network_run = val.parse::<u32>().ok()?.max(1),
                "required_by_epoch" => required_by_epoch = Some(val.parse::<u64>().ok()?),
                "rollout_window_epochs" => rollout_window_epochs = val.parse::<u64>().ok()?,
                "notes" => {
                    if val.len() > MAX_RELEASE_NOTES_BYTES {
                        return None;
                    }
                    notes = val.to_owned();
                }
                "artifact" => {
                    if artifacts.len() >= PlatformTarget::ALL.len() {
                        return None;
                    }
                    let mut parts = val.splitn(5, '|');
                    let (target_s, len_s, sha_s, root_s, url_s) = (
                        parts.next()?,
                        parts.next()?,
                        parts.next()?,
                        parts.next()?,
                        parts.next()?,
                    );
                    let target = PlatformTarget::parse(target_s)?;
                    let byte_len = len_s.parse::<u64>().ok()?;
                    if byte_len == 0 || byte_len > MAX_NODE_RELEASE_BINARY_BYTES as u64 {
                        return None;
                    }
                    let sha256 = decode_hex_32(sha_s)?;
                    let chunk_merkle_root = Hash32(decode_hex_32(root_s)?);
                    let u = url_s.trim();
                    let https_url = if u.is_empty() || u == "-" {
                        None
                    } else {
                        if u.len() > MAX_RELEASE_URL_BYTES || !u.starts_with("https://") {
                            return None;
                        }
                        Some(u.to_owned())
                    };
                    if artifacts
                        .insert(
                            target,
                            NodeBinaryArtifact {
                                target,
                                byte_len,
                                sha256,
                                chunk_merkle_root,
                                https_url,
                            },
                        )
                        .is_some()
                    {
                        return None;
                    }
                }
                "schnorr_sig" => schnorr_sig = Some(decode_hex_64(val)?),
                "hybrid_commitment" => hybrid_commitment = Some(decode_hex_32(val)?),
                "hybrid_sig" => {
                    hybrid_sig = Some(decode_hex_exact(val, HYBRID_SIGNATURE_WITH_KEY_BYTES)?);
                }
                "multisig_policy_root" => multisig_policy_root = Some(Hash32(decode_hex_32(val)?)),
                "multisig_sig" => {
                    multisig_sig = Some(decode_hex_bounded(val, 1, MAX_MULTISIG_SIGNATURE_BYTES)?);
                }
                _ => {}
            }
        }
        if !format_ok
            || artifacts.is_empty()
            || multisig_policy_root.is_some() != multisig_sig.is_some()
        {
            return None;
        }
        Some(Self {
            version: version.filter(|s| !s.is_empty())?,
            build_number: build_number?,
            protocol_version,
            practice_network_run,
            required_by_epoch,
            rollout_window_epochs,
            notes,
            artifacts,
            schnorr_sig: schnorr_sig?,
            hybrid_commitment: hybrid_commitment?,
            hybrid_sig: hybrid_sig?,
            multisig_policy_root,
            multisig_sig,
        })
    }
}

/// One miner's signed confirmation that it rebuilt the release reproducibly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproducibleBuildAttestation {
    pub validator: Address,
    pub validator_pubkey: PublicKey,
    pub signature: Vec<u8>,
}

/// Alias matching concise naming conventions.
pub type ReproBuildAttestation = ReproducibleBuildAttestation;

/// A release together with miners' signals for its reproducible build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputeAttestedRelease {
    pub manifest: NodeReleaseManifest,
    pub source_tree_root: Hash32,
    pub toolchain_digest: Hash32,
    pub attestations: Vec<ReproducibleBuildAttestation>,
}

impl ComputeAttestedRelease {
    pub fn attestation_digest(
        manifest: &NodeReleaseManifest,
        source_tree_root: &Hash32,
        toolchain_digest: &Hash32,
    ) -> Hash32 {
        ReleaseBuildSignal::digest(
            &manifest.reproducible_build_hash(),
            source_tree_root,
            toolchain_digest,
        )
    }

    pub fn sign_attestation(
        validator_kp: &mut Keypair,
        manifest: &NodeReleaseManifest,
        source_tree_root: &Hash32,
        toolchain_digest: &Hash32,
    ) -> Option<ReproducibleBuildAttestation> {
        let signal = ReleaseBuildSignal::sign(
            validator_kp,
            manifest.reproducible_build_hash(),
            *source_tree_root,
            *toolchain_digest,
        )?;
        Some(ReproducibleBuildAttestation {
            validator: signal.signer_address(),
            validator_pubkey: signal.signer,
            signature: signal.signature,
        })
    }

    pub fn signals(&self) -> impl Iterator<Item = ReleaseBuildSignal> + '_ {
        let build_hash = self.manifest.reproducible_build_hash();
        self.attestations.iter().map(move |att| ReleaseBuildSignal {
            build_hash,
            source_tree_root: self.source_tree_root,
            toolchain_digest: self.toolchain_digest,
            signer: att.validator_pubkey,
            signature: att.signature.clone(),
        })
    }

    pub fn verify_compute_supermajority(
        &self,
        eligible_weights: &BTreeMap<Address, u64>,
        total_eligible_weight: u128,
    ) -> bool {
        if self.attestations.len() > MAX_SIGNERS_PER_RELEASE_DIGEST {
            return false;
        }
        let mut tally = ReleaseSignalTally::default();
        for (att, signal) in self.attestations.iter().zip(self.signals()) {
            if att.validator != signal.signer_address() {
                continue;
            }
            let _ = tally.add(&signal, eligible_weights, &mut None);
        }
        tally.is_backed(
            &self.manifest.reproducible_build_hash(),
            eligible_weights,
            total_eligible_weight,
        )
    }
}

/// Why [`verify_release_installable`] or [`check_frozen_mainnet_release`] refused a release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseInstallRefused {
    /// Mainnet builds with an unpinned placeholder release authority refuse all releases.
    AuthorityNotPinned,
    /// Single-signer founder release authority has reached [`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`].
    FounderKeySunset,
    /// Classical, hybrid PQ, or threshold release signatures do not verify under the authority.
    InvalidSignature,
    /// `current_rules.network()` or `candidate_rules.network()` does not match `network`.
    NetworkScheduleMismatch,
    /// Mainnet protocol is frozen: manifest `protocol_version` differs from `max_known_version()`.
    FrozenMainnetProtocolVersionChange,
    /// Mainnet protocol is frozen: `RuleSchedule` adds/mutates an entry or contains a pause rule.
    FrozenMainnetRuleScheduleMutation,
    /// Phase 2 or broad compute-vote gate requires a full [`SealedComputeWindow`].
    IncompleteComputeWindow,
    /// Fewer than `85.00%` (`8,500 bps`) of sealed compute signalled for this reproducible build.
    InsufficientComputeSupermajority,
    /// The build has not remained continuously backed for the required grace window
    /// (`ReleaseHandoverRules::grace_epochs`, or [`EMERGENCY_PATCH_GRACE_EPOCHS`] for unanimous
    /// `n`-of-`n` threshold emergency patches).
    GracePeriodNotElapsed,
}

impl fmt::Display for ReleaseInstallRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AuthorityNotPinned => {
                "this Mainnet build has no pinned release authority and installs no update"
            }
            Self::FounderKeySunset => {
                "the single founder release key has sunset and can no longer authorize releases"
            }
            Self::InvalidSignature => {
                "release manifest signatures failed verification under the active release authority"
            }
            Self::NetworkScheduleMismatch => {
                "rule schedule network does not match the active network profile"
            }
            Self::FrozenMainnetProtocolVersionChange => {
                "Mainnet protocol is frozen: manifest protocol_version must equal max_known_version()"
            }
            Self::FrozenMainnetRuleScheduleMutation => {
                "Mainnet protocol is frozen: releases may not add or mutate RuleSchedule or pause rules"
            }
            Self::IncompleteComputeWindow => {
                "compute supermajority gate requires a full sealed compute window"
            }
            Self::InsufficientComputeSupermajority => {
                "fewer than 85% of sealed compute signalled for this reproducible build"
            }
            Self::GracePeriodNotElapsed => {
                "reproducible-build backing grace period has not elapsed"
            }
        })
    }
}

impl core::error::Error for ReleaseInstallRefused {}

/// Outcome of a passing [`verify_release_installable`] check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseInstallVerdict {
    /// Whether the 85% compute supermajority + grace period gate was enforced.
    pub supermajority_required: bool,
    /// Whether unanimous `n`-of-`n` threshold emergency-patch grace (`EMERGENCY_PATCH_GRACE_EPOCHS`)
    /// applied instead of the full `ReleaseHandoverRules::grace_epochs`.
    pub emergency_unanimous_grace: bool,
    /// Effective grace window in epochs enforced for this release (`0` when supermajority was not required).
    pub required_grace_epochs: u64,
}

/// Authoritative verification context evaluated by [`verify_release_installable`].
#[derive(Clone, Copy, Debug)]
pub struct ReleaseInstallContext<'a> {
    /// Network profile this node enforces (`Mainnet` activates the Frozen Mainnet Protocol Invariant).
    pub network: NetworkProfile,
    /// Active consensus epoch at which installability is evaluated.
    pub current_epoch: EpochId,
    /// Current head of the verified [`ReleaseAuthorityChain`].
    pub authority: &'a ReleaseAuthority,
    /// Active release authority phase (`Keyholders` or ledger-recorded `Network`).
    pub phase: ReleaseAuthorityPhase,
    /// Compute-window and grace-period parameters (`ReleaseHandoverRules::PHASE2` in production).
    pub handover_rules: ReleaseHandoverRules,
    /// Sliding window of sealed compute weights observed by this node.
    pub compute_window: &'a SealedComputeWindow,
    /// Verified reproducible-build signals observed from compute nodes.
    pub signals: &'a ReleaseSignalTally,
    /// Epoch at which `manifest.reproducible_build_hash()` continuously reached `>= 85%` compute backing.
    pub backed_since_epoch: Option<EpochId>,
    /// Running node's active [`RuleSchedule`].
    pub current_rules: &'a RuleSchedule,
    /// Optional candidate release's [`RuleSchedule`]; on Mainnet, checked against the frozen
    /// canonical Mainnet schedule so no release can add or mutate any rule or `PauseModule` entry.
    pub candidate_rules: Option<&'a RuleSchedule>,
    /// Optional explicit candidate [`RuleEntry`] table (e.g. parsed from a release constitution
    /// report or candidate rule table); on Mainnet, must match the frozen canonical Mainnet
    /// entries identically with zero added/mutated rules or `Activation::PauseModule` entries.
    pub candidate_rule_entries: Option<&'a [RuleEntry]>,
}

/// Verifies that a Mainnet [`RuleEntry`] table matches the canonical frozen Mainnet genesis
/// table entry-for-entry, rejecting any added/mutated rule or [`Activation::PauseModule`] entry.
pub fn check_frozen_mainnet_rule_entries(
    entries: &[RuleEntry],
) -> Result<(), ReleaseInstallRefused> {
    let canonical = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let has_pause = entries
        .iter()
        .any(|e| matches!(e.activation, Activation::PauseModule { .. }));
    if has_pause || entries != canonical.entries() {
        return Err(ReleaseInstallRefused::FrozenMainnetRuleScheduleMutation);
    }
    Ok(())
}

/// Enforces the **Frozen Mainnet Protocol Invariant**: on [`NetworkProfile::Mainnet`], any
/// release manifest that changes `protocol_version != current_rules.max_known_version()` or any
/// `RuleSchedule` that adds/mutates rules or contains an [`Activation::PauseModule`] rule is
/// rejected.
pub fn check_frozen_mainnet_release(
    network: NetworkProfile,
    manifest: &NodeReleaseManifest,
    current_rules: &RuleSchedule,
    candidate_rules: Option<&RuleSchedule>,
) -> Result<(), ReleaseInstallRefused> {
    if current_rules.network() != network {
        return Err(ReleaseInstallRefused::NetworkScheduleMismatch);
    }
    if let Some(cand) = candidate_rules
        && cand.network() != network
    {
        return Err(ReleaseInstallRefused::NetworkScheduleMismatch);
    }
    if network != NetworkProfile::Mainnet {
        return Ok(());
    }
    check_frozen_mainnet_rule_entries(current_rules.entries())?;
    if let Some(cand) = candidate_rules {
        check_frozen_mainnet_rule_entries(cand.entries())?;
    }
    if manifest.protocol_version != current_rules.max_known_version() {
        return Err(ReleaseInstallRefused::FrozenMainnetProtocolVersionChange);
    }
    Ok(())
}

/// Computes the required backing grace period in epochs for `manifest` under `authority` and
/// `rules`: unanimous `n`-of-`n` (`n >= 2`) threshold emergency patches use
/// `rules.grace_epochs.min(EMERGENCY_PATCH_GRACE_EPOCHS)` (`24h`), while standard releases wait
/// the full `rules.grace_epochs` (`30d` in production).
pub fn required_release_grace_epochs(
    manifest: &NodeReleaseManifest,
    authority: &ReleaseAuthority,
    rules: ReleaseHandoverRules,
) -> u64 {
    if manifest.verify_unanimous_threshold_signatures(authority) {
        rules.grace_epochs.min(EMERGENCY_PATCH_GRACE_EPOCHS)
    } else {
        rules.grace_epochs
    }
}

/// Single authoritative release-installability gate consolidating:
/// 1. Mainnet pinned-authority requirement;
/// 2. **Frozen Mainnet Protocol Invariant** (`protocol_version == max_known_version()` and no
///    added/mutated `RuleSchedule` or `PauseModule` entries);
/// 3. Phase 1 single-founder sunset (`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`) and dual classical +
///    post-quantum / threshold signature verification;
/// 4. Phase 2 (`ReleaseAuthorityPhase::Network`) and broad-window `>= 85%` reproducible-build
///    compute supermajority plus continuous grace period (`EMERGENCY_PATCH_GRACE_EPOCHS` for
///    unanimous `n`-of-`n` threshold emergency patches, `handover_rules.grace_epochs` otherwise).
pub fn verify_release_installable(
    manifest: &NodeReleaseManifest,
    ctx: &ReleaseInstallContext<'_>,
) -> Result<ReleaseInstallVerdict, ReleaseInstallRefused> {
    if ctx.network == NetworkProfile::Mainnet && !ctx.authority.is_mainnet_ready() {
        return Err(ReleaseInstallRefused::AuthorityNotPinned);
    }
    check_frozen_mainnet_release(
        ctx.network,
        manifest,
        ctx.current_rules,
        ctx.candidate_rules,
    )?;
    if ctx.network == NetworkProfile::Mainnet
        && let Some(entries) = ctx.candidate_rule_entries
    {
        check_frozen_mainnet_rule_entries(entries)?;
    }
    if !ctx.authority.is_threshold() && ctx.current_epoch.0 >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS {
        return Err(ReleaseInstallRefused::FounderKeySunset);
    }
    if !manifest.verify_signatures(ctx.authority) {
        return Err(ReleaseInstallRefused::InvalidSignature);
    }

    let supermajority_required = matches!(ctx.phase, ReleaseAuthorityPhase::Network { .. })
        || ctx.compute_window.requires_supermajority();
    if !supermajority_required {
        return Ok(ReleaseInstallVerdict {
            supermajority_required: false,
            emergency_unanimous_grace: false,
            required_grace_epochs: 0,
        });
    }

    if !ctx.compute_window.covers_full_window() {
        return Err(ReleaseInstallRefused::IncompleteComputeWindow);
    }
    let build_hash = manifest.reproducible_build_hash();
    let weights = ctx.compute_window.weights();
    let total_weight = ctx.compute_window.total_weight();
    if !ctx.signals.is_backed(&build_hash, &weights, total_weight) {
        return Err(ReleaseInstallRefused::InsufficientComputeSupermajority);
    }

    // `manifest.verify_signatures(ctx.authority)` already verified every share in `multisig_sig`.
    let emergency_unanimous_grace = ctx.authority.is_threshold()
        && manifest.multisig_sig.as_deref().is_some_and(|ms_bytes| {
            matches!(
                Signature::from_bytes(ms_bytes),
                Some(Signature::Multisig { policy, shares })
                    if policy.members().len() >= 2 && shares.len() == policy.members().len()
            )
        });
    let required_grace_epochs = if emergency_unanimous_grace {
        ctx.handover_rules
            .grace_epochs
            .min(EMERGENCY_PATCH_GRACE_EPOCHS)
    } else {
        ctx.handover_rules.grace_epochs
    };
    let Some(since) = ctx.backed_since_epoch else {
        return Err(ReleaseInstallRefused::GracePeriodNotElapsed);
    };
    let Some(ready_epoch) = since.0.checked_add(required_grace_epochs) else {
        return Err(ReleaseInstallRefused::GracePeriodNotElapsed);
    };
    if ctx.current_epoch.0 < ready_epoch {
        return Err(ReleaseInstallRefused::GracePeriodNotElapsed);
    }

    Ok(ReleaseInstallVerdict {
        supermajority_required: true,
        emergency_unanimous_grace,
        required_grace_epochs,
    })
}

/// Checks whether `manifest` is authorized at `current_epoch` under `authority` and `phase`.
pub fn verify_release_authority_at_epoch(
    current_epoch: u64,
    manifest: &NodeReleaseManifest,
    authority: &ReleaseAuthority,
    phase: ReleaseAuthorityPhase,
    compute_attested: Option<(&ComputeAttestedRelease, &BTreeMap<Address, u64>, u128)>,
) -> bool {
    match phase {
        ReleaseAuthorityPhase::Keyholders => {
            if current_epoch >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS && !authority.is_threshold() {
                return false;
            }
            manifest.verify_signatures(authority)
        }
        ReleaseAuthorityPhase::Network { .. } => {
            if current_epoch >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS && !authority.is_threshold() {
                return false;
            }
            manifest.verify_signatures(authority)
                && compute_attested.is_some_and(|(bundle, eligible, total_w)| {
                    bundle.manifest.reproducible_build_hash() == manifest.reproducible_build_hash()
                        && bundle.verify_compute_supermajority(eligible, total_w)
                })
        }
    }
}

// ── Release Policy Succession (XCR_RELEASE_POLICY_ROTATION_V1) ──────────────────────────────────

pub const RELEASE_POLICY_ROTATION_FORMAT: &str = "XCR_RELEASE_POLICY_ROTATION_V1";
pub const MIN_RELEASE_POLICY_THRESHOLD: u8 = 2;
pub const MAX_RELEASE_POLICY_ROTATION_BYTES: usize = 88 * 1024;
/// Maximum non-empty key=value lines (and comment lines) accepted in a policy rotation document.
pub const MAX_RELEASE_POLICY_ROTATION_LINES: usize = 32;
pub const MAX_RELEASE_POLICY_CHAIN: usize = 64;
/// Hard byte cap on a serialized [`ReleaseAuthorityChain`] document parsed from disk.
pub const MAX_RELEASE_AUTHORITY_CHAIN_TEXT_BYTES: usize =
    MAX_RELEASE_POLICY_CHAIN * (MAX_RELEASE_POLICY_ROTATION_BYTES + 4);
pub const MAX_RELEASE_POLICY_ROTATION_REASON: usize = 512;
pub const RELEASE_POLICY_ROTATION_DOMAIN: &str = "XCR.RELEASE.POLICY_ROTATION.V1";

/// How many of `members` approve an updated version: strictly more than half.
pub fn release_approval_threshold(members: usize) -> Option<u8> {
    if !(2..=xcr_crypto::MAX_MULTISIG_MEMBERS).contains(&members) {
        return None;
    }
    let votes = members / 2 + 1;
    (votes <= MAX_RELEASE_POLICY_THRESHOLD).then_some(votes as u8)
}

/// How many of `members` must approve a change to the group: one more than approval threshold.
pub fn release_group_change_threshold(members: usize) -> Option<u8> {
    let approve = usize::from(release_approval_threshold(members)?);
    Some(members.min(approve + 1) as u8)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleasePolicyRotation {
    pub previous: ReleaseAuthority,
    pub next_classical_pubkey: [u8; 32],
    pub next_policy: MultisigPolicy,
    pub reason: String,
    pub authority_sig: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationRefused {
    Invalid,
    DoesNotExtend,
    Conflict,
    Reused,
    FounderKeySunset,
    ChainFull,
    KeysRetired,
}

impl fmt::Display for RotationRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => {
                "the replacement policy is not signed by the policy it replaces, or is not a k-of-n policy with k >= 2"
            }
            Self::DoesNotExtend => {
                "the replacement policy does not hand over from the current release authority"
            }
            Self::Conflict => {
                "the current release authority already signed a different replacement policy"
            }
            Self::Reused => "the replacement policy names an authority already used",
            Self::FounderKeySunset => {
                "the single founder release key has sunset and can no longer hand over"
            }
            Self::ChainFull => "too many replacement policies",
            Self::KeysRetired => {
                "the release keys retired when releases passed to the network; no policy can replace them"
            }
        })
    }
}

impl ReleasePolicyRotation {
    pub fn draft(
        previous: ReleaseAuthority,
        next_classical_pubkey: [u8; 32],
        next_policy: MultisigPolicy,
        reason: &str,
    ) -> Option<Self> {
        let reason = reason.replace(['\r', '\n'], " ").trim().to_owned();
        let rotation = Self {
            previous,
            next_classical_pubkey,
            next_policy,
            reason,
            authority_sig: Vec::new(),
        };
        rotation.checked_next_authority().map(|_| rotation)
    }

    fn checked_next_authority(&self) -> Option<ReleaseAuthority> {
        if self.next_policy.threshold()
            != release_approval_threshold(self.next_policy.members().len())?
            || self.reason.len() > MAX_RELEASE_POLICY_ROTATION_REASON
            || self.reason.contains(['\r', '\n'])
        {
            return None;
        }
        let next = ReleaseAuthority::threshold(self.next_classical_pubkey, &self.next_policy)?;
        (next != self.previous).then_some(next)
    }

    pub fn next_authority(&self) -> Option<ReleaseAuthority> {
        self.checked_next_authority()
    }

    pub fn signing_digest(&self) -> Hash32 {
        let mut prev_key = [0u8; 33];
        prev_key[0] = self.previous.quantum_safe_key().scheme as u8;
        prev_key[1..].copy_from_slice(self.previous.commitment());
        let policy = self.next_policy.to_bytes();
        domain_hash(
            RELEASE_POLICY_ROTATION_DOMAIN,
            &[
                self.previous.classical_pubkey(),
                &prev_key,
                &self.next_classical_pubkey,
                &policy,
                self.reason.as_bytes(),
            ],
        )
    }

    pub fn verify(&self) -> bool {
        if self.checked_next_authority().is_none() {
            return false;
        }
        let digest = self.signing_digest();
        if !self.previous.is_threshold() {
            return self
                .previous
                .verify_quantum_safe(digest.as_bytes(), &self.authority_sig);
        }
        let Some(Signature::Multisig { policy, .. }) = Signature::from_bytes(&self.authority_sig)
        else {
            return false;
        };
        let Some(need) = release_group_change_threshold(policy.members().len()) else {
            return false;
        };
        let classical_rotated = self.next_classical_pubkey != *self.previous.classical_pubkey();
        self.previous
            .verify_quantum_safe_at(digest.as_bytes(), &self.authority_sig, need)
            && allowed_group_change(
                policy.members(),
                self.next_policy.members(),
                classical_rotated,
            )
    }

    pub fn attach_authority_signature(&mut self, signature: &Signature) -> bool {
        let mut signed = self.clone();
        signed.authority_sig = signature.to_bytes();
        if !signed.verify() {
            return false;
        }
        *self = signed;
        true
    }

    pub fn sign_as_single_signer(&mut self, master_seed: &[u8; 32]) -> bool {
        if self.previous != ReleaseAuthority::single_signer(master_seed) {
            return false;
        }
        let (mut keypair, _) = derive_hybrid_release_keypair(master_seed);
        let Some(sig) = keypair.sign_publishing_key_bundle(self.signing_digest().as_bytes()) else {
            return false;
        };
        self.attach_authority_signature(&sig)
    }

    pub fn to_text(&self) -> String {
        let mut out = String::with_capacity(
            512usize.saturating_add(self.authority_sig.len().saturating_mul(2)),
        );
        out.push_str(&format!("format={RELEASE_POLICY_ROTATION_FORMAT}\n"));
        out.push_str(&format!(
            "previous_classical={}\n",
            self.previous.classical_pubkey_hex()
        ));
        out.push_str(&format!(
            "previous_authority={}\n",
            self.previous.authority_key_hex()
        ));
        out.push_str(&format!(
            "next_classical={}\n",
            hex_encode(&self.next_classical_pubkey)
        ));
        out.push_str(&format!(
            "next_policy={}\n",
            hex_encode(&self.next_policy.to_bytes())
        ));
        out.push_str(&format!("reason={}\n", self.reason));
        if !self.authority_sig.is_empty() {
            out.push_str(&format!(
                "authority_sig={}\n",
                hex_encode(&self.authority_sig)
            ));
        }
        out
    }

    pub fn from_text(text: &str) -> Option<Self> {
        if text.len() > MAX_RELEASE_POLICY_ROTATION_BYTES {
            return None;
        }
        let mut seen = BTreeSet::new();
        let (mut format_ok, mut prev_c, mut prev_a, mut next_c, mut policy, mut reason, mut sig) =
            (false, None, None, None, None, None, Vec::new());
        let mut field_lines = 0usize;
        let mut comment_lines = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('#') {
                comment_lines = comment_lines.checked_add(1)?;
                if comment_lines > MAX_RELEASE_POLICY_ROTATION_LINES {
                    return None;
                }
                continue;
            }
            field_lines = field_lines.checked_add(1)?;
            if field_lines > MAX_RELEASE_POLICY_ROTATION_LINES {
                return None;
            }
            let (key, val) = line.split_once('=')?;
            let (key, val) = (key.trim(), val.trim());
            if !seen.insert(key) {
                return None;
            }
            match key {
                "format" => format_ok = val == RELEASE_POLICY_ROTATION_FORMAT,
                "previous_classical" => {
                    if val.len() != 64 {
                        return None;
                    }
                    prev_c = Some(val.to_owned());
                }
                "previous_authority" => {
                    if val.len() != 66 {
                        return None;
                    }
                    prev_a = Some(val.to_owned());
                }
                "next_classical" => next_c = Some(decode_hex_32(val)?),
                "next_policy" => {
                    let raw = decode_hex_bounded(val, 2, MAX_MULTISIG_POLICY_BYTES)?;
                    let (p, used) = MultisigPolicy::from_bytes_prefix(&raw)?;
                    if used != raw.len() || p.members().len() > MAX_RELEASE_POLICY_SIGNERS {
                        return None;
                    }
                    policy = Some(p);
                }
                "reason" => {
                    if val.len() > MAX_RELEASE_POLICY_ROTATION_REASON {
                        return None;
                    }
                    reason = Some(val.to_owned());
                }
                "authority_sig" => {
                    sig = decode_hex_bounded(val, 1, MAX_MULTISIG_SIGNATURE_BYTES)?;
                }
                _ => return None,
            }
        }
        if !format_ok {
            return None;
        }
        let rotation = Self {
            previous: ReleaseAuthority::from_hex(&prev_c?, &prev_a?)?,
            next_classical_pubkey: next_c?,
            next_policy: policy?,
            reason: reason.unwrap_or_default(),
            authority_sig: sig,
        };
        rotation.checked_next_authority().map(|_| rotation)
    }
}

fn allowed_group_change(
    previous: &[PublicKey],
    next: &[PublicKey],
    classical_rotated: bool,
) -> bool {
    let removed = previous.iter().filter(|m| !next.contains(m)).count();
    let added = next.iter().filter(|m| !previous.contains(m)).count();
    matches!((removed, added), (0, 1) | (1, 0) | (1, 1))
        || (classical_rotated && removed == 0 && added == 0)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAuthorityChain {
    root: ReleaseAuthority,
    rotations: Vec<ReleasePolicyRotation>,
    authorities: Vec<ReleaseAuthority>,
}

impl ReleaseAuthorityChain {
    pub fn new(root: ReleaseAuthority) -> Self {
        Self {
            root,
            rotations: Vec::new(),
            authorities: vec![root],
        }
    }

    pub const fn root(&self) -> &ReleaseAuthority {
        &self.root
    }

    pub fn head(&self) -> &ReleaseAuthority {
        self.authorities.last().expect("the chain holds its root")
    }

    pub fn rotations(&self) -> &[ReleasePolicyRotation] {
        &self.rotations
    }

    pub fn extend(
        &mut self,
        rotation: ReleasePolicyRotation,
        current_epoch: u64,
    ) -> Result<bool, RotationRefused> {
        if self.rotations.contains(&rotation) {
            return Ok(false);
        }
        if !rotation.verify() {
            return Err(RotationRefused::Invalid);
        }
        if rotation.previous != *self.head() {
            return Err(if self.authorities.contains(&rotation.previous) {
                RotationRefused::Conflict
            } else {
                RotationRefused::DoesNotExtend
            });
        }
        let next = rotation.next_authority().ok_or(RotationRefused::Invalid)?;
        if self.authorities.contains(&next) {
            return Err(RotationRefused::Reused);
        }
        if !rotation.previous.is_threshold() && current_epoch >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS {
            return Err(RotationRefused::FounderKeySunset);
        }
        if self.rotations.len() >= MAX_RELEASE_POLICY_CHAIN {
            return Err(RotationRefused::ChainFull);
        }
        self.rotations.push(rotation);
        self.authorities.push(next);
        Ok(true)
    }

    /// Rebuilds a verified release-authority succession chain from `root` and `stored` rotations,
    /// enforcing the single-founder sunset ceiling against `current_epoch`.
    pub fn rebuild_at_epoch(
        root: ReleaseAuthority,
        stored: Vec<ReleasePolicyRotation>,
        current_epoch: EpochId,
    ) -> Self {
        let mut chain = Self::new(root);
        let start = stored
            .iter()
            .position(|r| r.previous == root)
            .unwrap_or(stored.len());
        for rotation in stored
            .into_iter()
            .skip(start)
            .take(MAX_RELEASE_POLICY_CHAIN)
        {
            if chain.extend(rotation, current_epoch.0).is_err() {
                break;
            }
        }
        chain
    }

    /// Rebuilds a verified release-authority succession chain from `root` out of rotations stored
    /// earlier on disk, checking every signature and link again. Rotations before `root` (when a
    /// newer build pins a later authority) are skipped, and the chain stops at the first rotation
    /// that does not extend it. The founder-key sunset was checked when each rotation was first
    /// accepted, so historical stored handovers rebuild cleanly even after the sunset epoch;
    /// callers checking untrusted live rotations at an active epoch should call
    /// [`Self::rebuild_at_epoch`].
    pub fn rebuild(root: ReleaseAuthority, stored: Vec<ReleasePolicyRotation>) -> Self {
        Self::rebuild_at_epoch(root, stored, EpochId(0))
    }

    pub fn to_text(&self) -> String {
        self.rotations
            .iter()
            .map(ReleasePolicyRotation::to_text)
            .collect::<Vec<_>>()
            .join("---\n")
    }

    pub fn parse_stored(text: &str) -> Vec<ReleasePolicyRotation> {
        if text.len() > MAX_RELEASE_AUTHORITY_CHAIN_TEXT_BYTES {
            return Vec::new();
        }
        text.split("---\n")
            .take(MAX_RELEASE_POLICY_CHAIN)
            .filter_map(ReleasePolicyRotation::from_text)
            .collect()
    }
}

// ── Release Handover & Compute Signals (XCR_RELEASE_SIGNAL_V1) ──────────────────────────────────

pub const RELEASE_SIGNAL_FORMAT: &str = "XCR_RELEASE_SIGNAL_V1";
pub const MAX_RELEASE_SIGNAL_BYTES: usize = 16 * 1024;
/// Maximum non-empty lines accepted in a [`ReleaseBuildSignal`] text document.
pub const MAX_RELEASE_SIGNAL_LINES: usize = 16;
pub const MAX_TRACKED_RELEASE_BUILDS: usize = 16;
/// Maximum distinct compute signers tracked per build digest in [`ReleaseSignalTally`] and
/// [`ComputeAttestedRelease`].
pub const MAX_SIGNERS_PER_RELEASE_DIGEST: usize = 16_384;
const WINDOW_BUCKETS: u64 = 30;
/// Hard byte cap on serialized [`SealedComputeWindow`] state parsed from disk.
pub const MAX_COMPUTE_WINDOW_TEXT_BYTES: usize = 16 * 1024 * 1024;
/// Hard non-empty line cap when parsing serialized [`SealedComputeWindow`] text.
pub const MAX_COMPUTE_WINDOW_LINES: usize = 262_144;
/// Maximum distinct time buckets accepted while parsing [`SealedComputeWindow`] text.
pub const MAX_COMPUTE_WINDOW_BUCKETS: usize = (WINDOW_BUCKETS as usize) * 2;
/// Maximum distinct compute authors accepted in a single [`SealedComputeWindow`] bucket.
pub const MAX_COMPUTE_WINDOW_SIGNERS_PER_BUCKET: usize = 65_536;
pub const REPRO_BUILD_ATTEST_DOMAIN: &str = "XCR.NODE_RELEASE.REPRO_BUILD_ATTEST.V1";

/// One author above this share of the window (`15% = 1,500 bps`) can block an 85% vote.
pub const COMPUTE_VOTE_MAX_AUTHOR_BPS: u64 = 1_500;
/// Minimum distinct authors needed to reach half the window's compute (`7`).
pub const COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF: u64 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseHandoverRules {
    pub window_epochs: u64,
    pub grace_epochs: u64,
}

impl ReleaseHandoverRules {
    pub const PHASE2: Self = Self {
        window_epochs: 43_200,
        grace_epochs: 43_200,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseAuthorityPhase {
    Keyholders,
    Network { keys_retired_at_epoch: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComputeVote {
    pub largest_share_bps: u64,
    pub authors_for_half: u64,
}

impl ComputeVote {
    pub const fn is_meaningful(&self) -> bool {
        self.largest_share_bps <= COMPUTE_VOTE_MAX_AUTHOR_BPS
            && self.authors_for_half >= COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedComputeWindow {
    window_epochs: u64,
    first_epoch: Option<u64>,
    last_epoch: Option<u64>,
    buckets: BTreeMap<u64, BTreeMap<Address, u64>>,
}

impl SealedComputeWindow {
    pub fn new(window_epochs: u64) -> Self {
        Self {
            window_epochs: window_epochs.max(1),
            first_epoch: None,
            last_epoch: None,
            buckets: BTreeMap::new(),
        }
    }

    fn bucket_epochs(&self) -> u64 {
        self.window_epochs.div_ceil(WINDOW_BUCKETS).max(1)
    }

    pub fn observe_seal(
        &mut self,
        epoch: u64,
        shares: impl IntoIterator<Item = (Address, u64)>,
    ) -> bool {
        if let Some(last) = self.last_epoch
            && epoch <= last
        {
            return false;
        }
        self.last_epoch = Some(epoch);
        let width = self.bucket_epochs();
        let bucket = self.buckets.entry(epoch / width).or_default();
        for (author, weight) in shares {
            if weight > 0 {
                let w = bucket.entry(author).or_default();
                *w = w.saturating_add(weight);
            }
        }
        let window_start = epoch.saturating_sub(self.window_epochs - 1);
        self.buckets
            .retain(|idx, _| (u128::from(*idx) + 1) * u128::from(width) > u128::from(window_start));
        self.first_epoch = self
            .buckets
            .keys()
            .next()
            .map(|idx| idx.saturating_mul(width));
        true
    }

    pub fn compute_vote(&self) -> ComputeVote {
        let weights = self.weights();
        let total: u128 = weights.values().map(|w| u128::from(*w)).sum();
        if total == 0 {
            return ComputeVote {
                largest_share_bps: 10_000,
                authors_for_half: 0,
            };
        }
        let mut vals: Vec<u128> = weights.values().map(|w| u128::from(*w)).collect();
        vals.sort_unstable_by(|a, b| b.cmp(a));
        let largest = vals[0].saturating_mul(10_000) / total;
        let mut acc = 0u128;
        let mut authors_for_half = 0u64;
        for v in vals {
            acc = acc.saturating_add(v);
            authors_for_half = authors_for_half.saturating_add(1);
            if acc.saturating_mul(2) >= total {
                break;
            }
        }
        ComputeVote {
            largest_share_bps: u64::try_from(largest).unwrap_or(u64::MAX),
            authors_for_half,
        }
    }

    pub fn requires_supermajority(&self) -> bool {
        self.covers_full_window() && self.compute_vote().is_meaningful()
    }

    pub fn covers_full_window(&self) -> bool {
        match (self.first_epoch, self.last_epoch) {
            (Some(first), Some(last)) => {
                last >= first && u128::from(last - first) + 1 >= u128::from(self.window_epochs)
            }
            _ => false,
        }
    }

    pub const fn last_epoch(&self) -> Option<u64> {
        self.last_epoch
    }

    pub fn weights(&self) -> BTreeMap<Address, u64> {
        let mut out: BTreeMap<Address, u64> = BTreeMap::new();
        for bucket in self.buckets.values() {
            for (author, w) in bucket {
                let e = out.entry(*author).or_default();
                *e = e.saturating_add(*w);
            }
        }
        out
    }

    pub fn total_weight(&self) -> u128 {
        self.buckets
            .values()
            .flat_map(|b| b.values())
            .map(|w| u128::from(*w))
            .sum()
    }

    pub fn to_text(&self) -> String {
        self.closed_buckets_text() + &self.open_bucket_text()
    }

    pub fn open_bucket(&self) -> Option<u64> {
        self.last_epoch.map(|e| e / self.bucket_epochs())
    }

    pub fn closed_buckets_text(&self) -> String {
        let open = self.open_bucket();
        let mut out = format!("window={}\n", self.window_epochs);
        for (idx, bucket) in &self.buckets {
            if Some(*idx) != open {
                Self::bucket_lines(&mut out, *idx, bucket);
            }
        }
        out
    }

    pub fn open_bucket_text(&self) -> String {
        let mut out = format!("window={}\n", self.window_epochs);
        if let (Some(first), Some(last)) = (self.first_epoch, self.last_epoch) {
            out.push_str(&format!("first={first}\nlast={last}\n"));
        }
        if let Some(open) = self.open_bucket()
            && let Some(bucket) = self.buckets.get(&open)
        {
            Self::bucket_lines(&mut out, open, bucket);
        }
        out
    }

    fn bucket_lines(out: &mut String, idx: u64, bucket: &BTreeMap<Address, u64>) {
        for (author, w) in bucket {
            out.push_str(&format!("b={idx} {} {w}\n", hex_encode(&author.0)));
        }
    }

    pub fn from_text(text: &str, window_epochs: u64) -> Self {
        Self::parse(text, window_epochs).unwrap_or_else(|| Self::new(window_epochs))
    }

    fn parse(text: &str, window_epochs: u64) -> Option<Self> {
        if text.len() > MAX_COMPUTE_WINDOW_TEXT_BYTES {
            return None;
        }
        let mut out = Self::new(window_epochs);
        let mut line_count = 0usize;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            line_count = line_count.checked_add(1)?;
            if line_count > MAX_COMPUTE_WINDOW_LINES {
                return None;
            }
            let (key, val) = trimmed.split_once('=')?;
            match key {
                "window" => {
                    if val.parse::<u64>().ok()? != out.window_epochs {
                        return None;
                    }
                }
                "first" => {
                    if out.first_epoch.is_some() {
                        return None;
                    }
                    out.first_epoch = Some(val.parse().ok()?);
                }
                "last" => {
                    if out.last_epoch.is_some() {
                        return None;
                    }
                    out.last_epoch = Some(val.parse().ok()?);
                }
                "b" => {
                    let mut parts = val.split(' ');
                    let idx: u64 = parts.next()?.parse().ok()?;
                    let author = Address(decode_hex_32(parts.next()?)?);
                    let w: u64 = parts.next()?.parse().ok()?;
                    if parts.next().is_some() {
                        return None;
                    }
                    if !out.buckets.contains_key(&idx)
                        && out.buckets.len() >= MAX_COMPUTE_WINDOW_BUCKETS
                    {
                        return None;
                    }
                    let bucket = out.buckets.entry(idx).or_default();
                    if bucket.len() >= MAX_COMPUTE_WINDOW_SIGNERS_PER_BUCKET {
                        return None;
                    }
                    if bucket.insert(author, w).is_some() {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        if out.first_epoch.is_some() != out.last_epoch.is_some() || out.first_epoch > out.last_epoch
        {
            return None;
        }
        if let Some(first) = out.first_epoch {
            let width = out.bucket_epochs();
            out.buckets
                .retain(|idx, _| (u128::from(*idx) + 1) * u128::from(width) > u128::from(first));
        }
        if out.buckets.keys().next_back().copied() > out.open_bucket() {
            return None;
        }
        Some(out)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseBuildSignal {
    pub build_hash: Hash32,
    pub source_tree_root: Hash32,
    pub toolchain_digest: Hash32,
    pub signer: PublicKey,
    pub signature: Vec<u8>,
}

/// Alias matching concise naming conventions.
pub type ReleaseSignal = ReleaseBuildSignal;

impl ReleaseBuildSignal {
    pub fn digest(
        build_hash: &Hash32,
        source_tree_root: &Hash32,
        toolchain_digest: &Hash32,
    ) -> Hash32 {
        domain_hash(
            REPRO_BUILD_ATTEST_DOMAIN,
            &[
                build_hash.as_bytes(),
                source_tree_root.as_bytes(),
                toolchain_digest.as_bytes(),
            ],
        )
    }

    pub fn sign(
        miner: &mut Keypair,
        build_hash: Hash32,
        source_tree_root: Hash32,
        toolchain_digest: Hash32,
    ) -> Option<Self> {
        let signer = miner.public_key();
        if signer.scheme != SignatureScheme::HybridSchnorr25519MlDsa65 {
            return None;
        }
        let digest = Self::digest(&build_hash, &source_tree_root, &toolchain_digest);
        let signature = miner
            .sign_publishing_key_bundle(digest.as_bytes())?
            .to_bytes();
        Some(Self {
            build_hash,
            source_tree_root,
            toolchain_digest,
            signer,
            signature,
        })
    }

    pub fn signer_address(&self) -> Address {
        self.signer.to_address()
    }

    pub fn signed_digest(&self) -> Hash32 {
        Self::digest(
            &self.build_hash,
            &self.source_tree_root,
            &self.toolchain_digest,
        )
    }

    pub fn verify(&self) -> bool {
        self.signer.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
            && self.signature.len() == HYBRID_SIGNATURE_WITH_KEY_BYTES
            && Signature::from_bytes(&self.signature)
                .is_some_and(|sig| self.signer.verify(self.signed_digest().as_bytes(), &sig))
    }

    pub fn to_text(&self) -> String {
        format!(
            "format={RELEASE_SIGNAL_FORMAT}\nbuild_hash={}\nsource_tree_root={}\ntoolchain_digest={}\nsigner={}\nsignature={}\n",
            self.build_hash.to_hex(),
            self.source_tree_root.to_hex(),
            self.toolchain_digest.to_hex(),
            self.signer.merkle_root.to_hex(),
            hex_encode(&self.signature)
        )
    }

    pub fn from_text(text: &str) -> Option<Self> {
        if text.len() > MAX_RELEASE_SIGNAL_BYTES {
            return None;
        }
        let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
        let mut line_count = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            line_count = line_count.checked_add(1)?;
            if line_count > MAX_RELEASE_SIGNAL_LINES || fields.len() >= 6 {
                return None;
            }
            let (k, v) = line.split_once('=')?;
            if fields.insert(k.trim(), v.trim()).is_some() {
                return None;
            }
        }
        if fields.len() != 6 || fields.get("format") != Some(&RELEASE_SIGNAL_FORMAT) {
            return None;
        }
        let hash = |k: &str| decode_hex_32(fields.get(k)?).map(Hash32);
        let signature =
            decode_hex_exact(fields.get("signature")?, HYBRID_SIGNATURE_WITH_KEY_BYTES)?;
        Some(Self {
            build_hash: hash("build_hash")?,
            source_tree_root: hash("source_tree_root")?,
            toolchain_digest: hash("toolchain_digest")?,
            signer: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: hash("signer")?,
            },
            signature,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalRefused {
    BadSignature,
    NotARebuild,
    NotAComputeNode,
    TooManyBuilds,
    TooManySigners,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReleaseSignalTally {
    by_digest: BTreeMap<Hash32, (Hash32, BTreeSet<Address>)>,
}

impl ReleaseSignalTally {
    pub fn add(
        &mut self,
        signal: &ReleaseBuildSignal,
        weights: &BTreeMap<Address, u64>,
        evicted: &mut Option<Hash32>,
    ) -> Result<bool, SignalRefused> {
        let signer = signal.signer_address();
        let signer_weight = weights.get(&signer).copied().unwrap_or(0);
        if signer_weight == 0 {
            return Err(SignalRefused::NotAComputeNode);
        }
        let digest = signal.signed_digest();
        if self
            .by_digest
            .get(&digest)
            .is_some_and(|(_, signers)| signers.contains(&signer))
        {
            return Ok(false);
        }
        if !signal.verify() {
            return Err(SignalRefused::BadSignature);
        }
        if signal.source_tree_root == Hash32::ZERO || signal.toolchain_digest == Hash32::ZERO {
            return Err(SignalRefused::NotARebuild);
        }
        if !self.by_digest.contains_key(&digest)
            && self.by_digest.len() >= MAX_TRACKED_RELEASE_BUILDS
        {
            let weakest = self
                .by_digest
                .iter()
                .map(|(d, (_, signers))| (Self::signed_weight(signers, weights), *d))
                .min();
            match weakest {
                Some((w, d)) if w < u128::from(signer_weight) => {
                    self.by_digest.remove(&d);
                    *evicted = Some(d);
                }
                _ => return Err(SignalRefused::TooManyBuilds),
            }
        }
        if self
            .by_digest
            .get(&digest)
            .is_some_and(|(_, signers)| signers.len() >= MAX_SIGNERS_PER_RELEASE_DIGEST)
        {
            return Err(SignalRefused::TooManySigners);
        }
        Ok(self
            .by_digest
            .entry(digest)
            .or_insert_with(|| (signal.build_hash, BTreeSet::new()))
            .1
            .insert(signer))
    }

    fn signed_weight(signers: &BTreeSet<Address>, weights: &BTreeMap<Address, u64>) -> u128 {
        signers
            .iter()
            .map(|a| u128::from(weights.get(a).copied().unwrap_or(0)))
            .sum()
    }

    pub fn backing_bps(
        &self,
        build_hash: &Hash32,
        weights: &BTreeMap<Address, u64>,
        total_weight: u128,
    ) -> u64 {
        if total_weight == 0 {
            return 0;
        }
        self.by_digest
            .values()
            .filter(|(b, _)| b == build_hash)
            .map(|(_, signers)| {
                Self::signed_weight(signers, weights).saturating_mul(10_000) / total_weight
            })
            .max()
            .map_or(0, |bps| u64::try_from(bps).unwrap_or(u64::MAX))
    }

    pub fn is_backed(
        &self,
        build_hash: &Hash32,
        weights: &BTreeMap<Address, u64>,
        total_weight: u128,
    ) -> bool {
        self.backing_bps(build_hash, weights, total_weight) >= REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS
    }

    pub fn build_hashes(&self) -> BTreeSet<Hash32> {
        self.by_digest.values().map(|(b, _)| *b).collect()
    }
}

// ── Archive Manifest (XCR_ARCHIVES_V1) ──────────────────────────────────────────────────────────

pub const ARCHIVE_MANIFEST_FORMAT: &str = "XCR_ARCHIVES_V1";
pub const MAX_RELEASE_ARCHIVES: usize = 32;
pub const MAX_ARCHIVE_NAME_BYTES: usize = 128;
/// Hard byte cap on a parsed `XCR_ARCHIVES_V1` manifest text.
pub const MAX_ARCHIVE_MANIFEST_BYTES: usize = 128 * 1024;
/// Maximum lines accepted in a parsed `XCR_ARCHIVES_V1` manifest text.
pub const MAX_ARCHIVE_MANIFEST_LINES: usize = MAX_RELEASE_ARCHIVES + 8;

pub const ARCHIVE_DOMAIN_BODY: &str = "XCR.RELEASE.ARCHIVES.V1";
pub const ARCHIVE_DOMAIN_CLASSICAL: &str = "XCR.RELEASE.ARCHIVES.CLASSICAL.V1";
pub const ARCHIVE_DOMAIN_AUTHORITY: &str = "XCR.RELEASE.ARCHIVES.AUTHORITY.V1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseArchive {
    pub target: String,
    pub file_name: String,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveCheckError {
    BadSignature,
    WrongChannel,
    WrongTag,
    TagTooOld,
    NoSuchTarget,
    DigestMismatch,
}

impl fmt::Display for ArchiveCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadSignature => {
                "the archive manifest does not match the authentication key and the release key"
            }
            Self::WrongChannel => "the archive manifest is for another channel",
            Self::WrongTag => "the archive manifest is for another release",
            Self::TagTooOld => "the archive manifest is older than the minimum allowed release",
            Self::NoSuchTarget => "the archive manifest lists no archive for this target",
            Self::DigestMismatch => {
                "the downloaded archive does not match the SHA-256 in the signed manifest"
            }
        })
    }
}

fn parse_version_tag(tag: &str) -> Option<(Vec<u64>, Option<&str>)> {
    if !is_plain_name(tag) {
        return None;
    }
    let body = tag.strip_prefix('v').unwrap_or(tag);
    let (nums_str, suffix) = match body.split_once('-') {
        Some((n, s)) => {
            if s.is_empty() {
                return None;
            }
            (n, Some(s))
        }
        None => (body, None),
    };
    if nums_str.is_empty() {
        return None;
    }
    let mut nums = Vec::new();
    for part in nums_str.split('.') {
        if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
            return None;
        }
        nums.push(part.parse::<u64>().ok()?);
        if nums.len() > 8 {
            return None;
        }
    }
    Some((nums, suffix))
}

pub fn is_valid_version_tag(tag: &str) -> bool {
    parse_version_tag(tag).is_some()
}

pub fn release_tag_at_least(tag: &str, min_tag: &str) -> bool {
    let (Some((a_nums, a_suf)), Some((b_nums, b_suf))) =
        (parse_version_tag(tag), parse_version_tag(min_tag))
    else {
        return false;
    };
    let len = a_nums.len().max(b_nums.len());
    for i in 0..len {
        let av = a_nums.get(i).copied().unwrap_or(0);
        let bv = b_nums.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            core::cmp::Ordering::Greater => return true,
            core::cmp::Ordering::Less => return false,
            core::cmp::Ordering::Equal => {}
        }
    }
    match (a_suf, b_suf) {
        (None, None) | (None, Some(_)) => true,
        (Some(_), None) => false,
        (Some(asuf), Some(bsuf)) => asuf >= bsuf,
    }
}

fn is_plain_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ARCHIVE_NAME_BYTES
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseArchiveManifest {
    tag: String,
    channel: String,
    archives: Vec<ReleaseArchive>,
    pub classical_sig: Option<[u8; 64]>,
    pub authority_commitment: Option<[u8; 32]>,
    pub authority_sig: Option<Vec<u8>>,
}

/// Alias matching concise naming conventions.
pub type ArchiveManifest = ReleaseArchiveManifest;

#[derive(Clone, Copy, Debug)]
pub struct ArchiveExpectation<'a> {
    pub target: &'a str,
    pub channel: Option<&'a str>,
    pub tag: Option<&'a str>,
    pub min_tag: Option<&'a str>,
}

impl ReleaseArchiveManifest {
    pub fn new(
        tag: impl Into<String>,
        channel: impl Into<String>,
        mut archives: Vec<ReleaseArchive>,
    ) -> Option<Self> {
        let (tag, channel) = (tag.into(), channel.into());
        if !is_plain_name(&tag)
            || !is_plain_name(&channel)
            || archives.is_empty()
            || archives.len() > MAX_RELEASE_ARCHIVES
            || !archives
                .iter()
                .all(|a| is_plain_name(&a.target) && is_plain_name(&a.file_name))
        {
            return None;
        }
        archives.sort_by(|a, b| a.target.cmp(&b.target));
        let mut names: Vec<&str> = archives.iter().map(|a| a.file_name.as_str()).collect();
        names.sort_unstable();
        if archives.windows(2).any(|w| w[0].target == w[1].target)
            || names.windows(2).any(|w| w[0] == w[1])
        {
            return None;
        }
        Some(Self {
            tag,
            channel,
            archives,
            classical_sig: None,
            authority_commitment: None,
            authority_sig: None,
        })
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn channel(&self) -> &str {
        &self.channel
    }

    pub fn archives(&self) -> &[ReleaseArchive] {
        &self.archives
    }

    pub fn archive(&self, target: &str) -> Option<&ReleaseArchive> {
        self.archives.iter().find(|a| a.target == target)
    }

    fn body_digest(&self) -> Hash32 {
        let count = (self.archives.len() as u32).to_le_bytes();
        let mut parts: Vec<&[u8]> = vec![self.tag.as_bytes(), self.channel.as_bytes(), &count];
        for a in &self.archives {
            parts.extend([a.target.as_bytes(), a.file_name.as_bytes(), &a.sha256[..]]);
        }
        domain_hash(ARCHIVE_DOMAIN_BODY, &parts)
    }

    pub fn classical_signing_digest(&self) -> Hash32 {
        domain_hash(ARCHIVE_DOMAIN_CLASSICAL, &[self.body_digest().as_bytes()])
    }

    pub fn authority_signing_digest(&self, authority: &ReleaseAuthority) -> Hash32 {
        self.digest_for_commitment(authority.commitment())
    }

    fn digest_for_commitment(&self, commitment: &[u8; 32]) -> Hash32 {
        domain_hash(
            ARCHIVE_DOMAIN_AUTHORITY,
            &[self.body_digest().as_bytes(), commitment],
        )
    }

    pub fn sign_classical(&mut self, master_seed: &[u8; 32]) {
        let (secret, public) = derive_release_signing_keypair(master_seed);
        let digest = self.classical_signing_digest();
        self.classical_sig = Some(schnorr_sign(&secret, &public, digest.as_bytes()));
        self.authority_commitment = None;
        self.authority_sig = None;
    }

    pub fn sign_single(&mut self, master_seed: &[u8; 32]) -> ReleaseAuthority {
        self.sign_classical(master_seed);
        let (mut keypair, commitment) = derive_hybrid_release_keypair(master_seed);
        let digest = self.digest_for_commitment(&commitment);
        let sig = keypair
            .sign_publishing_key_bundle(digest.as_bytes())
            .expect("hybrid release keypair publishes its bundle");
        self.authority_commitment = Some(commitment);
        self.authority_sig = Some(sig.to_bytes());
        ReleaseAuthority::single_signer(master_seed)
    }

    pub fn attach_authority_signature(
        &mut self,
        authority: &ReleaseAuthority,
        signature: &Signature,
    ) -> bool {
        let mut signed = self.clone();
        signed.authority_commitment = Some(*authority.commitment());
        signed.authority_sig = Some(signature.to_bytes());
        if !signed.verify(authority) {
            return false;
        }
        *self = signed;
        true
    }

    pub fn verify(&self, authority: &ReleaseAuthority) -> bool {
        let (Some(classical), Some(commitment), Some(sig)) = (
            &self.classical_sig,
            &self.authority_commitment,
            &self.authority_sig,
        ) else {
            return false;
        };
        authority.verify_classical(self.classical_signing_digest().as_bytes(), classical)
            && ct_eq_slice(commitment, authority.commitment())
            && authority
                .verify_quantum_safe(self.authority_signing_digest(authority).as_bytes(), sig)
    }

    pub fn check_archive(
        &self,
        authority: &ReleaseAuthority,
        expect: &ArchiveExpectation<'_>,
        archive_bytes: &[u8],
    ) -> Result<&ReleaseArchive, ArchiveCheckError> {
        let archive = self.check_listing(authority, expect)?;
        if !ct_eq_slice(&sha256(archive_bytes), &archive.sha256) {
            return Err(ArchiveCheckError::DigestMismatch);
        }
        Ok(archive)
    }

    pub fn check_listing(
        &self,
        authority: &ReleaseAuthority,
        expect: &ArchiveExpectation<'_>,
    ) -> Result<&ReleaseArchive, ArchiveCheckError> {
        if !self.verify(authority) {
            return Err(ArchiveCheckError::BadSignature);
        }
        if expect.channel.is_some_and(|c| c != self.channel) {
            return Err(ArchiveCheckError::WrongChannel);
        }
        if expect.tag.is_some_and(|t| t != self.tag) {
            return Err(ArchiveCheckError::WrongTag);
        }
        if expect
            .min_tag
            .is_some_and(|min| !release_tag_at_least(&self.tag, min))
        {
            return Err(ArchiveCheckError::TagTooOld);
        }
        self.archive(expect.target)
            .ok_or(ArchiveCheckError::NoSuchTarget)
    }

    pub fn to_manifest_text(&self) -> String {
        let mut text = format!(
            "format={ARCHIVE_MANIFEST_FORMAT}\ntag={}\nchannel={}\n",
            self.tag, self.channel
        );
        for a in &self.archives {
            text.push_str(&format!(
                "archive={} {} {}\n",
                a.target,
                a.file_name,
                hex_encode(&a.sha256)
            ));
        }
        if let Some(sig) = &self.classical_sig {
            text.push_str(&format!("classical_sig={}\n", hex_encode(sig)));
        }
        if let (Some(commitment), Some(sig)) = (&self.authority_commitment, &self.authority_sig) {
            text.push_str(&format!(
                "authority_commitment={}\nauthority_sig={}\n",
                hex_encode(commitment),
                hex_encode(sig)
            ));
        }
        text
    }

    pub fn from_manifest_text(text: &str) -> Option<Self> {
        if text.len() > MAX_ARCHIVE_MANIFEST_BYTES {
            return None;
        }
        let mut lines = text.strip_suffix('\n')?.split('\n');
        if lines.next()? != format!("format={ARCHIVE_MANIFEST_FORMAT}") {
            return None;
        }
        let tag = lines.next()?.strip_prefix("tag=")?;
        let channel = lines.next()?.strip_prefix("channel=")?;
        let mut archives = Vec::new();
        let (mut classical_sig, mut authority_commitment, mut authority_sig) = (None, None, None);
        let mut line_count = 3usize;
        for line in lines {
            line_count = line_count.checked_add(1)?;
            if line_count > MAX_ARCHIVE_MANIFEST_LINES {
                return None;
            }
            if let Some(rest) = line.strip_prefix("archive=") {
                if classical_sig.is_some() || archives.len() >= MAX_RELEASE_ARCHIVES {
                    return None;
                }
                let mut fields = rest.split(' ');
                let (target, file_name, sha) = (fields.next()?, fields.next()?, fields.next()?);
                if fields.next().is_some() {
                    return None;
                }
                archives.push(ReleaseArchive {
                    target: target.to_owned(),
                    file_name: file_name.to_owned(),
                    sha256: decode_hex_32(sha)?,
                });
            } else if let Some(v) = line.strip_prefix("classical_sig=") {
                if classical_sig.is_some() {
                    return None;
                }
                classical_sig = Some(decode_hex_64(v)?);
            } else if let Some(v) = line.strip_prefix("authority_commitment=") {
                if authority_commitment.is_some() {
                    return None;
                }
                authority_commitment = Some(decode_hex_32(v)?);
            } else {
                if authority_sig.is_some() {
                    return None;
                }
                let raw = decode_hex_bounded(
                    line.strip_prefix("authority_sig=")?,
                    1,
                    MAX_MULTISIG_SIGNATURE_BYTES,
                )?;
                let quantum_safe = raw
                    .first()
                    .and_then(|b| SignatureScheme::from_u8(*b))
                    .is_some_and(SignatureScheme::is_quantum_safe_account);
                if !quantum_safe {
                    return None;
                }
                authority_sig = Some(raw);
            }
        }
        if authority_commitment.is_some() != authority_sig.is_some() {
            return None;
        }
        let mut manifest = Self::new(tag, channel, archives)?;
        manifest.classical_sig = classical_sig;
        manifest.authority_commitment = authority_commitment;
        manifest.authority_sig = authority_sig;
        (manifest.to_manifest_text() == text).then_some(manifest)
    }
}

// ── Desktop Update Manifest (XCR_UPDATE_V1) ─────────────────────────────────────────────────────

pub const UPDATE_MANIFEST_FORMAT: &str = "XCR_UPDATE_V1";
pub const DEFAULT_PROTOCOL_VERSION: u16 = 1;
/// Hard byte cap on a parsed `XCR_UPDATE_V1` desktop update manifest text.
pub const MAX_DESKTOP_UPDATE_MANIFEST_BYTES: usize = 128 * 1024;
/// Maximum non-empty key=value lines (and comment lines) accepted in a desktop update manifest.
pub const MAX_DESKTOP_UPDATE_MANIFEST_LINES: usize = 64;

pub const DESKTOP_UPDATE_DOMAIN_V1: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V1";
pub const DESKTOP_UPDATE_DOMAIN_V2: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V2";
pub const DESKTOP_UPDATE_DOMAIN_V3: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V3";
pub const DESKTOP_UPDATE_MULTI_OS_DOMAIN: &str = "XCR.DESKTOP.UPDATE_MANIFEST.MULTI_OS.V1";
pub const DESKTOP_UPDATE_DOMAIN_V2_MULTI: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V2.MULTI";
pub const DESKTOP_UPDATE_DOMAIN_V3_MULTI: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V3.MULTI";

fn sanitize_manifest_notes(notes: &str) -> String {
    notes
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseProtocol {
    pub protocol_version: u16,
    pub required_by_epoch: Option<u64>,
}

impl Default for ReleaseProtocol {
    fn default() -> Self {
        Self {
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            required_by_epoch: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopUpdateManifest {
    pub version: String,
    pub build_number: u64,
    pub windows_x86_64_url: String,
    pub windows_x86_64_sha256: [u8; 32],
    pub notes: String,
    pub schnorr_sig: [u8; 64],
    pub protocol_version: u16,
    pub required_by_epoch: Option<u64>,
    pub schnorr_sig_v2: Option<[u8; 64]>,
    pub hybrid_commitment_v3: Option<[u8; 32]>,
    pub hybrid_sig_v3: Option<Vec<u8>>,
    pub macos_aarch64: Option<(String, [u8; 32])>,
    pub macos_x86_64: Option<(String, [u8; 32])>,
    pub linux_x86_64: Option<(String, [u8; 32])>,
}

impl DesktopUpdateManifest {
    pub fn display_version(&self) -> String {
        if self.version.split('.').count() >= 4 || self.version.contains('+') {
            self.version.clone()
        } else {
            format!("{}.{}", self.version, self.build_number)
        }
    }

    pub fn signing_digest(
        version: &str,
        build_number: u64,
        windows_x86_64_url: &str,
        windows_x86_64_sha256: &[u8; 32],
        notes: &str,
    ) -> Hash32 {
        domain_hash(
            DESKTOP_UPDATE_DOMAIN_V1,
            &[
                version.as_bytes(),
                &build_number.to_le_bytes(),
                windows_x86_64_url.as_bytes(),
                windows_x86_64_sha256,
                notes.as_bytes(),
            ],
        )
    }

    pub fn signing_digest_v2(
        version: &str,
        build_number: u64,
        windows_x86_64_url: &str,
        windows_x86_64_sha256: &[u8; 32],
        notes: &str,
        protocol: ReleaseProtocol,
    ) -> Hash32 {
        let mut epoch = [0u8; 9];
        if let Some(e) = protocol.required_by_epoch {
            epoch[0] = 1;
            epoch[1..].copy_from_slice(&e.to_le_bytes());
        }
        domain_hash(
            DESKTOP_UPDATE_DOMAIN_V2,
            &[
                version.as_bytes(),
                &build_number.to_le_bytes(),
                windows_x86_64_url.as_bytes(),
                windows_x86_64_sha256,
                notes.as_bytes(),
                &protocol.protocol_version.to_le_bytes(),
                &epoch,
            ],
        )
    }

    pub fn signing_digest_v3(
        version: &str,
        build_number: u64,
        windows_x86_64_url: &str,
        windows_x86_64_sha256: &[u8; 32],
        notes: &str,
        protocol: ReleaseProtocol,
        hybrid_commitment: &[u8; 32],
    ) -> Hash32 {
        let mut epoch = [0u8; 9];
        if let Some(e) = protocol.required_by_epoch {
            epoch[0] = 1;
            epoch[1..].copy_from_slice(&e.to_le_bytes());
        }
        domain_hash(
            DESKTOP_UPDATE_DOMAIN_V3,
            &[
                version.as_bytes(),
                &build_number.to_le_bytes(),
                windows_x86_64_url.as_bytes(),
                windows_x86_64_sha256,
                notes.as_bytes(),
                &protocol.protocol_version.to_le_bytes(),
                &epoch,
                hybrid_commitment,
            ],
        )
    }

    pub fn protocol(&self) -> ReleaseProtocol {
        ReleaseProtocol {
            protocol_version: self.protocol_version,
            required_by_epoch: self.required_by_epoch,
        }
    }

    pub fn sign_for_binary(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        windows_x86_64_url: impl Into<String>,
        notes: impl Into<String>,
        binary_bytes: &[u8],
    ) -> (Self, ReleaseAuthority) {
        Self::sign_for_binary_with_protocol(
            master_seed,
            version,
            build_number,
            windows_x86_64_url,
            notes,
            binary_bytes,
            ReleaseProtocol::default(),
        )
    }

    pub fn sign_for_binary_with_protocol(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        windows_x86_64_url: impl Into<String>,
        notes: impl Into<String>,
        binary_bytes: &[u8],
        protocol: ReleaseProtocol,
    ) -> (Self, ReleaseAuthority) {
        let (mut manifest, _) = Self::sign_classical_for_binary(
            master_seed,
            version,
            build_number,
            windows_x86_64_url,
            notes,
            binary_bytes,
            protocol,
        );
        manifest.attach_v3_hybrid(master_seed);
        (manifest, ReleaseAuthority::single_signer(master_seed))
    }

    pub fn sign_classical_for_binary(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        windows_x86_64_url: impl Into<String>,
        notes: impl Into<String>,
        binary_bytes: &[u8],
        protocol: ReleaseProtocol,
    ) -> (Self, [u8; 32]) {
        let version = version.into();
        let windows_x86_64_url = windows_x86_64_url.into();
        let notes = sanitize_manifest_notes(&notes.into());
        let windows_x86_64_sha256 = sha256(binary_bytes);
        let (secret, pub_bytes) = derive_release_signing_keypair(master_seed);
        let digest = Self::signing_digest(
            &version,
            build_number,
            &windows_x86_64_url,
            &windows_x86_64_sha256,
            &notes,
        );
        let schnorr_sig = schnorr_sign(&secret, &pub_bytes, digest.as_bytes());
        let digest_v2 = Self::signing_digest_v2(
            &version,
            build_number,
            &windows_x86_64_url,
            &windows_x86_64_sha256,
            &notes,
            protocol,
        );
        let schnorr_sig_v2 = schnorr_sign(&secret, &pub_bytes, digest_v2.as_bytes());
        (
            Self {
                version,
                build_number,
                windows_x86_64_url,
                windows_x86_64_sha256,
                notes,
                schnorr_sig,
                protocol_version: protocol.protocol_version,
                required_by_epoch: protocol.required_by_epoch,
                schnorr_sig_v2: Some(schnorr_sig_v2),
                hybrid_commitment_v3: None,
                hybrid_sig_v3: None,
                macos_aarch64: None,
                macos_x86_64: None,
                linux_x86_64: None,
            },
            pub_bytes,
        )
    }

    #[inline]
    pub const fn has_multi_os_artifacts(&self) -> bool {
        self.macos_aarch64.is_some() || self.macos_x86_64.is_some() || self.linux_x86_64.is_some()
    }

    fn multi_os_extension_digest(&self) -> Hash32 {
        let encode_opt = |opt: &Option<(String, [u8; 32])>| -> Vec<u8> {
            match opt {
                None => vec![0u8],
                Some((u, h)) => {
                    let mut v = Vec::with_capacity(37usize.saturating_add(u.len()));
                    v.push(1u8);
                    v.extend_from_slice(&(u.len() as u32).to_le_bytes());
                    v.extend_from_slice(u.as_bytes());
                    v.extend_from_slice(h);
                    v
                }
            }
        };
        let ma = encode_opt(&self.macos_aarch64);
        let mx = encode_opt(&self.macos_x86_64);
        let lx = encode_opt(&self.linux_x86_64);
        domain_hash(DESKTOP_UPDATE_MULTI_OS_DOMAIN, &[&ma, &mx, &lx])
    }

    fn effective_digest_v2(&self) -> Hash32 {
        let base = Self::signing_digest_v2(
            &self.version,
            self.build_number,
            &self.windows_x86_64_url,
            &self.windows_x86_64_sha256,
            &self.notes,
            self.protocol(),
        );
        if self.has_multi_os_artifacts() {
            let ext = self.multi_os_extension_digest();
            domain_hash(
                DESKTOP_UPDATE_DOMAIN_V2_MULTI,
                &[base.as_bytes(), ext.as_bytes()],
            )
        } else {
            base
        }
    }

    fn effective_digest_v3(&self, hybrid_commitment: &[u8; 32]) -> Hash32 {
        let base = Self::signing_digest_v3(
            &self.version,
            self.build_number,
            &self.windows_x86_64_url,
            &self.windows_x86_64_sha256,
            &self.notes,
            self.protocol(),
            hybrid_commitment,
        );
        if self.has_multi_os_artifacts() {
            let ext = self.multi_os_extension_digest();
            domain_hash(
                DESKTOP_UPDATE_DOMAIN_V3_MULTI,
                &[base.as_bytes(), ext.as_bytes()],
            )
        } else {
            base
        }
    }

    pub fn resign_multi_os(&mut self, master_seed: &[u8; 32]) {
        self.resign_classical(master_seed);
        self.attach_v3_hybrid(master_seed);
    }

    pub fn resign_classical(&mut self, master_seed: &[u8; 32]) {
        let (secret, pub_bytes) = derive_release_signing_keypair(master_seed);
        let d2 = self.effective_digest_v2();
        self.schnorr_sig_v2 = Some(schnorr_sign(&secret, &pub_bytes, d2.as_bytes()));
        self.hybrid_commitment_v3 = None;
        self.hybrid_sig_v3 = None;
    }

    pub fn artifact_for_os_arch(&self, os: &str, arch: &str) -> Option<(&str, &[u8; 32])> {
        match (os, arch) {
            ("windows", "x86_64") => Some((&self.windows_x86_64_url, &self.windows_x86_64_sha256)),
            ("macos", "aarch64") => self.macos_aarch64.as_ref().map(|(u, h)| (u.as_str(), h)),
            ("macos", "x86_64") => self.macos_x86_64.as_ref().map(|(u, h)| (u.as_str(), h)),
            ("linux", "x86_64") => self.linux_x86_64.as_ref().map(|(u, h)| (u.as_str(), h)),
            _ => None,
        }
    }

    pub fn verify_downloaded_binary_for_os_arch(
        &self,
        os: &str,
        arch: &str,
        authority: &ReleaseAuthority,
        downloaded_bytes: &[u8],
    ) -> bool {
        if !self.verify(authority) {
            return false;
        }
        let Some((url, expected_sha)) = self.artifact_for_os_arch(os, arch) else {
            return false;
        };
        if !url.starts_with("https://") {
            return false;
        }
        let actual_hash = sha256(downloaded_bytes);
        ct_eq_slice(&actual_hash, expected_sha)
    }

    pub fn attach_v3_hybrid(&mut self, hybrid_seed: &[u8; 32]) -> [u8; 32] {
        let (mut kp, commitment) = derive_hybrid_release_keypair(hybrid_seed);
        let digest_v3 = self.effective_digest_v3(&commitment);
        let sig = kp
            .sign_publishing_key_bundle(digest_v3.as_bytes())
            .expect("hybrid release keypair publishes bundle");
        self.hybrid_commitment_v3 = Some(commitment);
        self.hybrid_sig_v3 = Some(sig.to_bytes());
        commitment
    }

    pub fn authority_signing_digest(&self, authority: &ReleaseAuthority) -> Hash32 {
        self.effective_digest_v3(authority.commitment())
    }

    pub fn attach_authority_signature(
        &mut self,
        authority: &ReleaseAuthority,
        signature: &Signature,
    ) -> bool {
        let mut signed = self.clone();
        signed.hybrid_commitment_v3 = Some(*authority.commitment());
        signed.hybrid_sig_v3 = Some(signature.to_bytes());
        if !signed.verify(authority) {
            return false;
        }
        *self = signed;
        true
    }

    fn urls_are_https(&self) -> bool {
        self.windows_x86_64_url.starts_with("https://")
            && [&self.macos_aarch64, &self.macos_x86_64, &self.linux_x86_64]
                .into_iter()
                .flatten()
                .all(|(u, _)| u.starts_with("https://"))
    }

    fn verify_authority_signature(&self, authority: &ReleaseAuthority) -> bool {
        let (Some(comm), Some(sig_bytes)) = (&self.hybrid_commitment_v3, &self.hybrid_sig_v3)
        else {
            return false;
        };
        if !ct_eq_slice(comm, authority.commitment()) {
            return false;
        }
        let digest_v3 = self.authority_signing_digest(authority);
        authority.verify_quantum_safe(digest_v3.as_bytes(), sig_bytes)
    }

    fn verify_classical_signatures(&self, authority: &ReleaseAuthority) -> bool {
        let digest = Self::signing_digest(
            &self.version,
            self.build_number,
            &self.windows_x86_64_url,
            &self.windows_x86_64_sha256,
            &self.notes,
        );
        if !authority.verify_classical(digest.as_bytes(), &self.schnorr_sig) {
            return false;
        }
        match &self.schnorr_sig_v2 {
            Some(sig_v2) => {
                authority.verify_classical(self.effective_digest_v2().as_bytes(), sig_v2)
            }
            None => self.protocol() == ReleaseProtocol::default() && !self.has_multi_os_artifacts(),
        }
    }

    pub fn verify(&self, authority: &ReleaseAuthority) -> bool {
        !self.version.is_empty()
            && !self.version.chars().any(char::is_control)
            && !self.notes.chars().any(char::is_control)
            && !self.windows_x86_64_url.chars().any(char::is_control)
            && [&self.macos_aarch64, &self.macos_x86_64, &self.linux_x86_64]
                .into_iter()
                .flatten()
                .all(|(u, _)| !u.chars().any(char::is_control))
            && self.urls_are_https()
            && self.verify_classical_signatures(authority)
            && self.verify_authority_signature(authority)
    }

    pub fn verify_downloaded_binary(
        &self,
        authority: &ReleaseAuthority,
        downloaded_bytes: &[u8],
    ) -> bool {
        if !self.verify(authority) {
            return false;
        }
        let actual_hash = sha256(downloaded_bytes);
        ct_eq_slice(&actual_hash, &self.windows_x86_64_sha256)
    }

    pub fn to_manifest_text(&self) -> String {
        let sha_hex = Hash32(self.windows_x86_64_sha256).to_hex();
        let sig_lo = Hash32::from_bytes(self.schnorr_sig[..32].try_into().unwrap()).to_hex();
        let sig_hi = Hash32::from_bytes(self.schnorr_sig[32..].try_into().unwrap()).to_hex();
        let clean_notes = sanitize_manifest_notes(&self.notes);
        let mut text = format!(
            "format={UPDATE_MANIFEST_FORMAT}\nversion={}\nbuild_number={}\nwindows_x86_64_url={}\nwindows_x86_64_sha256={sha_hex}\nwindows_x86_64_sig={sig_lo}{sig_hi}\nnotes={clean_notes}\n",
            self.version, self.build_number, self.windows_x86_64_url
        );
        if let Some(sig_v2) = &self.schnorr_sig_v2 {
            text.push_str(&format!("protocol_version={}\n", self.protocol_version));
            if let Some(epoch) = self.required_by_epoch {
                text.push_str(&format!("required_by_epoch={epoch}\n"));
            }
            text.push_str("schnorr_sig_v2=");
            hex_encode_into(&mut text, sig_v2);
            text.push('\n');
        }
        if let Some((u, h)) = &self.macos_aarch64 {
            text.push_str(&format!(
                "macos_aarch64_url={u}\nmacos_aarch64_sha256={}\n",
                Hash32(*h).to_hex()
            ));
        }
        if let Some((u, h)) = &self.macos_x86_64 {
            text.push_str(&format!(
                "macos_x86_64_url={u}\nmacos_x86_64_sha256={}\n",
                Hash32(*h).to_hex()
            ));
        }
        if let Some((u, h)) = &self.linux_x86_64 {
            text.push_str(&format!(
                "linux_x86_64_url={u}\nlinux_x86_64_sha256={}\n",
                Hash32(*h).to_hex()
            ));
        }
        if let (Some(comm_v3), Some(sig_v3)) = (&self.hybrid_commitment_v3, &self.hybrid_sig_v3) {
            text.push_str("hybrid_commitment_v3=");
            hex_encode_into(&mut text, comm_v3);
            text.push('\n');
            text.push_str("hybrid_sig_v3=");
            hex_encode_into(&mut text, sig_v3);
            text.push('\n');
        }
        text
    }

    pub fn from_manifest_text(text: &str) -> Option<Self> {
        if text.len() > MAX_DESKTOP_UPDATE_MANIFEST_BYTES {
            return None;
        }
        let mut fmt_ok = false;
        let mut version = String::new();
        let mut build_number = None;
        let mut url = String::new();
        let mut sha_bytes = None;
        let mut sig_bytes = None;
        let mut notes = String::new();
        let mut protocol_version = None;
        let mut required_by_epoch = None;
        let mut sig_v2 = None;
        let mut hybrid_commitment_v3 = None;
        let mut hybrid_sig_v3 = None;
        let mut macos_aarch64_url = None;
        let mut macos_aarch64_sha = None;
        let mut macos_x86_64_url = None;
        let mut macos_x86_64_sha = None;
        let mut linux_x86_64_url = None;
        let mut linux_x86_64_sha = None;

        let mut seen_keys = BTreeSet::new();
        let mut field_lines = 0usize;
        let mut comment_lines = 0usize;
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('#') {
                comment_lines = comment_lines.checked_add(1)?;
                if comment_lines > MAX_DESKTOP_UPDATE_MANIFEST_LINES {
                    return None;
                }
                continue;
            }
            field_lines = field_lines.checked_add(1)?;
            if field_lines > MAX_DESKTOP_UPDATE_MANIFEST_LINES {
                return None;
            }
            let Some((key, val)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let v = val.trim();
            match key {
                "format" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    fmt_ok = v == UPDATE_MANIFEST_FORMAT;
                }
                "version" => {
                    if !seen_keys.insert(key) || v.len() > MAX_RELEASE_VERSION_BYTES {
                        return None;
                    }
                    version = v.to_owned();
                }
                "build_number" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    build_number = v.parse::<u64>().ok();
                }
                "windows_x86_64_url" => {
                    if !seen_keys.insert(key) || v.len() > MAX_RELEASE_URL_BYTES {
                        return None;
                    }
                    url = v.to_owned();
                }
                "windows_x86_64_sha256" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    sha_bytes = decode_hex_32(v);
                }
                "windows_x86_64_sig" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    sig_bytes = decode_hex_64(v);
                }
                "notes" => {
                    if !seen_keys.insert(key) || v.len() > MAX_RELEASE_NOTES_BYTES {
                        return None;
                    }
                    notes = v.to_owned();
                }
                "protocol_version" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    protocol_version = Some(v.parse::<u16>().ok()?);
                }
                "required_by_epoch" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    required_by_epoch = Some(v.parse::<u64>().ok()?);
                }
                "schnorr_sig_v2" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    sig_v2 = Some(decode_hex_64(v)?);
                }
                "macos_aarch64_url" => {
                    if !seen_keys.insert(key) || v.len() > MAX_RELEASE_URL_BYTES {
                        return None;
                    }
                    macos_aarch64_url = Some(v.to_owned());
                }
                "macos_aarch64_sha256" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    macos_aarch64_sha = Some(decode_hex_32(v)?);
                }
                "macos_x86_64_url" => {
                    if !seen_keys.insert(key) || v.len() > MAX_RELEASE_URL_BYTES {
                        return None;
                    }
                    macos_x86_64_url = Some(v.to_owned());
                }
                "macos_x86_64_sha256" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    macos_x86_64_sha = Some(decode_hex_32(v)?);
                }
                "linux_x86_64_url" => {
                    if !seen_keys.insert(key) || v.len() > MAX_RELEASE_URL_BYTES {
                        return None;
                    }
                    linux_x86_64_url = Some(v.to_owned());
                }
                "linux_x86_64_sha256" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    linux_x86_64_sha = Some(decode_hex_32(v)?);
                }
                "hybrid_commitment_v3" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    hybrid_commitment_v3 = Some(decode_hex_32(v)?);
                }
                "hybrid_sig_v3" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    let raw = decode_hex_bounded(v, 1, MAX_MULTISIG_SIGNATURE_BYTES)?;
                    let quantum_safe = raw
                        .first()
                        .and_then(|b| SignatureScheme::from_u8(*b))
                        .is_some_and(SignatureScheme::is_quantum_safe_account);
                    if !quantum_safe {
                        return None;
                    }
                    hybrid_sig_v3 = Some(raw);
                }
                _ => {}
            }
        }

        if !fmt_ok || version.is_empty() || url.is_empty() {
            return None;
        }
        if macos_aarch64_url.is_some() != macos_aarch64_sha.is_some()
            || macos_x86_64_url.is_some() != macos_x86_64_sha.is_some()
            || linux_x86_64_url.is_some() != linux_x86_64_sha.is_some()
        {
            return None;
        }
        let macos_aarch64 = macos_aarch64_url.zip(macos_aarch64_sha);
        let macos_x86_64 = macos_x86_64_url.zip(macos_x86_64_sha);
        let linux_x86_64 = linux_x86_64_url.zip(linux_x86_64_sha);
        let has_multi = macos_aarch64.is_some() || macos_x86_64.is_some() || linux_x86_64.is_some();
        let has_v2 = protocol_version.is_some()
            || required_by_epoch.is_some()
            || sig_v2.is_some()
            || has_multi;
        if has_v2 && (sig_v2.is_none() || protocol_version.is_none()) {
            return None;
        }
        if hybrid_commitment_v3.is_some() != hybrid_sig_v3.is_some() {
            return None;
        }
        Some(Self {
            version,
            build_number: build_number?,
            windows_x86_64_url: url,
            windows_x86_64_sha256: sha_bytes?,
            notes,
            schnorr_sig: sig_bytes?,
            protocol_version: protocol_version.unwrap_or(DEFAULT_PROTOCOL_VERSION),
            required_by_epoch,
            schnorr_sig_v2: sig_v2,
            hybrid_commitment_v3,
            hybrid_sig_v3,
            macos_aarch64,
            macos_x86_64,
            linux_x86_64,
        })
    }
}

// ── PE Authenticode Stripping & Reproducible Build Hash ─────────────────────────────────────────

/// Why a file that looks like a PE executable cannot be put in its unsigned form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsignedFormError {
    BadHeader,
    UnexpectedCertificateTable,
}

impl fmt::Display for UnsignedFormError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadHeader => "the file's PE header is damaged or of an unknown kind",
            Self::UnexpectedCertificateTable => {
                "the file's certificate table is not at its end, so its signature can't be removed"
            }
        })
    }
}

impl core::error::Error for UnsignedFormError {}

const PE32_MAGIC: u16 = 0x10b;
const PE32_PLUS_MAGIC: u16 = 0x20b;
const SECURITY_DIRECTORY: usize = 4;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    Some(u16::from_le_bytes(b.get(at..end)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(b.get(at..end)?.try_into().ok()?))
}

/// Returns `bytes` without an Authenticode signature, with the PE checksum cleared and padded to
/// a multiple of 8 bytes. Non-PE files are returned unchanged.
pub fn unsigned_form(bytes: &[u8]) -> Result<Cow<'_, [u8]>, UnsignedFormError> {
    if bytes.len() < 64 || &bytes[..2] != b"MZ" {
        return Ok(Cow::Borrowed(bytes));
    }
    let Some(pe) = u32_at(bytes, 60).map(|v| v as usize) else {
        return Ok(Cow::Borrowed(bytes));
    };
    let Some(pe_end) = pe.checked_add(4) else {
        return Ok(Cow::Borrowed(bytes));
    };
    if bytes.get(pe..pe_end) != Some(b"PE\0\0".as_slice()) {
        return Ok(Cow::Borrowed(bytes));
    }
    let opt = pe.checked_add(24).ok_or(UnsignedFormError::BadHeader)?;
    let dirs = match u16_at(bytes, opt).ok_or(UnsignedFormError::BadHeader)? {
        PE32_MAGIC => opt.checked_add(96).ok_or(UnsignedFormError::BadHeader)?,
        PE32_PLUS_MAGIC => opt.checked_add(112).ok_or(UnsignedFormError::BadHeader)?,
        _ => return Err(UnsignedFormError::BadHeader),
    };
    if bytes.len() < dirs {
        return Err(UnsignedFormError::BadHeader);
    }
    let count_at = dirs.checked_sub(4).ok_or(UnsignedFormError::BadHeader)?;
    let count = u32_at(bytes, count_at).ok_or(UnsignedFormError::BadHeader)? as usize;
    let checksum = opt.checked_add(64).ok_or(UnsignedFormError::BadHeader)?;
    let checksum_end = checksum
        .checked_add(4)
        .ok_or(UnsignedFormError::BadHeader)?;
    let mut out = bytes.to_vec();
    out.get_mut(checksum..checksum_end)
        .ok_or(UnsignedFormError::BadHeader)?
        .fill(0);
    if count > SECURITY_DIRECTORY {
        let entry_offset = SECURITY_DIRECTORY
            .checked_mul(8)
            .ok_or(UnsignedFormError::BadHeader)?;
        let entry = dirs
            .checked_add(entry_offset)
            .ok_or(UnsignedFormError::BadHeader)?;
        let entry_size_at = entry.checked_add(4).ok_or(UnsignedFormError::BadHeader)?;
        let entry_end = entry.checked_add(8).ok_or(UnsignedFormError::BadHeader)?;
        let offset = u32_at(bytes, entry).ok_or(UnsignedFormError::BadHeader)? as usize;
        let size = u32_at(bytes, entry_size_at).ok_or(UnsignedFormError::BadHeader)? as usize;
        if size != 0 {
            if !offset.is_multiple_of(8)
                || offset.checked_add(size) != Some(bytes.len())
                || offset < entry_end
            {
                return Err(UnsignedFormError::UnexpectedCertificateTable);
            }
            out.truncate(offset);
        }
        out.get_mut(entry..entry_end)
            .ok_or(UnsignedFormError::BadHeader)?
            .fill(0);
    }
    let padded_len = out
        .len()
        .checked_next_multiple_of(8)
        .ok_or(UnsignedFormError::BadHeader)?;
    out.resize(padded_len, 0);
    Ok(Cow::Owned(out))
}

/// The SHA-256 of `bytes` in [`unsigned_form`]: what a release's `SHA256SUMS` lists for it.
pub fn build_sha256(bytes: &[u8]) -> Result<[u8; 32], UnsignedFormError> {
    Ok(sha256(&unsigned_form(bytes)?))
}

/// Convenience wrapper returning [`build_sha256`] as a [`Hash32`].
pub fn build_hash(bytes: &[u8]) -> Result<Hash32, UnsignedFormError> {
    build_sha256(bytes).map(Hash32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(seed: u8) -> Keypair {
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32])
    }

    #[test]
    fn release_authority_and_node_manifest_roundtrip_and_chunk_proofs() {
        let bin = vec![0x5a; NODE_RELEASE_CHUNK_BYTES * 2 + 123];
        let art = NodeBinaryArtifact::from_binary(
            PlatformTarget::LinuxX86_64,
            &bin,
            Some("https://example.invalid/xcr-console".to_owned()),
        )
        .unwrap();
        assert_eq!(art.total_chunks(), 3);
        assert!(art.verify_complete_binary(&bin));

        let tree = BinaryChunkTree::build(&bin).unwrap();
        for idx in 0..tree.total_chunks() {
            let start = idx as usize * NODE_RELEASE_CHUNK_BYTES;
            let end = (start + NODE_RELEASE_CHUNK_BYTES).min(bin.len());
            let proof = tree.prove(idx).unwrap();
            assert!(verify_binary_chunk(
                idx,
                tree.total_chunks(),
                &bin[start..end],
                &proof,
                &tree.root()
            ));
        }

        let (manifest, auth) = NodeReleaseManifest::sign(
            &[7u8; 32],
            "0.5.7",
            42,
            2,
            1,
            Some(50_000),
            1_440,
            "release notes",
            vec![art],
        )
        .unwrap();
        assert!(manifest.verify_signatures(&auth));
        let txt = manifest.to_manifest_text();
        let parsed = NodeReleaseManifest::from_manifest_text(&txt).unwrap();
        assert_eq!(parsed, manifest);
        assert!(parsed.verify_signatures(&auth));

        // Tamper version -> signature fails
        let mut tampered = parsed;
        tampered.version = "0.5.8".to_owned();
        assert!(!tampered.verify_signatures(&auth));
    }

    #[test]
    fn release_policy_rotation_and_chain_verification() {
        let (mut m1, mut m2, mut m3, m4) = (member(1), member(2), member(3), member(4));
        let cur_pol =
            MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m3.public_key()])
                .unwrap();
        let next_pol =
            MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m4.public_key()])
                .unwrap();
        let (_, cls1) = derive_release_signing_keypair(&[10; 32]);
        let (_, cls2) = derive_release_signing_keypair(&[11; 32]);
        let root = ReleaseAuthority::threshold(cls1, &cur_pol).unwrap();
        let mut rot =
            ReleasePolicyRotation::draft(root, cls2, next_pol, "replace member 3").unwrap();
        let d = rot.signing_digest();
        let s1 = cur_pol.sign_share(&mut m1, d.as_bytes()).unwrap();
        let s2 = cur_pol.sign_share(&mut m2, d.as_bytes()).unwrap();
        let s3 = cur_pol.sign_share(&mut m3, d.as_bytes()).unwrap();
        // 2-of-3 is not enough for group change (needs 3 = approve + 1)
        let two = cur_pol
            .combine(&[s1.clone(), s2.clone()], d.as_bytes())
            .unwrap();
        assert!(!rot.attach_authority_signature(&two));
        let three = cur_pol.combine_at(&[s1, s2, s3], d.as_bytes(), 3).unwrap();
        assert!(rot.attach_authority_signature(&three));
        let txt = rot.to_text();
        assert_eq!(ReleasePolicyRotation::from_text(&txt), Some(rot.clone()));

        let mut chain = ReleaseAuthorityChain::new(root);
        assert_eq!(chain.extend(rot, 100), Ok(true));
        assert_ne!(chain.head(), &root);
    }

    #[test]
    fn release_signal_archive_and_desktop_manifests_verify() {
        let mut miner_kp = member(9);
        let sig = ReleaseBuildSignal::sign(
            &mut miner_kp,
            Hash32([1; 32]),
            Hash32([2; 32]),
            Hash32([3; 32]),
        )
        .unwrap();
        assert!(sig.verify());
        assert_eq!(
            ReleaseBuildSignal::from_text(&sig.to_text()),
            Some(sig.clone())
        );

        let mut weights = BTreeMap::new();
        weights.insert(sig.signer_address(), 900);
        let mut tally = ReleaseSignalTally::default();
        assert_eq!(tally.add(&sig, &weights, &mut None), Ok(true));
        assert!(tally.is_backed(&Hash32([1; 32]), &weights, 1_000));

        // Archive manifest
        let data = b"tarball-bytes";
        let mut arch = ReleaseArchiveManifest::new(
            "v0.5.7",
            "mainnet",
            vec![ReleaseArchive {
                target: "linux-x86_64".to_owned(),
                file_name: "credits-v0.5.7-linux-x86_64.tar.gz".to_owned(),
                sha256: sha256(data),
            }],
        )
        .unwrap();
        let arch_auth = arch.sign_single(&[4u8; 32]);
        let arch_parsed =
            ReleaseArchiveManifest::from_manifest_text(&arch.to_manifest_text()).unwrap();
        assert!(
            arch_parsed
                .check_archive(
                    &arch_auth,
                    &ArchiveExpectation {
                        target: "linux-x86_64",
                        channel: Some("mainnet"),
                        tag: Some("v0.5.7"),
                        min_tag: Some("v0.5.6"),
                    },
                    data
                )
                .is_ok()
        );

        // Desktop update manifest
        let (desk, desk_auth) = DesktopUpdateManifest::sign_for_binary(
            &[5u8; 32],
            "0.5.7.abc1234",
            7,
            "https://example.invalid/xcr-desktop.exe",
            "Security fix",
            b"fake-exe",
        );
        let desk_parsed =
            DesktopUpdateManifest::from_manifest_text(&desk.to_manifest_text()).unwrap();
        assert!(desk_parsed.verify_downloaded_binary(&desk_auth, b"fake-exe"));
        assert!(!desk_parsed.verify_downloaded_binary(&desk_auth, b"tampered"));
    }

    #[test]
    fn pe_authenticode_stripping_roundtrip_and_rejection() {
        let mut exe = vec![0u8; 0x400];
        exe[..2].copy_from_slice(b"MZ");
        exe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        exe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let opt = 0x80 + 24;
        exe[opt..opt + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        exe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        for (i, b) in exe.iter_mut().enumerate().skip(0x200) {
            *b = (i % 251) as u8;
        }
        let mut signed = exe.clone();
        signed[opt + 64..opt + 68].copy_from_slice(&0x0012_3456u32.to_le_bytes());
        let offset = signed.len() as u32;
        let cert = [0xA5u8; 1500];
        signed.extend_from_slice(&cert);
        let entry = opt + 112 + SECURITY_DIRECTORY * 8;
        signed[entry..entry + 4].copy_from_slice(&offset.to_le_bytes());
        signed[entry + 4..entry + 8].copy_from_slice(&(cert.len() as u32).to_le_bytes());

        assert_eq!(unsigned_form(&signed).unwrap().as_ref(), exe.as_slice());
        assert_eq!(build_hash(&signed).unwrap(), Hash32(sha256(&exe)));

        signed.extend_from_slice(b"trailing");
        assert_eq!(
            unsigned_form(&signed),
            Err(UnsignedFormError::UnexpectedCertificateTable)
        );
    }

    #[test]
    fn oversized_and_malformed_manifests_and_hex_dos_rejected() {
        // Pre-decode hex length bounds reject huge or malformed hex without allocating.
        assert!(decode_hex_bounded("aabb", 1, 2).is_some());
        assert!(decode_hex_bounded("aabb", 3, 4).is_none());
        assert!(decode_hex_bounded("aabbcc", 1, 2).is_none());
        assert!(decode_hex_bounded("aab", 1, 4).is_none());
        assert!(decode_hex_bounded("aa", 1, usize::MAX).is_none());
        assert!(decode_hex_exact("aabb", 2).is_some());
        assert!(decode_hex_exact("aabb", 3).is_none());
        let huge_hex = "aa".repeat(MAX_MULTISIG_SIGNATURE_BYTES + 1);
        assert!(decode_hex_bounded(&huge_hex, 1, MAX_MULTISIG_SIGNATURE_BYTES).is_none());

        // NodeReleaseManifest: valid baseline, size cap, line caps, field caps, hex bounds.
        let bin = vec![0x42; 4_096];
        let art = NodeBinaryArtifact::from_binary(
            PlatformTarget::LinuxX86_64,
            &bin,
            Some("https://example.invalid/xcr-console".to_owned()),
        )
        .unwrap();
        let (manifest, _) =
            NodeReleaseManifest::sign(&[0x11; 32], "0.5.7", 10, 1, 1, None, 60, "ok", vec![art])
                .unwrap();
        let base_text = manifest.to_manifest_text();
        assert!(NodeReleaseManifest::from_manifest_text(&base_text).is_some());

        // Exact size cap with trailing blank lines still passes; +1 byte fails.
        let mut at_cap = base_text.clone();
        while at_cap.len() < MAX_RELEASE_MANIFEST_BYTES {
            at_cap.push('\n');
        }
        assert!(NodeReleaseManifest::from_manifest_text(&at_cap).is_some());
        at_cap.push('\n');
        assert!(NodeReleaseManifest::from_manifest_text(&at_cap).is_none());

        // Excess non-empty key=value lines and excess comment lines rejected.
        let mut many_keys = base_text.clone();
        for i in 0..=MAX_RELEASE_MANIFEST_LINES {
            many_keys.push_str(&format!("extra_{i}=1\n"));
        }
        assert!(NodeReleaseManifest::from_manifest_text(&many_keys).is_none());
        let mut many_comments = String::new();
        for _ in 0..=MAX_RELEASE_MANIFEST_LINES {
            many_comments.push_str("# c\n");
        }
        many_comments.push_str(&base_text);
        assert!(NodeReleaseManifest::from_manifest_text(&many_comments).is_none());

        // Oversized version, notes, URL, and half-present multisig rejected.
        let bad_ver = base_text.replacen(
            "version=0.5.7",
            &format!("version={}", "v".repeat(MAX_RELEASE_VERSION_BYTES + 1)),
            1,
        );
        assert!(NodeReleaseManifest::from_manifest_text(&bad_ver).is_none());
        let bad_notes = base_text.replacen(
            "notes=ok",
            &format!("notes={}", "n".repeat(MAX_RELEASE_NOTES_BYTES + 1)),
            1,
        );
        assert!(NodeReleaseManifest::from_manifest_text(&bad_notes).is_none());
        let bad_url = base_text.replacen(
            "https://example.invalid/xcr-console",
            &format!(
                "https://example.invalid/{}",
                "u".repeat(MAX_RELEASE_URL_BYTES)
            ),
            1,
        );
        assert!(NodeReleaseManifest::from_manifest_text(&bad_url).is_none());
        let orphan_ms_root = format!("{base_text}multisig_policy_root={}\n", "11".repeat(32));
        assert!(NodeReleaseManifest::from_manifest_text(&orphan_ms_root).is_none());
        let bad_hyb = base_text.replacen("hybrid_sig=", "hybrid_sig=aa", 1);
        assert!(NodeReleaseManifest::from_manifest_text(&bad_hyb).is_none());

        // ReleasePolicyRotation: oversized bytes, lines, next_policy hex, authority_sig hex.
        let (m1, m2, m3) = (member(1), member(2), member(3));
        let pol = MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m3.public_key()])
            .unwrap();
        let founder = ReleaseAuthority::single_signer(&[0x21; 32]);
        let (_, cls2) = derive_release_signing_keypair(&[0x22; 32]);
        let mut rot = ReleasePolicyRotation::draft(founder, cls2, pol, "handover").unwrap();
        assert!(rot.sign_as_single_signer(&[0x21; 32]));
        let rot_txt = rot.to_text();
        assert!(ReleasePolicyRotation::from_text(&rot_txt).is_some());
        let mut rot_over_comments = String::new();
        for _ in 0..=MAX_RELEASE_POLICY_ROTATION_LINES {
            rot_over_comments.push_str("# comment\n");
        }
        rot_over_comments.push_str(&rot_txt);
        assert!(ReleasePolicyRotation::from_text(&rot_over_comments).is_none());
        let bad_pol_hex = rot_txt
            .lines()
            .map(|l| {
                if l.starts_with("next_policy=") {
                    format!(
                        "next_policy={}\n",
                        "aa".repeat(MAX_MULTISIG_POLICY_BYTES + 1)
                    )
                } else {
                    format!("{l}\n")
                }
            })
            .collect::<String>();
        assert!(ReleasePolicyRotation::from_text(&bad_pol_hex).is_none());

        // ReleaseAuthorityChain::parse_stored caps segment count and total bytes.
        let repeated_chain = vec![rot_txt.clone(); MAX_RELEASE_POLICY_CHAIN + 5].join("---\n");
        assert_eq!(
            ReleaseAuthorityChain::parse_stored(&repeated_chain).len(),
            MAX_RELEASE_POLICY_CHAIN
        );
        let huge_chain = "a".repeat(MAX_RELEASE_AUTHORITY_CHAIN_TEXT_BYTES + 1);
        assert!(ReleaseAuthorityChain::parse_stored(&huge_chain).is_empty());

        // ReleaseBuildSignal: excess lines and oversized text rejected.
        let mut miner_kp = member(9);
        let sig = ReleaseBuildSignal::sign(
            &mut miner_kp,
            Hash32([1; 32]),
            Hash32([2; 32]),
            Hash32([3; 32]),
        )
        .unwrap();
        let sig_txt = sig.to_text();
        assert!(ReleaseBuildSignal::from_text(&format!("{sig_txt}extra=1\n")).is_none());
        assert!(ReleaseBuildSignal::from_text(&"a".repeat(MAX_RELEASE_SIGNAL_BYTES + 1)).is_none());

        // ReleaseArchiveManifest: oversized bytes & duplicate signatures rejected.
        let mut arch = ReleaseArchiveManifest::new(
            "v1.0.0",
            "mainnet",
            vec![ReleaseArchive {
                target: "linux-x86_64".to_owned(),
                file_name: "credits.tar.gz".to_owned(),
                sha256: sha256(b"bin"),
            }],
        )
        .unwrap();
        arch.sign_single(&[0x33; 32]);
        let arch_txt = arch.to_manifest_text();
        assert!(ReleaseArchiveManifest::from_manifest_text(&arch_txt).is_some());
        let dup_sig = format!("{arch_txt}classical_sig={}\n", "00".repeat(64));
        assert!(ReleaseArchiveManifest::from_manifest_text(&dup_sig).is_none());
        assert!(
            ReleaseArchiveManifest::from_manifest_text(&"a".repeat(MAX_ARCHIVE_MANIFEST_BYTES + 1))
                .is_none()
        );

        // DesktopUpdateManifest: oversized bytes, excess lines, oversized hex rejected.
        let (desk, _) = DesktopUpdateManifest::sign_for_binary(
            &[0x44; 32],
            "0.5.7",
            7,
            "https://example.invalid/app.exe",
            "ok",
            b"exe",
        );
        let desk_txt = desk.to_manifest_text();
        assert!(DesktopUpdateManifest::from_manifest_text(&desk_txt).is_some());
        assert!(
            DesktopUpdateManifest::from_manifest_text(
                &"a".repeat(MAX_DESKTOP_UPDATE_MANIFEST_BYTES + 1)
            )
            .is_none()
        );
        let mut desk_many_lines = desk_txt.clone();
        for i in 0..=MAX_DESKTOP_UPDATE_MANIFEST_LINES {
            desk_many_lines.push_str(&format!("unknown_{i}=1\n"));
        }
        assert!(DesktopUpdateManifest::from_manifest_text(&desk_many_lines).is_none());

        // SealedComputeWindow: malformed extra tokens, duplicate first/last, excess buckets.
        assert_eq!(
            SealedComputeWindow::from_text(
                &format!(
                    "window=10\nfirst=0\nfirst=1\nlast=9\nb=0 {} 1\n",
                    "11".repeat(32)
                ),
                10
            ),
            SealedComputeWindow::new(10)
        );
        assert_eq!(
            SealedComputeWindow::from_text(
                &format!(
                    "window=10\nfirst=0\nlast=9\nb=0 {} 1 trailing\n",
                    "11".repeat(32)
                ),
                10
            ),
            SealedComputeWindow::new(10)
        );
        let mut too_many_buckets = String::from("window=60\nfirst=0\nlast=1000\n");
        for idx in 0..=MAX_COMPUTE_WINDOW_BUCKETS {
            too_many_buckets.push_str(&format!("b={idx} {} 1\n", "11".repeat(32)));
        }
        assert_eq!(
            SealedComputeWindow::from_text(&too_many_buckets, 60),
            SealedComputeWindow::new(60)
        );
    }

    #[test]
    fn checked_arithmetic_and_overflow_safety() {
        // PE helpers at extreme offsets must never overflow.
        assert_eq!(u16_at(&[0u8; 4], usize::MAX), None);
        assert_eq!(u16_at(&[0u8; 4], usize::MAX - 1), None);
        assert_eq!(u32_at(&[0u8; 4], usize::MAX), None);
        assert_eq!(u32_at(&[0u8; 4], usize::MAX - 3), None);

        // MZ file with e_lfanew = u32::MAX (overflow hazard on `pe + 24` / `pe + 4`).
        let mut max_lfanew = vec![0u8; 128];
        max_lfanew[..2].copy_from_slice(b"MZ");
        max_lfanew[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            unsigned_form(&max_lfanew).unwrap().as_ref(),
            max_lfanew.as_slice()
        );

        // Valid PE32+ header with overflowing certificate table offset + size -> clean error.
        let mut bad_cert = vec![0u8; 0x300];
        bad_cert[..2].copy_from_slice(b"MZ");
        bad_cert[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        bad_cert[0x80..0x84].copy_from_slice(b"PE\0\0");
        let opt = 0x80 + 24;
        bad_cert[opt..opt + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        bad_cert[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let entry = opt + 112 + SECURITY_DIRECTORY * 8;
        bad_cert[entry..entry + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        bad_cert[entry + 4..entry + 8].copy_from_slice(&16u32.to_le_bytes());
        assert_eq!(
            unsigned_form(&bad_cert),
            Err(UnsignedFormError::UnexpectedCertificateTable)
        );

        // Rollout wave arithmetic with rollout_window_epochs = u64::MAX must never overflow.
        let art =
            NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, b"bin", None).unwrap();
        let (manifest, _) = NodeReleaseManifest::sign(
            &[0x55; 32],
            "0.5.7",
            1,
            1,
            1,
            Some(0),
            u64::MAX,
            "max window",
            vec![art],
        )
        .unwrap();
        for i in 0..64u8 {
            let (_wave, unlock) =
                manifest.rollout_schedule_for_node(&Address([i; 32]), u64::MAX - 5);
            assert_eq!(unlock, 0);
        }

        // SealedComputeWindow at epoch = u64::MAX and bucket idx = u64::MAX must never overflow.
        let mut win = SealedComputeWindow::new(10);
        assert!(win.observe_seal(u64::MAX, [(Address([1; 32]), 5)]));
        assert!(!win.covers_full_window());
        let mut win_one = SealedComputeWindow::new(1);
        assert!(win_one.observe_seal(u64::MAX, [(Address([1; 32]), 5)]));
        assert!(win_one.covers_full_window());
        let parsed_max_bucket = SealedComputeWindow::from_text(
            &format!(
                "window=1\nfirst=0\nlast={}\nb={} {} 5\n",
                u64::MAX,
                u64::MAX,
                "11".repeat(32)
            ),
            1,
        );
        assert!(parsed_max_bucket.covers_full_window());

        // Huge byte_len saturates to u32::MAX rather than silently truncating.
        let huge_art = NodeBinaryArtifact {
            target: PlatformTarget::LinuxX86_64,
            byte_len: u64::MAX,
            sha256: [0; 32],
            chunk_merkle_root: Hash32::ZERO,
            https_url: None,
        };
        assert_eq!(huge_art.total_chunks(), u32::MAX);
    }

    #[test]
    fn release_authority_chain_rebuild_at_epoch_and_fail_closed_sunset() {
        let founder_seed = [0x61; 32];
        let founder = ReleaseAuthority::single_signer(&founder_seed);
        let (mut m1, mut m2, mut m3, m4) = (member(1), member(2), member(3), member(4));
        let p1 = MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m3.public_key()])
            .unwrap();
        let (_, cls1) = derive_release_signing_keypair(&[0x62; 32]);
        let mut rot1 =
            ReleasePolicyRotation::draft(founder, cls1, p1.clone(), "to threshold").unwrap();
        assert!(rot1.sign_as_single_signer(&founder_seed));

        // Pre-sunset rebuild_at_epoch accepts founder -> threshold handover.
        let pre = ReleaseAuthorityChain::rebuild_at_epoch(
            founder,
            vec![rot1.clone()],
            EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS - 1),
        );
        assert_eq!(pre.rotations().len(), 1);
        assert_ne!(pre.head(), &founder);

        // At sunset, rebuild_at_epoch refuses founder handover.
        let at_sunset = ReleaseAuthorityChain::rebuild_at_epoch(
            founder,
            vec![rot1.clone()],
            EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS),
        );
        assert!(at_sunset.rotations().is_empty());
        assert_eq!(at_sunset.head(), &founder);

        // Stored pre-accepted founder -> threshold chain rebuilds cleanly via `rebuild`
        // (founder-key sunset was enforced on initial acceptance, so restarting post-sunset
        // does not strand the node on the retired founder key).
        let stored_rebuilt = ReleaseAuthorityChain::rebuild(founder, vec![rot1]);
        assert_eq!(stored_rebuilt.rotations().len(), 1);
        assert_ne!(stored_rebuilt.head(), &founder);

        // Threshold roots rebuild cleanly both via `rebuild` and post-sunset `rebuild_at_epoch`.
        let thresh_root = ReleaseAuthority::threshold(cls1, &p1).unwrap();
        let p2 = MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m4.public_key()])
            .unwrap();
        let (_, cls2) = derive_release_signing_keypair(&[0x63; 32]);
        let mut rot2 = ReleasePolicyRotation::draft(thresh_root, cls2, p2, "replace m3").unwrap();
        let d = rot2.signing_digest();
        let s1 = p1.sign_share(&mut m1, d.as_bytes()).unwrap();
        let s2 = p1.sign_share(&mut m2, d.as_bytes()).unwrap();
        let s3 = p1.sign_share(&mut m3, d.as_bytes()).unwrap();
        let combined = p1.combine_at(&[s1, s2, s3], d.as_bytes(), 3).unwrap();
        assert!(rot2.attach_authority_signature(&combined));

        let rebuilt_thresh = ReleaseAuthorityChain::rebuild(thresh_root, vec![rot2.clone()]);
        assert_eq!(rebuilt_thresh.rotations().len(), 1);
        assert_ne!(rebuilt_thresh.head(), &thresh_root);

        let post_sunset_thresh = ReleaseAuthorityChain::rebuild_at_epoch(
            thresh_root,
            vec![rot2],
            EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS + 5_000_000),
        );
        assert_eq!(post_sunset_thresh.head(), rebuilt_thresh.head());
    }

    #[test]
    fn frozen_mainnet_protocol_invariant_and_installability_phases() {
        let seed = [0x71; 32];
        let (mut m1, mut m2, mut m3) = (member(11), member(12), member(13));
        let policy =
            MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m3.public_key()])
                .unwrap();
        let (_, cls_pk) = derive_release_signing_keypair(&seed);
        let threshold_auth = ReleaseAuthority::threshold(cls_pk, &policy).unwrap();
        let founder_auth = ReleaseAuthority::single_signer(&seed);

        let mk_manifest = |proto_ver: u16| -> NodeReleaseManifest {
            let art = NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, b"node", None)
                .unwrap();
            NodeReleaseManifest::sign(
                &seed,
                "0.5.7",
                42,
                proto_ver,
                1,
                None,
                60,
                "security fix",
                vec![art],
            )
            .unwrap()
            .0
        };

        let mut sign_k_of_n = |mut m: NodeReleaseManifest, required: u8| -> NodeReleaseManifest {
            let d = m.authority_signing_digest();
            let mut shares = vec![
                policy.sign_share(&mut m1, d.as_bytes()).unwrap(),
                policy.sign_share(&mut m2, d.as_bytes()).unwrap(),
            ];
            if required == 3 {
                shares.push(policy.sign_share(&mut m3, d.as_bytes()).unwrap());
            }
            let sig = policy.combine_at(&shares, d.as_bytes(), required).unwrap();
            assert!(m.attach_authority_signature(&threshold_auth, &sig));
            m
        };

        let mainnet_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let devnet_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let empty_window = SealedComputeWindow::new(10);
        let empty_signals = ReleaseSignalTally::default();

        // 1. Unpinned official placeholder authority refused on Mainnet.
        let m_v1 = sign_k_of_n(mk_manifest(1), 2);
        let official = ReleaseAuthority::official();
        let unpinned_ctx = ReleaseInstallContext {
            network: NetworkProfile::Mainnet,
            current_epoch: EpochId(100),
            authority: &official,
            phase: ReleaseAuthorityPhase::Keyholders,
            handover_rules: ReleaseHandoverRules::PHASE2,
            compute_window: &empty_window,
            signals: &empty_signals,
            backed_since_epoch: None,
            current_rules: &mainnet_rules,
            candidate_rules: None,
            candidate_rule_entries: None,
        };
        assert_eq!(
            verify_release_installable(&m_v1, &unpinned_ctx),
            Err(ReleaseInstallRefused::AuthorityNotPinned)
        );

        // 2. Frozen Mainnet Protocol Invariant rejects protocol_version != max_known_version().
        let m_v2 = sign_k_of_n(mk_manifest(2), 2);
        let proto_bump_ctx = ReleaseInstallContext {
            authority: &threshold_auth,
            ..unpinned_ctx
        };
        assert_eq!(
            verify_release_installable(&m_v2, &proto_bump_ctx),
            Err(ReleaseInstallRefused::FrozenMainnetProtocolVersionChange)
        );

        // On Devnet, protocol_version bump is permitted.
        let devnet_ctx = ReleaseInstallContext {
            network: NetworkProfile::LocalDevnet,
            current_rules: &devnet_rules,
            ..proto_bump_ctx
        };
        assert_eq!(
            verify_release_installable(&m_v2, &devnet_ctx),
            Ok(ReleaseInstallVerdict {
                supermajority_required: false,
                emergency_unanimous_grace: false,
                required_grace_epochs: 0,
            })
        );

        // 3. Frozen Mainnet rejects added/mutated RuleSchedule entries and PauseModule rules.
        let base_entry = mainnet_rules.entries()[0];
        let mut mutated_rules = base_entry.rules;
        mutated_rules.min_base_fee_bits += 1;
        let mutated_entries = [RuleEntry {
            activation: Activation::Genesis,
            rules: mutated_rules,
        }];
        let mut pause_rules = base_entry.rules;
        pause_rules.version = 2;
        let pause_entries = [
            base_entry,
            RuleEntry {
                activation: Activation::PauseModule {
                    epoch: EpochId(1_000),
                    module_id: 20,
                    reason: "pause test",
                },
                rules: pause_rules,
            },
        ];
        for bad_entries in [mutated_entries.as_slice(), pause_entries.as_slice()] {
            let ctx = ReleaseInstallContext {
                candidate_rule_entries: Some(bad_entries),
                ..proto_bump_ctx
            };
            assert_eq!(
                verify_release_installable(&m_v1, &ctx),
                Err(ReleaseInstallRefused::FrozenMainnetRuleScheduleMutation)
            );
        }
        assert_eq!(
            verify_release_installable(
                &m_v1,
                &ReleaseInstallContext {
                    current_rules: &devnet_rules,
                    ..proto_bump_ctx
                }
            ),
            Err(ReleaseInstallRefused::NetworkScheduleMismatch)
        );

        // 4. Phase 1 Keyholders: single founder works before sunset, fails at sunset.
        let founder_m1 = mk_manifest(1);
        assert!(
            verify_release_installable(
                &founder_m1,
                &ReleaseInstallContext {
                    authority: &founder_auth,
                    current_epoch: EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS - 1),
                    ..proto_bump_ctx
                }
            )
            .is_ok()
        );
        assert_eq!(
            verify_release_installable(
                &founder_m1,
                &ReleaseInstallContext {
                    authority: &founder_auth,
                    current_epoch: EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS),
                    ..proto_bump_ctx
                }
            ),
            Err(ReleaseInstallRefused::FounderKeySunset)
        );

        // 5. Phase 2 Network on a snapshot node with empty window MUST refuse (no bypass!).
        let phase2 = ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: 50,
        };
        assert_eq!(
            verify_release_installable(
                &m_v1,
                &ReleaseInstallContext {
                    phase: phase2,
                    ..proto_bump_ctx
                }
            ),
            Err(ReleaseInstallRefused::IncompleteComputeWindow)
        );

        // 6. Broad compute window (20 equal 5% miners) enforces 85% supermajority + grace period,
        //    and unanimous n-of-n threshold emergency patches shorten grace to 24h (1,440 epochs).
        let mut miners: Vec<Keypair> = (1..=20u8)
            .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x80 + s; 32]))
            .collect();
        let shares: Vec<(Address, u64)> = miners.iter().map(|m| (m.address(), 5)).collect();
        let mut broad_win = SealedComputeWindow::new(10);
        for ep in 1..=10 {
            assert!(broad_win.observe_seal(ep, shares.iter().copied()));
        }
        assert!(broad_win.requires_supermajority());

        let m_unanimous = sign_k_of_n(mk_manifest(1), 3);
        assert!(m_unanimous.verify_signatures(&threshold_auth));
        assert!(m_unanimous.verify_unanimous_threshold_signatures(&threshold_auth));
        assert!(!m_v1.verify_unanimous_threshold_signatures(&threshold_auth));
        assert_eq!(
            m_v1.reproducible_build_hash(),
            m_unanimous.reproducible_build_hash()
        );
        assert_eq!(
            required_release_grace_epochs(&m_v1, &threshold_auth, ReleaseHandoverRules::PHASE2),
            ReleaseHandoverRules::PHASE2.grace_epochs
        );
        assert_eq!(
            required_release_grace_epochs(
                &m_unanimous,
                &threshold_auth,
                ReleaseHandoverRules::PHASE2
            ),
            EMERGENCY_PATCH_GRACE_EPOCHS
        );

        // 16 / 20 = 80% -> refused.
        let mut tally = ReleaseSignalTally::default();
        let weights = broad_win.weights();
        let build_hash = m_v1.reproducible_build_hash();
        for miner in miners.iter_mut().take(16) {
            let s = ReleaseBuildSignal::sign(miner, build_hash, Hash32([4; 32]), Hash32([5; 32]))
                .unwrap();
            assert_eq!(tally.add(&s, &weights, &mut None), Ok(true));
        }
        let broad_ctx = ReleaseInstallContext {
            network: NetworkProfile::Mainnet,
            current_epoch: EpochId(100_000),
            authority: &threshold_auth,
            phase: phase2,
            handover_rules: ReleaseHandoverRules::PHASE2,
            compute_window: &broad_win,
            signals: &tally,
            backed_since_epoch: Some(EpochId(10)),
            current_rules: &mainnet_rules,
            candidate_rules: Some(&mainnet_rules),
            candidate_rule_entries: Some(mainnet_rules.entries()),
        };
        assert_eq!(
            verify_release_installable(&m_v1, &broad_ctx),
            Err(ReleaseInstallRefused::InsufficientComputeSupermajority)
        );

        // 17 / 20 = 85% -> backed!
        let s17 = ReleaseBuildSignal::sign(
            &mut miners[16],
            build_hash,
            Hash32([4; 32]),
            Hash32([5; 32]),
        )
        .unwrap();
        assert_eq!(tally.add(&s17, &weights, &mut None), Ok(true));

        let backed_ctx = ReleaseInstallContext {
            network: NetworkProfile::Mainnet,
            current_epoch: EpochId(100_000),
            authority: &threshold_auth,
            phase: phase2,
            handover_rules: ReleaseHandoverRules::PHASE2,
            compute_window: &broad_win,
            signals: &tally,
            backed_since_epoch: Some(EpochId(10)),
            current_rules: &mainnet_rules,
            candidate_rules: Some(&mainnet_rules),
            candidate_rule_entries: Some(mainnet_rules.entries()),
        };

        // Standard 2-of-3: refused at 24h (`10 + 1,440`), accepted at 30d (`10 + 43,200`).
        assert_eq!(
            verify_release_installable(
                &m_v1,
                &ReleaseInstallContext {
                    current_epoch: EpochId(10 + EMERGENCY_PATCH_GRACE_EPOCHS),
                    ..backed_ctx
                }
            ),
            Err(ReleaseInstallRefused::GracePeriodNotElapsed)
        );
        assert_eq!(
            verify_release_installable(
                &m_v1,
                &ReleaseInstallContext {
                    current_epoch: EpochId(10 + ReleaseHandoverRules::PHASE2.grace_epochs),
                    ..backed_ctx
                }
            ),
            Ok(ReleaseInstallVerdict {
                supermajority_required: true,
                emergency_unanimous_grace: false,
                required_grace_epochs: ReleaseHandoverRules::PHASE2.grace_epochs,
            })
        );

        // Unanimous 3-of-3 emergency patch: refused at `10 + 1,439`, accepted at `10 + 1,440`!
        assert_eq!(
            verify_release_installable(
                &m_unanimous,
                &ReleaseInstallContext {
                    current_epoch: EpochId(10 + EMERGENCY_PATCH_GRACE_EPOCHS - 1),
                    ..backed_ctx
                }
            ),
            Err(ReleaseInstallRefused::GracePeriodNotElapsed)
        );
        assert_eq!(
            verify_release_installable(
                &m_unanimous,
                &ReleaseInstallContext {
                    current_epoch: EpochId(10 + EMERGENCY_PATCH_GRACE_EPOCHS),
                    ..backed_ctx
                }
            ),
            Ok(ReleaseInstallVerdict {
                supermajority_required: true,
                emergency_unanimous_grace: true,
                required_grace_epochs: EMERGENCY_PATCH_GRACE_EPOCHS,
            })
        );

        // Overflowing backed_since + required_grace fails closed.
        assert_eq!(
            verify_release_installable(
                &m_unanimous,
                &ReleaseInstallContext {
                    current_epoch: EpochId(u64::MAX),
                    backed_since_epoch: Some(EpochId(u64::MAX - 10)),
                    ..backed_ctx
                }
            ),
            Err(ReleaseInstallRefused::GracePeriodNotElapsed)
        );

        // Non-canonical intermediate share count (4 shares on a 3-of-5 policy) is rejected.
        let (mut k1, mut k2, mut k3, mut k4, k5) =
            (member(21), member(22), member(23), member(24), member(25));
        let p5 = MultisigPolicy::new(
            3,
            vec![
                k1.public_key(),
                k2.public_key(),
                k3.public_key(),
                k4.public_key(),
                k5.public_key(),
            ],
        )
        .unwrap();
        let auth5 = ReleaseAuthority::threshold(cls_pk, &p5).unwrap();
        let mut m5 = mk_manifest(1);
        let d5 = m5.authority_signing_digest();
        let four_shares = [
            p5.sign_share(&mut k1, d5.as_bytes()).unwrap(),
            p5.sign_share(&mut k2, d5.as_bytes()).unwrap(),
            p5.sign_share(&mut k3, d5.as_bytes()).unwrap(),
            p5.sign_share(&mut k4, d5.as_bytes()).unwrap(),
        ];
        let sig4 = p5.combine_at(&four_shares, d5.as_bytes(), 4).unwrap();
        assert!(!m5.attach_authority_signature(&auth5, &sig4));
    }
}
