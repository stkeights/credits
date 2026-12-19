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
    EdwardsPoint, HYBRID_SIGNATURE_WITH_KEY_BYTES, HYBRID87_SIGNATURE_WITH_KEY_BYTES, Keypair,
    MAX_AGILE_SIG_BYTES, MAX_MULTISIG_AGILE_SIGNATURE_BYTES, MAX_MULTISIG_MEMBERS, MultisigPolicy,
    PublicKey, SLH_DSA_256S_WIRE_SIG_BYTES, SLH_DSA_SHAKE_128F_SIG_BYTES,
    SLH_DSA_SHAKE_128S_SIG_BYTES, Scalar, Signature, SignatureScheme, ct_eq_slice, domain_hash,
    domain_hash_shake256_256, is_agile_pq_scheme, schnorr_sign, schnorr_verify, sha256,
    sign_agile_envelope, verify_agile_signature_bytes,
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

/// Maximum wire length of a single-signer post-quantum release signature (`36,864` bytes,
/// accommodating `SLH-DSA-SHAKE-256s` `29,857 B`, `SLH-DSA-128f`, `SLH-DSA-128s`,
/// `HybridMlDsa87`, and `HybridMlDsa65`, `[E-04]`).
pub const MAX_RELEASE_SINGLE_SIG_BYTES: usize = MAX_AGILE_SIG_BYTES;

/// Maximum wire length of a threshold `k`-of-`n` agile release multisig signature (`295,204`
/// bytes, accommodating up to 8-of-8 `SLH-DSA-SHAKE-256s` unanimous emergency patches, `[E-04]`).
pub const MAX_RELEASE_MULTISIG_SIG_BYTES: usize = MAX_MULTISIG_AGILE_SIGNATURE_BYTES;

/// Domain tag for deriving the Curve25519 classical release-signing scalar from a 32-byte seed.
pub const RELEASE_SIGNING_KEY_DOMAIN: &str = "XCR.RELEASE.SIGNING_KEY.V1";
/// Domain tag for deriving the post-quantum `HybridSchnorr25519MlDsa65` release keypair sub-seed.
pub const RELEASE_HYBRID_KEY_DOMAIN: &str = "XCR.RELEASE.HYBRID_KEY.V1";
/// Domain tag for deriving a post-lattice NIST Level-5 `SLH-DSA-SHAKE-256s` (`0x07`) release
/// keypair sub-seed (`[E-04]`).
pub const RELEASE_SLH_DSA_256S_KEY_DOMAIN: &str = "XCR.RELEASE.SLH_DSA_256S_KEY.V1";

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

/// Derives a deterministic post-lattice `SLH-DSA-SHAKE-256s` (`0x07`) release-signing keypair
/// and 32-byte public-key commitment from a 32-byte seed (`[E-04]`).
pub fn derive_slh_dsa_256s_release_keypair(master_seed: &[u8; 32]) -> (Keypair, [u8; 32]) {
    let mut sub_seed = domain_hash_shake256_256(RELEASE_SLH_DSA_256S_KEY_DOMAIN, &[master_seed]).0;
    let kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, sub_seed);
    xcr_crypto::zeroize_bytes(&mut sub_seed);
    let commitment = kp.public_key().merkle_root.0;
    (kp, commitment)
}

/// Derives a deterministic single-signer agile post-quantum release keypair for `scheme`
/// (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s`).
pub fn derive_agile_release_keypair(
    master_seed: &[u8; 32],
    scheme: SignatureScheme,
) -> Option<(Keypair, [u8; 32])> {
    match scheme {
        SignatureScheme::HybridSchnorr25519MlDsa65 => {
            Some(derive_hybrid_release_keypair(master_seed))
        }
        SignatureScheme::SlhDsa256s => Some(derive_slh_dsa_256s_release_keypair(master_seed)),
        SignatureScheme::HybridMlDsa87 | SignatureScheme::SlhDsa => {
            let tag = [scheme as u8];
            let mut sub_seed =
                domain_hash_shake256_256(RELEASE_SLH_DSA_256S_KEY_DOMAIN, &[&tag, master_seed]).0;
            let kp = Keypair::from_seed(scheme, sub_seed);
            xcr_crypto::zeroize_bytes(&mut sub_seed);
            let commitment = kp.public_key().merkle_root.0;
            Some((kp, commitment))
        }
        _ => None,
    }
}

/// Returns `true` iff `sig_bytes` has a valid self-contained wire length for one of the agile
/// single-signer PQ schemes (`HybridMlDsa65`, `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s`).
#[inline]
fn is_valid_self_contained_agile_sig_bytes(sig_bytes: &[u8]) -> bool {
    if sig_bytes.is_empty() || sig_bytes.len() > MAX_RELEASE_SINGLE_SIG_BYTES {
        return false;
    }
    match SignatureScheme::from_u8(sig_bytes[0]) {
        Some(SignatureScheme::HybridSchnorr25519MlDsa65) => {
            sig_bytes.len() == HYBRID_SIGNATURE_WITH_KEY_BYTES
        }
        Some(SignatureScheme::HybridMlDsa87) => {
            sig_bytes.len() == HYBRID87_SIGNATURE_WITH_KEY_BYTES
        }
        Some(SignatureScheme::SlhDsa) => matches!(
            sig_bytes.len(),
            len if len == 1 + SLH_DSA_SHAKE_128S_SIG_BYTES
                || len == 1 + SLH_DSA_SHAKE_128F_SIG_BYTES
        ),
        Some(SignatureScheme::SlhDsa256s) => sig_bytes.len() == SLH_DSA_256S_WIRE_SIG_BYTES,
        _ => false,
    }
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

    /// The authority of a single signer holding `master_seed` (`HybridSchnorr25519MlDsa65`).
    pub fn single_signer(master_seed: &[u8; 32]) -> Self {
        let (_, classical_pubkey) = derive_release_signing_keypair(master_seed);
        let (keypair, _) = derive_hybrid_release_keypair(master_seed);
        Self {
            classical_pubkey,
            quantum_safe_key: keypair.public_key(),
        }
    }

    /// The authority of a single post-lattice `SLH-DSA-SHAKE-256s` (`0x07`) signer derived from
    /// `master_seed` (`[E-04]`).
    pub fn single_signer_slh_dsa_256s(master_seed: &[u8; 32]) -> Self {
        let (_, classical_pubkey) = derive_release_signing_keypair(master_seed);
        let (keypair, _) = derive_slh_dsa_256s_release_keypair(master_seed);
        Self {
            classical_pubkey,
            quantum_safe_key: keypair.public_key(),
        }
    }

    /// The authority of a single agile post-quantum signer (`HybridMlDsa65`, `HybridMlDsa87`,
    /// `SlhDsa`, or `SlhDsa256s`) derived from `master_seed`.
    pub fn single_signer_with_scheme(
        master_seed: &[u8; 32],
        scheme: SignatureScheme,
    ) -> Option<Self> {
        let (_, classical_pubkey) = derive_release_signing_keypair(master_seed);
        let (keypair, _) = derive_agile_release_keypair(master_seed, scheme)?;
        Self::new(classical_pubkey, keypair.public_key())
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
        if signature.len() > MAX_RELEASE_MULTISIG_SIG_BYTES
            || signature.first() != Some(&(self.quantum_safe_key.scheme as u8))
        {
            return false;
        }
        if !self.is_threshold() {
            return verify_agile_signature_bytes(
                &self.quantum_safe_key,
                message,
                signature,
                None,
                None,
            )
            .is_ok();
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
        if signature.len() > MAX_RELEASE_MULTISIG_SIG_BYTES
            || signature.first() != Some(&(self.quantum_safe_key.scheme as u8))
        {
            return false;
        }
        if !self.is_threshold() {
            return verify_agile_signature_bytes(
                &self.quantum_safe_key,
                message,
                signature,
                None,
                None,
            )
            .is_ok();
        }
        let Some(sig) = Signature::from_bytes(signature) else {
            return false;
        };
        let Signature::Multisig { policy, shares } = &sig else {
            return false;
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
/// Canonical hard byte limit for parsed `XCR_NODE_RELEASE_V1` manifests (`768 KiB`, sized so hex-encoded
/// `SLH-DSA-SHAKE-256s` (`0x07`) single and 8-of-8 multisig release signatures fit cleanly, `[E-04]`).
pub const MAX_NODE_RELEASE_MANIFEST_BYTES: usize = 768 * 1024;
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
        + 2 * MAX_RELEASE_SINGLE_SIG_BYTES
        + 2 * MAX_RELEASE_MULTISIG_SIG_BYTES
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

    /// Returns `true` iff the manifest's metadata and artifact descriptors satisfy all structural
    /// bounds (checked even for keyholder-free Phase 2 manifests).
    pub fn is_structurally_valid(&self) -> bool {
        if self.version.is_empty()
            || self.version.len() > MAX_RELEASE_VERSION_BYTES
            || self.version.chars().any(char::is_control)
            || self.notes.len() > MAX_RELEASE_NOTES_BYTES
            || self.notes.chars().any(char::is_control)
            || self.artifacts.is_empty()
            || self.artifacts.len() > PlatformTarget::ALL.len()
        {
            return false;
        }
        self.artifacts.iter().all(|(target, art)| {
            art.target == *target
                && art.byte_len > 0
                && art.byte_len <= MAX_NODE_RELEASE_BINARY_BYTES as u64
                && art.https_url.as_deref().is_none_or(|u| {
                    !u.is_empty()
                        && u.len() <= MAX_RELEASE_URL_BYTES
                        && u.starts_with("https://")
                        && !u.chars().any(char::is_control)
                })
        })
    }

    /// Returns `true` iff this manifest carries keyholder signature material (as opposed to an
    /// explicit keyholder-free Phase 2 manifest verified solely by `>= 85%` sealed PoNC compute).
    #[inline]
    pub fn has_keyholder_signatures(&self) -> bool {
        !self.hybrid_sig.is_empty() || self.multisig_sig.is_some()
    }

    /// Builds a deterministic, unsigned Phase-2 [`NodeReleaseManifest`] with zero keyholder
    /// signatures, verifiable exclusively via `>= 85%` sealed PoNC compute consensus (`[S3-03]`).
    #[allow(clippy::too_many_arguments)]
    pub fn unsigned(
        version: impl Into<String>,
        build_number: u64,
        protocol_version: u16,
        practice_network_run: u32,
        required_by_epoch: Option<u64>,
        rollout_window_epochs: u64,
        notes: impl Into<String>,
        artifacts: Vec<NodeBinaryArtifact>,
    ) -> Option<Self> {
        if artifacts.is_empty() {
            return None;
        }
        let mut map = BTreeMap::new();
        for a in artifacts {
            map.insert(a.target, a);
        }
        let clean_notes = notes.into().replace(['\r', '\n'], " ").trim().to_owned();
        let manifest = Self {
            version: version.into().trim().to_owned(),
            build_number,
            protocol_version: protocol_version.max(DEFAULT_PROTOCOL_VERSION),
            practice_network_run: practice_network_run.max(1),
            required_by_epoch,
            rollout_window_epochs,
            notes: clean_notes,
            artifacts: map,
            schnorr_sig: [0u8; 64],
            hybrid_commitment: [0u8; 32],
            hybrid_sig: Vec::new(),
            multisig_policy_root: None,
            multisig_sig: None,
        };
        manifest.is_structurally_valid().then_some(manifest)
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
        Self::sign_with_scheme(
            master_seed,
            SignatureScheme::HybridSchnorr25519MlDsa65,
            version,
            build_number,
            protocol_version,
            practice_network_run,
            required_by_epoch,
            rollout_window_epochs,
            notes,
            artifacts,
        )
    }

    /// Signs a release manifest with a post-lattice NIST Level-5 `SLH-DSA-SHAKE-256s` (`0x07`)
    /// single-signer release authority derived from `master_seed` (`[E-04]`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_slh_dsa_256s(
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
        Self::sign_with_scheme(
            master_seed,
            SignatureScheme::SlhDsa256s,
            version,
            build_number,
            protocol_version,
            practice_network_run,
            required_by_epoch,
            rollout_window_epochs,
            notes,
            artifacts,
        )
    }

    /// Signs a release manifest with an agile single-signer post-quantum scheme (`HybridMlDsa65`,
    /// `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_scheme(
        master_seed: &[u8; 32],
        scheme: SignatureScheme,
        version: impl Into<String>,
        build_number: u64,
        protocol_version: u16,
        practice_network_run: u32,
        required_by_epoch: Option<u64>,
        rollout_window_epochs: u64,
        notes: impl Into<String>,
        artifacts: Vec<NodeBinaryArtifact>,
    ) -> Option<(Self, ReleaseAuthority)> {
        let mut manifest = Self::unsigned(
            version,
            build_number,
            protocol_version,
            practice_network_run,
            required_by_epoch,
            rollout_window_epochs,
            notes,
            artifacts,
        )?;
        let (secret, classical_pk) = derive_release_signing_keypair(master_seed);
        let (mut agile_kp, hybrid_commitment) = derive_agile_release_keypair(master_seed, scheme)?;
        manifest.hybrid_commitment = hybrid_commitment;
        let d_v1 = manifest.signing_digest();
        manifest.schnorr_sig = schnorr_sign(&secret, &classical_pk, d_v1.as_bytes());
        let d_hyb = manifest.hybrid_signing_digest();
        manifest.hybrid_sig = sign_agile_envelope(&mut agile_kp, d_hyb.as_bytes()).ok()?;
        let authority = ReleaseAuthority::single_signer_with_scheme(master_seed, scheme)?;
        Some((manifest, authority))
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
        if !self.is_structurally_valid()
            || !is_valid_self_contained_agile_sig_bytes(&self.hybrid_sig)
        {
            return false;
        }
        if !authority.verify_classical(self.signing_digest().as_bytes(), &self.schnorr_sig) {
            return false;
        }
        let Some(scheme) = SignatureScheme::from_u8(self.hybrid_sig[0]) else {
            return false;
        };
        let hyb_pk = PublicKey {
            scheme,
            merkle_root: Hash32(self.hybrid_commitment),
        };
        verify_agile_signature_bytes(
            &hyb_pk,
            self.hybrid_signing_digest().as_bytes(),
            &self.hybrid_sig,
            None,
            None,
        )
        .is_ok()
    }

    fn verify_unanimous_multisig_inner(
        authority: &ReleaseAuthority,
        digest: &[u8],
        ms_bytes: &[u8],
    ) -> bool {
        if ms_bytes.len() > MAX_RELEASE_MULTISIG_SIG_BYTES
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
            self.hybrid_sig.first() == Some(&(authority.quantum_safe_key().scheme as u8))
                && ct_eq_slice(&self.hybrid_commitment, authority.commitment())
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
        let mut out = String::with_capacity(
            12_000usize
                .saturating_add(self.hybrid_sig.len().saturating_mul(2))
                .saturating_add(
                    self.multisig_sig
                        .as_ref()
                        .map_or(0, |ms| ms.len().saturating_mul(2)),
                ),
        );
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
        if !self.has_keyholder_signatures()
            && self.schnorr_sig == [0u8; 64]
            && self.hybrid_commitment == [0u8; 32]
            && self.multisig_policy_root.is_none()
        {
            out.push_str("unsigned_phase2=true\n");
        } else {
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
        let mut unsigned_phase2 = false;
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
                    if val.is_empty()
                        || val.len() > MAX_RELEASE_VERSION_BYTES
                        || val.chars().any(char::is_control)
                    {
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
                    if val.len() > MAX_RELEASE_NOTES_BYTES || val.chars().any(char::is_control) {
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
                        if u.len() > MAX_RELEASE_URL_BYTES
                            || !u.starts_with("https://")
                            || u.chars().any(char::is_control)
                        {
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
                "unsigned_phase2" => {
                    if val != "true" {
                        return None;
                    }
                    unsigned_phase2 = true;
                }
                "schnorr_sig" => schnorr_sig = Some(decode_hex_64(val)?),
                "hybrid_commitment" => hybrid_commitment = Some(decode_hex_32(val)?),
                "hybrid_sig" => {
                    let raw = decode_hex_bounded(val, 1, MAX_RELEASE_SINGLE_SIG_BYTES)?;
                    if !is_valid_self_contained_agile_sig_bytes(&raw) {
                        return None;
                    }
                    hybrid_sig = Some(raw);
                }
                "multisig_policy_root" => multisig_policy_root = Some(Hash32(decode_hex_32(val)?)),
                "multisig_sig" => {
                    multisig_sig =
                        Some(decode_hex_bounded(val, 1, MAX_RELEASE_MULTISIG_SIG_BYTES)?);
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
        if unsigned_phase2 {
            if schnorr_sig.is_some()
                || hybrid_commitment.is_some()
                || hybrid_sig.is_some()
                || multisig_policy_root.is_some()
                || multisig_sig.is_some()
            {
                return None;
            }
            return Some(Self {
                version: version.filter(|s| !s.is_empty())?,
                build_number: build_number?,
                protocol_version,
                practice_network_run,
                required_by_epoch,
                rollout_window_epochs,
                notes,
                artifacts,
                schnorr_sig: [0u8; 64],
                hybrid_commitment: [0u8; 32],
                hybrid_sig: Vec::new(),
                multisig_policy_root: None,
                multisig_sig: None,
            });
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
    /// Mainnet builds with an unpinned placeholder release authority refuse Phase-1 releases.
    AuthorityNotPinned,
    /// Release manifest metadata or artifact descriptors are malformed or out of bounds.
    MalformedManifest,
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
    /// Phase 2 or broad compute-vote gate requires a full [`SealedComputeWindow`] or
    /// [`CompactSealedComputeWindow`].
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
                "this Mainnet build has no pinned release authority and installs no Phase-1 update"
            }
            Self::MalformedManifest => {
                "release manifest metadata or artifact descriptors are malformed"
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
    /// `true` when keyholder-free Phase 2 governed this release (no keyholder signature required,
    /// `[S3-03]`).
    pub keyholder_free_phase2: bool,
    /// `true` when [`CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`] automatically transitioned governance
    /// from `Keyholders` into keyholder-free Phase 2 (`[S3-03]`).
    pub custodian_inactivity_sunset_triggered: bool,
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
    /// Legacy sliding window of sealed compute weights observed by this node.
    pub compute_window: &'a SealedComputeWindow,
    /// Verified reproducible-build signals observed from compute nodes (used when
    /// `compact_compute_window` is `None`).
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
    /// Most recent epoch in which the active keyholder authority signed a release or policy
    /// rotation. When `Some(last)` and `phase == Keyholders`, inactivity of at least
    /// [`CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`] (`5 years`) automatically transitions governance
    /// into keyholder-free Phase 2 (`[S3-03]`).
    pub last_authority_activity_epoch: Option<EpochId>,
    /// Optional scalable per-epoch aggregated PoNC-work release window (`[S3-04]`). When `Some`,
    /// supermajority checks evaluate directly against this compact window (supporting 1B+ miners
    /// in `< 2 MiB` with zero 16,384 signer cap).
    pub compact_compute_window: Option<&'a CompactSealedComputeWindow>,
}

/// Resolves the effective [`ReleaseAuthorityPhase`] at `current_epoch`, automatically enforcing
/// [`CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`] (`5 years`) when custodians go silent (`[S3-03]`).
#[inline]
pub const fn effective_release_phase(
    phase: ReleaseAuthorityPhase,
    current_epoch: u64,
    last_authority_activity_epoch: u64,
) -> ReleaseAuthorityPhase {
    match phase {
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch,
        } => ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch,
        },
        ReleaseAuthorityPhase::Keyholders => {
            if current_epoch.saturating_sub(last_authority_activity_epoch)
                >= CUSTODIAN_INACTIVITY_SUNSET_EPOCHS
            {
                ReleaseAuthorityPhase::Network {
                    keys_retired_at_epoch: last_authority_activity_epoch
                        .saturating_add(CUSTODIAN_INACTIVITY_SUNSET_EPOCHS),
                }
            } else {
                ReleaseAuthorityPhase::Keyholders
            }
        }
    }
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
/// 1. Structural manifest bounds & **Frozen Mainnet Protocol Invariant** (`protocol_version ==
///    max_known_version()` and no added/mutated `RuleSchedule` or `PauseModule` entries);
/// 2. Automatic [`CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`] dead-man transition into keyholder-free
///    Phase 2 (`[S3-03]`);
/// 3. Phase 1 (`Keyholders`): Mainnet pinned-authority requirement, single-founder sunset
///    (`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`), and classical + agile post-quantum / threshold
///    signature verification;
/// 4. Phase 2 (`ReleaseAuthorityPhase::Network`, true keyholder-free): NO custodian signature
///    required — governed exclusively by `>= 85%` sealed PoNC compute supermajority (via either
///    [`CompactSealedComputeWindow`] or legacy [`SealedComputeWindow`] + [`ReleaseSignalTally`])
///    plus continuous grace period (`EMERGENCY_PATCH_GRACE_EPOCHS` only when an active threshold
///    authority also supplies verified unanimous `n`-of-`n` signatures and inactivity sunset has
///    not triggered).
pub fn verify_release_installable(
    manifest: &NodeReleaseManifest,
    ctx: &ReleaseInstallContext<'_>,
) -> Result<ReleaseInstallVerdict, ReleaseInstallRefused> {
    if !manifest.is_structurally_valid() {
        return Err(ReleaseInstallRefused::MalformedManifest);
    }

    let (effective_phase, custodian_inactivity_sunset_triggered) =
        match (ctx.phase, ctx.last_authority_activity_epoch) {
            (ReleaseAuthorityPhase::Keyholders, Some(last_activity)) => {
                let resolved =
                    effective_release_phase(ctx.phase, ctx.current_epoch.0, last_activity.0);
                let triggered = matches!(resolved, ReleaseAuthorityPhase::Network { .. });
                (resolved, triggered)
            }
            _ => (ctx.phase, false),
        };
    let keyholder_free_phase2 = matches!(effective_phase, ReleaseAuthorityPhase::Network { .. });

    // Phase 1 requires a pinned Mainnet release authority; Phase 2 is strictly keyholder-free.
    if !keyholder_free_phase2
        && ctx.network == NetworkProfile::Mainnet
        && !ctx.authority.is_mainnet_ready()
    {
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

    if !keyholder_free_phase2 {
        if !ctx.authority.is_threshold() && ctx.current_epoch.0 >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS
        {
            return Err(ReleaseInstallRefused::FounderKeySunset);
        }
        if !manifest.verify_signatures(ctx.authority) {
            return Err(ReleaseInstallRefused::InvalidSignature);
        }
    }

    let window_requires_supermajority = match ctx.compact_compute_window {
        Some(compact) => compact.requires_supermajority(),
        None => ctx.compute_window.requires_supermajority(),
    };
    let supermajority_required = keyholder_free_phase2 || window_requires_supermajority;
    if !supermajority_required {
        return Ok(ReleaseInstallVerdict {
            supermajority_required: false,
            emergency_unanimous_grace: false,
            required_grace_epochs: 0,
            keyholder_free_phase2: false,
            custodian_inactivity_sunset_triggered: false,
        });
    }

    let build_hash = manifest.reproducible_build_hash();
    match ctx.compact_compute_window {
        Some(compact) => {
            if !compact.covers_full_window() {
                return Err(ReleaseInstallRefused::IncompleteComputeWindow);
            }
            if !compact.is_backed(&build_hash) {
                return Err(ReleaseInstallRefused::InsufficientComputeSupermajority);
            }
        }
        None => {
            if !ctx.compute_window.covers_full_window() {
                return Err(ReleaseInstallRefused::IncompleteComputeWindow);
            }
            let weights = ctx.compute_window.weights();
            let total_weight = ctx.compute_window.total_weight();
            if !ctx.signals.is_backed(&build_hash, &weights, total_weight) {
                return Err(ReleaseInstallRefused::InsufficientComputeSupermajority);
            }
        }
    }

    // Unanimous n-of-n emergency grace (24h) is permitted only when custodians have NOT sunset
    // via inactivity, the Mainnet authority is pinned, and all n-of-n threshold shares verify.
    let emergency_unanimous_grace = !custodian_inactivity_sunset_triggered
        && (ctx.network != NetworkProfile::Mainnet || ctx.authority.is_mainnet_ready())
        && manifest.verify_unanimous_threshold_signatures(ctx.authority);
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
        keyholder_free_phase2,
        custodian_inactivity_sunset_triggered,
    })
}

/// Checks whether `manifest` is authorized at `current_epoch` under `authority` and `phase`.
///
/// In Phase 2 (`ReleaseAuthorityPhase::Network`), keyholder signatures are **not** required
/// (`[S3-03]`): a structurally valid reproducible build backed by `>= 85%` sealed compute passes
/// even if all custodians are extinct.
pub fn verify_release_authority_at_epoch(
    current_epoch: u64,
    manifest: &NodeReleaseManifest,
    authority: &ReleaseAuthority,
    phase: ReleaseAuthorityPhase,
    compute_attested: Option<(&ComputeAttestedRelease, &BTreeMap<Address, u64>, u128)>,
) -> bool {
    verify_release_authority_at_epoch_with_sunset(
        current_epoch,
        None,
        manifest,
        authority,
        phase,
        compute_attested,
        None,
    )
}

/// Like [`verify_release_authority_at_epoch`], also enforcing [`CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`]
/// when `last_authority_activity_epoch` is supplied and accepting a [`CompactSealedComputeWindow`]
/// (`[S3-03]`, `[S3-04]`).
pub fn verify_release_authority_at_epoch_with_sunset(
    current_epoch: u64,
    last_authority_activity_epoch: Option<u64>,
    manifest: &NodeReleaseManifest,
    authority: &ReleaseAuthority,
    phase: ReleaseAuthorityPhase,
    compute_attested: Option<(&ComputeAttestedRelease, &BTreeMap<Address, u64>, u128)>,
    compact_window: Option<&CompactSealedComputeWindow>,
) -> bool {
    if !manifest.is_structurally_valid() {
        return false;
    }
    let effective = match last_authority_activity_epoch {
        Some(last) => effective_release_phase(phase, current_epoch, last),
        None => phase,
    };
    match effective {
        ReleaseAuthorityPhase::Keyholders => {
            if current_epoch >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS && !authority.is_threshold() {
                return false;
            }
            manifest.verify_signatures(authority)
        }
        ReleaseAuthorityPhase::Network { .. } => {
            if let Some(compact) = compact_window {
                return compact.covers_full_window()
                    && compact.is_backed(&manifest.reproducible_build_hash());
            }
            compute_attested.is_some_and(|(bundle, eligible, total_w)| {
                bundle.manifest.reproducible_build_hash() == manifest.reproducible_build_hash()
                    && bundle.verify_compute_supermajority(eligible, total_w)
            })
        }
    }
}

// ── Release Policy Succession (XCR_RELEASE_POLICY_ROTATION_V1) ──────────────────────────────────

pub const RELEASE_POLICY_ROTATION_FORMAT: &str = "XCR_RELEASE_POLICY_ROTATION_V1";
pub const RELEASE_AUTHORITY_CHECKPOINT_FORMAT: &str = "XCR_RELEASE_AUTHORITY_CHECKPOINT_V1";
pub const MIN_RELEASE_POLICY_THRESHOLD: u8 = 2;
/// Hard byte cap on a parsed [`ReleasePolicyRotation`] text document (`640 KiB`, sized for
/// hex-encoded `SLH-DSA-SHAKE-256s` (`0x07`) threshold rotation multisigs, `[E-04]`).
pub const MAX_RELEASE_POLICY_ROTATION_BYTES: usize = 640 * 1024;
const _: () =
    assert!(4 * 1024 + 2 * MAX_RELEASE_MULTISIG_SIG_BYTES <= MAX_RELEASE_POLICY_ROTATION_BYTES);
/// Maximum non-empty key=value lines (and comment lines) accepted in a policy rotation document.
pub const MAX_RELEASE_POLICY_ROTATION_LINES: usize = 32;
/// Active rolling window size retained verbatim in a [`ReleaseAuthorityChain`]. Older rotations
/// compact automatically into [`ReleaseAuthorityCheckpoint`] so 1,000+ years of rotations never
/// hit `ChainFull` (`[S3-03]`).
pub const MAX_RELEASE_POLICY_CHAIN: usize = 64;
/// Maximum historical rotations replayed in a single [`ReleaseAuthorityChain::rebuild_at_epoch`]
/// call (`4,096` rotations covers `1,000+` years of quarterly key rotations without `ChainFull`).
pub const MAX_RELEASE_POLICY_REPLAY_ROTATIONS: usize = 4_096;
/// Hard byte cap on a legacy flat serialized [`ReleaseAuthorityChain`] document parsed from disk.
pub const MAX_RELEASE_AUTHORITY_CHAIN_TEXT_BYTES: usize =
    MAX_RELEASE_POLICY_CHAIN * (MAX_RELEASE_POLICY_ROTATION_BYTES + 4);
pub const MAX_RELEASE_POLICY_ROTATION_REASON: usize = 512;
pub const RELEASE_POLICY_ROTATION_DOMAIN: &str = "XCR.RELEASE.POLICY_ROTATION.V1";
/// Signed-epoch rotation domain binding `rotation_epoch` into the rotation certificate so
/// historical `founder -> M1` rotations stay valid on restarts at Year 10, 100, and 1,000 (`[S3-03]`).
pub const RELEASE_POLICY_ROTATION_EPOCH_DOMAIN: &str = "XCR.RELEASE.POLICY_ROTATION.V2";
/// Rolling SHAKE256 commitment domain chaining compacted release authority rotations (`[S3-03]`).
pub const RELEASE_POLICY_CHAIN_HASH_DOMAIN: &str = "XCR.RELEASE.POLICY_CHAIN_HASH.V1";
/// Domain tag for fingerprinting a [`ReleaseAuthority`] in the compacted seen-authority set.
pub const RELEASE_AUTHORITY_FINGERPRINT_DOMAIN: &str = "XCR.RELEASE.AUTHORITY_FINGERPRINT.V1";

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
    /// Optional cryptographically signed epoch at which this rotation was enacted (`[S3-03]`).
    /// When `Some(ep)`, `FOUNDER_RELEASE_KEY_SUNSET_EPOCHS` is checked against `ep` (with strict
    /// monotonicity `prev_epoch < ep <= current_epoch`), never against `current_epoch`, so
    /// historical `founder -> M1` rotations survive restarts at Year 10, 100, and 1,000.
    pub rotation_epoch: Option<u64>,
    pub authority_sig: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationRefused {
    Invalid,
    DoesNotExtend,
    Conflict,
    Reused,
    FounderKeySunset,
    /// Signed `rotation_epoch` is strictly greater than `current_epoch`.
    FutureRotationEpoch,
    /// Signed `rotation_epoch` is not strictly greater than the previous rotation's `rotation_epoch`.
    NonMonotonicEpoch,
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
            Self::FutureRotationEpoch => {
                "the replacement policy's signed rotation_epoch is in the future"
            }
            Self::NonMonotonicEpoch => {
                "the replacement policy's signed rotation_epoch is not strictly greater than the previous rotation"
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
            rotation_epoch: None,
            authority_sig: Vec::new(),
        };
        rotation.checked_next_authority().map(|_| rotation)
    }

    /// Drafts a policy rotation whose `rotation_epoch` is cryptographically bound into the
    /// signed digest (`RELEASE_POLICY_ROTATION_EPOCH_DOMAIN`), allowing restarts at Year 10, 100,
    /// and 1,000 to verify historical `founder -> M1` rotations against their signed epoch (`[S3-03]`).
    pub fn draft_at_epoch(
        previous: ReleaseAuthority,
        next_classical_pubkey: [u8; 32],
        next_policy: MultisigPolicy,
        reason: &str,
        rotation_epoch: u64,
    ) -> Option<Self> {
        let reason = reason.replace(['\r', '\n'], " ").trim().to_owned();
        let rotation = Self {
            previous,
            next_classical_pubkey,
            next_policy,
            reason,
            rotation_epoch: Some(rotation_epoch),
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
        if let Some(ep) = self.rotation_epoch {
            let ep_bytes = ep.to_le_bytes();
            domain_hash_shake256_256(
                RELEASE_POLICY_ROTATION_EPOCH_DOMAIN,
                &[
                    self.previous.classical_pubkey(),
                    &prev_key,
                    &self.next_classical_pubkey,
                    &policy,
                    self.reason.as_bytes(),
                    &ep_bytes,
                ],
            )
        } else {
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

    /// Attaches raw agile signature bytes (e.g. from [`sign_agile_envelope`]) and verifies the
    /// rotation before mutating `self`.
    pub fn attach_authority_signature_bytes(&mut self, sig_bytes: Vec<u8>) -> bool {
        let mut signed = self.clone();
        signed.authority_sig = sig_bytes;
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

    /// Signs a single-signer rotation using a post-lattice `SLH-DSA-SHAKE-256s` (`0x07`) founder
    /// authority derived from `master_seed` (`[E-04]`).
    pub fn sign_as_single_signer_slh_dsa_256s(&mut self, master_seed: &[u8; 32]) -> bool {
        if self.previous != ReleaseAuthority::single_signer_slh_dsa_256s(master_seed) {
            return false;
        }
        let (mut keypair, _) = derive_slh_dsa_256s_release_keypair(master_seed);
        let Ok(sig_bytes) = sign_agile_envelope(&mut keypair, self.signing_digest().as_bytes())
        else {
            return false;
        };
        self.attach_authority_signature_bytes(sig_bytes)
    }

    /// Signs a single-signer rotation using any agile PQ keypair matching `self.previous`.
    pub fn sign_as_single_signer_with_keypair(&mut self, keypair: &mut Keypair) -> bool {
        if self.previous.is_threshold() || keypair.public_key() != *self.previous.quantum_safe_key()
        {
            return false;
        }
        let Ok(sig_bytes) = sign_agile_envelope(keypair, self.signing_digest().as_bytes()) else {
            return false;
        };
        self.attach_authority_signature_bytes(sig_bytes)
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
        if let Some(ep) = self.rotation_epoch {
            out.push_str(&format!("rotation_epoch={ep}\n"));
        }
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
        let (
            mut format_ok,
            mut prev_c,
            mut prev_a,
            mut next_c,
            mut policy,
            mut rotation_epoch,
            mut reason,
            mut sig,
        ) = (false, None, None, None, None, None, None, Vec::new());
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
                "rotation_epoch" => rotation_epoch = Some(val.parse::<u64>().ok()?),
                "reason" => {
                    if val.len() > MAX_RELEASE_POLICY_ROTATION_REASON {
                        return None;
                    }
                    reason = Some(val.to_owned());
                }
                "authority_sig" => {
                    sig = decode_hex_bounded(val, 1, MAX_RELEASE_MULTISIG_SIG_BYTES)?;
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
            rotation_epoch,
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

/// Compacted checkpoint summarizing an arbitrarily long prefix of verified
/// [`ReleasePolicyRotation`]s, optionally anchored to a finalized `EpochSealHeader` hash so
/// `1,000+` years of key rotations never hit `ChainFull` (`[S3-03]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAuthorityCheckpoint {
    pub root: ReleaseAuthority,
    pub checkpoint_authority: ReleaseAuthority,
    pub compacted_rotations: u64,
    pub last_compacted_epoch: Option<u64>,
    pub policy_chain_hash: Hash32,
    pub anchor_seal_hash: Option<Hash32>,
}

impl ReleaseAuthorityCheckpoint {
    pub fn to_text(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!("format={RELEASE_AUTHORITY_CHECKPOINT_FORMAT}\n"));
        out.push_str(&format!(
            "root_classical={}\n",
            self.root.classical_pubkey_hex()
        ));
        out.push_str(&format!(
            "root_authority={}\n",
            self.root.authority_key_hex()
        ));
        out.push_str(&format!(
            "checkpoint_classical={}\n",
            self.checkpoint_authority.classical_pubkey_hex()
        ));
        out.push_str(&format!(
            "checkpoint_authority={}\n",
            self.checkpoint_authority.authority_key_hex()
        ));
        out.push_str(&format!(
            "compacted_rotations={}\n",
            self.compacted_rotations
        ));
        if let Some(ep) = self.last_compacted_epoch {
            out.push_str(&format!("last_compacted_epoch={ep}\n"));
        }
        out.push_str(&format!(
            "policy_chain_hash={}\n",
            self.policy_chain_hash.to_hex()
        ));
        if let Some(seal) = self.anchor_seal_hash {
            out.push_str(&format!("anchor_seal_hash={}\n", seal.to_hex()));
        }
        out
    }

    pub fn from_text(text: &str) -> Option<Self> {
        if text.len() > 4 * 1024 {
            return None;
        }
        let mut seen = BTreeSet::new();
        let mut format_ok = false;
        let (mut root_c, mut root_a, mut ck_c, mut ck_a) = (None, None, None, None);
        let mut compacted_rotations = None;
        let mut last_compacted_epoch = None;
        let mut policy_chain_hash = None;
        let mut anchor_seal_hash = None;
        let mut lines = 0usize;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            lines = lines.checked_add(1)?;
            if lines > 16 {
                return None;
            }
            let (k, v) = line.split_once('=')?;
            let (k, v) = (k.trim(), v.trim());
            if !seen.insert(k) {
                return None;
            }
            match k {
                "format" => format_ok = v == RELEASE_AUTHORITY_CHECKPOINT_FORMAT,
                "root_classical" => root_c = Some(v),
                "root_authority" => root_a = Some(v),
                "checkpoint_classical" => ck_c = Some(v),
                "checkpoint_authority" => ck_a = Some(v),
                "compacted_rotations" => compacted_rotations = Some(v.parse::<u64>().ok()?),
                "last_compacted_epoch" => last_compacted_epoch = Some(v.parse::<u64>().ok()?),
                "policy_chain_hash" => policy_chain_hash = Some(Hash32(decode_hex_32(v)?)),
                "anchor_seal_hash" => anchor_seal_hash = Some(Hash32(decode_hex_32(v)?)),
                _ => return None,
            }
        }
        if !format_ok {
            return None;
        }
        Some(Self {
            root: ReleaseAuthority::from_hex(root_c?, root_a?)?,
            checkpoint_authority: ReleaseAuthority::from_hex(ck_c?, ck_a?)?,
            compacted_rotations: compacted_rotations?,
            last_compacted_epoch,
            policy_chain_hash: policy_chain_hash?,
            anchor_seal_hash,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAuthorityChain {
    root: ReleaseAuthority,
    checkpoint_authority: ReleaseAuthority,
    compacted_rotations: u64,
    last_compacted_epoch: Option<u64>,
    last_rotation_epoch: Option<u64>,
    policy_chain_hash: Hash32,
    anchor_seal_hash: Option<Hash32>,
    rotations: Vec<ReleasePolicyRotation>,
    authorities: Vec<ReleaseAuthority>,
    seen_authority_hashes: BTreeSet<Hash32>,
}

impl ReleaseAuthorityChain {
    fn authority_fingerprint(auth: &ReleaseAuthority) -> Hash32 {
        let scheme = [auth.quantum_safe_key().scheme as u8];
        domain_hash_shake256_256(
            RELEASE_AUTHORITY_FINGERPRINT_DOMAIN,
            &[auth.classical_pubkey(), &scheme, auth.commitment()],
        )
    }

    fn initial_chain_hash(root: &ReleaseAuthority) -> Hash32 {
        let fp = Self::authority_fingerprint(root);
        domain_hash_shake256_256(RELEASE_POLICY_CHAIN_HASH_DOMAIN, &[fp.as_bytes()])
    }

    fn step_chain_hash(
        prev_hash: &Hash32,
        rotation: &ReleasePolicyRotation,
        next: &ReleaseAuthority,
    ) -> Hash32 {
        let rot_digest = rotation.signing_digest();
        let next_fp = Self::authority_fingerprint(next);
        let ep_bytes = rotation.rotation_epoch.unwrap_or(0).to_le_bytes();
        domain_hash_shake256_256(
            RELEASE_POLICY_CHAIN_HASH_DOMAIN,
            &[
                prev_hash.as_bytes(),
                rot_digest.as_bytes(),
                next_fp.as_bytes(),
                &ep_bytes,
            ],
        )
    }

    pub fn new(root: ReleaseAuthority) -> Self {
        let mut seen = BTreeSet::new();
        seen.insert(Self::authority_fingerprint(&root));
        Self {
            root,
            checkpoint_authority: root,
            compacted_rotations: 0,
            last_compacted_epoch: None,
            last_rotation_epoch: None,
            policy_chain_hash: Self::initial_chain_hash(&root),
            anchor_seal_hash: None,
            rotations: Vec::new(),
            authorities: vec![root],
            seen_authority_hashes: seen,
        }
    }

    /// Initializes a chain from a verified compacted [`ReleaseAuthorityCheckpoint`] (e.g. anchored
    /// to a finalized `EpochSealHeader` hash).
    pub fn from_checkpoint(checkpoint: ReleaseAuthorityCheckpoint) -> Self {
        let mut seen = BTreeSet::new();
        seen.insert(Self::authority_fingerprint(&checkpoint.root));
        seen.insert(Self::authority_fingerprint(
            &checkpoint.checkpoint_authority,
        ));
        Self {
            root: checkpoint.root,
            checkpoint_authority: checkpoint.checkpoint_authority,
            compacted_rotations: checkpoint.compacted_rotations,
            last_compacted_epoch: checkpoint.last_compacted_epoch,
            last_rotation_epoch: checkpoint.last_compacted_epoch,
            policy_chain_hash: checkpoint.policy_chain_hash,
            anchor_seal_hash: checkpoint.anchor_seal_hash,
            rotations: Vec::new(),
            authorities: vec![checkpoint.checkpoint_authority],
            seen_authority_hashes: seen,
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

    /// Number of rotations compacted out of the active rolling window into the checkpoint prefix.
    #[inline]
    pub const fn compacted_rotations(&self) -> u64 {
        self.compacted_rotations
    }

    /// Total verified rotations applied across the full lifetime of this chain (compacted + active).
    #[inline]
    pub fn total_rotations(&self) -> u64 {
        self.compacted_rotations
            .saturating_add(self.rotations.len() as u64)
    }

    /// Most recent signed `rotation_epoch` observed on this chain, if any.
    #[inline]
    pub const fn last_rotation_epoch(&self) -> Option<u64> {
        self.last_rotation_epoch
    }

    /// Cumulative SHAKE256 hash committing to the root authority and every verified rotation.
    #[inline]
    pub const fn policy_chain_hash(&self) -> Hash32 {
        self.policy_chain_hash
    }

    /// Returns a [`ReleaseAuthorityCheckpoint`] representing the compacted prefix of this chain.
    pub fn checkpoint(&self) -> ReleaseAuthorityCheckpoint {
        ReleaseAuthorityCheckpoint {
            root: self.root,
            checkpoint_authority: self.checkpoint_authority,
            compacted_rotations: self.compacted_rotations,
            last_compacted_epoch: self.last_compacted_epoch,
            policy_chain_hash: self.policy_chain_hash,
            anchor_seal_hash: self.anchor_seal_hash,
        }
    }

    /// Compacts all active rotations into a finalized checkpoint anchored to `seal_header_hash`,
    /// resetting the active rolling window to zero while preserving `head()`, `total_rotations()`,
    /// `last_rotation_epoch()`, and `policy_chain_hash()`.
    pub fn compact_and_anchor(&mut self, seal_header_hash: Hash32) -> ReleaseAuthorityCheckpoint {
        let head = *self.head();
        self.compacted_rotations = self
            .compacted_rotations
            .saturating_add(self.rotations.len() as u64);
        self.checkpoint_authority = head;
        self.last_compacted_epoch = self.last_rotation_epoch;
        self.anchor_seal_hash = Some(seal_header_hash);
        self.rotations.clear();
        self.authorities.clear();
        self.authorities.push(head);
        self.checkpoint()
    }

    fn extend_inner(
        &mut self,
        rotation: ReleasePolicyRotation,
        current_epoch: Option<u64>,
    ) -> Result<bool, RotationRefused> {
        if self.rotations.contains(&rotation) {
            return Ok(false);
        }
        if !rotation.verify() {
            return Err(RotationRefused::Invalid);
        }
        if rotation.previous != *self.head() {
            let prev_fp = Self::authority_fingerprint(&rotation.previous);
            return Err(if self.seen_authority_hashes.contains(&prev_fp) {
                RotationRefused::Conflict
            } else {
                RotationRefused::DoesNotExtend
            });
        }
        let next = rotation.next_authority().ok_or(RotationRefused::Invalid)?;
        let next_fp = Self::authority_fingerprint(&next);
        if self.seen_authority_hashes.contains(&next_fp) {
            return Err(RotationRefused::Reused);
        }

        // `[S3-03]` Bind founder sunset to the rotation's cryptographically signed `rotation_epoch`
        // (enforcing strict monotonicity `prev < rotation_epoch <= current_epoch`), NEVER rejecting
        // a valid pre-sunset `founder -> M1` rotation because `current_epoch` later passed Year 10.
        match (rotation.rotation_epoch, current_epoch) {
            (Some(rot_ep), Some(cur_ep)) => {
                if rot_ep > cur_ep {
                    return Err(RotationRefused::FutureRotationEpoch);
                }
                if self
                    .last_rotation_epoch
                    .is_some_and(|prev_ep| rot_ep <= prev_ep)
                {
                    return Err(RotationRefused::NonMonotonicEpoch);
                }
                if !rotation.previous.is_threshold() && rot_ep >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS
                {
                    return Err(RotationRefused::FounderKeySunset);
                }
            }
            (Some(rot_ep), None) => {
                if self
                    .last_rotation_epoch
                    .is_some_and(|prev_ep| rot_ep <= prev_ep)
                {
                    return Err(RotationRefused::NonMonotonicEpoch);
                }
                if !rotation.previous.is_threshold() && rot_ep >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS
                {
                    return Err(RotationRefused::FounderKeySunset);
                }
            }
            (None, Some(cur_ep)) => {
                if !rotation.previous.is_threshold() && cur_ep >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS
                {
                    return Err(RotationRefused::FounderKeySunset);
                }
            }
            (None, None) => {}
        }

        // Rolling compaction when the active window reaches `MAX_RELEASE_POLICY_CHAIN`: compact the
        // oldest verified rotation into the checkpoint prefix instead of bricking with `ChainFull`.
        if self.rotations.len() >= MAX_RELEASE_POLICY_CHAIN {
            let oldest = self.rotations.remove(0);
            if let Some(oldest_next) = oldest.next_authority() {
                self.checkpoint_authority = oldest_next;
            }
            if let Some(ep) = oldest.rotation_epoch {
                self.last_compacted_epoch = Some(ep);
            }
            self.compacted_rotations = self.compacted_rotations.saturating_add(1);
            if self.authorities.len() > 1 {
                self.authorities.remove(0);
            }
        }

        self.policy_chain_hash = Self::step_chain_hash(&self.policy_chain_hash, &rotation, &next);
        if let Some(rot_ep) = rotation.rotation_epoch {
            self.last_rotation_epoch = Some(rot_ep);
        }
        self.seen_authority_hashes.insert(next_fp);
        self.rotations.push(rotation);
        self.authorities.push(next);
        Ok(true)
    }

    pub fn extend(
        &mut self,
        rotation: ReleasePolicyRotation,
        current_epoch: u64,
    ) -> Result<bool, RotationRefused> {
        self.extend_inner(rotation, Some(current_epoch))
    }

    /// Rebuilds a verified release-authority succession chain from `root` and `stored` rotations.
    ///
    /// Signed-epoch rotations (`rotation_epoch: Some(ep)`) bind [`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`]
    /// to `ep` with strict monotonicity `prev < ep <= current_epoch`, so historical `founder -> M1`
    /// rotations remain 100% valid on restart at Year 10, Year 100, and Year 1,000 (`[S3-03]`).
    /// Replays up to [`MAX_RELEASE_POLICY_REPLAY_ROTATIONS`] (`4,096`) rotations with automatic
    /// rolling checkpoint compaction so long-lived chains never hit `ChainFull`.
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
            .take(MAX_RELEASE_POLICY_REPLAY_ROTATIONS)
        {
            if chain.extend_inner(rotation, Some(current_epoch.0)).is_err() {
                break;
            }
        }
        chain
    }

    /// Rebuilds a verified release-authority succession chain from `root` out of rotations stored
    /// earlier on disk, checking every signature and link again. Rotations before `root` (when a
    /// newer build pins a later authority) are skipped, and the chain stops at the first rotation
    /// that does not extend it. Signed-epoch rotations still enforce monotonicity and
    /// `rotation_epoch < FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`.
    pub fn rebuild(root: ReleaseAuthority, stored: Vec<ReleasePolicyRotation>) -> Self {
        let mut chain = Self::new(root);
        let start = stored
            .iter()
            .position(|r| r.previous == root)
            .unwrap_or(stored.len());
        for rotation in stored
            .into_iter()
            .skip(start)
            .take(MAX_RELEASE_POLICY_REPLAY_ROTATIONS)
        {
            if chain.extend_inner(rotation, None).is_err() {
                break;
            }
        }
        chain
    }

    pub fn to_text(&self) -> String {
        self.rotations
            .iter()
            .map(ReleasePolicyRotation::to_text)
            .collect::<Vec<_>>()
            .join("---\n")
    }

    /// Serializes this chain including its [`ReleaseAuthorityCheckpoint`] header when compacted or
    /// anchored, so restarts preserve the compacted prefix across 1,000+ years (`[S3-03]`).
    pub fn to_checkpointed_text(&self) -> String {
        if self.compacted_rotations == 0 && self.anchor_seal_hash.is_none() {
            return self.to_text();
        }
        let mut parts = Vec::with_capacity(self.rotations.len() + 1);
        parts.push(self.checkpoint().to_text());
        for rot in &self.rotations {
            parts.push(rot.to_text());
        }
        parts.join("---\n")
    }

    /// Rebuilds a chain from either a legacy flat rotation text or a checkpointed text produced by
    /// [`Self::to_checkpointed_text`], requiring any checkpoint's `root` to match `root`.
    pub fn from_stored_text_at_epoch(
        root: ReleaseAuthority,
        text: &str,
        current_epoch: EpochId,
    ) -> Self {
        if text.len() > MAX_RELEASE_AUTHORITY_CHAIN_TEXT_BYTES + 8 * 1024 {
            return Self::new(root);
        }
        let mut segments = text.split("---\n");
        let Some(first) = segments.next() else {
            return Self::new(root);
        };
        if let Some(ck) = ReleaseAuthorityCheckpoint::from_text(first) {
            if ck.root != root {
                return Self::new(root);
            }
            let mut chain = Self::from_checkpoint(ck);
            for seg in segments.take(MAX_RELEASE_POLICY_CHAIN) {
                let Some(rot) = ReleasePolicyRotation::from_text(seg) else {
                    break;
                };
                if chain.extend_inner(rot, Some(current_epoch.0)).is_err() {
                    break;
                }
            }
            return chain;
        }
        let stored = Self::parse_stored(text);
        Self::rebuild_at_epoch(root, stored, current_epoch)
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
/// Hard byte cap on a parsed [`ReleaseBuildSignal`] text document (`80 KiB`, sized for
/// hex-encoded `SLH-DSA-SHAKE-256s` (`0x07`) signatures `29,857 B * 2 = 59,714 B`, `[E-04]`).
pub const MAX_RELEASE_SIGNAL_BYTES: usize = 80 * 1024;
const _: () = assert!(2 * MAX_RELEASE_SINGLE_SIG_BYTES + 2 * 1024 <= MAX_RELEASE_SIGNAL_BYTES);
/// Maximum non-empty lines accepted in a [`ReleaseBuildSignal`] text document.
pub const MAX_RELEASE_SIGNAL_LINES: usize = 16;
pub const MAX_TRACKED_RELEASE_BUILDS: usize = 16;
/// Maximum release build digests tracked per epoch/bucket in [`EpochReleaseWorkTally`] and
/// [`CompactSealedComputeWindow`] using top-K work-weighted eviction (`[S3-04]`).
pub const MAX_TRACKED_RELEASE_DIGESTS: usize = MAX_TRACKED_RELEASE_BUILDS;
/// Maximum distinct compute signers tracked per build digest in legacy [`ReleaseSignalTally`] and
/// [`ComputeAttestedRelease`]. Production Phase-2 supermajority tracking uses
/// [`CompactSealedComputeWindow`], which has zero per-miner signer cap (`[S3-04]`).
pub const MAX_SIGNERS_PER_RELEASE_DIGEST: usize = 16_384;
/// Maximum time buckets retained in a [`CompactSealedComputeWindow`] (`720` = 1-hour resolution
/// across a 30-day `43,200`-epoch window, or exact 1-epoch resolution for windows `<= 720`).
pub const MAX_COMPACT_COMPUTE_WINDOW_BUCKETS: usize = 720;
/// Hard serialized byte ceiling for [`CompactSealedComputeWindow`] (`2 MiB`), guaranteeing
/// restart-safe persistence even at `1,000,000,000` miners (`[S3-04]`).
pub const MAX_COMPACT_COMPUTE_WINDOW_BYTES: usize = 2 * 1024 * 1024;
/// Binary magic prefix for [`CompactSealedComputeWindow::to_bytes`].
pub const COMPACT_COMPUTE_WINDOW_MAGIC: [u8; 7] = *b"XCRCW02";
/// Text format identifier for [`CompactSealedComputeWindow::to_text`].
pub const COMPACT_COMPUTE_WINDOW_TEXT_FORMAT: &str = "XCR_COMPACT_COMPUTE_WINDOW_V2";
const WINDOW_BUCKETS: u64 = 30;
/// Hard byte cap on serialized legacy [`SealedComputeWindow`] state parsed from disk.
pub const MAX_COMPUTE_WINDOW_TEXT_BYTES: usize = 16 * 1024 * 1024;
/// Hard non-empty line cap when parsing serialized legacy [`SealedComputeWindow`] text.
pub const MAX_COMPUTE_WINDOW_LINES: usize = 262_144;
/// Maximum distinct time buckets accepted while parsing legacy [`SealedComputeWindow`] text.
pub const MAX_COMPUTE_WINDOW_BUCKETS: usize = (WINDOW_BUCKETS as usize) * 2;
/// Maximum distinct compute authors accepted in a single legacy [`SealedComputeWindow`] bucket.
pub const MAX_COMPUTE_WINDOW_SIGNERS_PER_BUCKET: usize = 65_536;
pub const REPRO_BUILD_ATTEST_DOMAIN: &str = "XCR.NODE_RELEASE.REPRO_BUILD_ATTEST.V1";

/// One author above this share of the window (`15% = 1,500 bps`) can block an 85% vote.
pub const COMPUTE_VOTE_MAX_AUTHOR_BPS: u64 = 1_500;
/// Minimum distinct authors needed to reach half the window's compute (`7`).
pub const COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF: u64 = 7;

/// Overflow-safe ratio `floor(min(numerator, denominator) * 10_000 / denominator)` in basis points.
#[inline]
fn work_ratio_bps(numerator: u128, denominator: u128) -> u64 {
    if denominator == 0 {
        return 0;
    }
    let num = numerator.min(denominator);
    let bps = if let Some(scaled) = num.checked_mul(10_000) {
        scaled / denominator
    } else {
        let n_hi = num >> 14;
        let d_hi = (denominator >> 14).max(1);
        (n_hi * 10_000) / d_hi
    };
    u64::try_from(bps).unwrap_or(10_000).min(10_000)
}

/// Normalizes and merges `(digest, work)` pairs using top-K work-weighted eviction
/// (`MAX_TRACKED_RELEASE_DIGESTS = 16`), clamping each digest's work to `max_work` and dropping
/// zero digests or zero weights.
fn merge_top_release_digests(
    existing: &[(Hash32, u128)],
    incoming: &[(Hash32, u128)],
    max_work: u128,
) -> Vec<(Hash32, u128)> {
    let mut totals: BTreeMap<Hash32, u128> = BTreeMap::new();
    for &(digest, work) in existing.iter().chain(incoming.iter()) {
        if digest == Hash32::ZERO || work == 0 {
            continue;
        }
        let entry = totals.entry(digest).or_default();
        *entry = entry.saturating_add(work).min(max_work);
    }
    let mut ranked: Vec<(Hash32, u128)> = totals.into_iter().filter(|(_, w)| *w > 0).collect();
    ranked.sort_unstable_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.as_bytes().cmp(b.0.as_bytes()))
    });
    ranked.truncate(MAX_TRACKED_RELEASE_DIGESTS);
    ranked
}

/// Compact per-epoch (or merged time-bucket) aggregated PoNC-work release-signal tally (`[S3-04]`).
///
/// Aggregates physical PoNC work across **all** shares in a sealed epoch with **zero per-miner
/// signer cap** (works identically at 10 miners or `1,000,000,000` miners) and retains the top
/// [`MAX_TRACKED_RELEASE_DIGESTS`] (`16`) candidates by cumulative PoNC work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochReleaseWorkTally {
    /// Sealed epoch number (or earliest epoch merged into this time bucket).
    pub epoch: u64,
    /// Total physical PoNC work sealed across all shares in this epoch/bucket.
    pub total_epoch_physical_ponc_work: u128,
    /// Top-K release build digests sorted descending by aggregated PoNC work (`<= 16` entries).
    pub top_release_digests: Vec<(Hash32, u128)>,
    /// Largest single-author PoNC work observed in this epoch/bucket (subadditive upper bound for
    /// [`ComputeVote::largest_share_bps`]).
    pub largest_author_work: u128,
    /// Sum of the top `COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF - 1` (`6`) authors' PoNC work in this
    /// epoch/bucket (subadditive Ky Fan 6-norm upper bound proving `authors_for_half >= 7` in O(1)
    /// space without storing miner addresses).
    pub top_six_authors_work: u128,
}

impl EpochReleaseWorkTally {
    /// Builds a normalized [`EpochReleaseWorkTally`] from pre-aggregated epoch totals and
    /// release-digest work sums, assuming dispersed equal-unit miners for concentration bounds.
    pub fn new(
        epoch: u64,
        total_epoch_physical_ponc_work: u128,
        top_release_digests: Vec<(Hash32, u128)>,
    ) -> Self {
        let largest_author_work = total_epoch_physical_ponc_work.min(1);
        let top_six_authors_work =
            total_epoch_physical_ponc_work.min(u128::from(COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF - 1));
        Self::with_concentration(
            epoch,
            total_epoch_physical_ponc_work,
            largest_author_work,
            top_six_authors_work,
            top_release_digests,
        )
    }

    /// Builds a normalized [`EpochReleaseWorkTally`] with explicit author concentration bounds.
    pub fn with_concentration(
        epoch: u64,
        total_epoch_physical_ponc_work: u128,
        largest_author_work: u128,
        top_six_authors_work: u128,
        top_release_digests: Vec<(Hash32, u128)>,
    ) -> Self {
        let clamped_largest = largest_author_work.min(total_epoch_physical_ponc_work);
        let clamped_top_six = top_six_authors_work
            .max(clamped_largest)
            .min(total_epoch_physical_ponc_work);
        Self {
            epoch,
            total_epoch_physical_ponc_work,
            top_release_digests: merge_top_release_digests(
                &[],
                &top_release_digests,
                total_epoch_physical_ponc_work,
            ),
            largest_author_work: clamped_largest,
            top_six_authors_work: clamped_top_six,
        }
    }

    /// Aggregates all sealed shares `(author, ponc_work, optional_release_digest)` from a single
    /// epoch directly into a fixed-size [`EpochReleaseWorkTally`] with zero signer cap (`[S3-04]`).
    pub fn from_epoch_shares(
        epoch: u64,
        shares: impl IntoIterator<Item = (Address, u64, Option<Hash32>)>,
    ) -> Self {
        let mut total_work = 0u128;
        let mut by_author: BTreeMap<Address, u128> = BTreeMap::new();
        let mut by_digest: BTreeMap<Hash32, u128> = BTreeMap::new();
        for (author, weight, signalled_digest) in shares {
            if weight == 0 {
                continue;
            }
            let w = u128::from(weight);
            total_work = total_work.saturating_add(w);
            let aw = by_author.entry(author).or_default();
            *aw = aw.saturating_add(w);
            if let Some(digest) = signalled_digest
                && digest != Hash32::ZERO
            {
                let dw = by_digest.entry(digest).or_default();
                *dw = dw.saturating_add(w);
            }
        }
        let mut author_works: Vec<u128> = by_author.into_values().collect();
        author_works.sort_unstable_by(|a, b| b.cmp(a));
        let largest_author_work = author_works.first().copied().unwrap_or(0);
        let top_six_authors_work = author_works
            .iter()
            .take((COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF - 1) as usize)
            .copied()
            .fold(0u128, u128::saturating_add);
        let digests: Vec<(Hash32, u128)> = by_digest.into_iter().collect();
        Self::with_concentration(
            epoch,
            total_work,
            largest_author_work,
            top_six_authors_work,
            digests,
        )
    }

    fn merge_into(&mut self, incoming: &Self) {
        self.epoch = self.epoch.min(incoming.epoch);
        self.total_epoch_physical_ponc_work = self
            .total_epoch_physical_ponc_work
            .saturating_add(incoming.total_epoch_physical_ponc_work);
        self.largest_author_work = self
            .largest_author_work
            .saturating_add(incoming.largest_author_work)
            .min(self.total_epoch_physical_ponc_work);
        self.top_six_authors_work = self
            .top_six_authors_work
            .saturating_add(incoming.top_six_authors_work)
            .max(self.largest_author_work)
            .min(self.total_epoch_physical_ponc_work);
        self.top_release_digests = merge_top_release_digests(
            &self.top_release_digests,
            &incoming.top_release_digests,
            self.total_epoch_physical_ponc_work,
        );
    }
}

/// Scalable, restart-safe, censorship-resistant rolling compute window for Phase-2 `85%`
/// reproducible-build consensus (`[S3-04]`).
///
/// Replaces per-miner `16,384`-signer tracking with fixed-size per-bucket aggregated PoNC-work
/// summaries (`<= 720` buckets, `< 600 KiB` binary / `< 1.2 MiB` text even at `1,000,000,000`
/// miners with all 16 digest slots active) and top-K work-weighted eviction so a `0.16%` (or even
/// `< 15%`) adversary can never censor a genuine `85%` supermajority candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactSealedComputeWindow {
    window_epochs: u64,
    first_epoch: Option<u64>,
    last_epoch: Option<u64>,
    buckets: BTreeMap<u64, EpochReleaseWorkTally>,
}

impl CompactSealedComputeWindow {
    pub fn new(window_epochs: u64) -> Self {
        Self {
            window_epochs: window_epochs.max(1),
            first_epoch: None,
            last_epoch: None,
            buckets: BTreeMap::new(),
        }
    }

    #[inline]
    pub const fn window_epochs(&self) -> u64 {
        self.window_epochs
    }

    #[inline]
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    #[inline]
    pub const fn first_epoch(&self) -> Option<u64> {
        self.first_epoch
    }

    #[inline]
    pub const fn last_epoch(&self) -> Option<u64> {
        self.last_epoch
    }

    #[inline]
    fn bucket_epochs(&self) -> u64 {
        self.window_epochs
            .div_ceil(MAX_COMPACT_COMPUTE_WINDOW_BUCKETS as u64)
            .max(1)
    }

    /// Records one sealed epoch's aggregated PoNC-work release tally (`epoch` must be strictly
    /// increasing). Older buckets outside `window_epochs` are pruned automatically.
    pub fn observe_epoch(&mut self, tally: EpochReleaseWorkTally) -> bool {
        if let Some(last) = self.last_epoch
            && tally.epoch <= last
        {
            return false;
        }
        let epoch = tally.epoch;
        let normalized = EpochReleaseWorkTally::with_concentration(
            tally.epoch,
            tally.total_epoch_physical_ponc_work,
            tally.largest_author_work,
            tally.top_six_authors_work,
            tally.top_release_digests,
        );
        self.last_epoch = Some(epoch);
        let width = self.bucket_epochs();
        let bucket_idx = epoch / width;
        match self.buckets.get_mut(&bucket_idx) {
            Some(existing) => existing.merge_into(&normalized),
            None => {
                self.buckets.insert(bucket_idx, normalized);
            }
        }
        let window_start = epoch.saturating_sub(self.window_epochs - 1);
        self.buckets
            .retain(|idx, _| (u128::from(*idx) + 1) * u128::from(width) > u128::from(window_start));
        self.first_epoch = self.buckets.values().next().map(|b| b.epoch);
        true
    }

    /// Convenience helper aggregating raw sealed shares `(author, ponc_work, release_digest)` for
    /// `epoch` directly into this window.
    pub fn observe_seal_shares(
        &mut self,
        epoch: u64,
        shares: impl IntoIterator<Item = (Address, u64, Option<Hash32>)>,
    ) -> bool {
        if let Some(last) = self.last_epoch
            && epoch <= last
        {
            return false;
        }
        self.observe_epoch(EpochReleaseWorkTally::from_epoch_shares(epoch, shares))
    }

    /// Migrates a legacy [`SealedComputeWindow`] + [`ReleaseSignalTally`] snapshot into a
    /// [`CompactSealedComputeWindow`].
    pub fn from_legacy_window(legacy: &SealedComputeWindow, signals: &ReleaseSignalTally) -> Self {
        let mut out = Self::new(legacy.window_epochs);
        let width = legacy.bucket_epochs();
        let Some(last) = legacy.last_epoch else {
            return out;
        };
        let mut bucket_keys: Vec<u64> = legacy.buckets.keys().copied().collect();
        bucket_keys.sort_unstable();
        for (pos, idx) in bucket_keys.iter().copied().enumerate() {
            let Some(bucket) = legacy.buckets.get(&idx) else {
                continue;
            };
            let ep = if pos + 1 == bucket_keys.len() {
                last
            } else {
                idx.saturating_mul(width)
                    .max(legacy.first_epoch.unwrap_or(0))
            };
            let total: u128 = bucket.values().map(|w| u128::from(*w)).sum();
            let mut author_works: Vec<u128> = bucket.values().map(|w| u128::from(*w)).collect();
            author_works.sort_unstable_by(|a, b| b.cmp(a));
            let largest = author_works.first().copied().unwrap_or(0);
            let top_six = author_works
                .iter()
                .take((COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF - 1) as usize)
                .copied()
                .fold(0u128, u128::saturating_add);
            let mut digests = Vec::new();
            for build_hash in signals.build_hashes() {
                let backed = signals.signed_weight_for_build(&build_hash, bucket);
                if backed > 0 {
                    digests.push((build_hash, backed));
                }
            }
            let _ = out.observe_epoch(EpochReleaseWorkTally::with_concentration(
                ep, total, largest, top_six, digests,
            ));
        }
        out.first_epoch = legacy.first_epoch;
        out.last_epoch = legacy.last_epoch;
        out
    }

    pub fn covers_full_window(&self) -> bool {
        match (self.first_epoch, self.last_epoch) {
            (Some(first), Some(last)) => {
                last >= first && u128::from(last - first) + 1 >= u128::from(self.window_epochs)
            }
            _ => false,
        }
    }

    /// Total physical PoNC work sealed across all buckets currently inside the window.
    pub fn total_physical_ponc_work(&self) -> u128 {
        self.buckets.values().fold(0u128, |acc, b| {
            acc.saturating_add(b.total_epoch_physical_ponc_work)
        })
    }

    /// Cumulative PoNC work supporting `build_hash` across all buckets in the window.
    pub fn digest_work(&self, build_hash: &Hash32) -> u128 {
        if *build_hash == Hash32::ZERO {
            return 0;
        }
        self.buckets.values().fold(0u128, |acc, bucket| {
            let w = bucket
                .top_release_digests
                .iter()
                .find(|(d, _)| d == build_hash)
                .map_or(0, |(_, w)| *w);
            acc.saturating_add(w)
        })
    }

    /// Basis points (`0..=10_000`) of total window PoNC work supporting `build_hash`.
    pub fn backing_bps(&self, build_hash: &Hash32) -> u64 {
        work_ratio_bps(
            self.digest_work(build_hash),
            self.total_physical_ponc_work(),
        )
    }

    /// Returns `true` iff `build_hash` has `>= 85.00%` (`REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS`)
    /// of total window PoNC work.
    pub fn is_backed(&self, build_hash: &Hash32) -> bool {
        self.backing_bps(build_hash) >= REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS
    }

    /// Returns all currently tracked candidate release digests across the window sorted descending
    /// by cumulative PoNC work.
    pub fn tracked_digests(&self) -> Vec<(Hash32, u128)> {
        let mut totals: BTreeMap<Hash32, u128> = BTreeMap::new();
        for bucket in self.buckets.values() {
            for &(digest, work) in &bucket.top_release_digests {
                let entry = totals.entry(digest).or_default();
                *entry = entry.saturating_add(work);
            }
        }
        let mut ranked: Vec<(Hash32, u128)> = totals.into_iter().collect();
        ranked.sort_unstable_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.0.as_bytes().cmp(b.0.as_bytes()))
        });
        ranked
    }

    /// Conservative (fail-closed) decentralization check over the compact window using subadditive
    /// per-bucket single-author and top-6-author upper bounds (`O(1)` memory at 1B+ miners).
    pub fn compute_vote(&self) -> ComputeVote {
        let total = self.total_physical_ponc_work();
        if total == 0 {
            return ComputeVote {
                largest_share_bps: 10_000,
                authors_for_half: 0,
            };
        }
        let largest_upper = self
            .buckets
            .values()
            .fold(0u128, |acc, b| acc.saturating_add(b.largest_author_work))
            .min(total);
        let top_six_upper = self
            .buckets
            .values()
            .fold(0u128, |acc, b| acc.saturating_add(b.top_six_authors_work))
            .max(largest_upper)
            .min(total);
        let largest_share_bps = work_ratio_bps(largest_upper, total);
        let half = total.div_ceil(2);
        let authors_for_half = if largest_upper == 0 {
            0
        } else if largest_upper >= half {
            1
        } else if top_six_upper < half {
            let lower_bound = half.div_ceil(largest_upper);
            u64::try_from(lower_bound)
                .unwrap_or(u64::MAX)
                .max(COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF)
        } else {
            let lower_bound = half.div_ceil(largest_upper);
            u64::try_from(lower_bound)
                .unwrap_or(COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF - 1)
                .clamp(2, COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF - 1)
        };
        ComputeVote {
            largest_share_bps,
            authors_for_half,
        }
    }

    pub fn requires_supermajority(&self) -> bool {
        self.covers_full_window() && self.compute_vote().is_meaningful()
    }

    /// Encodes this window into canonical compact binary bytes (`<= 600 KiB` for 720 saturated
    /// buckets, guaranteed `< 2 MiB` even at 1B miners).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.buckets.len() * 128);
        out.extend_from_slice(&COMPACT_COMPUTE_WINDOW_MAGIC);
        out.push(if self.first_epoch.is_some() { 1 } else { 0 });
        out.extend_from_slice(&self.window_epochs.to_le_bytes());
        out.extend_from_slice(&self.first_epoch.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&self.last_epoch.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&(self.buckets.len() as u16).to_le_bytes());
        for (&idx, bucket) in &self.buckets {
            out.extend_from_slice(&idx.to_le_bytes());
            out.extend_from_slice(&bucket.epoch.to_le_bytes());
            out.extend_from_slice(&bucket.total_epoch_physical_ponc_work.to_le_bytes());
            out.extend_from_slice(&bucket.largest_author_work.to_le_bytes());
            out.extend_from_slice(&bucket.top_six_authors_work.to_le_bytes());
            let count = bucket
                .top_release_digests
                .len()
                .min(MAX_TRACKED_RELEASE_DIGESTS);
            out.push(count as u8);
            for &(digest, work) in bucket.top_release_digests.iter().take(count) {
                out.extend_from_slice(digest.as_bytes());
                out.extend_from_slice(&work.to_le_bytes());
            }
        }
        out
    }

    /// Decodes a canonical binary [`CompactSealedComputeWindow`], rejecting oversized, truncated,
    /// out-of-order, or malformed encodings cleanly.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_COMPACT_COMPUTE_WINDOW_BYTES || bytes.len() < 34 {
            return None;
        }
        if bytes[..7] != COMPACT_COMPUTE_WINDOW_MAGIC {
            return None;
        }
        let has_bounds = match bytes[7] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let mut pos = 8usize;
        let read_u64 = |pos: &mut usize| -> Option<u64> {
            let end = pos.checked_add(8)?;
            let val = u64::from_le_bytes(bytes.get(*pos..end)?.try_into().ok()?);
            *pos = end;
            Some(val)
        };
        let read_u128 = |pos: &mut usize| -> Option<u128> {
            let end = pos.checked_add(16)?;
            let val = u128::from_le_bytes(bytes.get(*pos..end)?.try_into().ok()?);
            *pos = end;
            Some(val)
        };
        let window_epochs = read_u64(&mut pos)?;
        if window_epochs == 0 {
            return None;
        }
        let first_raw = read_u64(&mut pos)?;
        let last_raw = read_u64(&mut pos)?;
        let count_end = pos.checked_add(2)?;
        let bucket_count = u16::from_le_bytes(bytes.get(pos..count_end)?.try_into().ok()?) as usize;
        pos = count_end;
        if bucket_count > MAX_COMPACT_COMPUTE_WINDOW_BUCKETS + 1 {
            return None;
        }
        if !has_bounds && (first_raw != 0 || last_raw != 0 || bucket_count != 0) {
            return None;
        }
        if has_bounds && first_raw > last_raw {
            return None;
        }
        let mut buckets = BTreeMap::new();
        let mut prev_idx: Option<u64> = None;
        for _ in 0..bucket_count {
            let idx = read_u64(&mut pos)?;
            if prev_idx.is_some_and(|p| idx <= p) {
                return None;
            }
            prev_idx = Some(idx);
            let epoch = read_u64(&mut pos)?;
            let total = read_u128(&mut pos)?;
            let largest = read_u128(&mut pos)?;
            let top_six = read_u128(&mut pos)?;
            let digest_count = usize::from(*bytes.get(pos)?);
            pos = pos.checked_add(1)?;
            if digest_count > MAX_TRACKED_RELEASE_DIGESTS {
                return None;
            }
            let mut digests = Vec::with_capacity(digest_count);
            for _ in 0..digest_count {
                let d_end = pos.checked_add(32)?;
                let digest = Hash32(bytes.get(pos..d_end)?.try_into().ok()?);
                pos = d_end;
                let work = read_u128(&mut pos)?;
                if digest == Hash32::ZERO || work == 0 || work > total {
                    return None;
                }
                digests.push((digest, work));
            }
            buckets.insert(
                idx,
                EpochReleaseWorkTally::with_concentration(epoch, total, largest, top_six, digests),
            );
        }
        if pos != bytes.len() {
            return None;
        }
        let out = Self {
            window_epochs,
            first_epoch: has_bounds.then_some(first_raw),
            last_epoch: has_bounds.then_some(last_raw),
            buckets,
        };
        if let Some(last) = out.last_epoch
            && out.buckets.keys().next_back().copied() > Some(last / out.bucket_epochs())
        {
            return None;
        }
        Some(out)
    }

    /// Encodes this window as deterministic human-readable text (`< 1.2 MiB` even for 720 fully
    /// saturated buckets, guaranteed `< 2 MiB`).
    pub fn to_text(&self) -> String {
        let mut out = String::with_capacity(128 + self.buckets.len() * 256);
        out.push_str(&format!("format={COMPACT_COMPUTE_WINDOW_TEXT_FORMAT}\n"));
        out.push_str(&format!("window={}\n", self.window_epochs));
        if let (Some(first), Some(last)) = (self.first_epoch, self.last_epoch) {
            out.push_str(&format!("first={first}\nlast={last}\n"));
        }
        for (&idx, b) in &self.buckets {
            out.push_str(&format!(
                "e={idx} {} {} {} {}\n",
                b.epoch,
                b.total_epoch_physical_ponc_work,
                b.largest_author_work,
                b.top_six_authors_work
            ));
            for &(digest, work) in &b.top_release_digests {
                out.push_str(&format!("d={idx} {} {work}\n", digest.to_hex()));
            }
        }
        out
    }

    /// Parses a text-serialized [`CompactSealedComputeWindow`], returning `None` on any format or
    /// size violation (`> MAX_COMPACT_COMPUTE_WINDOW_BYTES`).
    pub fn from_text(text: &str, window_epochs: u64) -> Option<Self> {
        if text.len() > MAX_COMPACT_COMPUTE_WINDOW_BYTES {
            return None;
        }
        let mut out = Self::new(window_epochs);
        let mut format_ok = false;
        let mut window_seen = false;
        let max_lines =
            4 + (MAX_COMPACT_COMPUTE_WINDOW_BUCKETS + 1) * (1 + MAX_TRACKED_RELEASE_DIGESTS);
        let mut lines = 0usize;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            lines = lines.checked_add(1)?;
            if lines > max_lines {
                return None;
            }
            let (k, v) = line.split_once('=')?;
            match k {
                "format" => {
                    if format_ok || v != COMPACT_COMPUTE_WINDOW_TEXT_FORMAT {
                        return None;
                    }
                    format_ok = true;
                }
                "window" => {
                    if window_seen || v.parse::<u64>().ok()? != out.window_epochs {
                        return None;
                    }
                    window_seen = true;
                }
                "first" => {
                    if out.first_epoch.is_some() {
                        return None;
                    }
                    out.first_epoch = Some(v.parse().ok()?);
                }
                "last" => {
                    if out.last_epoch.is_some() {
                        return None;
                    }
                    out.last_epoch = Some(v.parse().ok()?);
                }
                "e" => {
                    let mut parts = v.split(' ');
                    let idx: u64 = parts.next()?.parse().ok()?;
                    let epoch: u64 = parts.next()?.parse().ok()?;
                    let total: u128 = parts.next()?.parse().ok()?;
                    let largest: u128 = parts.next()?.parse().ok()?;
                    let top_six: u128 = parts.next()?.parse().ok()?;
                    if parts.next().is_some()
                        || out.buckets.len() > MAX_COMPACT_COMPUTE_WINDOW_BUCKETS
                    {
                        return None;
                    }
                    if out
                        .buckets
                        .insert(
                            idx,
                            EpochReleaseWorkTally::with_concentration(
                                epoch,
                                total,
                                largest,
                                top_six,
                                Vec::new(),
                            ),
                        )
                        .is_some()
                    {
                        return None;
                    }
                }
                "d" => {
                    let mut parts = v.split(' ');
                    let idx: u64 = parts.next()?.parse().ok()?;
                    let digest = Hash32(decode_hex_32(parts.next()?)?);
                    let work: u128 = parts.next()?.parse().ok()?;
                    if parts.next().is_some() || digest == Hash32::ZERO || work == 0 {
                        return None;
                    }
                    let bucket = out.buckets.get_mut(&idx)?;
                    if work > bucket.total_epoch_physical_ponc_work
                        || bucket.top_release_digests.len() >= MAX_TRACKED_RELEASE_DIGESTS
                    {
                        return None;
                    }
                    bucket.top_release_digests = merge_top_release_digests(
                        &bucket.top_release_digests,
                        &[(digest, work)],
                        bucket.total_epoch_physical_ponc_work,
                    );
                }
                _ => return None,
            }
        }
        if !format_ok
            || !window_seen
            || out.first_epoch.is_some() != out.last_epoch.is_some()
            || out.first_epoch > out.last_epoch
        {
            return None;
        }
        if let Some(last) = out.last_epoch
            && out.buckets.keys().next_back().copied() > Some(last / out.bucket_epochs())
        {
            return None;
        }
        Some(out)
    }
}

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
        if !is_agile_pq_scheme(signer.scheme) {
            return None;
        }
        let digest = Self::digest(&build_hash, &source_tree_root, &toolchain_digest);
        let signature = sign_agile_envelope(miner, digest.as_bytes()).ok()?;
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
        is_agile_pq_scheme(self.signer.scheme)
            && is_valid_self_contained_agile_sig_bytes(&self.signature)
            && self.signature.first() == Some(&(self.signer.scheme as u8))
            && verify_agile_signature_bytes(
                &self.signer,
                self.signed_digest().as_bytes(),
                &self.signature,
                None,
                None,
            )
            .is_ok()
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
            decode_hex_bounded(fields.get("signature")?, 1, MAX_RELEASE_SINGLE_SIG_BYTES)?;
        if !is_valid_self_contained_agile_sig_bytes(&signature) {
            return None;
        }
        let scheme = SignatureScheme::from_u8(signature[0])?;
        Some(Self {
            build_hash: hash("build_hash")?,
            source_tree_root: hash("source_tree_root")?,
            toolchain_digest: hash("toolchain_digest")?,
            signer: PublicKey {
                scheme,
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
        if let Some((_, signers)) = self.by_digest.get_mut(&digest)
            && signers.len() >= MAX_SIGNERS_PER_RELEASE_DIGEST
        {
            let weakest_signer = signers
                .iter()
                .map(|a| (weights.get(a).copied().unwrap_or(0), *a))
                .min();
            match weakest_signer {
                Some((w, addr)) if w < signer_weight => {
                    signers.remove(&addr);
                }
                _ => return Err(SignalRefused::TooManySigners),
            }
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

    pub(crate) fn signed_weight_for_build(
        &self,
        build_hash: &Hash32,
        weights: &BTreeMap<Address, u64>,
    ) -> u128 {
        let mut union_signers: BTreeSet<Address> = BTreeSet::new();
        for (b, signers) in self.by_digest.values() {
            if b == build_hash {
                for s in signers {
                    union_signers.insert(*s);
                }
            }
        }
        Self::signed_weight(&union_signers, weights)
    }

    pub fn backing_bps(
        &self,
        build_hash: &Hash32,
        weights: &BTreeMap<Address, u64>,
        total_weight: u128,
    ) -> u64 {
        work_ratio_bps(
            self.signed_weight_for_build(build_hash, weights),
            total_weight,
        )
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
/// Hard byte cap on a parsed `XCR_ARCHIVES_V1` manifest text (`640 KiB`, sized for hex-encoded
/// `SLH-DSA-SHAKE-256s` (`0x07`) threshold release multisig signatures, `[E-04]`).
pub const MAX_ARCHIVE_MANIFEST_BYTES: usize = 640 * 1024;
const _: () = assert!(8 * 1024 + 2 * MAX_RELEASE_MULTISIG_SIG_BYTES <= MAX_ARCHIVE_MANIFEST_BYTES);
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

    /// Signs the archive manifest with a post-lattice `SLH-DSA-SHAKE-256s` (`0x07`) single-signer
    /// authority derived from `master_seed` (`[E-04]`).
    pub fn sign_single_slh_dsa_256s(&mut self, master_seed: &[u8; 32]) -> ReleaseAuthority {
        self.sign_classical(master_seed);
        let (mut keypair, commitment) = derive_slh_dsa_256s_release_keypair(master_seed);
        let digest = self.digest_for_commitment(&commitment);
        let sig = sign_agile_envelope(&mut keypair, digest.as_bytes())
            .expect("SLH-DSA-256s release keypair produces valid envelope");
        self.authority_commitment = Some(commitment);
        self.authority_sig = Some(sig);
        ReleaseAuthority::single_signer_slh_dsa_256s(master_seed)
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
                    MAX_RELEASE_MULTISIG_SIG_BYTES,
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
/// Hard byte cap on a parsed `XCR_UPDATE_V1` desktop update manifest text (`640 KiB`, sized for
/// hex-encoded `SLH-DSA-SHAKE-256s` (`0x07`) threshold release multisig signatures, `[E-04]`).
pub const MAX_DESKTOP_UPDATE_MANIFEST_BYTES: usize = 640 * 1024;
const _: () =
    assert!(8 * 1024 + 2 * MAX_RELEASE_MULTISIG_SIG_BYTES <= MAX_DESKTOP_UPDATE_MANIFEST_BYTES);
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

    /// Attaches a post-lattice `SLH-DSA-SHAKE-256s` (`0x07`) V3 authority signature (`[E-04]`).
    pub fn attach_v3_slh_dsa_256s(&mut self, seed: &[u8; 32]) -> [u8; 32] {
        let (mut kp, commitment) = derive_slh_dsa_256s_release_keypair(seed);
        let digest_v3 = self.effective_digest_v3(&commitment);
        let sig = sign_agile_envelope(&mut kp, digest_v3.as_bytes())
            .expect("SLH-DSA-256s release keypair signs envelope");
        self.hybrid_commitment_v3 = Some(commitment);
        self.hybrid_sig_v3 = Some(sig);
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
                    let raw = decode_hex_bounded(v, 1, MAX_RELEASE_MULTISIG_SIG_BYTES)?;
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
        let huge_hex = "aa".repeat(MAX_RELEASE_MULTISIG_SIG_BYTES + 1);
        assert!(decode_hex_bounded(&huge_hex, 1, MAX_RELEASE_MULTISIG_SIG_BYTES).is_none());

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
            last_authority_activity_epoch: None,
            compact_compute_window: None,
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
                keyholder_free_phase2: false,
                custodian_inactivity_sunset_triggered: false,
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
            last_authority_activity_epoch: None,
            compact_compute_window: None,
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
            last_authority_activity_epoch: None,
            compact_compute_window: None,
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
                keyholder_free_phase2: true,
                custodian_inactivity_sunset_triggered: false,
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
                keyholder_free_phase2: true,
                custodian_inactivity_sunset_triggered: false,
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

    #[test]
    fn year_10_100_1000_rebuild_at_epoch_survives_and_enforces_monotonic_signed_epochs() {
        let founder_seed = [0x91; 32];
        let founder = ReleaseAuthority::single_signer(&founder_seed);
        let (mut m1, mut m2, mut m3, m4) = (member(31), member(32), member(33), member(34));
        let p1 = MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m3.public_key()])
            .unwrap();
        let (_, cls1) = derive_release_signing_keypair(&[0x92; 32]);

        // Historical founder -> M1 rotation signed at Year 1 (525,600 epochs).
        let year_1 = 525_600u64;
        let mut rot1 = ReleasePolicyRotation::draft_at_epoch(
            founder,
            cls1,
            p1.clone(),
            "year-1 handover to M1",
            year_1,
        )
        .unwrap();
        assert!(rot1.sign_as_single_signer(&founder_seed));
        assert_eq!(
            ReleasePolicyRotation::from_text(&rot1.to_text()),
            Some(rot1.clone())
        );

        let m1_auth = rot1.next_authority().unwrap();

        // Second rotation M1 -> M2 signed at Year 5 (2,628,000 epochs).
        let year_5 = 2_628_000u64;
        let p2 = MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m4.public_key()])
            .unwrap();
        let (_, cls2) = derive_release_signing_keypair(&[0x93; 32]);
        let mut rot2 = ReleasePolicyRotation::draft_at_epoch(
            m1_auth,
            cls2,
            p2,
            "year-5 custodian refresh",
            year_5,
        )
        .unwrap();
        let d2 = rot2.signing_digest();
        let shares = [
            p1.sign_share(&mut m1, d2.as_bytes()).unwrap(),
            p1.sign_share(&mut m2, d2.as_bytes()).unwrap(),
            p1.sign_share(&mut m3, d2.as_bytes()).unwrap(),
        ];
        let sig2 = p1.combine_at(&shares, d2.as_bytes(), 3).unwrap();
        assert!(rot2.attach_authority_signature(&sig2));
        let m2_auth = rot2.next_authority().unwrap();

        // Must survive node restarts at Year 10, Year 100, and Year 1,000!
        for restart_epoch in [
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,       // Year 10 (5,256,000)
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS * 10,  // Year 100 (52,560,000)
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS * 100, // Year 1,000 (525,600,000)
        ] {
            let rebuilt = ReleaseAuthorityChain::rebuild_at_epoch(
                founder,
                vec![rot1.clone(), rot2.clone()],
                EpochId(restart_epoch),
            );
            assert_eq!(rebuilt.head(), &m2_auth, "failed at epoch {restart_epoch}");
            assert_eq!(rebuilt.total_rotations(), 2);
            assert_eq!(rebuilt.last_rotation_epoch(), Some(year_5));
        }

        // Future-dated rotation (rotation_epoch > current_epoch) is rejected.
        let mut chain_early = ReleaseAuthorityChain::new(founder);
        assert_eq!(
            chain_early.extend(rot1.clone(), year_1 - 1),
            Err(RotationRefused::FutureRotationEpoch)
        );

        // Non-monotonic rotation (rot2 epoch <= rot1 epoch) is rejected.
        let mut bad_mono = ReleasePolicyRotation::draft_at_epoch(
            m1_auth,
            cls2,
            MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m4.public_key()])
                .unwrap(),
            "non-monotonic",
            year_1,
        )
        .unwrap();
        let dm = bad_mono.signing_digest();
        let sm = [
            p1.sign_share(&mut m1, dm.as_bytes()).unwrap(),
            p1.sign_share(&mut m2, dm.as_bytes()).unwrap(),
            p1.sign_share(&mut m3, dm.as_bytes()).unwrap(),
        ];
        assert!(
            bad_mono.attach_authority_signature(&p1.combine_at(&sm, dm.as_bytes(), 3).unwrap())
        );
        let mut chain_mono = ReleaseAuthorityChain::new(founder);
        assert_eq!(chain_mono.extend(rot1.clone(), year_5), Ok(true));
        assert_eq!(
            chain_mono.extend(bad_mono, year_5),
            Err(RotationRefused::NonMonotonicEpoch)
        );

        // Founder rotation signed AT or AFTER Year 10 sunset is STILL rejected!
        let mut post_sunset_founder = ReleasePolicyRotation::draft_at_epoch(
            founder,
            cls1,
            p1,
            "too late founder",
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
        )
        .unwrap();
        assert!(post_sunset_founder.sign_as_single_signer(&founder_seed));
        let mut chain_late = ReleaseAuthorityChain::new(founder);
        assert_eq!(
            chain_late.extend(post_sunset_founder, FOUNDER_RELEASE_KEY_SUNSET_EPOCHS + 100),
            Err(RotationRefused::FounderKeySunset)
        );
    }

    #[test]
    fn keyholder_free_phase2_custodian_inactivity_sunset_and_400_rotations_without_chain_full() {
        let mainnet_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let art = NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, b"phase2-bin", None)
            .unwrap();
        let unsigned_manifest = NodeReleaseManifest::unsigned(
            "10.0.0",
            9_001,
            1,
            1,
            None,
            60,
            "year-80 keyholder-free release",
            vec![art.clone()],
        )
        .unwrap();
        assert!(!unsigned_manifest.has_keyholder_signatures());
        // Unsigned Phase-2 manifest round-trips cleanly through text serialization.
        let txt = unsigned_manifest.to_manifest_text();
        assert!(txt.contains("unsigned_phase2=true"));
        assert_eq!(
            NodeReleaseManifest::from_manifest_text(&txt),
            Some(unsigned_manifest.clone())
        );

        // Build a compact 30-day window with 1,000,000,000 virtual miners backing the build at 85%.
        let build_hash = unsigned_manifest.reproducible_build_hash();
        let mut compact =
            CompactSealedComputeWindow::new(ReleaseHandoverRules::PHASE2.window_epochs);
        let total_work = 1_000_000_000u128;
        let backed_work = 850_000_000u128;
        // Feed 1 epoch per 60-epoch bucket (720 buckets covering 43,200 epochs) + final epoch.
        for b in 0..720u64 {
            let ep = b * 60 + 1;
            assert!(compact.observe_epoch(EpochReleaseWorkTally::new(
                ep,
                total_work,
                vec![(build_hash, backed_work)],
            )));
        }
        assert!(compact.observe_epoch(EpochReleaseWorkTally::new(
            43_200,
            total_work,
            vec![(build_hash, backed_work)],
        )));
        assert!(compact.covers_full_window());
        assert!(compact.requires_supermajority());
        assert_eq!(compact.backing_bps(&build_hash), 8_500);
        assert!(compact.is_backed(&build_hash));

        let empty_legacy_win = SealedComputeWindow::new(10);
        let empty_signals = ReleaseSignalTally::default();
        let unpinned_official = ReleaseAuthority::official();

        // 1. Explicit Phase 2 (`Network`) accepts unsigned manifest even with unpinned/extinct keys!
        let p2_ctx = ReleaseInstallContext {
            network: NetworkProfile::Mainnet,
            current_epoch: EpochId(100_000),
            authority: &unpinned_official,
            phase: ReleaseAuthorityPhase::Network {
                keys_retired_at_epoch: 50_000,
            },
            handover_rules: ReleaseHandoverRules::PHASE2,
            compute_window: &empty_legacy_win,
            signals: &empty_signals,
            backed_since_epoch: Some(EpochId(43_200)),
            current_rules: &mainnet_rules,
            candidate_rules: Some(&mainnet_rules),
            candidate_rule_entries: Some(mainnet_rules.entries()),
            last_authority_activity_epoch: None,
            compact_compute_window: Some(&compact),
        };
        assert_eq!(
            verify_release_installable(&unsigned_manifest, &p2_ctx),
            Ok(ReleaseInstallVerdict {
                supermajority_required: true,
                emergency_unanimous_grace: false,
                required_grace_epochs: ReleaseHandoverRules::PHASE2.grace_epochs,
                keyholder_free_phase2: true,
                custodian_inactivity_sunset_triggered: false,
            })
        );

        // Frozen Mainnet Protocol Invariant is STILL enforced in keyholder-free Phase 2!
        let bad_proto_unsigned = NodeReleaseManifest::unsigned(
            "10.0.1",
            9_002,
            2, // violates frozen protocol_version == 1
            1,
            None,
            60,
            "illegal proto bump",
            vec![art],
        )
        .unwrap();
        assert_eq!(
            verify_release_installable(&bad_proto_unsigned, &p2_ctx),
            Err(ReleaseInstallRefused::FrozenMainnetProtocolVersionChange)
        );

        // 2. CUSTODIAN_INACTIVITY_SUNSET_EPOCHS automatically transitions Phase 1 Keyholders
        //    into keyholder-free Phase 2 after 5 years (2,628,000 epochs) of custodian silence!
        let last_active = 10_000_000u64;
        let founder_auth = ReleaseAuthority::single_signer(&[0xaa; 32]);
        // 1 epoch before inactivity sunset -> still Phase 1 -> unsigned manifest refused!
        let before_sunset_ctx = ReleaseInstallContext {
            phase: ReleaseAuthorityPhase::Keyholders,
            authority: &founder_auth,
            current_epoch: EpochId(last_active + CUSTODIAN_INACTIVITY_SUNSET_EPOCHS - 1),
            last_authority_activity_epoch: Some(EpochId(last_active)),
            backed_since_epoch: Some(EpochId(
                last_active + CUSTODIAN_INACTIVITY_SUNSET_EPOCHS - 50_000,
            )),
            ..p2_ctx
        };
        assert!(verify_release_installable(&unsigned_manifest, &before_sunset_ctx).is_err());

        // Exactly at inactivity sunset -> automatically transitions to keyholder-free Phase 2!
        let at_sunset_ctx = ReleaseInstallContext {
            current_epoch: EpochId(last_active + CUSTODIAN_INACTIVITY_SUNSET_EPOCHS),
            ..before_sunset_ctx
        };
        assert_eq!(
            verify_release_installable(&unsigned_manifest, &at_sunset_ctx),
            Ok(ReleaseInstallVerdict {
                supermajority_required: true,
                emergency_unanimous_grace: false,
                required_grace_epochs: ReleaseHandoverRules::PHASE2.grace_epochs,
                keyholder_free_phase2: true,
                custodian_inactivity_sunset_triggered: true,
            })
        );

        // 3. 100+ rotations (beyond old MAX_RELEASE_POLICY_CHAIN = 64) never hit ChainFull and
        //    round-trip cleanly via checkpoint compaction!
        let (mut k1, mut k2, mut k3) = (member(41), member(42), member(43));
        let pol = MultisigPolicy::new(2, vec![k1.public_key(), k2.public_key(), k3.public_key()])
            .unwrap();
        let (_, cls0) = derive_release_signing_keypair(&[1u8; 32]);
        let root = ReleaseAuthority::threshold(cls0, &pol).unwrap();
        let mut chain = ReleaseAuthorityChain::new(root);
        let mut all_rotations = Vec::new();
        let total_test_rotations = MAX_RELEASE_POLICY_CHAIN + 36; // 100 rotations (> 64!)
        for i in 1..=total_test_rotations {
            let mut seed = [0u8; 32];
            seed[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            seed[8] = 0x5c;
            let (_, next_cls) = derive_release_signing_keypair(&seed);
            let cur_head = *chain.head();
            let ep = (i as u64) * 100_000;
            let mut rot = ReleasePolicyRotation::draft_at_epoch(
                cur_head,
                next_cls,
                pol.clone(),
                "quarterly classical rotation",
                ep,
            )
            .unwrap();
            let d = rot.signing_digest();
            let s1 = pol.sign_share(&mut k1, d.as_bytes()).unwrap();
            let s2 = pol.sign_share(&mut k2, d.as_bytes()).unwrap();
            let s3 = pol.sign_share(&mut k3, d.as_bytes()).unwrap();
            let combined = pol.combine_at(&[s1, s2, s3], d.as_bytes(), 3).unwrap();
            assert!(rot.attach_authority_signature(&combined));
            assert_eq!(chain.extend(rot.clone(), ep), Ok(true));
            all_rotations.push(rot);
        }
        assert_eq!(chain.total_rotations(), total_test_rotations as u64);
        assert_eq!(chain.rotations().len(), MAX_RELEASE_POLICY_CHAIN);
        assert_eq!(chain.compacted_rotations(), 36);

        // Full replay from genesis root across 100 rotations matches head & policy_chain_hash!
        let replayed =
            ReleaseAuthorityChain::rebuild_at_epoch(root, all_rotations, EpochId(500_000_000));
        assert_eq!(replayed.head(), chain.head());
        assert_eq!(replayed.policy_chain_hash(), chain.policy_chain_hash());
        assert_eq!(replayed.total_rotations(), total_test_rotations as u64);

        // Checkpointed text persistence + anchor round-trips cleanly!
        let ck_text = chain.to_checkpointed_text();
        let restored =
            ReleaseAuthorityChain::from_stored_text_at_epoch(root, &ck_text, EpochId(500_000_000));
        assert_eq!(restored.head(), chain.head());
        assert_eq!(restored.total_rotations(), chain.total_rotations());
        let anchored = chain.compact_and_anchor(Hash32([0xee; 32]));
        assert_eq!(anchored.anchor_seal_hash, Some(Hash32([0xee; 32])));
        assert_eq!(chain.rotations().len(), 0);
        assert_eq!(chain.total_rotations(), total_test_rotations as u64);
    }

    #[test]
    fn slh_dsa_256s_release_authority_manifest_rotation_and_signal_verify() {
        let seed = [0x7c; 32];
        let bin = b"slh-dsa-256s-post-lattice-node-binary";
        let art = NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, bin, None).unwrap();

        // 1. Single-signer SLH-DSA-256s (29,857 B) NodeReleaseManifest sign + text round-trip.
        let (manifest, auth) = NodeReleaseManifest::sign_slh_dsa_256s(
            &seed,
            "50.0.0",
            50_000,
            1,
            1,
            None,
            60,
            "post-lattice SLH-DSA-256s release",
            vec![art],
        )
        .unwrap();
        assert_eq!(auth.quantum_safe_key().scheme, SignatureScheme::SlhDsa256s);
        assert_eq!(manifest.hybrid_sig.len(), SLH_DSA_256S_WIRE_SIG_BYTES);
        assert!(manifest.verify_signatures(&auth));
        let txt = manifest.to_manifest_text();
        let parsed = NodeReleaseManifest::from_manifest_text(&txt).unwrap();
        assert_eq!(parsed, manifest);
        assert!(parsed.verify_signatures(&auth));

        // 2. Single-signer SLH-DSA-256s policy rotation to a 2-of-3 SLH-DSA-256s multisig!
        let s1 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xa1; 32]);
        let s2 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xa2; 32]);
        let s3 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xa3; 32]);
        let pol = MultisigPolicy::new(2, vec![s1.public_key(), s2.public_key(), s3.public_key()])
            .unwrap();
        let (_, cls2) = derive_release_signing_keypair(&[0x7d; 32]);
        let mut rot = ReleasePolicyRotation::draft_at_epoch(
            auth,
            cls2,
            pol,
            "migrate to SLH-DSA-256s multisig",
            100_000,
        )
        .unwrap();
        assert!(rot.sign_as_single_signer_slh_dsa_256s(&seed));
        assert_eq!(rot.authority_sig.len(), SLH_DSA_256S_WIRE_SIG_BYTES);
        assert!(rot.verify());
        assert_eq!(
            ReleasePolicyRotation::from_text(&rot.to_text()),
            Some(rot.clone())
        );

        // 3. SLH-DSA-256s ReleaseBuildSignal round-trips and verifies.
        let mut miner_slh = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xa4; 32]);
        let signal = ReleaseBuildSignal::sign(
            &mut miner_slh,
            manifest.reproducible_build_hash(),
            Hash32([0x12; 32]),
            Hash32([0x34; 32]),
        )
        .unwrap();
        assert_eq!(signal.signature.len(), SLH_DSA_256S_WIRE_SIG_BYTES);
        assert!(signal.verify());
        assert_eq!(
            ReleaseBuildSignal::from_text(&signal.to_text()),
            Some(signal)
        );

        // 4. Archive & Desktop manifests with SLH-DSA-256s signatures.
        let mut arch = ReleaseArchiveManifest::new(
            "v50.0.0",
            "mainnet",
            vec![ReleaseArchive {
                target: "linux-x86_64".to_owned(),
                file_name: "credits-v50.0.0-linux-x86_64.tar.gz".to_owned(),
                sha256: sha256(bin),
            }],
        )
        .unwrap();
        let arch_auth = arch.sign_single_slh_dsa_256s(&seed);
        let arch_parsed =
            ReleaseArchiveManifest::from_manifest_text(&arch.to_manifest_text()).unwrap();
        assert!(arch_parsed.verify(&arch_auth));

        let (mut desk, _) = DesktopUpdateManifest::sign_classical_for_binary(
            &seed,
            "50.0.0",
            50_000,
            "https://example.invalid/xcr-desktop.exe",
            "SLH-DSA-256s",
            bin,
            ReleaseProtocol::default(),
        );
        desk.attach_v3_slh_dsa_256s(&seed);
        let desk_parsed =
            DesktopUpdateManifest::from_manifest_text(&desk.to_manifest_text()).unwrap();
        assert!(desk_parsed.verify_downloaded_binary(&auth, bin));
    }

    #[test]
    fn compact_compute_window_1b_miners_under_2mib_and_defeats_slot_censorship() {
        let genuine = Hash32([0xaa; 32]);
        let spam_digests: Vec<Hash32> = (1u8..=24).map(|i| Hash32([i; 32])).collect();

        // Full 30-day window (43,200 epochs) with 1,000,000,000 virtual miners (10^9 work/epoch).
        // Attacker with 0.16% compute (1,600,000 work/epoch) floods ALL 16 digest slots FIRST
        // (100,000 work per spam digest across epochs 1..=60), then genuine candidate arrives
        // with 85% compute (850,000,000 work/epoch)!
        let total_epoch_work = 1_000_000_000u128;
        let genuine_work = 850_000_000u128;
        let spam_per_slot = 100_000u128; // 16 * 100,000 = 1,600,000 = 0.16% of network!

        let mut win = CompactSealedComputeWindow::new(ReleaseHandoverRules::PHASE2.window_epochs);
        // Bucket 0, epoch 1: attacker pre-fills all 16 slots with 0.16% compute.
        let spam_16: Vec<(Hash32, u128)> = spam_digests
            .iter()
            .take(16)
            .map(|&d| (d, spam_per_slot))
            .collect();
        assert!(win.observe_epoch(EpochReleaseWorkTally::new(
            1,
            total_epoch_work,
            spam_16.clone()
        )));
        assert_eq!(win.digest_work(&genuine), 0);

        // Bucket 0, epoch 2: genuine candidate enters with 85% compute alongside attacker's 16
        // spam slots -> top-K eviction immediately evicts a spam slot and promotes `genuine` to #1!
        let mut mixed_17 = spam_16.clone();
        mixed_17.push((genuine, genuine_work));
        assert!(win.observe_epoch(EpochReleaseWorkTally::new(2, total_epoch_work, mixed_17)));
        assert_eq!(win.digest_work(&genuine), genuine_work);

        // Fill all 720 buckets (full 30-day 43,200-epoch window) with all 16 digest slots
        // saturated (genuine + 15 attacker slots every single bucket!).
        let mut saturated_16: Vec<(Hash32, u128)> = spam_digests
            .iter()
            .take(15)
            .map(|&d| (d, spam_per_slot))
            .collect();
        saturated_16.push((genuine, genuine_work));

        for b in 1..720u64 {
            let ep = b * 60 + 1;
            // Even when attacker attempts to rotate new spam digests each bucket, genuine stays #1.
            assert!(win.observe_epoch(EpochReleaseWorkTally::new(
                ep,
                total_epoch_work,
                saturated_16.clone(),
            )));
        }
        assert!(win.observe_epoch(EpochReleaseWorkTally::new(
            43_200,
            total_epoch_work,
            saturated_16,
        )));

        assert!(win.covers_full_window());
        assert!(win.requires_supermajority());
        // Epoch 1 had 0% genuine, remaining 721 observations had 85% genuine -> ~84.88%; add one
        // more 86% bucket boundary or observe that genuine is strictly > 84.8% and after epoch 1
        // rolls off at epoch 43,261 it is >= 85.00% (8,500 bps)!
        let mut next_16: Vec<(Hash32, u128)> = spam_digests
            .iter()
            .take(15)
            .map(|&d| (d, spam_per_slot))
            .collect();
        next_16.push((genuine, genuine_work));
        assert!(win.observe_epoch(EpochReleaseWorkTally::new(
            43_261,
            total_epoch_work,
            next_16,
        )));
        assert_eq!(win.backing_bps(&genuine), 8_500);
        assert!(win.is_backed(&genuine));
        assert_eq!(win.tracked_digests()[0].0, genuine);

        // Serialized size MUST stay well under 2 MiB in BOTH binary and text formats even with
        // 720 saturated 16-digest buckets and 1B virtual miners!
        let bin_bytes = win.to_bytes();
        assert!(
            bin_bytes.len() < MAX_COMPACT_COMPUTE_WINDOW_BYTES,
            "binary size {} >= 2 MiB",
            bin_bytes.len()
        );
        assert_eq!(
            CompactSealedComputeWindow::from_bytes(&bin_bytes),
            Some(win.clone())
        );

        let txt = win.to_text();
        assert!(
            txt.len() < MAX_COMPACT_COMPUTE_WINDOW_BYTES,
            "text size {} >= 2 MiB",
            txt.len()
        );
        assert_eq!(
            CompactSealedComputeWindow::from_text(&txt, ReleaseHandoverRules::PHASE2.window_epochs),
            Some(win)
        );
    }
}
