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

//! Pure, zero-I/O wallet seed and subkey derivation, seed-version marking, WOTS+ leaf-counter
//! text codecs, guardian key derivation/codecs, and shielded-pool key/viewing-key URI codecs.
//!
//! Post-launch change impact: `[CUSTODY-STORAGE-FROZEN]`
//! (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! Changing any derivation tag, seed version mark, WOTS+/guardian record format, or pool viewing
//! key URI codec strands existing wallets, guardian counters, or shielded pool funds.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_primitives::{Address, Hash32};

use crate::chacha20poly1305::{open_in_place, seal_in_place};
use crate::domain_hash::domain_hash;
use crate::keystore_codec::{GUARDIAN_KEY, WOTS_LEAF_COUNTER};
use crate::signing_keys::{Keypair, SignatureScheme};
use crate::stealth::{StealthKeypair, StealthViewKey};
use crate::wots_merkle::WOTS_MAX_SIGNATURES;
use crate::zeroize::{ZeroizingSeed, zeroize_bytes, zeroize_vec};

/// Domain tag for a wallet's per-network seed (`chain_id || master_seed`).
pub const NETWORK_SEED_TAG: &str = "XCR.WALLET.NETWORK_SEED.V1";

/// Domain tag of the hash whose first two bytes must equal [`SEED_MARK`].
pub const SEED_MARK_TAG: &str = "XCR.SEED.VERSION_MARK.V2";
/// The 16-bit version mark every current Credits seed carries.
pub const SEED_MARK: [u8; 2] = [0x5e, 0xed];
/// Domain tag used to draw version-marked candidate seeds from one 32-byte entropy value.
pub const SEED_CANDIDATE_TAG: &str = "XCR.SEED.CANDIDATE.V2";
/// Memo used on private sweep transfers moving a wallet's funds to a replacement seed.
pub const MOVE_TO_NEW_WALLET_MEMO: &str = "Moved to a new wallet";

/// Domain tag for the wallet's public account signing key (matches `xcr_contracts::keys`).
pub const ACCOUNT_KEY_TAG: &str = "XCR.WALLET.POCKET_KEY.V1";
/// Domain tag for the private (stealth) receiving key.
pub const STEALTH_KEY_TAG: &str = "XCR.WALLET.STEALTH_KEY.V1";
/// Domain tag for the Safety Vault's hash-based (WOTS+) guardian key.
pub const PQ_GUARDIAN_TAG: &str = "XCR.WALLET.PQ_GUARDIAN.V1";
/// Domain tag for a fresh per-device WOTS+ guardian key bound to owner, generation, and device entropy.
pub const GUARDIAN_FRESH_KEY_TAG: &str = "XCR.GUARDIAN.FRESH_KEY.V1";
/// Domain tag for a stateless hybrid (`HybridSchnorr25519MlDsa65`) vault guardian key.
pub const GUARDIAN_STATELESS_HYBRID_TAG: &str = "XCR.GUARDIAN.STATELESS_HYBRID.V1";

/// Header token of `guardian-key.txt` (`XCR_GUARDIAN_KEY_V1 <generation> <entropy_hex> <root_hex>\n`).
pub const GUARDIAN_KEY_MAGIC: &str = "XCR_GUARDIAN_KEY_V1";
/// Header token of `wots-<merkle_root_hex>.leaf` (`XCR_WOTS_NEXT_LEAF_V1 <next_unused_leaf>\n`).
pub const WOTS_LEAF_FILE_MAGIC: &str = "XCR_WOTS_NEXT_LEAF_V1";

/// Domain tag for the wallet's shielded-pool spending key seed.
pub const POOL_KEYS_TAG: &str = "XCR.WALLET.POOL_KEYS.V1";
/// Domain tag for the shielded-pool encrypted scan cache key.
pub const POOL_SCAN_CACHE_TAG: &str = "XCR.WALLET.POOL_SCAN_CACHE.V1";
/// Magic bytes (and AEAD AAD) of the encrypted shielded-pool scan cache (`XCRPSC01`).
pub const POOL_SCAN_CACHE_MAGIC: [u8; 8] = *b"XCRPSC01";
/// URI prefix for an exported shielded-pool incoming viewing key.
pub const POOL_IVK_PREFIX: &str = "xcrivk1_";
/// URI prefix for an exported shielded-pool full viewing key.
pub const POOL_FVK_PREFIX: &str = "xcrfvk1_";

/// Derives the 32-byte per-network seed for `chain_id` (e.g. `"xcr-mainnet-2027"`) from
/// `master_seed`, returning a [`ZeroizingSeed`] wiped on drop.
#[must_use]
pub fn network_seed_zeroizing(master_seed: &[u8; 32], chain_id: &str) -> ZeroizingSeed {
    let mut derived = domain_hash(NETWORK_SEED_TAG, &[chain_id.as_bytes(), master_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the 32-byte per-network seed for `chain_id` from `master_seed`.
///
/// Prefer [`network_seed_zeroizing`] when the derived bytes will be held beyond immediate use.
#[must_use]
pub fn network_seed(master_seed: &[u8; 32], chain_id: &str) -> [u8; 32] {
    let seed = network_seed_zeroizing(master_seed, chain_id);
    *seed.as_bytes()
}

/// Returns `true` if `seed` carries Credits' V2 version mark (`[0x5e, 0xed]`).
#[must_use]
pub fn is_current_seed(seed: &[u8; 32]) -> bool {
    domain_hash(SEED_MARK_TAG, &[seed]).0[..2] == SEED_MARK
}

/// Deterministically searches up to `2^20` candidates derived from `entropy` under
/// [`SEED_CANDIDATE_TAG`] until one satisfies [`is_current_seed`].
///
/// Callers with an OS CSPRNG can loop on fresh 32-byte entropy in the vanishingly rare (~`e^-16`)
/// case this returns `None`.
#[must_use]
pub fn derive_marked_seed_from_entropy(entropy: &[u8; 32]) -> Option<ZeroizingSeed> {
    for counter in 0u64..(1 << 20) {
        let mut candidate = domain_hash(SEED_CANDIDATE_TAG, &[entropy, &counter.to_le_bytes()]).0;
        if is_current_seed(&candidate) {
            let seed = ZeroizingSeed::new(candidate);
            zeroize_bytes(&mut candidate);
            return Some(seed);
        }
        zeroize_bytes(&mut candidate);
    }
    None
}

/// Derives the 32-byte account signing secret seed (`XCR.WALLET.POCKET_KEY.V1`).
#[must_use]
pub fn account_secret_zeroizing(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut derived = domain_hash(ACCOUNT_KEY_TAG, &[wallet_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the 32-byte stealth receiving seed (`XCR.WALLET.STEALTH_KEY.V1`).
#[must_use]
pub fn stealth_seed(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut derived = domain_hash(STEALTH_KEY_TAG, &[wallet_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the wallet's stealth keypair (`address/private:` receiving key).
#[must_use]
pub fn stealth_keypair(wallet_seed: &[u8; 32]) -> StealthKeypair {
    let seed = stealth_seed(wallet_seed);
    StealthKeypair::from_seed(seed.as_bytes())
}

/// Derives the watch-only stealth view key from `wallet_seed`.
#[must_use]
pub fn stealth_view_key(wallet_seed: &[u8; 32]) -> StealthViewKey {
    let seed = stealth_seed(wallet_seed);
    StealthViewKey::from_seed(seed.as_bytes())
}

/// Derives the legacy Safety Vault PQ guardian seed (`XCR.WALLET.PQ_GUARDIAN.V1`).
#[must_use]
pub fn pq_guardian_seed(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut derived = domain_hash(PQ_GUARDIAN_TAG, &[wallet_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the secret seed of a fresh per-device WOTS+ guardian key (`XCR.GUARDIAN.FRESH_KEY.V1`).
#[must_use]
pub fn fresh_guardian_seed_zeroizing(
    wallet_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
    device_entropy: &[u8; 32],
) -> ZeroizingSeed {
    let mut derived = domain_hash(
        GUARDIAN_FRESH_KEY_TAG,
        &[
            wallet_seed,
            owner.as_bytes(),
            &generation.to_le_bytes(),
            device_entropy,
        ],
    )
    .0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the raw 32-byte fresh guardian seed (`XCR.GUARDIAN.FRESH_KEY.V1`).
#[must_use]
pub fn fresh_guardian_seed(
    wallet_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
    device_entropy: &[u8; 32],
) -> [u8; 32] {
    *fresh_guardian_seed_zeroizing(wallet_seed, owner, generation, device_entropy).as_bytes()
}

/// Builds the stateful WOTS+/Merkle keypair for a fresh per-device guardian key.
#[must_use]
pub fn fresh_guardian_keypair(
    wallet_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
    device_entropy: &[u8; 32],
) -> Keypair {
    let seed = fresh_guardian_seed_zeroizing(wallet_seed, owner, generation, device_entropy);
    Keypair::from_seed(SignatureScheme::WotsPlusMerkle, *seed.as_bytes())
}

/// Derives the secret seed of a stateless hybrid vault guardian key
/// (`XCR.GUARDIAN.STATELESS_HYBRID.V1`).
#[must_use]
pub fn stateless_guardian_seed_zeroizing(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> ZeroizingSeed {
    let mut derived = domain_hash(
        GUARDIAN_STATELESS_HYBRID_TAG,
        &[guardian_seed, owner.as_bytes(), &generation.to_le_bytes()],
    )
    .0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the raw 32-byte stateless hybrid guardian seed (`XCR.GUARDIAN.STATELESS_HYBRID.V1`).
#[must_use]
pub fn stateless_guardian_seed(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> [u8; 32] {
    *stateless_guardian_seed_zeroizing(guardian_seed, owner, generation).as_bytes()
}

/// Builds the stateless hybrid (`HybridSchnorr25519MlDsa65`) vault guardian keypair.
#[must_use]
pub fn stateless_guardian_keypair(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> Keypair {
    let seed = stateless_guardian_seed_zeroizing(guardian_seed, owner, generation);
    Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, *seed.as_bytes())
}

/// Pure parsed contents of a `guardian-key.txt` (`XCR_GUARDIAN_KEY_V1`) record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardianKeyRecord {
    pub generation: u32,
    pub device_entropy: [u8; 32],
    pub root: Hash32,
}

/// Errors returned when parsing or formatting `XCR_GUARDIAN_KEY_V1` or `XCR_WOTS_NEXT_LEAF_V1` records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyRecordError {
    /// The record was written by a newer version of Credits (contains its parsed version number).
    NewerVersion(u32),
    /// The record bytes were malformed or out of range.
    Malformed,
}

impl fmt::Display for CustodyRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NewerVersion(v) => write!(f, "record was written by newer format version {v}"),
            Self::Malformed => f.write_str("malformed custody record"),
        }
    }
}

impl core::error::Error for CustodyRecordError {}

/// Formats a `guardian-key.txt` record (`XCR_GUARDIAN_KEY_V1 <gen> <entropy_hex> <root_hex>\n`).
pub fn format_guardian_key_record(record: &GuardianKeyRecord) -> String {
    format!(
        "{GUARDIAN_KEY_MAGIC} {} {} {}\n",
        record.generation,
        hex_encode(&record.device_entropy),
        hex_encode(record.root.as_bytes()),
    )
}

/// Parses a `guardian-key.txt` (`XCR_GUARDIAN_KEY_V1`) byte record without filesystem I/O.
pub fn parse_guardian_key_record(raw: &[u8]) -> Result<GuardianKeyRecord, CustodyRecordError> {
    if let Some(v) = GUARDIAN_KEY.newer_version(raw) {
        return Err(CustodyRecordError::NewerVersion(v));
    }
    let text = core::str::from_utf8(raw).map_err(|_| CustodyRecordError::Malformed)?;
    let mut parts = text.split_whitespace();
    if parts.next() != Some(GUARDIAN_KEY_MAGIC) {
        return Err(CustodyRecordError::Malformed);
    }
    let generation = parts
        .next()
        .and_then(|g| g.parse::<u32>().ok())
        .ok_or(CustodyRecordError::Malformed)?;
    let device_entropy = parts
        .next()
        .and_then(hex_decode_32)
        .ok_or(CustodyRecordError::Malformed)?;
    let root = parts
        .next()
        .and_then(hex_decode_32)
        .map(Hash32::from_bytes)
        .ok_or(CustodyRecordError::Malformed)?;
    if parts.next().is_some() {
        return Err(CustodyRecordError::Malformed);
    }
    Ok(GuardianKeyRecord {
        generation,
        device_entropy,
        root,
    })
}

/// Formats a WOTS+ leaf-counter record (`XCR_WOTS_NEXT_LEAF_V1 <next_unused_leaf>\n`).
///
/// Refuses values exceeding [`WOTS_MAX_SIGNATURES`].
pub fn format_wots_leaf_counter(next_leaf: u32) -> Result<String, CustodyRecordError> {
    if next_leaf > WOTS_MAX_SIGNATURES {
        return Err(CustodyRecordError::Malformed);
    }
    Ok(format!("{WOTS_LEAF_FILE_MAGIC} {next_leaf}\n"))
}

/// Parses a WOTS+ leaf-counter byte record (`XCR_WOTS_NEXT_LEAF_V1 <next_unused_leaf>\n`)
/// without filesystem I/O.
///
/// Refuses records from newer format versions with [`CustodyRecordError::NewerVersion`] and
/// rejects values exceeding [`WOTS_MAX_SIGNATURES`] or trailing tokens.
pub fn parse_wots_leaf_counter(raw: &[u8]) -> Result<u32, CustodyRecordError> {
    if let Some(v) = WOTS_LEAF_COUNTER.newer_version(raw) {
        return Err(CustodyRecordError::NewerVersion(v));
    }
    let text = core::str::from_utf8(raw).map_err(|_| CustodyRecordError::Malformed)?;
    let mut parts = text.split_whitespace();
    if parts.next() != Some(WOTS_LEAF_FILE_MAGIC) {
        return Err(CustodyRecordError::Malformed);
    }
    let value: u32 = parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or(CustodyRecordError::Malformed)?;
    if parts.next().is_some() || value > WOTS_MAX_SIGNATURES {
        return Err(CustodyRecordError::Malformed);
    }
    Ok(value)
}

/// Durable storage sink for atomic write-before-sign WOTS+ leaf-counter persistence.
pub trait DurableWotsLeafSink {
    type Error;

    /// Atomically persists and fsyncs the encoded `XCR_WOTS_NEXT_LEAF_V1` counter bytes BEFORE
    /// the leaf index is released for signing.
    fn persist_next_leaf_bytes(&mut self, encoded_counter: &[u8]) -> Result<(), Self::Error>;
}

/// Sealed, non-`Copy` capability token proving a WOTS+ one-time leaf index has already been
/// durably advanced in persistent storage before signing.
#[derive(Debug, PartialEq, Eq)]
pub struct ReservedWotsLeaf {
    index: u32,
}

impl ReservedWotsLeaf {
    /// Returns the durably reserved WOTS+ leaf index.
    #[must_use]
    #[inline]
    pub const fn index(&self) -> u32 {
        self.index
    }
}

/// Errors returned by [`WotsLeafGuard::reserve_leaf`]. No leaf is ever released on error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WotsLeafError<E> {
    /// All one-time leaves (`0..max_leaves`) have been consumed; rotate to a new WOTS+ key.
    Exhausted,
    /// The durable sink failed to persist the incremented counter before releasing the leaf.
    PersistFailed(E),
}

impl<E: fmt::Display> fmt::Display for WotsLeafError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted => f.write_str("WOTS+ one-time leaf tree is exhausted"),
            Self::PersistFailed(e) => {
                write!(f, "failed to durably persist WOTS+ leaf counter: {e}")
            }
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for WotsLeafError<E> {}

/// Pure, `#![no_std]` write-before-sign state machine that enforces monotonic WOTS+ one-time leaf
/// reservation by persisting `next_leaf + 1` through a [`DurableWotsLeafSink`] before releasing
/// `next_leaf` as a sealed [`ReservedWotsLeaf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WotsLeafGuard {
    next_leaf: u32,
    max_leaves: u32,
}

impl WotsLeafGuard {
    /// Constructs a guard starting at `next_leaf` with an upper bound of `max_leaves`
    /// (clamped to [`WOTS_MAX_SIGNATURES`]).
    #[must_use]
    #[inline]
    pub const fn new(next_leaf: u32, max_leaves: u32) -> Self {
        let clamped_max = if max_leaves > WOTS_MAX_SIGNATURES {
            WOTS_MAX_SIGNATURES
        } else {
            max_leaves
        };
        Self {
            next_leaf,
            max_leaves: clamped_max,
        }
    }

    /// Restores a [`WotsLeafGuard`] from persisted `XCR_WOTS_NEXT_LEAF_V1` counter bytes.
    ///
    /// Returns `None` if `bytes` is malformed, written by a newer format version, or exceeds the
    /// configured tree capacity.
    #[must_use]
    pub fn from_persisted_bytes(bytes: &[u8], max_leaves: u32) -> Option<Self> {
        let clamped_max = max_leaves.min(WOTS_MAX_SIGNATURES);
        let next_leaf = parse_wots_leaf_counter(bytes).ok()?;
        if next_leaf > clamped_max {
            return None;
        }
        Some(Self {
            next_leaf,
            max_leaves: clamped_max,
        })
    }

    /// Returns the next unused leaf index that will be reserved on the next call to
    /// [`Self::reserve_leaf`].
    #[must_use]
    #[inline]
    pub const fn next_leaf(&self) -> u32 {
        self.next_leaf
    }

    /// Returns the maximum number of one-time leaves allowed for this tree.
    #[must_use]
    #[inline]
    pub const fn max_leaves(&self) -> u32 {
        self.max_leaves
    }

    /// Returns how many unused one-time leaves remain in this tree.
    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> u32 {
        self.max_leaves.saturating_sub(self.next_leaf)
    }

    /// Returns `true` when no unused one-time leaves remain.
    #[must_use]
    #[inline]
    pub const fn is_exhausted(&self) -> bool {
        self.next_leaf >= self.max_leaves
    }

    /// Durably persists `XCR_WOTS_NEXT_LEAF_V1 (next_leaf + 1)` via `sink` **before** advancing
    /// the in-memory counter and releasing the current leaf index as a [`ReservedWotsLeaf`].
    ///
    /// If the tree is exhausted, returns [`WotsLeafError::Exhausted`] without invoking `sink`.
    /// If `sink` fails, leaves `next_leaf` unchanged and returns [`WotsLeafError::PersistFailed`].
    pub fn reserve_leaf<S: DurableWotsLeafSink>(
        &mut self,
        sink: &mut S,
    ) -> Result<ReservedWotsLeaf, WotsLeafError<S::Error>> {
        if self.next_leaf >= self.max_leaves {
            return Err(WotsLeafError::Exhausted);
        }
        let index = self.next_leaf;
        let Some(next_after) = index.checked_add(1) else {
            return Err(WotsLeafError::Exhausted);
        };
        let Ok(encoded) = format_wots_leaf_counter(next_after) else {
            return Err(WotsLeafError::Exhausted);
        };
        sink.persist_next_leaf_bytes(encoded.as_bytes())
            .map_err(WotsLeafError::PersistFailed)?;
        self.next_leaf = next_after;
        Ok(ReservedWotsLeaf { index })
    }
}

/// Derives the 32-byte shielded-pool spending key seed (`XCR.WALLET.POOL_KEYS.V1`).
#[must_use]
pub fn pool_spending_seed(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut derived = domain_hash(POOL_KEYS_TAG, &[wallet_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the 32-byte symmetric encryption key for the shielded-pool scan cache
/// (`XCR.WALLET.POOL_SCAN_CACHE.V1`) from the incoming viewing key bytes.
#[must_use]
pub fn pool_scan_cache_key(ivk_bytes: &[u8]) -> ZeroizingSeed {
    let mut derived = domain_hash(POOL_SCAN_CACHE_TAG, &[ivk_bytes]).0;
    let key = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    key
}

/// Parsed raw byte payload of an exported shielded-pool viewing key URI (`xcrivk1_` or `xcrfvk1_`).
///
/// Wipes its secret key bytes on drop and redacts its `Debug` output.
#[derive(PartialEq, Eq)]
pub enum PoolViewingKeyBytes {
    Incoming(Vec<u8>),
    Full(Vec<u8>),
}

impl PoolViewingKeyBytes {
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Incoming(b) | Self::Full(b) => b.as_slice(),
        }
    }

    #[inline]
    pub fn is_full(&self) -> bool {
        matches!(self, Self::Full(_))
    }
}

impl fmt::Debug for PoolViewingKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incoming(_) => f.write_str("PoolViewingKeyBytes::Incoming([REDACTED])"),
            Self::Full(_) => f.write_str("PoolViewingKeyBytes::Full([REDACTED])"),
        }
    }
}

impl Drop for PoolViewingKeyBytes {
    fn drop(&mut self) {
        match self {
            Self::Incoming(b) | Self::Full(b) => zeroize_vec(b),
        }
    }
}

/// Formats raw incoming viewing key bytes as `xcrivk1_<hex>`.
pub fn format_pool_ivk_uri(ivk_bytes: &[u8]) -> String {
    format!("{POOL_IVK_PREFIX}{}", hex_encode(ivk_bytes))
}

/// Formats raw full viewing key bytes as `xcrfvk1_<hex>`.
pub fn format_pool_fvk_uri(fvk_bytes: &[u8]) -> String {
    format!("{POOL_FVK_PREFIX}{}", hex_encode(fvk_bytes))
}

/// Parses a shielded-pool viewing key URI (`xcrivk1_<hex>` or `xcrfvk1_<hex>`).
pub fn parse_pool_viewing_key_uri(uri: &str) -> Option<PoolViewingKeyBytes> {
    let s = uri.trim();
    if let Some(h) = s.strip_prefix(POOL_FVK_PREFIX) {
        let bytes = hex_decode(h)?;
        return (!bytes.is_empty()).then_some(PoolViewingKeyBytes::Full(bytes));
    }
    let h = s.strip_prefix(POOL_IVK_PREFIX)?;
    let bytes = hex_decode(h)?;
    (!bytes.is_empty()).then_some(PoolViewingKeyBytes::Incoming(bytes))
}

/// Seals a shielded-pool scan cache payload under `ivk_bytes` with caller-supplied 12-byte `nonce`.
///
/// Wire layout: `XCRPSC01 (8B) || nonce (12B) || ciphertext || poly1305_tag (16B)` with AAD =
/// `XCRPSC01`.
pub fn seal_pool_scan_cache(ivk_bytes: &[u8], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let mut body = plaintext.to_vec();
    let key = pool_scan_cache_key(ivk_bytes);
    let tag = seal_in_place(key.as_bytes(), nonce, &POOL_SCAN_CACHE_MAGIC, &mut body);
    let mut out = Vec::with_capacity(8 + 12 + body.len() + 16);
    out.extend_from_slice(&POOL_SCAN_CACHE_MAGIC);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    zeroize_vec(&mut body);
    out
}

/// Opens a sealed shielded-pool scan cache (`XCRPSC01`) under `ivk_bytes`.
pub fn open_pool_scan_cache(ivk_bytes: &[u8], raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 8 + 12 + 16 || raw[..8] != POOL_SCAN_CACHE_MAGIC {
        return None;
    }
    let nonce: [u8; 12] = raw[8..20].try_into().ok()?;
    let tag: [u8; 16] = raw[raw.len() - 16..].try_into().ok()?;
    let mut body = raw[20..raw.len() - 16].to_vec();
    let key = pool_scan_cache_key(ivk_bytes);
    let ok = open_in_place(
        key.as_bytes(),
        &nonce,
        &POOL_SCAN_CACHE_MAGIC,
        &mut body,
        &tag,
    );
    if !ok {
        zeroize_vec(&mut body);
        return None;
    }
    Some(body)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    hex_decode(s)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_seed_is_pinned_and_network_isolated() {
        let master = [9u8; 32];
        let mainnet = network_seed(&master, "xcr-mainnet-2027");
        let testnet = network_seed(&master, "xcr-testnet-beta-2027");
        let devnet = network_seed(&master, "xcr-local-devnet");

        assert_eq!(
            mainnet,
            domain_hash(
                "XCR.WALLET.NETWORK_SEED.V1",
                &[b"xcr-mainnet-2027", &master]
            )
            .0
        );
        assert_eq!(
            mainnet,
            *network_seed_zeroizing(&master, "xcr-mainnet-2027").as_bytes()
        );
        assert_ne!(mainnet, testnet);
        assert_ne!(mainnet, devnet);
        assert_ne!(testnet, devnet);
        assert_ne!(mainnet, master);
    }

    #[test]
    fn seed_version_mark_derivation_and_classification() {
        let seed_a = derive_marked_seed_from_entropy(&[0x11; 32]).unwrap();
        let seed_b = derive_marked_seed_from_entropy(&[0x22; 32]).unwrap();
        assert!(is_current_seed(seed_a.as_bytes()));
        assert!(is_current_seed(seed_b.as_bytes()));
        assert_ne!(seed_a.as_bytes(), seed_b.as_bytes());
        assert!(!is_current_seed(&[42u8; 32]));
    }

    #[test]
    fn stealth_and_guardian_key_derivations_match_pinned_domains() {
        let seed = [42u8; 32];
        assert_eq!(
            stealth_keypair(&seed).meta_address().to_uri(),
            StealthKeypair::from_seed(&domain_hash("XCR.WALLET.STEALTH_KEY.V1", &[&seed]).0)
                .meta_address()
                .to_uri()
        );
        assert_eq!(
            stealth_view_key(&seed).to_bytes(),
            StealthViewKey::from_seed(&domain_hash("XCR.WALLET.STEALTH_KEY.V1", &[&seed]).0)
                .to_bytes()
        );
        assert_eq!(
            pq_guardian_seed(&seed).as_bytes(),
            &domain_hash("XCR.WALLET.PQ_GUARDIAN.V1", &[&seed]).0
        );

        let owner = Address::from_bytes([0x61; 32]);
        let ent = [0x77; 32];
        assert_eq!(
            fresh_guardian_seed(&seed, &owner, 1, &ent),
            domain_hash(
                "XCR.GUARDIAN.FRESH_KEY.V1",
                &[&seed, owner.as_bytes(), &1u32.to_le_bytes(), &ent]
            )
            .0
        );
        assert_eq!(
            stateless_guardian_seed(&seed, &owner, 2),
            domain_hash(
                "XCR.GUARDIAN.STATELESS_HYBRID.V1",
                &[&seed, owner.as_bytes(), &2u32.to_le_bytes()]
            )
            .0
        );

        let kp = fresh_guardian_keypair(&seed, &owner, 1, &ent);
        let rec = GuardianKeyRecord {
            generation: 1,
            device_entropy: ent,
            root: kp.public_key().merkle_root,
        };
        let text = format_guardian_key_record(&rec);
        assert_eq!(parse_guardian_key_record(text.as_bytes()), Ok(rec));
        assert_eq!(
            parse_guardian_key_record(b"XCR_GUARDIAN_KEY_V2 1 a b\n"),
            Err(CustodyRecordError::NewerVersion(2))
        );
    }

    #[test]
    fn wots_leaf_counter_codec_enforces_bounds_and_newer_versions() {
        let formatted = format_wots_leaf_counter(0).unwrap();
        assert_eq!(formatted, "XCR_WOTS_NEXT_LEAF_V1 0\n");
        assert_eq!(parse_wots_leaf_counter(formatted.as_bytes()), Ok(0));

        let max_fmt = format_wots_leaf_counter(WOTS_MAX_SIGNATURES).unwrap();
        assert_eq!(
            parse_wots_leaf_counter(max_fmt.as_bytes()),
            Ok(WOTS_MAX_SIGNATURES)
        );
        assert_eq!(
            format_wots_leaf_counter(WOTS_MAX_SIGNATURES + 1),
            Err(CustodyRecordError::Malformed)
        );

        for bad in [
            "",
            "garbage",
            "XCR_WOTS_NEXT_LEAF_V1",
            "XCR_WOTS_NEXT_LEAF_V1 -1",
            "XCR_WOTS_NEXT_LEAF_V1 99999",
            "XCR_WOTS_NEXT_LEAF_V1 5 extra",
        ] {
            assert_eq!(
                parse_wots_leaf_counter(bad.as_bytes()),
                Err(CustodyRecordError::Malformed),
                "bad={bad:?}"
            );
        }
        assert_eq!(
            parse_wots_leaf_counter(b"XCR_WOTS_NEXT_LEAF_V2 5 extra\n"),
            Err(CustodyRecordError::NewerVersion(2))
        );
    }

    struct RecordingSink {
        writes: Vec<Vec<u8>>,
        fail_next: bool,
    }

    impl RecordingSink {
        fn new() -> Self {
            Self {
                writes: Vec::new(),
                fail_next: false,
            }
        }

        fn last_bytes(&self) -> &[u8] {
            self.writes.last().expect("at least one persisted write")
        }
    }

    impl DurableWotsLeafSink for RecordingSink {
        type Error = &'static str;

        fn persist_next_leaf_bytes(&mut self, encoded_counter: &[u8]) -> Result<(), Self::Error> {
            if self.fail_next {
                self.fail_next = false;
                return Err("simulated fsync failure");
            }
            self.writes.push(encoded_counter.to_vec());
            Ok(())
        }
    }

    #[test]
    fn wots_leaf_guard_persists_next_leaf_before_releasing_and_never_repeats() {
        let mut sink = RecordingSink::new();
        let mut guard = WotsLeafGuard::new(0, 4);
        assert_eq!(guard.next_leaf(), 0);
        assert_eq!(guard.max_leaves(), 4);
        assert_eq!(guard.remaining(), 4);
        assert!(!guard.is_exhausted());

        let mut issued = Vec::new();
        for expected in 0..4u32 {
            let leaf = guard
                .reserve_leaf(&mut sink)
                .expect("leaf reservation succeeds");
            assert_eq!(leaf.index(), expected);
            assert_eq!(sink.writes.len(), (expected + 1) as usize);
            assert_eq!(
                parse_wots_leaf_counter(sink.last_bytes()),
                Ok(expected + 1),
                "persisted counter must already record next_leaf + 1 before signing"
            );
            assert_eq!(guard.next_leaf(), expected + 1);
            assert!(!issued.contains(&leaf.index()));
            issued.push(leaf.index());
        }

        assert_eq!(issued, [0, 1, 2, 3]);
        assert!(guard.is_exhausted());
        assert_eq!(guard.remaining(), 0);
    }

    #[test]
    fn wots_leaf_guard_failing_sink_does_not_release_or_advance_leaf() {
        let mut sink = RecordingSink::new();
        let mut guard = WotsLeafGuard::new(3, 8);

        sink.fail_next = true;
        let err = guard
            .reserve_leaf(&mut sink)
            .expect_err("failed persist must refuse to release a leaf");
        assert_eq!(err, WotsLeafError::PersistFailed("simulated fsync failure"));
        assert_eq!(guard.next_leaf(), 3);
        assert!(sink.writes.is_empty());

        // Subsequent reservation after transient I/O recovery safely persists 4 and releases 3.
        let leaf = guard
            .reserve_leaf(&mut sink)
            .expect("reservation succeeds once sink recovers");
        assert_eq!(leaf.index(), 3);
        assert_eq!(guard.next_leaf(), 4);
        assert_eq!(parse_wots_leaf_counter(sink.last_bytes()), Ok(4));
    }

    #[test]
    fn wots_leaf_guard_exhausted_tree_refuses_without_calling_sink() {
        let mut sink = RecordingSink::new();
        let mut guard = WotsLeafGuard::new(2, 2);
        assert!(guard.is_exhausted());

        assert_eq!(guard.reserve_leaf(&mut sink), Err(WotsLeafError::Exhausted));
        assert!(
            sink.writes.is_empty(),
            "exhausted guard must not invoke durable sink"
        );

        // Even if a sink is set to fail, exhaustion is checked first without invoking the sink.
        sink.fail_next = true;
        assert_eq!(guard.reserve_leaf(&mut sink), Err(WotsLeafError::Exhausted));
        assert!(sink.fail_next, "sink must not have been called");
    }

    #[test]
    fn wots_leaf_guard_round_trip_from_persisted_bytes_resumes_monotonically() {
        let mut sink = RecordingSink::new();
        let mut first = WotsLeafGuard::new(0, 5);

        let l0 = first.reserve_leaf(&mut sink).unwrap();
        let l1 = first.reserve_leaf(&mut sink).unwrap();
        assert_eq!((l0.index(), l1.index()), (0, 1));
        assert_eq!(sink.last_bytes(), b"XCR_WOTS_NEXT_LEAF_V1 2\n");

        // Simulate crash & restart from persisted counter bytes.
        let mut resumed =
            WotsLeafGuard::from_persisted_bytes(sink.last_bytes(), 5).expect("valid persisted");
        assert_eq!(resumed.next_leaf(), 2);
        assert_eq!(resumed.remaining(), 3);

        let l2 = resumed.reserve_leaf(&mut sink).unwrap();
        let l3 = resumed.reserve_leaf(&mut sink).unwrap();
        let l4 = resumed.reserve_leaf(&mut sink).unwrap();
        assert_eq!((l2.index(), l3.index(), l4.index()), (2, 3, 4));
        assert_eq!(sink.last_bytes(), b"XCR_WOTS_NEXT_LEAF_V1 5\n");
        assert_eq!(
            resumed.reserve_leaf(&mut sink),
            Err(WotsLeafError::Exhausted)
        );

        // Reloading the exhausted persisted state stays exhausted without invoking the sink.
        let mut reloaded_exhausted =
            WotsLeafGuard::from_persisted_bytes(sink.last_bytes(), 5).expect("exhausted is valid");
        assert!(reloaded_exhausted.is_exhausted());
        let writes_before = sink.writes.len();
        assert_eq!(
            reloaded_exhausted.reserve_leaf(&mut sink),
            Err(WotsLeafError::Exhausted)
        );
        assert_eq!(sink.writes.len(), writes_before);

        // Malformed, newer-version, or out-of-capacity bytes are rejected.
        assert!(WotsLeafGuard::from_persisted_bytes(b"corrupt", 5).is_none());
        assert!(WotsLeafGuard::from_persisted_bytes(b"XCR_WOTS_NEXT_LEAF_V2 2\n", 5).is_none());
        assert!(WotsLeafGuard::from_persisted_bytes(b"XCR_WOTS_NEXT_LEAF_V1 6\n", 5).is_none());
    }

    #[test]
    fn pool_keys_uri_and_scan_cache_codecs() {
        let seed = [0x33u8; 32];
        assert_eq!(
            pool_spending_seed(&seed).as_bytes(),
            &domain_hash("XCR.WALLET.POOL_KEYS.V1", &[&seed]).0
        );

        let ivk = [0xabu8; 64];
        let fvk = [0xcdu8; 96];
        let ivk_uri = format_pool_ivk_uri(&ivk);
        let fvk_uri = format_pool_fvk_uri(&fvk);
        assert!(ivk_uri.starts_with("xcrivk1_"));
        assert!(fvk_uri.starts_with("xcrfvk1_"));

        let parsed_ivk = parse_pool_viewing_key_uri(&format!("  {ivk_uri}\n")).unwrap();
        assert!(!parsed_ivk.is_full());
        assert_eq!(parsed_ivk.as_bytes(), &ivk);
        assert_eq!(
            format!("{parsed_ivk:?}"),
            "PoolViewingKeyBytes::Incoming([REDACTED])"
        );

        let parsed_fvk = parse_pool_viewing_key_uri(&fvk_uri).unwrap();
        assert!(parsed_fvk.is_full());
        assert_eq!(parsed_fvk.as_bytes(), &fvk);
        assert_eq!(
            format!("{parsed_fvk:?}"),
            "PoolViewingKeyBytes::Full([REDACTED])"
        );

        assert!(parse_pool_viewing_key_uri("xcrivk1_").is_none());
        assert!(parse_pool_viewing_key_uri("xcrivk1_abc").is_none());
        assert!(parse_pool_viewing_key_uri("xcrbad1_aabb").is_none());

        let nonce = [0x55u8; 12];
        let payload = b"shielded-pool-commitments-v1";
        let sealed = seal_pool_scan_cache(&ivk, &nonce, payload);
        assert_eq!(&sealed[..8], b"XCRPSC01");
        assert_eq!(
            open_pool_scan_cache(&ivk, &sealed).as_deref(),
            Some(&payload[..])
        );
        assert!(open_pool_scan_cache(&[0x00u8; 64], &sealed).is_none());
        let mut tampered = sealed.clone();
        tampered[22] ^= 1;
        assert!(open_pool_scan_cache(&ivk, &tampered).is_none());
    }
}
