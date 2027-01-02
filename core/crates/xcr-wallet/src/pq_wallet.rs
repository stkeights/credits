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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! **Quantum-safe shielded pool wallet** (`docs/QUANTUM_READINESS.md` item 14, stage 5): shield,
//! send privately, unshield, and audit with viewing keys.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure shielded-pool seed derivation (`XCR.WALLET.POOL_KEYS.V1`),
//!   `xcrivk1_`/`xcrfvk1_` viewing-key URI codecs, and `XCRPSC01` scan-cache AEAD framing now
//!   delegate to `xcr-protocol` (`xcr_crypto::wallet_derivation`), while local owner-only file
//!   I/O, OS randomness, and node RPC scanning/proving remain here.
//!
//! The wallet's pool keys derive from its seed (separately from its Account keys). Scanning
//! downloads every published note, rebuilds the note tree locally (so no node learns which
//! notes are the wallet's), decrypts the wallet's notes with its incoming viewing key, and asks
//! the node which of their nullifiers are spent.
//!
//! A wallet keeps what it has scanned in an encrypted cache beside the wallet file
//! (`<wallet>.poolcache`), so the next scan downloads only notes published since. The cache
//! holds the note commitments (public) and the wallet's own encrypted notes; which notes are
//! the wallet's is private, so the whole file is encrypted with ChaCha20-Poly1305 under a key
//! derived from the incoming viewing key. Every scan still checks the rebuilt tree against the
//! node's root, and rescans from nothing if they differ.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::node_rpc::{PersistentRpcChannel, rpc_call};
#[cfg(test)]
use xcr_crypto::custody_codecs::encode_pq_scan_cache_v2_prefix;
use xcr_crypto::custody_codecs::{
    PQ_SCAN_CACHE_V2_MAGIC as SCAN_CACHE_V2_MAGIC, decode_pq_scan_cache_v2_prefix,
};
use xcr_crypto::omr::{
    DetectionKey, MAX_K_MAX, OMR_COMPRESSED_DK_MAGIC, OmrDigest, OmrError, OmrParams, OmrSecretKey,
    PvwClueKey, RecoveredMessage,
};
#[cfg(test)]
use xcr_crypto::wallet_derivation::seal_pool_scan_cache_v2;
pub use xcr_crypto::wallet_derivation::{
    POOL_FVK_PREFIX as FVK_PREFIX, POOL_IVK_PREFIX as IVK_PREFIX, POOL_KEYS_TAG,
};
use xcr_crypto::wallet_derivation::{
    PoolViewingKeyBytes, format_pool_fvk_uri, format_pool_ivk_uri, open_pool_scan_cache,
    parse_pool_viewing_key_uri, pool_spending_seed,
};
use xcr_crypto::{domain_hash, os_random_32};
use xcr_p2p::rpc::{
    MAX_COMPACT_HEADERS_PER_REPLY, MAX_EMERGENCY_EXIT_PROOF_BYTES, MAX_ERA_REVIVAL_PROOF_BYTES,
    MAX_OMR_CLUE_KEY_BYTES, MAX_OMR_COMPRESSED_DK_BYTES, MAX_OMR_DIGEST_BYTES,
    MAX_OMR_DIGEST_CHUNKED_BYTES, MAX_OMR_DIGEST_CHUNKS, MAX_OMR_HINT_CHUNKS,
    MAX_POOL_WITNESS_DEPTH, MAX_POOL_WITNESS_POSITIONS, MAX_PQ_NULLIFIER_QUERY, NodeRpcRequest,
    NodeRpcResponse, OMR_PARAMS_PROFILE_PRODUCTION, OMR_PARAMS_PROFILE_PRODUCTION_LOW_FP,
    OMR_WIRE_CHUNK_BYTES, omr_params_for_profile,
};
use xcr_p2p::{ContractWaitPolicy, FnRpcObserver, RpcEvent, RpcTransport};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{EncryptedSegmentedLog, ZeroizingSeed};
use xcr_stark::M31_BACKUP_PARAMS;
use xcr_stark::field::Fp;
use xcr_stark::rpo::{self, Digest};
use xcr_stark_circuits::association_set_proof::{
    CleanLeaf, CleanSet, prove_pool_innocence, verify_pool_innocence,
};
pub use xcr_stark_circuits::association_set_proof::{INNOCENT_PAYMENT_MAGIC, InnocentPayment};
use xcr_stark_circuits::pool::{
    CompactNoteHeader, EmergencyExitOpening, EmergencyExitProof, EmergencyExitStatement,
    EmergencyExitWitness, EncryptedNote, FullViewingKey, IncomingViewingKey, LegacySweepKey,
    MAX_NOTE_VALUE, MAX_OUT_CIPHERTEXT_BYTES, Note, NoteTree, ShieldedAddress, SpendingKey,
    TREE_DEPTH, TurnstileSunsetCondition, create_note, create_note_v3, derive_emergency_m31_keys,
    derive_rpo_sunset_nk_m31, digest_bytes, digest_from_bytes, diversify_owner,
    m31_digest_to_bytes, m31_exit_nullifier, m31_owner_commitment, note_commitment_with_asset,
    nullifier_global, owner_of, prove_emergency_exit_with_params, prove_rpo_sunset_ask_auth,
    root_from_path_u64, spend_auth_key, split_global_position,
};
use xcr_stark_circuits::pool_air::{
    EraMigrationRevivalProof, EraMigrationRevivalStatement, EraMigrationRevivalWitness,
    GlobalSpendInput, LegacySweepInput, NullifierGapWitness, SpendInput, compute_revival_nullifier,
    prove_era_migration_revival_pq128,
};
use xcr_stark_circuits::pool_tx::{
    Deposit, PoolTx, Withdrawal, address_from_uri, address_to_uri,
    build_legacy_sweep_pool_tx_in_era, build_pool_tx, build_pool_tx_global, note_bytes,
    note_from_bytes,
};

use crate::{WalletFile, load_wallet_seed_with_role_zeroizing, load_wallet_seed_zeroizing};

pub use crate::shielded_pool_engine::ShieldedPoolEngine;

/// Proving takes a second or more; verifying a few milliseconds.
const POOL_RPC_TIMEOUT: Duration = Duration::from_secs(20);

/// High bit of a compact header's `shard_hint` flagging a V3 `pq_view_tag == true` note whose
/// view tag requires ML-KEM-768 trial decapsulation (`[S5-C1]`).
pub const PQ_VIEW_TAG_SHARD_FLAG: u16 = 0x8000;

/// Domain separation tag for the rolling 4 MiB AEAD-encrypted segmented `.poolcache` store
/// (`[S5-E7]`).
const POOL_SCAN_CACHE_SEG_DOMAIN: &str = "XCR.WALLET.POOL_SCAN_CACHE.SEG.V1";

/// Default maximum parallel `2 -> 1` consolidation transactions proved and submitted per wave
/// (`[S5-C2]`).
pub const DEFAULT_CONSOLIDATION_BATCH_TXS: usize = 64;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

#[cfg(test)]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// The wallet's pool keys (domain-separated from its Account and stealth keys).
pub fn pool_spending_key(seed: &[u8; 32]) -> SpendingKey {
    let derived = pool_spending_seed(seed);
    SpendingKey::from_seed(derived.as_bytes())
}

/// `(address/shielded: address, xcrivk1_ incoming viewing key, xcrfvk1_ full viewing key)`.
pub fn cli_pool_keys(wallet_path: &WalletFile) -> io::Result<(String, String, String)> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    Ok((
        address_to_uri(&key.tagged_address()),
        format_pool_ivk_uri(&key.incoming_viewing_key().to_bytes()),
        format_pool_fvk_uri(&key.full_viewing_key().to_bytes()),
    ))
}

/// A viewing key parsed from `xcrivk1_` or `xcrfvk1_`.
pub enum ViewingKey {
    Incoming(IncomingViewingKey),
    Full(FullViewingKey),
}

pub fn parse_viewing_key(s: &str) -> Option<ViewingKey> {
    let parsed = parse_pool_viewing_key_uri(s)?;
    match &parsed {
        PoolViewingKeyBytes::Full(bytes) => FullViewingKey::from_bytes(bytes).map(ViewingKey::Full),
        PoolViewingKeyBytes::Incoming(bytes) => {
            IncomingViewingKey::from_bytes(bytes).map(ViewingKey::Incoming)
        }
    }
}

const EMPTY_DIGEST: Digest = [Fp::ZERO; 4];

fn empty_roots() -> &'static [Digest; TREE_DEPTH + 1] {
    static EMPTY: OnceLock<[Digest; TREE_DEPTH + 1]> = OnceLock::new();
    EMPTY.get_or_init(|| {
        let mut out = [EMPTY_DIGEST; TREE_DEPTH + 1];
        for i in 0..TREE_DEPTH {
            out[i + 1] = rpo::merge(&out[i], &out[i]);
        }
        out
    })
}

/// Compact `O(log N)` incremental Merkle frontier for the shielded pool note tree (`C2`).
///
/// Tracks `len: u64` global leaves across `2^32`-leaf eras using only [`TREE_DEPTH`] (`32`)
/// frontier digests (`1,032` bytes total regardless of pool size), never storing global
/// `Vec<[u8; 32]>` commitment lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncrementalFrontier {
    len: u64,
    filled: [Digest; TREE_DEPTH],
}

impl Default for IncrementalFrontier {
    fn default() -> Self {
        Self {
            len: 0,
            filled: [EMPTY_DIGEST; TREE_DEPTH],
        }
    }
}

/// Compact `O(log N)` incrementally maintained Merkle authentication witness for a single owned
/// note at global 64-bit leaf position `pos` (`C2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncrementalWitness {
    pub pos: u64,
    auth: [Digest; TREE_DEPTH],
}

impl IncrementalFrontier {
    /// Total global leaves appended into this frontier.
    #[inline]
    pub fn len(&self) -> u64 {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Appends `leaf` at global position `self.len`, updates every existing owned witness in
    /// `witnesses` whose right-sibling subtree completed, and optionally returns a newly
    /// initialized [`IncrementalWitness`] for this leaf if `track_witness` is `true`.
    pub fn append(
        &mut self,
        leaf: Digest,
        witnesses: &mut [IncrementalWitness],
        track_witness: bool,
    ) -> (u64, Option<IncrementalWitness>) {
        let pos = self.len;
        let era = pos >> TREE_DEPTH;
        let local = pos & ((1u64 << TREE_DEPTH) - 1);
        if local == 0 && pos > 0 {
            self.filled = [EMPTY_DIGEST; TREE_DEPTH];
        }

        let new_witness = if track_witness {
            let empty = empty_roots();
            let mut auth = [EMPTY_DIGEST; TREE_DEPTH];
            for (d, slot) in auth.iter_mut().enumerate() {
                if (local >> d) & 1 == 1 {
                    *slot = self.filled[d];
                } else {
                    *slot = empty[d];
                }
            }
            Some(IncrementalWitness { pos, auth })
        } else {
            None
        };

        let mut completed = [EMPTY_DIGEST; TREE_DEPTH + 1];
        let mut node = leaf;
        completed[0] = node;
        let mut idx = local;
        let mut height = 0usize;
        let mut placed = false;
        for d in 0..TREE_DEPTH {
            if idx & 1 == 0 {
                self.filled[d] = node;
                height = d;
                placed = true;
                break;
            }
            node = rpo::merge(&self.filled[d], &node);
            completed[d + 1] = node;
            idx >>= 1;
        }
        if !placed {
            self.filled = [EMPTY_DIGEST; TREE_DEPTH];
            self.filled[0] = node;
            height = TREE_DEPTH;
        }
        self.len = self.len.saturating_add(1);

        for w in witnesses.iter_mut() {
            if w.pos < pos && (w.pos >> TREE_DEPTH) == era {
                let w_local = w.pos & ((1u64 << TREE_DEPTH) - 1);
                let xor = w_local ^ local;
                let k = (63 - xor.leading_zeros()) as usize;
                if k <= height && k < TREE_DEPTH {
                    w.auth[k] = completed[k];
                }
            }
        }

        (pos, new_witness)
    }

    /// Amortized `O(log M)` witness-maintaining append (`[S5-C2]`): updates ONLY owned witnesses
    /// in the completed left-sibling subtree `[min_pos..pos)` inside `witnesses` rather than
    /// scanning all `M` owned witnesses on every global pool leaf.
    ///
    /// Across `N` global notes and `M` owned notes, every witness is visited at most `TREE_DEPTH`
    /// (`32`) times total (`O(N + M log N)` instead of `O(N * M)`).
    pub fn append_with_map(
        &mut self,
        leaf: Digest,
        witnesses: &mut BTreeMap<u64, IncrementalWitness>,
        track_witness: bool,
    ) -> u64 {
        let pos = self.len;
        let era = pos >> TREE_DEPTH;
        let local = pos & ((1u64 << TREE_DEPTH) - 1);
        if local == 0 && pos > 0 {
            self.filled = [EMPTY_DIGEST; TREE_DEPTH];
        }

        let new_witness = if track_witness {
            let empty = empty_roots();
            let mut auth = [EMPTY_DIGEST; TREE_DEPTH];
            for (d, slot) in auth.iter_mut().enumerate() {
                if (local >> d) & 1 == 1 {
                    *slot = self.filled[d];
                } else {
                    *slot = empty[d];
                }
            }
            Some(IncrementalWitness { pos, auth })
        } else {
            None
        };

        let mut completed = [EMPTY_DIGEST; TREE_DEPTH + 1];
        let mut node = leaf;
        completed[0] = node;
        let mut idx = local;
        let mut height = 0usize;
        let mut placed = false;
        for d in 0..TREE_DEPTH {
            if idx & 1 == 0 {
                self.filled[d] = node;
                height = d;
                placed = true;
                break;
            }
            node = rpo::merge(&self.filled[d], &node);
            completed[d + 1] = node;
            idx >>= 1;
        }
        if !placed {
            self.filled = [EMPTY_DIGEST; TREE_DEPTH];
            self.filled[0] = node;
            height = TREE_DEPTH;
        }
        self.len = self.len.saturating_add(1);

        // When `height == 0` (`local` is even), this leaf is a left child and completes zero
        // right-sibling subtrees for any earlier witness. For `height > 0`, only witnesses whose
        // `w_local` shares all bits `>= height` with `local` have `k < height`.
        if height > 0 && !witnesses.is_empty() {
            let min_local = if height >= TREE_DEPTH {
                0u64
            } else {
                local & !((1u64 << height) - 1)
            };
            let min_pos = (era << TREE_DEPTH) | min_local;
            for (_, w) in witnesses.range_mut(min_pos..pos) {
                let w_local = w.pos & ((1u64 << TREE_DEPTH) - 1);
                let xor = w_local ^ local;
                let k = (63 - xor.leading_zeros()) as usize;
                if k <= height && k < TREE_DEPTH {
                    w.auth[k] = completed[k];
                }
            }
        }

        if let Some(w) = new_witness {
            witnesses.insert(pos, w);
        }
        pos
    }

    /// Computes the active era's RPO Merkle root in `O(TREE_DEPTH)` hashes.
    pub fn root(&self) -> Digest {
        if self.len == 0 {
            return empty_roots()[TREE_DEPTH];
        }
        let cur_era = (self.len - 1) >> TREE_DEPTH;
        let cur_era_len = self.len - (cur_era << TREE_DEPTH);
        if cur_era_len == (1u64 << TREE_DEPTH) {
            return self.filled[0];
        }
        let empty = empty_roots();
        let mut node = empty[0];
        for (d, e) in empty.iter().enumerate().take(TREE_DEPTH) {
            node = if (cur_era_len >> d) & 1 == 1 {
                rpo::merge(&self.filled[d], &node)
            } else {
                rpo::merge(&node, e)
            };
        }
        node
    }

    /// Reconstructs the complete `TREE_DEPTH`-level authentication path for owned witness `w`
    /// against this frontier's current root.
    pub fn path_for(&self, w: &IncrementalWitness) -> Option<Vec<Digest>> {
        if self.len == 0 || w.pos >= self.len {
            return None;
        }
        let cur_era = (self.len - 1) >> TREE_DEPTH;
        let w_era = w.pos >> TREE_DEPTH;
        if w_era != cur_era {
            // Historical era has rolled over: every sibling of `w` was finalized when the era closed.
            return Some(w.auth.to_vec());
        }
        let cur_era_len = self.len - (cur_era << TREE_DEPTH);
        let w_local = w.pos & ((1u64 << TREE_DEPTH) - 1);
        let empty = empty_roots();
        let mut path = Vec::with_capacity(TREE_DEPTH);
        for (d, &empty_d) in empty.iter().enumerate().take(TREE_DEPTH) {
            if (w_local >> d) & 1 == 1 {
                path.push(w.auth[d]);
            } else {
                let sib_start = ((w_local >> d) + 1) << d;
                let sib_end = ((w_local >> d) + 2) << d;
                if cur_era_len >= sib_end {
                    path.push(w.auth[d]);
                } else if cur_era_len <= sib_start {
                    path.push(empty_d);
                } else {
                    let mut acc = empty[0];
                    for (j, empty_j) in empty.iter().enumerate().take(d) {
                        acc = if (cur_era_len >> j) & 1 == 1 {
                            rpo::merge(&self.filled[j], &acc)
                        } else {
                            rpo::merge(&acc, empty_j)
                        };
                    }
                    path.push(acc);
                }
            }
        }
        Some(path)
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.len.to_le_bytes());
        for d in &self.filled {
            out.extend_from_slice(&digest_bytes(d));
        }
    }

    fn decode_from<'a>(take: &mut impl FnMut(usize) -> Option<&'a [u8]>) -> Option<Self> {
        let len = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let mut filled = [EMPTY_DIGEST; TREE_DEPTH];
        for slot in &mut filled {
            *slot = digest_from_bytes(take(32)?)?;
        }
        Some(Self { len, filled })
    }
}

/// Compact view of the shielded pool note tree returned inside [`PoolView`] (`C2`, `[S5-E1]`, `[S5-E2]`).
///
/// Holds only the `O(log N)` [`IncrementalFrontier`], per-era roots (`era_roots`), and either
/// incremental witnesses or `GetPoolWitnesses`-hydrated Merkle paths (`direct_paths`) for this
/// wallet's own notes (never storing all global commitments in RAM).
#[derive(Clone, Debug)]
pub struct PoolTreeView {
    total_len: u64,
    known_root: Digest,
    frontier: IncrementalFrontier,
    witnesses: BTreeMap<u64, IncrementalWitness>,
    /// Per-era commitment roots (`era -> root`) so multi-era wallets prove notes against their
    /// exact era root (`[S5-E1]`).
    era_roots: BTreeMap<u32, Digest>,
    /// `O(log N)` Merkle authentication paths hydrated directly via `NodeRpcRequest::GetPoolWitnesses`
    /// (`tag 247/150`, `[S5-E2]`) and verified locally via `root_from_path_u64`.
    direct_paths: BTreeMap<u64, Vec<Digest>>,
    /// `true` iff every unspent owned note has either an incremental witness at `total_len` or a
    /// verified `GetPoolWitnesses` path against `era_roots`.
    witnesses_ready: bool,
}

impl Default for PoolTreeView {
    fn default() -> Self {
        let frontier = IncrementalFrontier::default();
        let known_root = frontier.root();
        let mut era_roots = BTreeMap::new();
        era_roots.insert(0, known_root);
        Self {
            total_len: 0,
            known_root,
            frontier,
            witnesses: BTreeMap::new(),
            era_roots,
            direct_paths: BTreeMap::new(),
            witnesses_ready: true,
        }
    }
}

impl PoolTreeView {
    /// Builds a [`PoolTreeView`] from an in-memory [`NoteTree`] and the list of owned leaf
    /// positions whose Merkle authentication paths should be retained.
    pub fn from_note_tree(tree: &NoteTree, owned_positions: &[u64]) -> Self {
        let owned_set: BTreeSet<u64> = owned_positions.iter().copied().collect();
        let mut frontier = IncrementalFrontier::default();
        let mut witnesses = BTreeMap::new();
        for i in 0..(tree.len() as u64) {
            let Some(cm) = tree.leaf(i) else {
                break;
            };
            let track = owned_set.contains(&i);
            let _ = frontier.append_with_map(cm, &mut witnesses, track);
        }
        let known_root = frontier.root();
        let mut era_roots = BTreeMap::new();
        let active_era = if frontier.is_empty() {
            0
        } else {
            ((frontier.len() - 1) >> TREE_DEPTH) as u32
        };
        era_roots.insert(active_era, known_root);
        Self {
            total_len: frontier.len(),
            known_root,
            frontier,
            witnesses,
            era_roots,
            direct_paths: BTreeMap::new(),
            witnesses_ready: true,
        }
    }

    /// Builds a [`PoolTreeView`] directly from verified `GetPoolWitnesses` Merkle paths at an
    /// arbitrary 64-bit global `total_len` (e.g. Era 1+ `> u32::MAX`) without replaying prior
    /// global commitments (`[S5-E1]`, `[S5-E2]`).
    pub fn from_verified_witnesses(
        total_len: u64,
        era: u32,
        era_root: Digest,
        direct_paths: BTreeMap<u64, Vec<Digest>>,
    ) -> Self {
        let mut era_roots = BTreeMap::new();
        era_roots.insert(era, era_root);
        Self {
            total_len,
            known_root: era_root,
            frontier: IncrementalFrontier::default(),
            witnesses: BTreeMap::new(),
            era_roots,
            direct_paths,
            witnesses_ready: true,
        }
    }

    /// Records a locally verified `GetPoolWitnesses` Merkle authentication path for `position`
    /// under `era` / `era_root`.
    pub fn insert_verified_witness(
        &mut self,
        era: u32,
        era_root: Digest,
        position: u64,
        path: Vec<Digest>,
    ) {
        self.era_roots.insert(era, era_root);
        self.direct_paths.insert(position, path);
        self.witnesses_ready = true;
    }

    /// Total notes in the shielded pool tree.
    #[inline]
    pub fn len(&self) -> u64 {
        self.total_len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    /// Current RPO Merkle root of the active era of the note tree.
    #[inline]
    pub fn root(&self) -> Digest {
        self.known_root
    }

    /// RPO Merkle root for `era`, falling back to [`Self::root`] when `era` is the active era.
    #[inline]
    pub fn root_for_era(&self, era: u32) -> Digest {
        self.era_roots.get(&era).copied().unwrap_or(self.known_root)
    }

    /// `true` when witnesses are hydrated (either via full incremental frontier or via
    /// `GetPoolWitnesses` direct paths).
    #[inline]
    pub fn has_witnesses(&self) -> bool {
        self.witnesses_ready
            && (self.frontier.len() == self.total_len || !self.direct_paths.is_empty())
    }

    /// `true` when this tree view holds a usable Merkle authentication path for `position`.
    #[inline]
    pub fn has_witness_for(&self, position: u64) -> bool {
        if self.direct_paths.contains_key(&position) {
            return true;
        }
        self.witnesses_ready
            && self.frontier.len() == self.total_len
            && self.witnesses.contains_key(&position)
    }

    /// Merkle authentication path for an owned note at 64-bit global leaf `position`.
    pub fn path(&self, position: u64) -> Option<Vec<Digest>> {
        if let Some(p) = self.direct_paths.get(&position) {
            return Some(p.clone());
        }
        if !self.witnesses_ready || self.frontier.len() != self.total_len {
            return None;
        }
        let w = self.witnesses.get(&position)?;
        self.frontier.path_for(w)
    }
}

/// The pool as a wallet sees it after a scan.
pub struct PoolView {
    pub tree: PoolTreeView,
    pub pool_balance: Amount,
    /// This wallet's notes: `(note, global_position, spent)`. `spent` is `None` with only an
    /// incoming viewing key (it can't compute nullifiers).
    pub notes: Vec<(Note, u64, Option<bool>)>,
}

impl PoolView {
    /// Value of the notes known to be unspent, accumulated in `u128` without `u64` overflow (`C1`).
    pub fn unspent_value(&self) -> u128 {
        self.notes
            .iter()
            .filter(|(_, _, s)| *s == Some(false))
            .fold(0u128, |acc, (n, _, _)| {
                acc.saturating_add(u128::from(n.value))
            })
    }

    /// Value received (all notes found, spent or not), accumulated in `u128` (`C1`).
    pub fn received_value(&self) -> u128 {
        self.notes.iter().fold(0u128, |acc, (n, _, _)| {
            acc.saturating_add(u128::from(n.value))
        })
    }

    /// Builds an `O(1)` lookup index mapping note commitment bytes -> index in `self.notes`
    /// (`[S5-C2]`).
    pub fn commitment_index(&self) -> HashMap<[u8; 32], usize> {
        let mut idx = HashMap::with_capacity(self.notes.len());
        for (i, (note, _, _)) in self.notes.iter().enumerate() {
            idx.insert(digest_bytes(&note.commitment()), i);
        }
        idx
    }

    /// Builds an `O(1)` lookup index mapping 64-bit global note position -> index in `self.notes`
    /// (`[S5-C2]`).
    pub fn position_index(&self) -> HashMap<u64, usize> {
        let mut idx = HashMap::with_capacity(self.notes.len());
        for (i, (_, pos, _)) in self.notes.iter().enumerate() {
            idx.insert(*pos, i);
        }
        idx
    }

    /// Checks via [`FullViewingKey::is_own_spend_global`] whether `nf` spends any note in this
    /// view across all eras (`u64` global positions, `[S5-E1]`), returning the matching global
    /// position if found.
    pub fn match_own_spend_global(&self, fvk: &FullViewingKey, nf: &Digest) -> Option<u64> {
        for (note, pos, _) in &self.notes {
            if fvk.is_own_spend_global(note, *pos, nf) {
                return Some(*pos);
            }
        }
        None
    }

    /// Returns `true` iff every unspent note in this view has a usable Merkle authentication path
    /// in `self.tree`.
    pub fn all_unspent_witnesses_ready(&self) -> bool {
        self.notes
            .iter()
            .filter(|(_, _, s)| *s == Some(false))
            .all(|(_, pos, _)| self.tree.has_witness_for(*pos))
    }
}

/// Where a wallet keeps its pool scan cache: beside the wallet file, scoped by network.
pub fn scan_cache_path(wallet_path: &Path) -> PathBuf {
    crate::cli_sidecar_path(wallet_path, "poolcache")
}

/// Optional scan parameters for birthday-epoch skipping, shard-hint filtering, and V3 PQ-tag
/// handling (`[S5-E2]`, `[S5-C1]`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolScanOptions {
    /// Wallet creation/birthday epoch (`None` = unknown / scan from cache cursor or genesis).
    pub birthday_epoch: Option<u64>,
    /// Earliest global note index corresponding to `birthday_epoch` (skips centuries of
    /// pre-creation notes on fresh seed recovery).
    pub birthday_start_index: Option<u64>,
    /// Optional client-side set of shard hints to scan (without corrupting global leaf positions).
    pub shard_hints: Option<Vec<u16>>,
    /// When `true` (default), always trial-decrypt V3 `pq_view_tag` sentinel headers so 0% of V3
    /// PQ-tagged notes are ever dropped (`[S5-C1]`).
    pub include_v3_pq_notes: bool,
}

impl PoolScanOptions {
    pub fn standard() -> Self {
        Self {
            birthday_epoch: None,
            birthday_start_index: None,
            shard_hints: None,
            include_v3_pq_notes: true,
        }
    }
}

const SEG_REC_META: u8 = 0x01;
const SEG_REC_OWN: u8 = 0x02;
const SEG_REC_SPENT: u8 = 0x03;
const SEG_REC_WITNESS: u8 = 0x04;
/// Coarse page alignment for compact-header hit note fetches (`16 H-06` privacy mitigation).
const COMPACT_HIT_PAGE_ALIGN: u64 = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
struct OwnedNoteCache {
    pos: u64,
    cm_bytes: [u8; 32],
    spent: Option<bool>,
    raw: Vec<u8>,
    witness: Option<IncrementalWitness>,
    direct_path: Option<Vec<Digest>>,
}

impl OwnedNoteCache {
    fn new(pos: u64, raw: Vec<u8>, witness: Option<IncrementalWitness>) -> Self {
        let cm_bytes = note_from_bytes(&raw)
            .map(|e| digest_bytes(&e.cm))
            .unwrap_or([0u8; 32]);
        Self {
            pos,
            cm_bytes,
            spent: None,
            raw,
            witness,
            direct_path: None,
        }
    }

    fn encode_seg_record(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + 8 + 32 + 1 + 4 + self.raw.len() + 1 + 32 * TREE_DEPTH + 1 + 32 * TREE_DEPTH,
        );
        out.push(SEG_REC_OWN);
        out.extend_from_slice(&self.pos.to_le_bytes());
        out.extend_from_slice(&self.cm_bytes);
        out.push(match self.spent {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        });
        out.extend_from_slice(&(self.raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.raw);
        match &self.witness {
            Some(w) => {
                out.push(1);
                for d in &w.auth {
                    out.extend_from_slice(&digest_bytes(d));
                }
            }
            None => out.push(0),
        }
        match &self.direct_path {
            Some(path) => {
                out.push(1);
                out.push(path.len() as u8);
                for d in path {
                    out.extend_from_slice(&digest_bytes(d));
                }
            }
            None => out.push(0),
        }
        out
    }

    fn decode_seg_record(body: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = body.get(pos..pos.checked_add(n)?)?;
            pos += n;
            Some(s)
        };
        let at = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let cm_bytes: [u8; 32] = take(32)?.try_into().ok()?;
        let spent = match take(1)?[0] {
            0 => None,
            1 => Some(false),
            2 => Some(true),
            _ => return None,
        };
        let raw_len = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        let raw = take(raw_len)?.to_vec();
        let witness = match take(1)?[0] {
            0 => None,
            1 => {
                let mut auth = [EMPTY_DIGEST; TREE_DEPTH];
                for slot in &mut auth {
                    *slot = digest_from_bytes(take(32)?)?;
                }
                Some(IncrementalWitness { pos: at, auth })
            }
            _ => return None,
        };
        let direct_path = match take(1)?[0] {
            0 => None,
            1 => {
                let plen = usize::from(take(1)?[0]);
                if plen > MAX_POOL_WITNESS_DEPTH {
                    return None;
                }
                let mut path = Vec::with_capacity(plen);
                for _ in 0..plen {
                    path.push(digest_from_bytes(take(32)?)?);
                }
                Some(path)
            }
            _ => return None,
        };
        (pos == body.len()).then_some(Self {
            pos: at,
            cm_bytes,
            spent,
            raw,
            witness,
            direct_path,
        })
    }
}

/// Compact `O(log N)` segmented encrypted scan cache (`[S5-E7]`, `[S5-C2]`, `[S5-E2]`):
/// - Backed by [`xcr_sdk::EncryptedSegmentedLog`] (rolling `4 MiB` owner-only AEAD segments —
///   zero `16 MiB` ceiling, handles 100,000+ owned notes with `O(1)` incremental append).
/// - Maintains `O(1)` `HashMap` indices by global position (`pos_index`) and note commitment
///   (`cm_index`) so scans never perform `O(N * M)` linear sweeps.
/// - Prunes spent notes' witnesses immediately upon nullifier confirmation.
/// - Persists `birthday_epoch` / `birthday_start_index` and per-era roots (`era_roots`).
/// - Backwards-compatible: transparently upgrades legacy monolithic `XCRSC02\0` and V1 caches.
#[derive(Clone, Default, Debug)]
struct ScanCache {
    scanned_notes: u64,
    birthday_epoch: Option<u64>,
    birthday_start_index: u64,
    last_root: Option<[u8; 32]>,
    frontier: IncrementalFrontier,
    era_roots: BTreeMap<u32, [u8; 32]>,
    own: Vec<OwnedNoteCache>,
    pos_index: HashMap<u64, usize>,
    cm_index: HashMap<[u8; 32], usize>,
}

impl PartialEq for ScanCache {
    fn eq(&self, other: &Self) -> bool {
        self.scanned_notes == other.scanned_notes
            && self.birthday_epoch == other.birthday_epoch
            && self.birthday_start_index == other.birthday_start_index
            && self.last_root == other.last_root
            && self.frontier == other.frontier
            && self.era_roots == other.era_roots
            && self.own == other.own
    }
}

impl Eq for ScanCache {}

fn segmented_cache_key(ivk: &IncomingViewingKey) -> ZeroizingSeed {
    let mut ivk_bytes = ivk.to_bytes();
    let mut raw = domain_hash("XCR.WALLET.POOL_SCAN_CACHE.SEG_KEY.V1", &[&ivk_bytes]).0;
    xcr_sdk::wipe_bytes(&mut ivk_bytes);
    let key = ZeroizingSeed::new(raw);
    xcr_sdk::wipe_bytes(&mut raw);
    key
}

impl ScanCache {
    fn rebuild_indices(&mut self) {
        self.pos_index.clear();
        self.cm_index.clear();
        self.pos_index.reserve(self.own.len());
        self.cm_index.reserve(self.own.len());
        for (i, entry) in self.own.iter().enumerate() {
            self.pos_index.insert(entry.pos, i);
            if entry.cm_bytes != [0u8; 32] {
                self.cm_index.insert(entry.cm_bytes, i);
            }
        }
    }

    fn upsert_own(&mut self, entry: OwnedNoteCache) -> bool {
        if let Some(&idx) = self.pos_index.get(&entry.pos) {
            let slot = &mut self.own[idx];
            if entry.cm_bytes != [0u8; 32] {
                slot.cm_bytes = entry.cm_bytes;
                self.cm_index.insert(entry.cm_bytes, idx);
            }
            if !entry.raw.is_empty() {
                slot.raw = entry.raw;
            }
            if entry.spent.is_some() {
                slot.spent = entry.spent;
            }
            if slot.spent == Some(true) {
                slot.witness = None;
                slot.direct_path = None;
            } else {
                if entry.witness.is_some() {
                    slot.witness = entry.witness;
                }
                if entry.direct_path.is_some() {
                    slot.direct_path = entry.direct_path;
                }
            }
            false
        } else {
            let idx = self.own.len();
            self.pos_index.insert(entry.pos, idx);
            if entry.cm_bytes != [0u8; 32] {
                self.cm_index.insert(entry.cm_bytes, idx);
            }
            self.own.push(entry);
            true
        }
    }

    fn mark_spent(&mut self, pos: u64) -> bool {
        if let Some(&idx) = self.pos_index.get(&pos) {
            let entry = &mut self.own[idx];
            if entry.spent != Some(true) {
                entry.spent = Some(true);
                // Prune Merkle witness immediately upon confirmed spend (`[S5-C2]`).
                entry.witness = None;
                entry.direct_path = None;
                return true;
            }
        }
        false
    }

    fn encode_meta_seg_record(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + 8 + 1 + 8 + 8 + 1 + 32 + (8 + TREE_DEPTH * 32) + 4 + self.era_roots.len() * 36,
        );
        out.push(SEG_REC_META);
        out.extend_from_slice(&self.scanned_notes.to_le_bytes());
        match self.birthday_epoch {
            Some(ep) => {
                out.push(1);
                out.extend_from_slice(&ep.to_le_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.birthday_start_index.to_le_bytes());
        match self.last_root {
            Some(r) => {
                out.push(1);
                out.extend_from_slice(&r);
            }
            None => out.push(0),
        }
        self.frontier.encode_into(&mut out);
        out.extend_from_slice(&(self.era_roots.len() as u32).to_le_bytes());
        for (&era, root) in &self.era_roots {
            out.extend_from_slice(&era.to_le_bytes());
            out.extend_from_slice(root);
        }
        out
    }

    fn apply_meta_seg_record(&mut self, body: &[u8]) -> Option<()> {
        let mut pos = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = body.get(pos..pos.checked_add(n)?)?;
            pos += n;
            Some(s)
        };
        let scanned_notes = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let birthday_epoch = match take(1)?[0] {
            0 => None,
            1 => Some(u64::from_le_bytes(take(8)?.try_into().ok()?)),
            _ => return None,
        };
        let birthday_start_index = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let last_root = match take(1)?[0] {
            0 => None,
            1 => Some(take(32)?.try_into().ok()?),
            _ => return None,
        };
        let frontier = IncrementalFrontier::decode_from(&mut take)?;
        if frontier.len() > scanned_notes {
            return None;
        }
        let era_count = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        if era_count > 65_536 {
            return None;
        }
        let mut era_roots = BTreeMap::new();
        for _ in 0..era_count {
            let era = u32::from_le_bytes(take(4)?.try_into().ok()?);
            let root: [u8; 32] = take(32)?.try_into().ok()?;
            era_roots.insert(era, root);
        }
        if pos != body.len() {
            return None;
        }
        self.scanned_notes = scanned_notes;
        self.birthday_epoch = birthday_epoch;
        self.birthday_start_index = birthday_start_index;
        self.last_root = last_root;
        self.frontier = frontier;
        self.era_roots = era_roots;
        Some(())
    }

    fn encode_spent_seg_record(pos: u64, cm_bytes: [u8; 32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 8 + 32);
        out.push(SEG_REC_SPENT);
        out.extend_from_slice(&pos.to_le_bytes());
        out.extend_from_slice(&cm_bytes);
        out
    }

    fn encode_witness_seg_record(
        pos: u64,
        era: u32,
        era_root: [u8; 32],
        path: &[Digest],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 8 + 4 + 32 + 1 + path.len() * 32);
        out.push(SEG_REC_WITNESS);
        out.extend_from_slice(&pos.to_le_bytes());
        out.extend_from_slice(&era.to_le_bytes());
        out.extend_from_slice(&era_root);
        out.push(path.len() as u8);
        for d in path {
            out.extend_from_slice(&digest_bytes(d));
        }
        out
    }

    #[cfg(test)]
    fn encode(&self) -> Vec<u8> {
        let mut out = encode_pq_scan_cache_v2_prefix(self.scanned_notes, self.last_root);
        out.reserve((8 + TREE_DEPTH * 32) + 4 + self.own.len() * (8 + 4 + 32 * TREE_DEPTH));
        self.frontier.encode_into(&mut out);
        out.extend_from_slice(&(self.own.len() as u32).to_le_bytes());
        for entry in &self.own {
            out.extend_from_slice(&entry.pos.to_le_bytes());
            out.extend_from_slice(&(entry.raw.len() as u32).to_le_bytes());
            out.extend_from_slice(&entry.raw);
            match &entry.witness {
                Some(w) => {
                    out.push(1);
                    for d in &w.auth {
                        out.extend_from_slice(&digest_bytes(d));
                    }
                }
                None => out.push(0),
            }
        }
        out
    }

    fn decode(b: &[u8]) -> Option<Self> {
        if b.starts_with(&SCAN_CACHE_V2_MAGIC) {
            let prefix = decode_pq_scan_cache_v2_prefix(b)?;
            Self::decode_v2_body(
                prefix.scanned_notes,
                prefix.last_root,
                prefix.remaining_body,
            )
        } else {
            Self::decode_legacy_v1(b)
        }
    }

    fn decode_v2_body(scanned_notes: u64, last_root: Option<[u8; 32]>, b: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = b.get(pos..pos.checked_add(n)?)?;
            pos += n;
            Some(s)
        };
        let frontier = IncrementalFrontier::decode_from(&mut take)?;
        if frontier.len() > scanned_notes {
            return None;
        }
        let own_count = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        let mut own = Vec::with_capacity(own_count.min(1 << 16));
        for _ in 0..own_count {
            let at = u64::from_le_bytes(take(8)?.try_into().ok()?);
            let len = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
            let raw = take(len)?.to_vec();
            let witness = match take(1)?[0] {
                0 => None,
                1 => {
                    let mut auth = [EMPTY_DIGEST; TREE_DEPTH];
                    for slot in &mut auth {
                        *slot = digest_from_bytes(take(32)?)?;
                    }
                    Some(IncrementalWitness { pos: at, auth })
                }
                _ => return None,
            };
            own.push(OwnedNoteCache::new(at, raw, witness));
        }
        if pos != b.len() {
            return None;
        }
        let mut cache = Self {
            scanned_notes,
            birthday_epoch: None,
            birthday_start_index: 0,
            last_root,
            frontier,
            era_roots: BTreeMap::new(),
            own,
            pos_index: HashMap::new(),
            cm_index: HashMap::new(),
        };
        cache.rebuild_indices();
        Some(cache)
    }

    /// Backwards-compatible decoder for V1 commitment-list caches: replays commitments once into
    /// a compact [`IncrementalFrontier`] + owned-note witnesses and discards the global array.
    fn decode_legacy_v1(b: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = b.get(pos..pos.checked_add(n)?)?;
            pos += n;
            Some(s)
        };
        let count = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        let mut commitments = Vec::with_capacity(count.min(1 << 16));
        for _ in 0..count {
            let cm_bytes = take(32)?;
            commitments.push(digest_from_bytes(cm_bytes)?);
        }
        let own_count = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        let mut own_raw_by_pos: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        for _ in 0..own_count {
            let at = u64::from(u32::from_le_bytes(take(4)?.try_into().ok()?));
            let len = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
            own_raw_by_pos.insert(at, take(len)?.to_vec());
        }
        if pos != b.len() {
            return None;
        }
        let mut frontier = IncrementalFrontier::default();
        let mut witness_by_pos: BTreeMap<u64, IncrementalWitness> = BTreeMap::new();
        for (i, cm) in commitments.into_iter().enumerate() {
            let track = own_raw_by_pos.contains_key(&(i as u64));
            let _ = frontier.append_with_map(cm, &mut witness_by_pos, track);
        }
        let own = own_raw_by_pos
            .into_iter()
            .map(|(at, raw)| OwnedNoteCache::new(at, raw, witness_by_pos.remove(&at)))
            .collect();
        let last_root = Some(digest_bytes(&frontier.root()));
        let mut cache = Self {
            scanned_notes: frontier.len(),
            birthday_epoch: None,
            birthday_start_index: 0,
            last_root,
            frontier,
            era_roots: BTreeMap::new(),
            own,
            pos_index: HashMap::new(),
            cm_index: HashMap::new(),
        };
        cache.rebuild_indices();
        Some(cache)
    }

    #[inline]
    fn has_own_pos(&self, pos: u64) -> bool {
        self.pos_index.contains_key(&pos)
    }

    #[inline]
    #[allow(dead_code)]
    fn find_by_commitment(&self, cm_bytes: &[u8; 32]) -> Option<&OwnedNoteCache> {
        self.cm_index.get(cm_bytes).map(|&idx| &self.own[idx])
    }

    fn build_tree_view(&self, total_notes: u64, node_root: Digest) -> PoolTreeView {
        let mut era_roots = BTreeMap::new();
        for (&era, raw_root) in &self.era_roots {
            if let Some(d) = digest_from_bytes(raw_root) {
                era_roots.insert(era, d);
            }
        }
        let active_era = if total_notes == 0 {
            0
        } else {
            ((total_notes - 1) >> TREE_DEPTH) as u32
        };
        era_roots.insert(active_era, node_root);

        let mut direct_paths = BTreeMap::new();
        let mut witnesses = BTreeMap::new();
        let mut unspent_count = 0usize;
        let mut all_unspent_have_path = true;
        let frontier_complete = self.frontier.len() == total_notes;

        for o in &self.own {
            if o.spent == Some(true) {
                continue;
            }
            unspent_count += 1;
            let mut has_path = false;
            if let Some(p) = &o.direct_path {
                direct_paths.insert(o.pos, p.clone());
                has_path = true;
            }
            if frontier_complete && let Some(w) = &o.witness {
                witnesses.insert(w.pos, w.clone());
                has_path = true;
            }
            if !has_path {
                all_unspent_have_path = false;
            }
        }
        let witnesses_ready = unspent_count == 0
            || (all_unspent_have_path && (frontier_complete || !direct_paths.is_empty()));
        PoolTreeView {
            total_len: total_notes,
            known_root: node_root,
            frontier: self.frontier.clone(),
            witnesses,
            era_roots,
            direct_paths,
            witnesses_ready,
        }
    }

    fn open_segmented(path: &Path, ivk: &IncomingViewingKey) -> io::Result<EncryptedSegmentedLog> {
        let key = segmented_cache_key(ivk);
        EncryptedSegmentedLog::open(path, key.as_bytes(), POOL_SCAN_CACHE_SEG_DOMAIN)
    }

    /// Reads and decrypts the cache from rolling `4 MiB` AEAD segments (`[S5-E7]`), falling back
    /// to legacy monolithic `XCRSC02\0` / V1 files transparently. Returns `None` if missing,
    /// wrong key, or damaged.
    fn load(path: &Path, ivk: &IncomingViewingKey) -> Option<Self> {
        if EncryptedSegmentedLog::has_segments(path) {
            let log = Self::open_segmented(path, ivk).ok()?;
            let mut cache = Self::default();
            let mut saw_any = false;
            for item in log.iter().ok()? {
                let rec = item.ok()?;
                let (&tag, body) = rec.payload.split_first()?;
                saw_any = true;
                match tag {
                    SEG_REC_META => {
                        cache.apply_meta_seg_record(body)?;
                    }
                    SEG_REC_OWN => {
                        let own = OwnedNoteCache::decode_seg_record(body)?;
                        cache.upsert_own(own);
                    }
                    SEG_REC_SPENT => {
                        if body.len() != 40 {
                            return None;
                        }
                        let at = u64::from_le_bytes(body[..8].try_into().ok()?);
                        let _ = cache.mark_spent(at);
                    }
                    SEG_REC_WITNESS => {
                        if body.len() < 45 {
                            return None;
                        }
                        let at = u64::from_le_bytes(body[..8].try_into().ok()?);
                        let era = u32::from_le_bytes(body[8..12].try_into().ok()?);
                        let era_root: [u8; 32] = body[12..44].try_into().ok()?;
                        let plen = usize::from(body[44]);
                        if body.len() != 45 + plen * 32 || plen > MAX_POOL_WITNESS_DEPTH {
                            return None;
                        }
                        let mut path_digests = Vec::with_capacity(plen);
                        for i in 0..plen {
                            let start = 45 + i * 32;
                            path_digests.push(digest_from_bytes(&body[start..start + 32])?);
                        }
                        cache.era_roots.insert(era, era_root);
                        if let Some(&idx) = cache.pos_index.get(&at) {
                            cache.own[idx].direct_path = Some(path_digests);
                        }
                    }
                    _ => return None,
                }
            }
            return saw_any.then_some(cache);
        }
        // Legacy monolithic fallback (`XCRSC02\0` or V1):
        let file = xcr_sdk::owner_only::read_owner_only_file(path).ok()?;
        let mut ivk_bytes = ivk.to_bytes();
        let mut body = open_pool_scan_cache(&ivk_bytes, &file);
        xcr_sdk::wipe_bytes(&mut ivk_bytes);
        let body = body.as_mut()?;
        let decoded = Self::decode(body);
        xcr_sdk::wipe_vec(body);
        decoded
    }

    /// `O(1)` incremental append of newly discovered notes, newly verified witnesses, spent
    /// tombstones, and a meta checkpoint into rolling `4 MiB` AEAD segments without rewriting
    /// prior notes (`[S5-E7]`, `[S5-C3]`).
    fn append_incremental(
        &self,
        path: &Path,
        ivk: &IncomingViewingKey,
        new_positions: &[u64],
        spent_positions: &[u64],
        witness_updates: &[(u64, u32, [u8; 32])],
    ) -> io::Result<()> {
        if !EncryptedSegmentedLog::has_segments(path) && path.exists() {
            // Migrate legacy monolithic file onto segmented storage once cleanly.
            return self.save(path, ivk);
        }
        let log = Self::open_segmented(path, ivk)?;
        let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(
            new_positions.len() + spent_positions.len() + witness_updates.len() + 1,
        );
        for &p in new_positions {
            if let Some(&idx) = self.pos_index.get(&p) {
                payloads.push(self.own[idx].encode_seg_record());
            }
        }
        for &p in spent_positions {
            let cm = self
                .pos_index
                .get(&p)
                .map(|&idx| self.own[idx].cm_bytes)
                .unwrap_or([0u8; 32]);
            payloads.push(Self::encode_spent_seg_record(p, cm));
        }
        for &(p, era, root) in witness_updates {
            if let Some(&idx) = self.pos_index.get(&p)
                && let Some(dp) = &self.own[idx].direct_path
            {
                payloads.push(Self::encode_witness_seg_record(p, era, root, dp));
            }
        }
        payloads.push(self.encode_meta_seg_record());
        let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let res = log.append_batch(&refs);
        for buf in &mut payloads {
            xcr_sdk::wipe_vec(buf);
        }
        res?;
        Ok(())
    }

    /// Compacts and writes the full scan cache across rolling `4 MiB` owner-only AEAD segments
    /// (`[S5-E7]`, eliminating the `16 MiB` monolithic cap) and removes any superseded legacy
    /// monolithic file.
    fn save(&self, path: &Path, ivk: &IncomingViewingKey) -> io::Result<()> {
        let log = Self::open_segmented(path, ivk)?;
        let _ = log.compact_with_filter(|_| false)?;
        let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(self.own.len() + 1);
        for entry in &self.own {
            payloads.push(entry.encode_seg_record());
        }
        payloads.push(self.encode_meta_seg_record());
        let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let res = log.append_batch(&refs);
        for buf in &mut payloads {
            xcr_sdk::wipe_vec(buf);
        }
        res?;
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// Legacy monolithic serializer retained only for migration tests.
    #[cfg(test)]
    fn save_legacy_monolithic(&self, path: &Path, ivk: &IncomingViewingKey) -> io::Result<()> {
        let mut nonce = [0u8; 24];
        loop {
            xcr_crypto::os_random_fill(&mut nonce);
            if nonce != [0u8; 24] {
                break;
            }
        }
        let mut body = self.encode();
        let mut ivk_bytes = ivk.to_bytes();
        let file = seal_pool_scan_cache_v2(&ivk_bytes, &nonce, &body);
        xcr_sdk::wipe_bytes(&mut ivk_bytes);
        xcr_sdk::wipe_vec(&mut body);
        if file.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "failed to seal legacy pool scan cache envelope",
            ));
        }
        xcr_sdk::owner_only::write_owner_only_file(path, &file)
    }
}

/// Persists the wallet's birthday epoch and starting pool note cursor inside its encrypted
/// segmented `.poolcache` so future scans skip pre-creation history (`[S5-E2]`).
pub fn set_wallet_birthday_epoch(
    wallet_path: &WalletFile,
    birthday_epoch: u64,
    start_note_index: u64,
) -> io::Result<()> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    if role.is_decoy() {
        return Ok(());
    }
    let ivk = pool_spending_key(seed.as_bytes()).incoming_viewing_key();
    let path = scan_cache_path(wallet_path);
    let mut cache = ScanCache::load(&path, &ivk).unwrap_or_default();
    cache.birthday_epoch = Some(birthday_epoch);
    cache.birthday_start_index = start_note_index;
    if cache.scanned_notes < start_note_index {
        cache.scanned_notes = start_note_index;
    }
    cache.append_incremental(&path, &ivk, &[], &[], &[])
}

/// Reads the persisted `(birthday_epoch, start_note_index)` stored for `wallet_path`, if any
/// (`[S5-E2]`).
pub fn load_wallet_birthday_epoch(wallet_path: &WalletFile) -> io::Result<Option<(u64, u64)>> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    if role.is_decoy() {
        return Ok(None);
    }
    let ivk = pool_spending_key(seed.as_bytes()).incoming_viewing_key();
    let path = scan_cache_path(wallet_path);
    Ok(ScanCache::load(&path, &ivk)
        .and_then(|c| c.birthday_epoch.map(|ep| (ep, c.birthday_start_index))))
}

/// Per-chunk page budget for bounded scan progress with checkpointed cursor continuation (`C2`).
///
/// At 4,096 compact headers per page, one chunk scans up to `16,777,216` notes before checkpointing
/// the cache and continuing — eliminating any hard abort cliff above 16.7M notes.
const MAX_SCAN_PAGES_PER_CHECKPOINT: usize = 4_096;

/// Returns `true` ONLY when `GetPqPoolCompactHeaders` failed because a legacy peer explicitly
/// does not support tag `245`. Network timeouts and malicious cursor/limit errors MUST return
/// `false` so we never fall back on timeout.
fn is_compact_headers_unsupported(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Unsupported
        || (e.kind() == io::ErrorKind::InvalidData
            && e.to_string()
                .contains("unexpected GetPqPoolCompactHeaders reply"))
}

/// Returns `true` ONLY when `GetPoolWitnesses` (`tag 247`) failed because a legacy peer
/// explicitly rejected the tag. Never returns `true` on timeouts.
fn is_pool_witnesses_unsupported(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Unsupported
        || (e.kind() == io::ErrorKind::InvalidData
            && e.to_string().contains("unexpected GetPoolWitnesses reply"))
}

/// Returns `true` if a 35-byte compact pool header `(view_tag, eph_pk, shard_hint)` either matches
/// `ivk`'s V2 X25519 view tag OR carries a V3 `pq_view_tag` / untagged sentinel requiring full
/// ML-KEM-768 trial decryption (`[S5-C1]`).
#[inline]
pub fn compact_header_matches_or_needs_pq_trial(
    ivk: &IncomingViewingKey,
    view_tag: u8,
    eph_pk: [u8; 32],
    shard_hint: u16,
) -> bool {
    let is_untagged_or_pq_v3 =
        xcr_crypto::ct_eq_slice(&eph_pk, &[0u8; 32]) || (shard_hint & PQ_VIEW_TAG_SHARD_FLAG) != 0;
    if is_untagged_or_pq_v3 {
        return true;
    }
    let hdr = CompactNoteHeader {
        view_tag,
        eph_pk,
        shard_hint: shard_hint & !PQ_VIEW_TAG_SHARD_FLAG,
    };
    ivk.matches_compact_header(&hdr)
}

/// Fetches a single page of 35-byte compact pool headers over an existing
/// [`PersistentRpcChannel`] with strict bounds and start-index verification.
fn fetch_compact_headers_on_channel(
    ch: &mut PersistentRpcChannel,
    start_index: u64,
    limit: u16,
    timeout: Duration,
) -> io::Result<xcr_p2p::PqPoolCompactHeadersResult> {
    let req_limit = if limit == 0 {
        MAX_COMPACT_HEADERS_PER_REPLY as u16
    } else {
        limit.min(MAX_COMPACT_HEADERS_PER_REPLY as u16)
    };
    let req = NodeRpcRequest::GetPqPoolCompactHeaders {
        start_index,
        shard_hint: None,
        limit: req_limit,
    };
    match ch.call(&req, timeout)? {
        NodeRpcResponse::PqPoolCompactHeaders {
            total_notes,
            start_index: resp_start,
            headers,
        } => {
            if resp_start != start_index {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PqPoolCompactHeaders start_index did not match request",
                ));
            }
            if headers.len() > usize::from(req_limit)
                || headers.len() > MAX_COMPACT_HEADERS_PER_REPLY
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PqPoolCompactHeaders exceeded requested limit",
                ));
            }
            let next_index = start_index
                .saturating_add(headers.len() as u64)
                .min(total_notes);
            Ok(xcr_p2p::PqPoolCompactHeadersResult {
                total_notes,
                start_index: resp_start,
                next_index,
                headers,
            })
        }
        NodeRpcResponse::Error(msg) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("GetPqPoolCompactHeaders unsupported: {msg}"),
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected GetPqPoolCompactHeaders reply",
        )),
    }
}

/// Downloads the notes published since the last scan (all of them without a cache), updates the
/// compact incremental frontier/cursor, and finds this key's notes. With `cache`, checkpoints
/// progress cleanly across arbitrary pool sizes (no 16.7M cliff) and appends incrementally into
/// rolling `4 MiB` AEAD segments (`[S5-E2]`, `[S5-E7]`).
pub fn scan_pool(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    cache: Option<&Path>,
) -> io::Result<PoolView> {
    scan_pool_with_options(node_addr, ivk, nk, cache, &PoolScanOptions::standard())
}

/// Scans the shielded pool with explicit [`PoolScanOptions`] (birthday-epoch start index,
/// client-side shard-hint filtering without global-position corruption, and V3 `pq_view_tag`
/// handling; `[S5-E2]`, `[S5-C1]`).
pub fn scan_pool_with_options(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    cache: Option<&Path>,
    options: &PoolScanOptions,
) -> io::Result<PoolView> {
    let saved = cache.and_then(|p| ScanCache::load(p, ivk));
    let from_cache = saved.is_some();
    let mut initial = saved.unwrap_or_default();
    apply_scan_options_to_cache(&mut initial, options);
    let mut reset_needed = false;
    let res = match scan_to_tip(node_addr, ivk, nk, initial, cache, options) {
        // The node's root disagrees with what the cache holds: start again from nothing (honoring
        // birthday start index if set).
        Err(e) if from_cache && e.kind() == io::ErrorKind::InvalidData => {
            reset_needed = true;
            let mut fresh = ScanCache::default();
            apply_scan_options_to_cache(&mut fresh, options);
            scan_to_tip(node_addr, ivk, nk, fresh, cache, options)
        }
        other => other,
    };
    res.and_then(|(view, updated, delta)| {
        if let Some(path) = cache {
            if reset_needed || delta.rewrite_full {
                updated.save(path, ivk)?;
            } else {
                updated.append_incremental(
                    path,
                    ivk,
                    &delta.new_positions,
                    &delta.newly_spent,
                    &[],
                )?;
            }
        }
        Ok(view)
    })
}

fn apply_scan_options_to_cache(cache: &mut ScanCache, options: &PoolScanOptions) {
    if let Some(ep) = options.birthday_epoch {
        cache.birthday_epoch = Some(ep);
    }
    if let Some(start_idx) = options.birthday_start_index {
        cache.birthday_start_index = start_idx;
    }
    if cache.scanned_notes < cache.birthday_start_index {
        cache.scanned_notes = cache.birthday_start_index;
    }
}

#[derive(Default)]
struct ScanCacheDelta {
    new_positions: Vec<u64>,
    newly_spent: Vec<u64>,
    rewrite_full: bool,
}

fn scan_to_tip(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    mut cache: ScanCache,
    checkpoint_path: Option<&Path>,
    options: &PoolScanOptions,
) -> io::Result<(PoolView, ScanCache, ScanCacheDelta)> {
    let verify_witnesses =
        checkpoint_path.is_some() || crate::node_rpc::node_ip_class(node_addr).is_some();
    let mut total_delta = ScanCacheDelta::default();
    loop {
        match scan_from_bounded(
            node_addr,
            ivk,
            nk,
            cache,
            MAX_SCAN_PAGES_PER_CHECKPOINT,
            options,
            verify_witnesses,
        )? {
            ScanStep::Complete(view, updated, delta) => {
                total_delta.new_positions.extend(delta.new_positions);
                total_delta.newly_spent.extend(delta.newly_spent);
                total_delta.rewrite_full |= delta.rewrite_full;
                return Ok((*view, *updated, total_delta));
            }
            ScanStep::Checkpoint(partial, delta) => {
                if let Some(path) = checkpoint_path {
                    if delta.rewrite_full {
                        partial.save(path, ivk)?;
                    } else {
                        partial.append_incremental(
                            path,
                            ivk,
                            &delta.new_positions,
                            &delta.newly_spent,
                            &[],
                        )?;
                    }
                } else {
                    total_delta.new_positions.extend(delta.new_positions);
                    total_delta.newly_spent.extend(delta.newly_spent);
                    total_delta.rewrite_full |= delta.rewrite_full;
                }
                cache = *partial;
            }
        }
    }
}

enum ScanStep {
    Complete(Box<PoolView>, Box<ScanCache>, ScanCacheDelta),
    Checkpoint(Box<ScanCache>, ScanCacheDelta),
}

/// Trial-decrypts `encs` with `ivk` across the machine's cores. Tagged V2 notes pre-filter via
/// ephemeral X25519 + a 1-byte view tag before running `ML-KEM-768` decapsulation (bypassing
/// ~255/256 decapsulations for unrelated notes while keeping payload encryption 100% ML-KEM-768
/// keyed and legacy V1 / V3 PQ-tagged notes readable).
fn decrypt_in_parallel(ivk: &IncomingViewingKey, encs: &[EncryptedNote]) -> Vec<Option<Note>> {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 16);
    if encs.len() < 8 || threads == 1 {
        return encs.iter().map(|e| ivk.decrypt(e)).collect();
    }
    let chunk = encs.len().div_ceil(threads);
    std::thread::scope(|s| {
        let handles: Vec<_> = encs
            .chunks(chunk)
            .map(|c| s.spawn(move || c.iter().map(|e| ivk.decrypt(e)).collect::<Vec<_>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    })
}

/// Decrypted pool note entry `(note, global_position, spent_flag)`.
type PoolNoteEntry = (Note, u64, Option<bool>);

/// Checks nullifiers across Era 0 and Era 1+ (`u64` global positions via [`nullifier_global`],
/// `[S5-E1]`), reusing a single [`PersistentRpcChannel`] and skipping notes already confirmed
/// spent in `cache` so 100,000-note merchants do not re-query historical spent notes (`[S5-C2]`).
fn check_nullifiers_for_notes(
    ch: &mut PersistentRpcChannel,
    nk: Option<&[xcr_stark::Fp; 4]>,
    found: Vec<PoolNoteEntry>,
) -> io::Result<(Vec<PoolNoteEntry>, Vec<u64>)> {
    let mut notes = Vec::with_capacity(found.len());
    let mut newly_spent = Vec::new();
    let Some(nk) = nk else {
        for (n, pos, cached) in found {
            notes.push((n, pos, cached));
        }
        return Ok((notes, newly_spent));
    };

    let mut to_query_indices: Vec<usize> = Vec::new();
    for (idx, (n, pos, cached)) in found.into_iter().enumerate() {
        if cached == Some(true) {
            notes.push((n, pos, Some(true)));
        } else {
            to_query_indices.push(idx);
            notes.push((n, pos, cached));
        }
    }

    // Pad and shuffle each `CheckPqNullifiers` batch with canonical random decoy nullifiers
    // (`16 H-06`) so a single RPC node cannot link exact owned note counts or ordering.
    let real_chunk_cap = MAX_PQ_NULLIFIER_QUERY.saturating_sub(4).max(1);
    for chunk in to_query_indices.chunks(real_chunk_cap) {
        let target_len = chunk
            .len()
            .saturating_add(4)
            .next_power_of_two()
            .clamp(8, MAX_PQ_NULLIFIER_QUERY)
            .max(chunk.len());
        let mut tagged: Vec<([u8; 32], Option<usize>)> = Vec::with_capacity(target_len);
        for &idx in chunk {
            let (n, pos, _) = &notes[idx];
            let nf = nullifier_global(&n.commitment(), nk, *pos)
                .ok_or_else(|| bad(format!("note position {pos} exceeds maximum pool era")))?;
            tagged.push((digest_bytes(&nf), Some(idx)));
        }
        while tagged.len() < target_len {
            let mut decoy = [0u8; 32];
            loop {
                let raw = os_random_32();
                // Reduce each 64-bit limb into the canonical Goldilocks field range.
                for limb in 0..4 {
                    let v = u64::from_le_bytes(
                        raw[limb * 8..(limb + 1) * 8].try_into().unwrap_or([0u8; 8]),
                    ) % xcr_stark::field::P;
                    decoy[limb * 8..(limb + 1) * 8].copy_from_slice(&v.to_le_bytes());
                }
                if digest_from_bytes(&decoy).is_some() {
                    break;
                }
            }
            tagged.push((decoy, None));
        }
        // Fisher-Yates shuffle with OS entropy so real nullifier positions are unpredictable.
        let mut shuffle_seed = os_random_32();
        for i in (1..tagged.len()).rev() {
            shuffle_seed = domain_hash(
                "XCR.WALLET.POOL.NF_SHUFFLE.V1",
                &[&shuffle_seed, &(i as u64).to_le_bytes()],
            )
            .0;
            let r = u64::from_le_bytes(shuffle_seed[..8].try_into().unwrap_or([0u8; 8]));
            let j = (r as usize) % (i + 1);
            tagged.swap(i, j);
        }
        xcr_crypto::zeroize_bytes(&mut shuffle_seed);

        let nfs: Vec<[u8; 32]> = tagged.iter().map(|(nf, _)| *nf).collect();
        let expected_len = nfs.len();
        match ch.call(
            &NodeRpcRequest::CheckPqNullifiers { nullifiers: nfs },
            POOL_RPC_TIMEOUT,
        )? {
            NodeRpcResponse::PqNullifierStatus { spent } if spent.len() == expected_len => {
                for ((_, maybe_idx), is_spent) in tagged.into_iter().zip(spent) {
                    if let Some(idx) = maybe_idx {
                        notes[idx].2 = Some(is_spent);
                        if is_spent {
                            newly_spent.push(notes[idx].1);
                        }
                    }
                }
            }
            other => return Err(bad(format!("unexpected node response: {other:?}"))),
        }
    }
    Ok((notes, newly_spent))
}

fn fetch_pool_tip_meta_on_channel(
    ch: &mut PersistentRpcChannel,
    start_index: u64,
) -> io::Result<(u64, Amount, [u8; 32])> {
    let resp = ch.call(
        &NodeRpcRequest::GetPqPoolNotes { start_index },
        POOL_RPC_TIMEOUT,
    )?;
    let NodeRpcResponse::PqPoolNotes {
        total_notes,
        pool_balance,
        root,
        ..
    } = resp
    else {
        return Err(bad(format!("unexpected node response: {resp:?}")));
    };
    Ok((total_notes, pool_balance, root))
}

/// Decrypts cached owned notes in parallel across CPU cores, preserving cached `spent` status
/// (`[S5-C2]`).
fn decrypt_cached_own_notes(
    ivk: &IncomingViewingKey,
    own: &[OwnedNoteCache],
    limit: u64,
) -> Vec<(Note, u64, Option<bool>)> {
    let mut eligible_meta: Vec<(u64, Option<bool>)> = Vec::with_capacity(own.len());
    let mut encs: Vec<EncryptedNote> = Vec::with_capacity(own.len());
    for entry in own {
        if entry.pos < limit
            && let Some(enc) = note_from_bytes(&entry.raw)
        {
            eligible_meta.push((entry.pos, entry.spent));
            encs.push(enc);
        }
    }
    let plains = decrypt_in_parallel(ivk, &encs);
    eligible_meta
        .into_iter()
        .zip(plains)
        .filter_map(|((pos, spent), maybe_n)| maybe_n.map(|n| (n, pos, spent)))
        .collect()
}

/// Advances `cache.frontier` and updates owned-note witnesses in `O(N + M log N)` using
/// [`IncrementalFrontier::append_with_map`] (`[S5-C2]`), eliminating the `O(N * M)` inner loop.
fn ingest_contiguous_notes_into_frontier(
    cache: &mut ScanCache,
    start_pos: u64,
    notes: &[Vec<u8>],
    encs: &[EncryptedNote],
    decrypted: &[Option<Note>],
    new_positions_out: &mut Vec<u64>,
) -> io::Result<()> {
    if cache.frontier.len() != start_pos {
        return Ok(());
    }
    let mut witness_map: BTreeMap<u64, IncrementalWitness> = cache
        .own
        .iter_mut()
        .filter(|o| o.spent != Some(true))
        .filter_map(|o| o.witness.take().map(|w| (w.pos, w)))
        .collect();
    let mut new_own_entries: Vec<OwnedNoteCache> = Vec::new();
    for (offset, ((raw, enc), maybe_note)) in notes
        .iter()
        .zip(encs.iter())
        .zip(decrypted.iter())
        .enumerate()
    {
        let expected_pos = start_pos
            .checked_add(offset as u64)
            .ok_or_else(|| bad("pool note position overflow"))?;
        let already_owned = cache.has_own_pos(expected_pos);
        let is_own = already_owned || maybe_note.is_some();
        let pos = cache
            .frontier
            .append_with_map(enc.cm, &mut witness_map, is_own);
        debug_assert_eq!(pos, expected_pos);
        if maybe_note.is_some() && !already_owned {
            new_own_entries.push(OwnedNoteCache::new(pos, raw.clone(), None));
            new_positions_out.push(pos);
        }
    }
    for entry in &mut cache.own {
        if let Some(w) = witness_map.remove(&entry.pos) {
            entry.witness = Some(w);
        }
    }
    for mut entry in new_own_entries {
        entry.witness = witness_map.remove(&entry.pos);
        cache.upsert_own(entry);
    }
    Ok(())
}

/// Primary shielded-pool scan using 35-byte `GetPqPoolCompactHeaders` (`tag 245/148`, up to 4,096
/// headers/page) over a persistent UDP RPC channel, fetching full ciphertexts in privacy-aligned
/// windows ONLY on view-tag or V3 `pq_view_tag` hits (`[S5-E2]`, `[S5-C1]`, `16 H-06`), verifying
/// compact-header agreement & Merkle witnesses against `node_root` before advancing the persisted
/// scan cursor, and falling back to legacy `GetPqPoolNotes` ONLY when a peer rejects tag `245`.
fn scan_from_bounded(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    mut cache: ScanCache,
    max_pages: usize,
    options: &PoolScanOptions,
    verify_compact_witnesses: bool,
) -> io::Result<ScanStep> {
    let mut ch = PersistentRpcChannel::connect(node_addr)?;
    let prev_scanned = cache.scanned_notes;
    let mut cursor = prev_scanned;
    let mut pages = 0usize;
    let mut expected_total: Option<u64> = None;
    let mut hit_positions: Vec<u64> = Vec::new();
    let mut hit_headers: BTreeMap<u64, (u8, [u8; 32], u16)> = BTreeMap::new();
    let mut used_compact_headers = false;
    let mut reached_tip = false;
    let mut delta = ScanCacheDelta::default();
    let shard_filter: Option<BTreeSet<u16>> = options
        .shard_hints
        .as_ref()
        .filter(|v| !v.is_empty())
        .map(|v| v.iter().map(|s| s & !PQ_VIEW_TAG_SHARD_FLAG).collect());

    loop {
        if pages >= max_pages {
            break;
        }
        pages += 1;
        let res = match fetch_compact_headers_on_channel(
            &mut ch,
            cursor,
            MAX_COMPACT_HEADERS_PER_REPLY as u16,
            POOL_RPC_TIMEOUT,
        ) {
            Ok(r) => {
                used_compact_headers = true;
                r
            }
            Err(e) if !used_compact_headers && is_compact_headers_unsupported(&e) => {
                return scan_from_legacy_notes_bounded(&mut ch, ivk, nk, cache, max_pages);
            }
            Err(e) => return Err(e),
        };
        if let Some(prev_total) = expected_total
            && res.total_notes < prev_total
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "node shrank total_notes mid-scan",
            ));
        }
        if cursor > res.total_notes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "scan cache ahead of node total_notes",
            ));
        }
        expected_total = Some(res.total_notes);
        if cursor == res.total_notes {
            reached_tip = true;
            break;
        }
        if res.headers.is_empty() || res.next_index <= cursor || res.next_index > res.total_notes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "node returned incomplete or stagnant compact header page",
            ));
        }
        for (offset, &(view_tag, eph_pk, shard_hint)) in res.headers.iter().enumerate() {
            let pos = cursor
                .checked_add(offset as u64)
                .ok_or_else(|| bad("pool note position overflow"))?;
            let is_pq_v3 = xcr_crypto::ct_eq_slice(&eph_pk, &[0u8; 32])
                || (shard_hint & PQ_VIEW_TAG_SHARD_FLAG) != 0;
            if let Some(allowed) = &shard_filter {
                let clean_shard = shard_hint & !PQ_VIEW_TAG_SHARD_FLAG;
                // Never drop untagged/V3 notes when shard_hint == 0.
                if clean_shard != 0 && !allowed.contains(&clean_shard) {
                    continue;
                }
            }
            let matched = if options.include_v3_pq_notes {
                compact_header_matches_or_needs_pq_trial(ivk, view_tag, eph_pk, shard_hint)
            } else if is_pq_v3 {
                false
            } else {
                let hdr = CompactNoteHeader {
                    view_tag,
                    eph_pk,
                    shard_hint: shard_hint & !PQ_VIEW_TAG_SHARD_FLAG,
                };
                ivk.matches_compact_header(&hdr)
            };
            if matched {
                hit_positions.push(pos);
                hit_headers.insert(pos, (view_tag, eph_pk, shard_hint));
            }
        }
        cursor = res.next_index;
        if cursor >= res.total_notes {
            reached_tip = true;
            break;
        }
    }

    // Fetch full ciphertexts in privacy-aligned buckets (`COMPACT_HIT_PAGE_ALIGN`) ONLY for
    // compact view-tag / V3 PQ-tag hits, skipping hits already covered by an earlier hit's
    // returned page window (`16 H-06`).
    let hit_set: BTreeSet<u64> = hit_positions.iter().copied().collect();
    let mut fetched_window_end: u64 = 0;
    let mut tip_meta: Option<(u64, Amount, [u8; 32])> = None;

    for hit_pos in hit_positions {
        if hit_pos < fetched_window_end {
            continue;
        }
        let aligned_start = hit_pos & !(COMPACT_HIT_PAGE_ALIGN - 1);
        let mut req_start = aligned_start;
        let (total_notes, pool_balance, root, notes) = loop {
            let resp = ch.call(
                &NodeRpcRequest::GetPqPoolNotes {
                    start_index: req_start,
                },
                POOL_RPC_TIMEOUT,
            )?;
            let NodeRpcResponse::PqPoolNotes {
                total_notes,
                start_index,
                pool_balance,
                root,
                notes,
            } = resp
            else {
                return Err(bad(format!("unexpected node response: {resp:?}")));
            };
            if start_index != req_start || notes.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "node returned empty or misaligned note page for compact header hit",
                ));
            }
            let page_end = req_start.saturating_add(notes.len() as u64);
            if page_end <= hit_pos && req_start < hit_pos {
                // Minimal peer returned a short page that stopped before `hit_pos`: fall back to
                // requesting `hit_pos` directly.
                req_start = hit_pos;
                continue;
            }
            break (total_notes, pool_balance, root, notes);
        };
        if let Some(prev_total) = expected_total
            && total_notes < prev_total
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "node shrank total_notes during hit fetch",
            ));
        }
        expected_total = Some(total_notes);
        tip_meta = Some((total_notes, pool_balance, root));

        let encs = notes
            .iter()
            .map(|raw| note_from_bytes(raw).ok_or_else(|| bad("malformed note from node")))
            .collect::<io::Result<Vec<_>>>()?;

        // Verify that every full note corresponding to a compact-header hit actually matches the
        // `(view_tag, eph_pk)` claimed by `GetPqPoolCompactHeaders` (`16 H-06`).
        for (off, enc) in encs.iter().enumerate() {
            let note_pos = req_start
                .checked_add(off as u64)
                .ok_or_else(|| bad("pool note position overflow"))?;
            if let Some(&(claimed_vt, claimed_eph, claimed_shard)) = hit_headers.get(&note_pos) {
                let is_pq_v3 = xcr_crypto::ct_eq_slice(&claimed_eph, &[0u8; 32])
                    || (claimed_shard & PQ_VIEW_TAG_SHARD_FLAG) != 0;
                if !is_pq_v3 {
                    let clean_shard = claimed_shard & !PQ_VIEW_TAG_SHARD_FLAG;
                    let matches = enc
                        .compact_header(clean_shard)
                        .is_some_and(|h| h.view_tag == claimed_vt && h.eph_pk == claimed_eph);
                    if !matches {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SECURITY ALERT: node returned full pool note disagreeing with compact header!",
                        ));
                    }
                }
            }
        }

        let mut decrypted: Vec<Option<Note>> = vec![None; encs.len()];
        let candidate_indices: Vec<usize> = (0..encs.len())
            .filter(|&off| hit_set.contains(&(req_start + off as u64)))
            .collect();
        let candidate_encs: Vec<EncryptedNote> =
            candidate_indices.iter().map(|&i| encs[i].clone()).collect();
        let candidate_plain = decrypt_in_parallel(ivk, &candidate_encs);
        for (idx, plain) in candidate_indices.into_iter().zip(candidate_plain) {
            decrypted[idx] = plain;
        }

        if cache.frontier.len() == req_start {
            ingest_contiguous_notes_into_frontier(
                &mut cache,
                req_start,
                &notes,
                &encs,
                &decrypted,
                &mut delta.new_positions,
            )?;
            delta.rewrite_full = true;
        } else {
            for (offset, (raw, maybe_note)) in notes.into_iter().zip(decrypted).enumerate() {
                if maybe_note.is_some() {
                    let pos = req_start
                        .checked_add(offset as u64)
                        .ok_or_else(|| bad("pool note position overflow"))?;
                    if !cache.has_own_pos(pos) {
                        cache.upsert_own(OwnedNoteCache::new(pos, raw, None));
                        delta.new_positions.push(pos);
                    }
                }
            }
        }
        fetched_window_end = req_start.saturating_add(encs.len() as u64);
    }

    if !reached_tip {
        cache.scanned_notes = cursor;
        return Ok(ScanStep::Checkpoint(Box::new(cache), delta));
    }

    let total_notes = expected_total.unwrap_or(cursor);
    let (meta_total, pool_balance, node_root) = match tip_meta {
        Some((t, bal, r)) if t == total_notes => (t, bal, r),
        _ => fetch_pool_tip_meta_on_channel(&mut ch, total_notes)?,
    };
    if meta_total < total_notes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "node shrank total_notes at tip",
        ));
    }
    if meta_total > total_notes {
        // New notes arrived during our scan; checkpoint and continue scanning the tail.
        cache.scanned_notes = cursor;
        return Ok(ScanStep::Checkpoint(Box::new(cache), delta));
    }
    let empty_root_bytes = digest_bytes(&IncrementalFrontier::default().root());
    if total_notes == 0 {
        if node_root != empty_root_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "node returned non-empty root for empty pool",
            ));
        }
    } else if node_root == [0u8; 32] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: node returned all-zero pool root for non-empty pool",
        ));
    }
    let root_digest = digest_from_bytes(&node_root)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed node pool root"))?;

    if cache.frontier.len() == total_notes {
        if digest_bytes(&cache.frontier.root()) != node_root {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "note tree doesn't match the node's root",
            ));
        }
    } else if total_notes == prev_scanned
        && total_notes > 0
        && cache.last_root.is_some_and(|prev| prev != node_root)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "note tree doesn't match the node's root",
        ));
    }

    let active_era = if total_notes == 0 {
        0
    } else {
        ((total_notes - 1) >> TREE_DEPTH) as u32
    };

    // Before advancing persisted `scanned_notes` / `last_root` on a compact-header scan (`16 H-06`),
    // cryptographically verify owned-note Merkle witnesses against `node_root` via `GetPoolWitnesses`
    // so a malicious RPC cannot poison `.poolcache` with bogus compact headers or a fabricated root.
    if verify_compact_witnesses && cache.frontier.len() != total_notes && total_notes > 0 {
        let mut check_positions: Vec<u64> = delta
            .new_positions
            .iter()
            .copied()
            .filter(|&p| (p >> TREE_DEPTH) as u32 == active_era)
            .collect();
        if check_positions.is_empty()
            && let Some(existing) = cache
                .own
                .iter()
                .find(|o| o.spent != Some(true) && (o.pos >> TREE_DEPTH) as u32 == active_era)
        {
            check_positions.push(existing.pos);
        }
        if !check_positions.is_empty() {
            let mut expected_cms: HashMap<u64, [u8; 32]> = HashMap::new();
            for &p in &check_positions {
                if let Some(&idx) = cache.pos_index.get(&p) {
                    expected_cms.insert(p, cache.own[idx].cm_bytes);
                }
            }
            match fetch_pool_witnesses_on_channel(
                &mut ch,
                &check_positions,
                Some(active_era),
                Some(&expected_cms),
            ) {
                Ok(batch) => {
                    if digest_bytes(&batch.root) != node_root {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SECURITY ALERT: GetPoolWitnesses root disagreed with compact-scan pool root!",
                        ));
                    }
                    for (pos, path) in batch.paths {
                        if let Some(&idx) = cache.pos_index.get(&pos) {
                            cache.own[idx].direct_path = Some(path);
                        }
                    }
                }
                Err(e) if is_pool_witnesses_unsupported(&e) => {
                    // Legacy peer does not implement `GetPoolWitnesses`; keep going without
                    // caching unverified paths.
                }
                Err(e) => return Err(e),
            }
        }
    }

    // If the active era's root changed (new notes arrived), invalidate stale direct_paths for the
    // active era so witnesses refresh on spend via O(log N) GetPoolWitnesses.
    if cache.era_roots.get(&active_era) != Some(&node_root) {
        for entry in &mut cache.own {
            if (entry.pos >> TREE_DEPTH) as u32 == active_era
                && !delta.new_positions.contains(&entry.pos)
            {
                entry.direct_path = None;
            }
        }
    }
    // Commit cursor & root ONLY AFTER all compact-header, tip, and witness checks succeed (`16 H-06`).
    cache.scanned_notes = cursor;
    cache.last_root = Some(node_root);
    cache.era_roots.insert(active_era, node_root);

    let found = decrypt_cached_own_notes(ivk, &cache.own, total_notes);
    let (notes, newly_spent) = check_nullifiers_for_notes(&mut ch, nk, found)?;
    for &sp in &newly_spent {
        cache.mark_spent(sp);
    }
    delta.newly_spent.extend(newly_spent);
    let tree = cache.build_tree_view(total_notes, root_digest);
    Ok(ScanStep::Complete(
        Box::new(PoolView {
            tree,
            pool_balance,
            notes,
        }),
        Box::new(cache),
        delta,
    ))
}

/// Legacy `GetPqPoolNotes` fallback used ONLY when a peer explicitly returns unsupported/unknown
/// tag for `GetPqPoolCompactHeaders` or `GetPoolWitnesses`. Streams commitments straight into
/// [`IncrementalFrontier`] (`O(N + M log N)` CPU, `O(log N)` RAM) with bounded per-chunk pages.
fn scan_from_legacy_notes_bounded(
    ch: &mut PersistentRpcChannel,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    mut cache: ScanCache,
    max_pages: usize,
) -> io::Result<ScanStep> {
    let mut pages = 0usize;
    let mut expected_total: Option<u64> = None;
    let mut delta = ScanCacheDelta {
        rewrite_full: true,
        ..ScanCacheDelta::default()
    };
    let (pool_balance, node_root, total_notes) = loop {
        if pages >= max_pages {
            cache.scanned_notes = cache.frontier.len();
            return Ok(ScanStep::Checkpoint(Box::new(cache), delta));
        }
        pages += 1;
        let start = cache.frontier.len();
        let resp = ch.call(
            &NodeRpcRequest::GetPqPoolNotes { start_index: start },
            POOL_RPC_TIMEOUT,
        )?;
        let NodeRpcResponse::PqPoolNotes {
            total_notes,
            notes,
            pool_balance: bal,
            root,
            ..
        } = resp
        else {
            return Err(bad(format!("unexpected node response: {resp:?}")));
        };
        if let Some(prev_total) = expected_total
            && total_notes < prev_total
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "node shrank total_notes mid-scan",
            ));
        }
        if start > total_notes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "scan cache ahead of node total_notes",
            ));
        }
        expected_total = Some(total_notes);
        if notes.is_empty() {
            if cache.frontier.len() != total_notes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "node returned an incomplete note listing",
                ));
            }
            break (bal, root, total_notes);
        }
        let next_len = start
            .checked_add(notes.len() as u64)
            .ok_or_else(|| bad("pool note count overflow"))?;
        if next_len > total_notes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "node returned more notes than declared total_notes",
            ));
        }
        let encs = notes
            .iter()
            .map(|raw| note_from_bytes(raw).ok_or_else(|| bad("malformed note from node")))
            .collect::<io::Result<Vec<_>>>()?;
        let mine = decrypt_in_parallel(ivk, &encs);
        ingest_contiguous_notes_into_frontier(
            &mut cache,
            start,
            &notes,
            &encs,
            &mine,
            &mut delta.new_positions,
        )?;
    };
    if digest_bytes(&cache.frontier.root()) != node_root {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "note tree doesn't match the node's root",
        ));
    }
    let active_era = if total_notes == 0 {
        0
    } else {
        ((total_notes - 1) >> TREE_DEPTH) as u32
    };
    cache.scanned_notes = total_notes;
    cache.last_root = Some(node_root);
    cache.era_roots.insert(active_era, node_root);
    let root_digest = digest_from_bytes(&node_root)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed node pool root"))?;
    let found = decrypt_cached_own_notes(ivk, &cache.own, total_notes);
    let (notes, newly_spent) = check_nullifiers_for_notes(ch, nk, found)?;
    for &sp in &newly_spent {
        cache.mark_spent(sp);
    }
    delta.newly_spent.extend(newly_spent);
    let tree = cache.build_tree_view(total_notes, root_digest);
    Ok(ScanStep::Complete(
        Box::new(PoolView {
            tree,
            pool_balance,
            notes,
        }),
        Box::new(cache),
        delta,
    ))
}

/// Verified Merkle witnesses returned by [`fetch_pool_witnesses`] (`GetPoolWitnesses`, tag `247`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPoolWitnessBatch {
    pub era: u32,
    pub root: Digest,
    pub total_notes: u64,
    pub paths: BTreeMap<u64, Vec<Digest>>,
}

/// Fetches and cryptographically verifies `O(log N)` Merkle authentication paths for `positions`
/// in `era` via `NodeRpcRequest::GetPoolWitnesses` (tag `247`, chunked to `<= 64` positions per
/// call, `[S5-E2]`), killing the 173.3 TB first-spend full-pool download cliff.
///
/// Every returned sibling path is checked locally via [`root_from_path_u64`] against the returned
/// `root` AND against `expected_commitments` (when provided) so a malicious RPC node cannot
/// substitute forged or wrong-note paths.
pub fn fetch_pool_witnesses(
    node_addr: SocketAddr,
    positions: &[u64],
    era: Option<u32>,
    expected_commitments: Option<&HashMap<u64, [u8; 32]>>,
) -> io::Result<VerifiedPoolWitnessBatch> {
    let mut ch = PersistentRpcChannel::connect(node_addr)?;
    fetch_pool_witnesses_on_channel(&mut ch, positions, era, expected_commitments)
}

fn fetch_pool_witnesses_on_channel(
    ch: &mut PersistentRpcChannel,
    positions: &[u64],
    era: Option<u32>,
    expected_commitments: Option<&HashMap<u64, [u8; 32]>>,
) -> io::Result<VerifiedPoolWitnessBatch> {
    if positions.is_empty() {
        return Err(bad("fetch_pool_witnesses requires at least one position"));
    }
    let mut resolved_era: Option<u32> = era;
    let mut resolved_root: Option<Digest> = None;
    let mut resolved_total: u64 = 0;
    let mut paths: BTreeMap<u64, Vec<Digest>> = BTreeMap::new();

    for chunk in positions.chunks(MAX_POOL_WITNESS_POSITIONS) {
        let req = NodeRpcRequest::GetPoolWitnesses {
            positions: chunk.to_vec(),
            era: resolved_era,
        };
        let (resp_era, root_bytes, total_notes, witnesses) =
            match ch.call(&req, POOL_RPC_TIMEOUT)? {
                NodeRpcResponse::PoolWitnesses {
                    era,
                    root,
                    total_notes,
                    witnesses,
                } => (era, root, total_notes, witnesses),
                NodeRpcResponse::Error(msg) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!("GetPoolWitnesses unsupported: {msg}"),
                    ));
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected GetPoolWitnesses reply",
                    ));
                }
            };
        let root_digest = digest_from_bytes(&root_bytes).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed root in PoolWitnesses",
            )
        })?;
        if let Some(prev_era) = resolved_era {
            if resp_era != prev_era {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "node changed era mid PoolWitnesses batch",
                ));
            }
        } else {
            resolved_era = Some(resp_era);
        }
        if let Some(prev_root) = resolved_root {
            if prev_root != root_digest {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "node pool root changed mid PoolWitnesses batch; retry spend",
                ));
            }
        } else {
            resolved_root = Some(root_digest);
        }
        resolved_total = resolved_total.max(total_notes);

        let requested: BTreeSet<u64> = chunk.iter().copied().collect();
        let mut got_in_chunk = BTreeSet::new();
        for (w_pos, leaf_cm_hash, sibling_hashes) in witnesses {
            if !requested.contains(&w_pos) || !got_in_chunk.insert(w_pos) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "node returned unrequested or duplicate PoolWitnesses entry",
                ));
            }
            let Some((w_era, local_idx)) = split_global_position(w_pos) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PoolWitnesses position exceeds maximum note era",
                ));
            };
            if w_era != resp_era {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PoolWitnesses entry era does not match response era",
                ));
            }
            if sibling_hashes.len() != TREE_DEPTH {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PoolWitnesses sibling path length mismatch",
                ));
            }
            if let Some(expected_map) = expected_commitments
                && let Some(expected_cm) = expected_map.get(&w_pos)
                && leaf_cm_hash.0 != *expected_cm
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PoolWitnesses leaf commitment does not match owned note",
                ));
            }
            let leaf_cm = digest_from_bytes(&leaf_cm_hash.0).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed leaf commitment in PoolWitnesses",
                )
            })?;
            let mut siblings = Vec::with_capacity(TREE_DEPTH);
            for h in &sibling_hashes {
                siblings.push(digest_from_bytes(&h.0).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed sibling digest in PoolWitnesses",
                    )
                })?);
            }
            if root_from_path_u64(&leaf_cm, u64::from(local_idx), &siblings) != root_digest {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PoolWitnesses Merkle path failed local root verification",
                ));
            }
            paths.insert(w_pos, siblings);
        }
        if got_in_chunk.len() != requested.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "node omitted requested positions in PoolWitnesses reply",
            ));
        }
    }

    Ok(VerifiedPoolWitnessBatch {
        era: resolved_era.unwrap_or(0),
        root: resolved_root.ok_or_else(|| bad("no pool witness root received"))?,
        total_notes: resolved_total,
        paths,
    })
}

/// Hydrates Merkle authentication paths ONLY for the user's unspent owned notes using
/// `NodeRpcRequest::GetPoolWitnesses` (`O(log N)` bandwidth, `[S5-E2]`), falling back to legacy
/// `GetPqPoolNotes` frontier replay ONLY when talking to an older peer that explicitly rejects
/// tag `247`.
fn hydrate_witnesses_for_spend(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    mut cache: ScanCache,
    cache_path: Option<&Path>,
    existing_view: Option<PoolView>,
) -> io::Result<(PoolView, ScanCache)> {
    // Identify unspent owned note positions missing a usable Merkle path, grouped by era.
    let mut by_era: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    let mut expected_cms: HashMap<u64, [u8; 32]> = HashMap::new();
    if let Some(view) = &existing_view {
        for (note, pos, spent) in &view.notes {
            if *spent == Some(false) && !view.tree.has_witness_for(*pos) {
                let (era, _) = split_global_position(*pos)
                    .ok_or_else(|| bad(format!("note position {pos} exceeds maximum pool era")))?;
                by_era.entry(era).or_default().push(*pos);
                expected_cms.insert(*pos, digest_bytes(&note.commitment()));
            }
        }
    } else {
        for entry in &cache.own {
            if entry.spent != Some(true) && entry.direct_path.is_none() {
                let (era, _) = split_global_position(entry.pos).ok_or_else(|| {
                    bad(format!(
                        "note position {} exceeds maximum pool era",
                        entry.pos
                    ))
                })?;
                by_era.entry(era).or_default().push(entry.pos);
                expected_cms.insert(entry.pos, entry.cm_bytes);
            }
        }
    }

    if !by_era.is_empty() {
        let mut ch = PersistentRpcChannel::connect(node_addr)?;
        let mut witness_updates: Vec<(u64, u32, [u8; 32])> = Vec::new();
        let mut fetched_batches: Vec<VerifiedPoolWitnessBatch> = Vec::new();
        let mut unsupported = false;
        for (era, positions) in &by_era {
            match fetch_pool_witnesses_on_channel(
                &mut ch,
                positions,
                Some(*era),
                Some(&expected_cms),
            ) {
                Ok(batch) => fetched_batches.push(batch),
                Err(e) if is_pool_witnesses_unsupported(&e) => {
                    unsupported = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }

        if !unsupported {
            let mut view = match existing_view {
                Some(v) => v,
                None => {
                    let total = fetched_batches
                        .iter()
                        .map(|b| b.total_notes)
                        .max()
                        .unwrap_or(cache.scanned_notes);
                    let root = fetched_batches
                        .last()
                        .map(|b| b.root)
                        .or_else(|| cache.last_root.and_then(|r| digest_from_bytes(&r)))
                        .unwrap_or_else(|| cache.frontier.root());
                    let found = decrypt_cached_own_notes(ivk, &cache.own, total);
                    let (notes, _) = check_nullifiers_for_notes(&mut ch, nk, found)?;
                    PoolView {
                        tree: cache.build_tree_view(total, root),
                        pool_balance: Amount::ZERO,
                        notes,
                    }
                }
            };
            for batch in fetched_batches {
                let root_raw = digest_bytes(&batch.root);
                cache.era_roots.insert(batch.era, root_raw);
                if batch.total_notes >= cache.scanned_notes {
                    cache.last_root = Some(root_raw);
                }
                for (pos, path) in batch.paths {
                    view.tree.total_len = view.tree.total_len.max(batch.total_notes);
                    view.tree
                        .insert_verified_witness(batch.era, batch.root, pos, path.clone());
                    if let Some(&idx) = cache.pos_index.get(&pos) {
                        cache.own[idx].direct_path = Some(path);
                        witness_updates.push((pos, batch.era, root_raw));
                    }
                }
            }
            if let Some(p) = cache_path {
                cache.append_incremental(p, ivk, &[], &[], &witness_updates)?;
            }
            return Ok((view, cache));
        }
    }

    // Legacy fallback ONLY for older peers that do not implement `GetPoolWitnesses` (tag 247).
    let mut ch = PersistentRpcChannel::connect(node_addr)?;
    loop {
        match scan_from_legacy_notes_bounded(
            &mut ch,
            ivk,
            nk,
            cache,
            MAX_SCAN_PAGES_PER_CHECKPOINT,
        )? {
            ScanStep::Complete(view, updated, _) => {
                if let Some(p) = cache_path {
                    updated.save(p, ivk)?;
                }
                return Ok((*view, *updated));
            }
            ScanStep::Checkpoint(partial, _) => {
                if let Some(p) = cache_path {
                    partial.save(p, ivk)?;
                }
                cache = *partial;
            }
        }
    }
}

pub(crate) fn ensure_view_witnesses_at_cache(
    cache_path: Option<&Path>,
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    view: PoolView,
) -> io::Result<PoolView> {
    if view.all_unspent_witnesses_ready() {
        return Ok(view);
    }
    let saved = cache_path
        .and_then(|p| ScanCache::load(p, ivk))
        .unwrap_or_default();
    let (hydrated, _) =
        hydrate_witnesses_for_spend(node_addr, ivk, nk, saved, cache_path, Some(view))?;
    Ok(hydrated)
}

fn ensure_view_witnesses(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    role_is_decoy: bool,
    view: PoolView,
) -> io::Result<PoolView> {
    let cache_path = (!role_is_decoy).then(|| scan_cache_path(wallet_path));
    ensure_view_witnesses_at_cache(cache_path.as_deref(), node_addr, ivk, nk, view)
}

/// Scans with this wallet's own keys. When unlocked under a duress PIN (`SlotRole::Decoy`),
/// never reads or overwrites the real wallet's `<wallet>.poolcache` (`H3`).
pub fn cli_pool_scan(wallet_path: &WalletFile, node_addr: SocketAddr) -> io::Result<PoolView> {
    cli_pool_scan_with_options(wallet_path, node_addr, &PoolScanOptions::standard())
}

/// Scans with this wallet's own keys using explicit [`PoolScanOptions`] (birthday epoch, shard
/// hints, and V3 `pq_view_tag` scanning; `[S5-E2]`, `[S5-C1]`).
pub fn cli_pool_scan_with_options(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    options: &PoolScanOptions,
) -> io::Result<PoolView> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    let cache = (!role.is_decoy()).then(|| scan_cache_path(wallet_path));
    scan_pool_with_options(
        node_addr,
        &key.incoming_viewing_key(),
        Some(&key.nk),
        cache.as_deref(),
        options,
    )
}

/// Audits any wallet from an exported viewing key (incoming or full).
pub fn cli_pool_audit(viewing_key: &str, node_addr: SocketAddr) -> io::Result<PoolView> {
    match parse_viewing_key(viewing_key).ok_or_else(|| bad("invalid xcrivk1_ / xcrfvk1_ key"))? {
        ViewingKey::Incoming(ivk) => scan_pool(node_addr, &ivk, None, None),
        ViewingKey::Full(fvk) => {
            let nk = fvk.nk;
            scan_pool(node_addr, &fvk.incoming, Some(&nk), None)
        }
    }
}

// ============================================================================================== //
// Oblivious Message Retrieval (OMR) Client Helpers (`SubmitOmrHint` / `FetchOmrDigest`, `[S5-E2]`)
// ============================================================================================== //

/// Acknowledgment returned by a detector node after [`submit_omr_hint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrHintSubmission {
    pub accepted: bool,
    pub hint_id: Hash32,
    pub ready_at_epoch: u64,
    pub message: String,
}

/// Encrypted OMR digest response returned by [`fetch_omr_digest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrDigestFetch {
    pub found: bool,
    pub hint_id: Hash32,
    pub covered_from_epoch: u64,
    pub covered_to_epoch: u64,
    pub digest_bytes: Vec<u8>,
}

/// Compact wire-friendly RNS-BFV OMR parameter profile matching `xcr-node`'s
/// `NODE_WIRE_OMR_PARAMS` whose serialized [`DetectionKey`] (~30.8 KiB) fits strictly inside
/// UDP `SubmitOmrHint` (`MAX_OMR_CLUE_KEY_BYTES = 65_536`) while exercising full RNS-BFV
/// homomorphic PVW range detection and sparse bucket compression (`C-C10`).
pub const WIRE_OMR_PARAMS: OmrParams = OmrParams {
    bfv: xcr_crypto::omr::BfvParams {
        n: 16,
        t: 101,
        moduli: &[
            xcr_crypto::omr::CANONICAL_MODULI_50[0],
            xcr_crypto::omr::CANONICAL_MODULI_50[1],
            xcr_crypto::omr::CANONICAL_MODULI_50[2],
            xcr_crypto::omr::CANONICAL_MODULI_50[3],
        ],
        eta: 2,
    },
    pvw_n: 8,
    pvw_m: 8,
    pvw_ell: 4,
    r_max: 9,
    pvw_eta: 1,
    pvw_e2_eta: 1,
    pvw_r_weight: 0,
};

/// Deterministically derives the wallet's PVW + RNS-BFV OMR key triple
/// `(OmrSecretKey, PvwClueKey, DetectionKey)` from its 32-byte wallet seed (`[S5-E2]`).
pub fn derive_omr_keys(
    wallet_seed: &[u8; 32],
    params: OmrParams,
) -> io::Result<(OmrSecretKey, PvwClueKey, DetectionKey)> {
    let mut omr_seed = domain_hash("XCR.WALLET.OMR.KEYGEN_SEED.V1", &[wallet_seed]).0;
    let res = xcr_crypto::omr::keygen_from_seed(params, omr_seed)
        .map_err(|e| bad(format!("OMR keygen failed: {e}")));
    xcr_sdk::wipe_bytes(&mut omr_seed);
    res
}

fn decode_omr_digest_any_profile(bytes: &[u8]) -> Result<OmrDigest, OmrError> {
    if !bytes.starts_with(b"XOMR") {
        return Err(OmrError::InvalidEncoding(
            "OMR digest missing canonical XOMR magic",
        ));
    }
    if let Ok(digest) = OmrDigest::from_bytes(bytes) {
        return Ok(digest);
    }
    if let Ok(digest) = OmrDigest::from_bytes_for_params(bytes, &WIRE_OMR_PARAMS) {
        return Ok(digest);
    }
    #[cfg(test)]
    if let Ok(digest) = OmrDigest::from_bytes_for_params(bytes, &OmrParams::TEST_FAST) {
        return Ok(digest);
    }
    Err(OmrError::InvalidEncoding(
        "OMR digest does not match any supported RNS-BFV parameter profile",
    ))
}

/// Validates that `clue_key_bytes` is a canonical `b"XOMR"` serialized [`DetectionKey`] or
/// [`PvwClueKey`] within wire size limits (`C-C10`).
fn validate_omr_hint_key_bytes(clue_key_bytes: &[u8]) -> io::Result<()> {
    if clue_key_bytes.is_empty() || clue_key_bytes.len() > MAX_OMR_CLUE_KEY_BYTES {
        return Err(bad(format!(
            "OMR key length must be in 1..={MAX_OMR_CLUE_KEY_BYTES} bytes"
        )));
    }
    if !clue_key_bytes.starts_with(b"XOMR") {
        return Err(bad(
            "OMR hint key must carry canonical b\"XOMR\" header (DetectionKey or PvwClueKey)",
        ));
    }
    let valid_dk = DetectionKey::from_bytes(clue_key_bytes).is_ok()
        || DetectionKey::from_bytes_for_params(clue_key_bytes, &WIRE_OMR_PARAMS).is_ok();
    let valid_ck = PvwClueKey::from_bytes(clue_key_bytes).is_ok()
        || PvwClueKey::from_bytes_for_params(clue_key_bytes, &WIRE_OMR_PARAMS).is_ok();
    if !valid_dk && !valid_ck {
        return Err(bad(
            "OMR hint key is neither a valid RNS-BFV DetectionKey nor a valid PvwClueKey",
        ));
    }
    Ok(())
}

/// Registers a typed RNS-BFV [`DetectionKey`] with an OMR detector node (`C-C10`).
pub fn submit_omr_detection_key(
    node_addr: SocketAddr,
    detection_key: &DetectionKey,
    from_epoch: u64,
    max_matches: u16,
    fee: Amount,
) -> io::Result<OmrHintSubmission> {
    submit_omr_hint(
        node_addr,
        detection_key.to_bytes(),
        from_epoch,
        max_matches,
        fee,
    )
}

/// Registers a typed [`PvwClueKey`] with an OMR detector node (`C-C10`).
pub fn submit_omr_clue_key(
    node_addr: SocketAddr,
    clue_key: &PvwClueKey,
    from_epoch: u64,
    max_matches: u16,
    fee: Amount,
) -> io::Result<OmrHintSubmission> {
    submit_omr_hint(node_addr, clue_key.to_bytes(), from_epoch, max_matches, fee)
}

/// Registers an OMR `DetectionKey` / `PvwClueKey` hint with a detector node
/// (`NodeRpcRequest::SubmitOmrHint`, tag `251`, `[S5-E2]`, `C-C10`).
///
/// Strictly rejects any payload that is not a valid canonical `b"XOMR"` [`DetectionKey`] or
/// [`PvwClueKey`].
pub fn submit_omr_hint(
    node_addr: SocketAddr,
    clue_key_bytes: Vec<u8>,
    from_epoch: u64,
    max_matches: u16,
    fee: Amount,
) -> io::Result<OmrHintSubmission> {
    validate_omr_hint_key_bytes(&clue_key_bytes)?;
    if max_matches == 0 {
        return Err(bad("OMR max_matches must be positive"));
    }
    let hint_id = domain_hash(
        "XCR.WALLET.OMR.HINT_ID.V1",
        &[
            &clue_key_bytes,
            &from_epoch.to_le_bytes(),
            &max_matches.to_le_bytes(),
        ],
    );
    match rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitOmrHint {
            hint_id,
            clue_key_bytes,
            from_epoch,
            max_matches,
            fee,
        },
        POOL_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::OmrHintAck {
            accepted,
            hint_id: resp_id,
            ready_at_epoch,
            message,
        } if resp_id == hint_id => Ok(OmrHintSubmission {
            accepted,
            hint_id: resp_id,
            ready_at_epoch,
            message,
        }),
        NodeRpcResponse::Error(msg) => Err(bad(format!("SubmitOmrHint refused: {msg}"))),
        other => Err(bad(format!("unexpected SubmitOmrHint reply: {other:?}"))),
    }
}

/// Fetches a server-compressed oblivious message digest (`NodeRpcRequest::FetchOmrDigest`,
/// tag `252`, `[S5-E2]`, `C-C10`).
///
/// Strictly rejects any `found == true` reply whose payload is not a valid canonical RNS-BFV
/// `b"XOMR"` [`OmrDigest`] (blocking non-`XOMR` / plaintext `XCROMR01` payloads fail-closed!).
pub fn fetch_omr_digest(
    node_addr: SocketAddr,
    hint_id: Hash32,
    from_epoch: u64,
    to_epoch: u64,
) -> io::Result<OmrDigestFetch> {
    if to_epoch < from_epoch {
        return Err(bad("OMR to_epoch must be >= from_epoch"));
    }
    match rpc_call(
        node_addr,
        &NodeRpcRequest::FetchOmrDigest {
            hint_id,
            from_epoch,
            to_epoch,
        },
        POOL_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::OmrDigestResponse {
            found,
            hint_id: resp_id,
            covered_from_epoch,
            covered_to_epoch,
            digest_bytes,
        } if resp_id == hint_id => {
            if digest_bytes.len() > MAX_OMR_DIGEST_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "OMR digest exceeded MAX_OMR_DIGEST_BYTES",
                ));
            }
            if found {
                decode_omr_digest_any_profile(&digest_bytes).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("OMR digest is not a valid RNS-BFV OmrDigest: {e}"),
                    )
                })?;
            } else if !digest_bytes.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "OMR digest response reported found=false with non-empty payload",
                ));
            }
            Ok(OmrDigestFetch {
                found,
                hint_id: resp_id,
                covered_from_epoch,
                covered_to_epoch,
                digest_bytes,
            })
        }
        NodeRpcResponse::Error(msg) => Err(bad(format!("FetchOmrDigest refused: {msg}"))),
        other => Err(bad(format!("unexpected FetchOmrDigest reply: {other:?}"))),
    }
}

/// Decodes and locally decrypts a fetched RNS-BFV `b"XOMR"` OMR digest with `sk`, returning
/// verified matching note indices and payloads (`[S5-E2]`, `C-C10`).
pub fn recover_omr_digest(
    sk: &OmrSecretKey,
    digest_bytes: &[u8],
) -> Result<Vec<RecoveredMessage>, OmrError> {
    let digest = decode_omr_digest_any_profile(digest_bytes)?;
    xcr_crypto::omr::recover(sk, &digest)
}

/// Summary returned by [`cli_submit_omr_hint_chunked`] after uploading a production
/// `XOMRK2`-compressed [`DetectionKey`] across `<= 512 KiB` chunks (`SubmitOmrHintChunk`, tag
/// `223`, `CR-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrChunkedHintSubmission {
    pub hint_id: Hash32,
    pub accepted: bool,
    pub complete: bool,
    pub received_chunks: u16,
    pub total_chunks: u16,
    pub total_bytes: u32,
    pub message: String,
}

/// Reassembled production `b"XOMR"` OMR digest returned by [`cli_fetch_omr_digest_chunked`] across
/// `<= 512 KiB` chunks (`FetchOmrDigestChunk`, tag `224`, `CR-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrChunkedDigestFetch {
    pub found: bool,
    pub epoch: EpochId,
    pub hint_id: Hash32,
    pub payload_bytes: u32,
    pub total_chunks: u16,
    pub digest_bytes: Vec<u8>,
}

/// Maps a production [`OmrParams`] profile (`PRODUCTION` / `PRODUCTION_LOW_FP`) to its canonical
/// wire discriminant for `SubmitOmrHintChunk` (`CR-12`).
#[must_use]
pub fn omr_params_profile_id(params: &OmrParams) -> Option<u8> {
    if *params == OmrParams::PRODUCTION {
        Some(OMR_PARAMS_PROFILE_PRODUCTION)
    } else if *params == OmrParams::PRODUCTION_LOW_FP {
        Some(OMR_PARAMS_PROFILE_PRODUCTION_LOW_FP)
    } else {
        None
    }
}

/// Splits a canonical `XOMRK2` PRG-compressed production [`DetectionKey`] into bounded
/// `<= OMR_WIRE_CHUNK_BYTES` (`524,288` B) [`NodeRpcRequest::SubmitOmrHintChunk`] frames (`tag
/// 223`, `CR-12`).
pub fn split_omr_compressed_dk_chunks(
    hint_id: Hash32,
    compressed_dk: &[u8],
    k_max: u16,
    params_profile: u8,
) -> io::Result<Vec<NodeRpcRequest>> {
    if omr_params_for_profile(params_profile).is_none() {
        return Err(bad(format!(
            "unsupported OMR production params_profile {params_profile}"
        )));
    }
    if k_max == 0 || usize::from(k_max) > MAX_K_MAX {
        return Err(bad(format!(
            "OMR k_max must be in 1..={MAX_K_MAX}, got {k_max}"
        )));
    }
    if compressed_dk.is_empty() || compressed_dk.len() > MAX_OMR_COMPRESSED_DK_BYTES {
        return Err(bad(format!(
            "compressed XOMRK2 DetectionKey length {} out of range 1..={MAX_OMR_COMPRESSED_DK_BYTES}",
            compressed_dk.len()
        )));
    }
    if !compressed_dk.starts_with(&OMR_COMPRESSED_DK_MAGIC) {
        return Err(bad(
            "compressed DetectionKey must carry canonical XOMRK2 header",
        ));
    }
    let total_bytes = u32::try_from(compressed_dk.len())
        .map_err(|_| bad("compressed DetectionKey exceeds u32 byte length"))?;
    let total_chunks_usize = compressed_dk.len().div_ceil(OMR_WIRE_CHUNK_BYTES);
    let total_chunks = u16::try_from(total_chunks_usize).map_err(|_| bad("too many OMR chunks"))?;
    if total_chunks == 0 || total_chunks > MAX_OMR_HINT_CHUNKS {
        return Err(bad(format!(
            "OMR chunk count {total_chunks} exceeds MAX_OMR_HINT_CHUNKS ({MAX_OMR_HINT_CHUNKS})"
        )));
    }
    let mut frames = Vec::with_capacity(total_chunks_usize);
    for (idx, chunk) in compressed_dk.chunks(OMR_WIRE_CHUNK_BYTES).enumerate() {
        frames.push(NodeRpcRequest::SubmitOmrHintChunk {
            hint_id,
            total_bytes,
            chunk_index: idx as u16,
            total_chunks,
            k_max,
            params_profile,
            chunk_data: chunk.to_vec(),
        });
    }
    Ok(frames)
}

/// Strictly validates and reassembles `(chunk_index, chunk_data)` slices into a contiguous payload
/// of exact length `total_bytes`, rejecting missing, duplicate, out-of-range, or oversized chunks
/// (`CR-12`).
pub fn reassemble_omr_chunks(
    total_bytes: u32,
    total_chunks: u16,
    chunks: &[(u16, Vec<u8>)],
    max_total_bytes: usize,
    max_chunks: u16,
) -> io::Result<Vec<u8>> {
    let total_len = usize::try_from(total_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "chunked OMR total_bytes overflow",
        )
    })?;
    if total_chunks == 0 || total_chunks > max_chunks {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid OMR total_chunks {total_chunks} (max {max_chunks})"),
        ));
    }
    if total_len == 0 || total_len > max_total_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid OMR total_bytes {total_len} (max {max_total_bytes})"),
        ));
    }
    if chunks.len() != usize::from(total_chunks) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "expected {total_chunks} OMR chunks, received {}",
                chunks.len()
            ),
        ));
    }
    let mut ordered: Vec<Option<&[u8]>> = vec![None; usize::from(total_chunks)];
    for (idx, data) in chunks {
        let i = usize::from(*idx);
        if i >= ordered.len() || data.is_empty() || data.len() > OMR_WIRE_CHUNK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "OMR chunk index or chunk_data length out of bounds",
            ));
        }
        if ordered[i].is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("duplicate OMR chunk index {idx}"),
            ));
        }
        ordered[i] = Some(data.as_slice());
    }
    let mut out = Vec::with_capacity(total_len);
    for slot in ordered {
        let slice = slot.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing OMR chunk during reassembly",
            )
        })?;
        out.extend_from_slice(slice);
    }
    if out.len() != total_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "reassembled OMR byte length {} disagrees with declared total_bytes {total_len}",
                out.len()
            ),
        ));
    }
    Ok(out)
}

fn omr_transport_call(
    transport: &mut RpcTransport,
    req: &NodeRpcRequest,
) -> io::Result<NodeRpcResponse> {
    let mut responded = transport.endpoints().first().copied();
    let mut obs = FnRpcObserver(|ev: RpcEvent<'_>| {
        if let RpcEvent::Succeeded { endpoint, .. } = ev {
            responded = Some(endpoint);
        }
    });
    let policy = transport.policy();
    let resp = transport.call_with_policy_and_observer(req, policy, &mut obs)?;
    if let Some(ep) = responded {
        crate::silent_sos::observe(ep, req, &resp);
    }
    Ok(resp)
}

/// Uploads a production `XOMRK2`-compressed [`DetectionKey`] (`OMR_PARAMS_PROFILE_PRODUCTION` or
/// `OMR_PARAMS_PROFILE_PRODUCTION_LOW_FP`) in `<= 512 KiB` chunks via
/// `NodeRpcRequest::SubmitOmrHintChunk` (`tag 223`, `CR-12`).
pub fn cli_submit_omr_hint_chunked(
    node_addr: SocketAddr,
    detection_key: &DetectionKey,
    k_max: u16,
    params_profile: u8,
) -> io::Result<OmrChunkedHintSubmission> {
    let mut transport = RpcTransport::single(
        node_addr,
        ContractWaitPolicy::full_confirm(POOL_RPC_TIMEOUT),
    );
    cli_submit_omr_hint_chunked_with_transport(&mut transport, detection_key, k_max, params_profile)
}

/// Transport-injected variant of [`cli_submit_omr_hint_chunked`] (`CR-12`, `DM-B1`).
pub fn cli_submit_omr_hint_chunked_with_transport(
    transport: &mut RpcTransport,
    detection_key: &DetectionKey,
    k_max: u16,
    params_profile: u8,
) -> io::Result<OmrChunkedHintSubmission> {
    let expected_params = omr_params_for_profile(params_profile).ok_or_else(|| {
        bad(format!(
            "unsupported OMR production params_profile {params_profile}"
        ))
    })?;
    if detection_key.params != expected_params {
        return Err(bad(
            "DetectionKey params do not match requested OMR production params_profile",
        ));
    }
    let compressed = detection_key
        .to_compressed_bytes()
        .map_err(|e| bad(format!("XOMRK2 DetectionKey compression failed: {e}")))?;
    let total_bytes = u32::try_from(compressed.len())
        .map_err(|_| bad("compressed DetectionKey exceeds u32 length"))?;
    let hint_id = domain_hash(
        "XCR.WALLET.OMR.CHUNKED_HINT_ID.V1",
        &[&compressed, &[params_profile], &k_max.to_le_bytes()],
    );
    let frames = split_omr_compressed_dk_chunks(hint_id, &compressed, k_max, params_profile)?;
    let expected_total_chunks = frames.len() as u16;
    let mut last_ack: Option<OmrChunkedHintSubmission> = None;
    for frame in &frames {
        let started = Instant::now();
        loop {
            match omr_transport_call(transport, frame)? {
                NodeRpcResponse::OmrHintChunkAck {
                    hint_id: resp_id,
                    accepted: false,
                    message,
                    ..
                } if resp_id == hint_id
                    && message.contains("validation already in progress")
                    && started.elapsed() < POOL_RPC_TIMEOUT =>
                {
                    // Final-chunk `XOMRK2` decompression/validation runs asynchronously on
                    // `BackgroundOmrWorker` (`RB1-C1`). Wait briefly for the worker to finish
                    // and register `hint_id` before re-polling for completion.
                    std::thread::sleep(Duration::from_millis(150));
                }
                NodeRpcResponse::OmrHintChunkAck {
                    hint_id: resp_id,
                    accepted,
                    complete,
                    received_chunks,
                    total_chunks,
                    message,
                } if resp_id == hint_id => {
                    if !accepted {
                        return Err(bad(format!("SubmitOmrHintChunk refused: {message}")));
                    }
                    if total_chunks != expected_total_chunks {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "OmrHintChunkAck total_chunks {total_chunks} disagrees with {expected_total_chunks}"
                            ),
                        ));
                    }
                    last_ack = Some(OmrChunkedHintSubmission {
                        hint_id: resp_id,
                        accepted,
                        complete,
                        received_chunks,
                        total_chunks,
                        total_bytes,
                        message,
                    });
                    break;
                }
                NodeRpcResponse::Error(msg) => {
                    return Err(bad(format!("SubmitOmrHintChunk refused: {msg}")));
                }
                other => {
                    return Err(bad(format!(
                        "unexpected SubmitOmrHintChunk reply: {other:?}"
                    )));
                }
            }
        }
    }
    last_ack.ok_or_else(|| bad("no OMR hint chunks were submitted"))
}

/// Fetches and reassembles a production `b"XOMR"` OMR digest for `(epoch, hint_id)` across
/// `<= 512 KiB` chunks via `NodeRpcRequest::FetchOmrDigestChunk` (`tag 224`, `CR-12`), validating
/// the reassembled digest fail-closed via RNS-BFV `OmrDigest` decoding.
pub fn cli_fetch_omr_digest_chunked(
    node_addr: SocketAddr,
    epoch: EpochId,
    hint_id: Hash32,
) -> io::Result<OmrChunkedDigestFetch> {
    let mut transport = RpcTransport::single(
        node_addr,
        ContractWaitPolicy::full_confirm(POOL_RPC_TIMEOUT),
    );
    cli_fetch_omr_digest_chunked_with_transport(&mut transport, epoch, hint_id)
}

/// Transport-injected variant of [`cli_fetch_omr_digest_chunked`] (`CR-12`, `DM-B1`).
pub fn cli_fetch_omr_digest_chunked_with_transport(
    transport: &mut RpcTransport,
    epoch: EpochId,
    hint_id: Hash32,
) -> io::Result<OmrChunkedDigestFetch> {
    let first = match omr_transport_call(
        transport,
        &NodeRpcRequest::FetchOmrDigestChunk {
            epoch,
            hint_id,
            chunk_index: 0,
        },
    )? {
        NodeRpcResponse::OmrDigestChunk {
            epoch: resp_epoch,
            hint_id: resp_id,
            total_bytes,
            chunk_index,
            total_chunks,
            payload_bytes,
            chunk_data,
        } if resp_epoch == epoch && resp_id == hint_id && chunk_index == 0 => {
            if total_chunks == 0 {
                if total_bytes != 0 || payload_bytes != 0 || !chunk_data.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "OmrDigestChunk reported total_chunks=0 with non-empty metadata",
                    ));
                }
                return Ok(OmrChunkedDigestFetch {
                    found: false,
                    epoch,
                    hint_id,
                    payload_bytes: 0,
                    total_chunks: 0,
                    digest_bytes: Vec::new(),
                });
            }
            (total_bytes, total_chunks, payload_bytes, chunk_data)
        }
        NodeRpcResponse::Error(msg) => {
            return Err(bad(format!("FetchOmrDigestChunk refused: {msg}")));
        }
        other => {
            return Err(bad(format!(
                "unexpected FetchOmrDigestChunk reply: {other:?}"
            )));
        }
    };

    let (total_bytes, total_chunks, payload_bytes, first_data) = first;
    if total_chunks > MAX_OMR_DIGEST_CHUNKS
        || usize::try_from(total_bytes).is_err_and(|_| true)
        || (total_bytes as usize) > MAX_OMR_DIGEST_CHUNKED_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "OmrDigestChunk metadata exceeded protocol chunk/byte limits",
        ));
    }
    let mut chunks = Vec::with_capacity(usize::from(total_chunks));
    chunks.push((0u16, first_data));
    for idx in 1..total_chunks {
        match omr_transport_call(
            transport,
            &NodeRpcRequest::FetchOmrDigestChunk {
                epoch,
                hint_id,
                chunk_index: idx,
            },
        )? {
            NodeRpcResponse::OmrDigestChunk {
                epoch: resp_epoch,
                hint_id: resp_id,
                total_bytes: resp_total_bytes,
                chunk_index,
                total_chunks: resp_total_chunks,
                payload_bytes: resp_payload_bytes,
                chunk_data,
            } if resp_epoch == epoch
                && resp_id == hint_id
                && chunk_index == idx
                && resp_total_bytes == total_bytes
                && resp_total_chunks == total_chunks
                && resp_payload_bytes == payload_bytes =>
            {
                chunks.push((idx, chunk_data));
            }
            NodeRpcResponse::Error(msg) => {
                return Err(bad(format!("FetchOmrDigestChunk refused: {msg}")));
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("inconsistent or unexpected FetchOmrDigestChunk reply: {other:?}"),
                ));
            }
        }
    }

    let digest_bytes = reassemble_omr_chunks(
        total_bytes,
        total_chunks,
        &chunks,
        MAX_OMR_DIGEST_CHUNKED_BYTES,
        MAX_OMR_DIGEST_CHUNKS,
    )?;
    decode_omr_digest_any_profile(&digest_bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("reassembled chunked OMR digest is not a valid RNS-BFV OmrDigest: {e}"),
        )
    })?;
    Ok(OmrChunkedDigestFetch {
        found: true,
        epoch,
        hint_id,
        payload_bytes,
        total_chunks,
        digest_bytes,
    })
}

/// Builds a canonical `b"XOMI"` pool-note OMR item envelope via
/// [`xcr_wire_protocol::rpc::encode_pool_note_omr_item`] for `clue_key` at `note_index` carrying
/// `payload` (`CR-12`). Enforces production OMR security parameters (`OmrParams::PRODUCTION` /
/// `PRODUCTION_LOW_FP`).
pub fn build_pool_note_omr_item_with_payload(
    clue_key: &PvwClueKey,
    note_index: usize,
    payload: Vec<u8>,
) -> io::Result<Vec<u8>> {
    clue_key
        .params
        .validate_production_security()
        .map_err(|e| {
            bad(format!(
                "OMR clue key failed production security check: {e}"
            ))
        })?;
    let item = xcr_crypto::omr::build_item(clue_key, note_index, payload)
        .map_err(|e| bad(format!("OMR clue generation failed: {e}")))?;
    xcr_wire_protocol::rpc::encode_pool_note_omr_item(&clue_key.params, &item)
        .map_err(|e| bad(format!("b\"XOMI\" encoding failed: {e:?}")))
}

/// Convenience helper building a canonical `b"XOMI"` pool-note OMR item envelope carrying the
/// 32-byte note commitment `note_commitment` (`CR-12`).
pub fn build_pool_note_omr_item(
    clue_key: &PvwClueKey,
    note_index: usize,
    note_commitment: &Digest,
) -> io::Result<Vec<u8>> {
    build_pool_note_omr_item_with_payload(
        clue_key,
        note_index,
        digest_bytes(note_commitment).to_vec(),
    )
}

/// Outgoing shielded-pool spend bundled with any canonical `b"XOMI"` OMR clue item payloads
/// generated for recipients with a [`PvwClueKey`] (`CR-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolTxWithOmrClues {
    pub tx: PoolTx,
    pub omr_note_items: Vec<Vec<u8>>,
}

fn entropy(label: &str) -> [u8; 32] {
    domain_hash(label, &[&xcr_crypto::os_random_32()]).0
}

/// How long a wallet keeps resending a pool spend that a node asked it to send again: one that
/// reached the committee while it was voting on a seal, or a busy node.
const POOL_RESEND_FOR: Duration = Duration::from_secs(30);

/// How long a wallet waits for a final pool spend to be settled by its epoch's seal.
pub const POOL_SETTLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Whether a refusal asks the wallet to send the same transaction again.
fn asks_to_resend(message: &str) -> bool {
    message.contains("again")
}

/// Sends a pool transaction. A pool spend is final when the node answers that it is accepted:
/// the committee has certified it (`docs/CONSENSUS_PONC.md` §4.3.1). One that the node asks to
/// have sent again (it reached the committee while it was voting on a seal) is resent for up to
/// [`POOL_RESEND_FOR`]; resending the same transaction can never pay twice.
pub(crate) fn submit(node_addr: SocketAddr, tx: &PoolTx) -> io::Result<NodeRpcResponse> {
    let started = Instant::now();
    loop {
        let answer = rpc_call(
            node_addr,
            &NodeRpcRequest::PqPoolTransact {
                tx_bytes: tx.to_bytes(),
            },
            POOL_RPC_TIMEOUT,
        )?;
        match &answer {
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            } if asks_to_resend(message) && started.elapsed() < POOL_RESEND_FOR => {
                std::thread::sleep(Duration::from_millis(250));
            }
            _ => return Ok(answer),
        }
    }
}

/// Where a pool spend stands, as a node reports it (`GetPoolSpendStatus`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolSpendState {
    /// One of the `xcr_p2p::POOL_SPEND_*` values.
    pub state: u8,
    /// The epoch the spend was certified or settled in.
    pub epoch: u64,
    /// The spend's encrypted outputs, once it is final.
    pub notes: Vec<Vec<u8>>,
}

impl PoolSpendState {
    /// The state's name, for people.
    pub fn label(&self) -> &'static str {
        match self.state {
            xcr_p2p::POOL_SPEND_VOTING => "voting",
            xcr_p2p::POOL_SPEND_FINAL => "final",
            xcr_p2p::POOL_SPEND_SETTLED => "settled",
            xcr_p2p::POOL_SPEND_FROZEN => "frozen",
            xcr_p2p::POOL_SPEND_REFUSED => "refused",
            _ => "unknown",
        }
    }
}

/// Parses a pool spend's transaction id (64 hex digits, as `pool-send` prints it).
pub fn parse_pool_tx_id(text: &str) -> Option<Hash32> {
    let bytes: [u8; 32] = unhex(text.trim())?.try_into().ok()?;
    Some(Hash32(bytes))
}

/// Asks a node where the pool spend `tx_id` stands.
pub fn cli_pool_spend_status(tx_id: Hash32, node_addr: SocketAddr) -> io::Result<PoolSpendState> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPoolSpendStatus { tx_id },
        POOL_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PoolSpendStatus {
            tx_id: answered,
            state,
            epoch,
            notes,
        } if answered == tx_id => Ok(PoolSpendState {
            state,
            epoch,
            notes,
        }),
        other => Err(bad(format!("unexpected node response: {other:?}"))),
    }
}

/// Waits until the pool spend `tx_id` is settled: its outputs have places in the note tree and
/// can be spent. Fails if the spend is frozen or refused, or after `timeout`.
pub fn wait_pool_spend_settled(
    tx_id: Hash32,
    node_addr: SocketAddr,
    timeout: Duration,
) -> io::Result<PoolSpendState> {
    let started = Instant::now();
    loop {
        let status = cli_pool_spend_status(tx_id, node_addr)?;
        match status.state {
            xcr_p2p::POOL_SPEND_SETTLED => return Ok(status),
            xcr_p2p::POOL_SPEND_FROZEN | xcr_p2p::POOL_SPEND_REFUSED => {
                return Err(bad(format!("pool spend {tx_id} was {}", status.label())));
            }
            _ if started.elapsed() >= timeout => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "pool spend {tx_id} is {} and not settled yet",
                        status.label()
                    ),
                ));
            }
            _ => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// Waits for the spend an accepted pool receipt names to be settled. Any other answer is
/// returned as it is.
pub fn wait_receipt_settled(
    answer: NodeRpcResponse,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if let NodeRpcResponse::ContractReceipt {
        accepted: true,
        contract_id,
        ..
    } = &answer
    {
        wait_pool_spend_settled(*contract_id, node_addr, POOL_SETTLE_TIMEOUT)?;
    }
    Ok(answer)
}

/// The notes among a final spend's encrypted outputs that `ivk` opens: what a recipient was
/// paid. Any other key opens none of them (`docs/ZK_COMPLIANCE.md` §2).
pub fn notes_received(ivk: &IncomingViewingKey, outputs: &[Vec<u8>]) -> Vec<Note> {
    outputs
        .iter()
        .filter_map(|raw| note_from_bytes(raw).and_then(|enc| ivk.decrypt(&enc)))
        .collect()
}

/// How much the pool spend `tx_id` paid this wallet, as soon as it is final: `None` while it is
/// not final yet. Accumulated in `u128` to avoid `u64` overflow (`C1`).
pub fn cli_pool_received(
    wallet_path: &WalletFile,
    tx_id: Hash32,
    node_addr: SocketAddr,
) -> io::Result<(PoolSpendState, Option<u128>)> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    let status = cli_pool_spend_status(tx_id, node_addr)?;
    let paid = matches!(
        status.state,
        xcr_p2p::POOL_SPEND_FINAL | xcr_p2p::POOL_SPEND_SETTLED
    )
    .then(|| {
        notes_received(&key.incoming_viewing_key(), &status.notes)
            .iter()
            .fold(0u128, |acc, n| acc.saturating_add(u128::from(n.value)))
    });
    Ok((status, paid))
}

fn to_pool_bits(bits: u128) -> io::Result<u64> {
    u64::try_from(bits).map_err(|_| bad("amount exceeds shielded pool u64 field capacity"))
}

/// Validates that a single shielded note's value fits within the 60-bit circuit range check
/// (`MAX_NOTE_VALUE = 2^60 - 1`, ~1.1529M XCR; `[S5-M1]`).
pub fn to_note_value_bits(bits: u128) -> io::Result<u64> {
    let v = to_pool_bits(bits)?;
    if v > MAX_NOTE_VALUE {
        return Err(bad(format!(
            "single shielded note value {} exceeds 60-bit circuit cap {} (~1.1529M XCR); split across multiple notes or transactions",
            Amount::from_bits(bits).format_symbolic(),
            Amount::from_bits(u128::from(MAX_NOTE_VALUE)).format_symbolic(),
        )));
    }
    Ok(v)
}

fn new_note(
    to: &xcr_stark_circuits::pool::ShieldedAddress,
    value: u64,
    memo: &[u8],
) -> io::Result<(Note, EncryptedNote)> {
    create_note(to, value, memo, &entropy("XCR.WALLET.POOL.NOTE.V1"))
        .ok_or_else(|| bad("note value too large or memo too long"))
}

/// Canonical weight-scaled minimum fee (in bits) for a shielded pool transaction of wire length
/// `tx_wire_len`, delegating 100% to [`xcr_state_transition::pq_pool::pq_pool_weight_min_fee_bits`]
/// (`16 H-06`, `BI-H06`).
#[inline]
pub fn cli_pool_min_fee_bits_for_len(tx_wire_len: usize, base_min_fee_bits: u128) -> u128 {
    xcr_state_transition::pq_pool::pq_pool_weight_min_fee_bits(tx_wire_len, base_min_fee_bits)
}

/// Canonical weight-scaled minimum [`Amount`] fee for `tx` given `base_min_fee_bits`.
#[inline]
pub fn cli_pool_min_fee_for_tx(tx: &PoolTx, base_min_fee_bits: u128) -> Amount {
    Amount::from_bits(cli_pool_min_fee_bits_for_len(
        tx.to_bytes().len(),
        base_min_fee_bits,
    ))
}

/// Queries the active shielded-pool lane base minimum fee from `node_addr` via
/// [`crate::node_rpc::cli_get_fee_market`], falling back to `MIN_BASE_FEE_BITS`.
pub fn cli_pool_base_fee_bits(node_addr: SocketAddr) -> u128 {
    crate::node_rpc::cli_get_fee_market(node_addr)
        .map(|fm| fm.pool_min_fee.bits().max(MIN_BASE_FEE_BITS))
        .unwrap_or(MIN_BASE_FEE_BITS)
}

/// Builds a `PoolTx` whose fee is automatically floored at the exact consensus weight-scaled
/// minimum [`xcr_state_transition::pq_pool::pq_pool_weight_min_fee_bits`] (`16 H-06`).
pub(crate) fn build_pool_tx_with_weight_fee(
    base_min_fee_bits: u128,
    requested_fee: Amount,
    mut build: impl FnMut(Amount) -> io::Result<PoolTx>,
) -> io::Result<PoolTx> {
    let mut fee = Amount::from_bits(requested_fee.bits().max(base_min_fee_bits));
    for _ in 0..3 {
        let tx = build(fee)?;
        let required = cli_pool_min_fee_bits_for_len(tx.to_bytes().len(), base_min_fee_bits);
        if u128::from(tx.fee) >= required {
            return Ok(tx);
        }
        fee = Amount::from_bits(required);
    }
    build(fee)
}

/// Explicit-chain, explicit-account shielded deposit builder used by both [`build_shield_tx`] and
/// [`ShieldedPoolEngine`].
pub(crate) fn build_shield_tx_for_chain(
    chain: &ChainDomain,
    key: &SpendingKey,
    from_addr: Address,
    account: &mut xcr_crypto::Keypair,
    amount: Amount,
    fee: Amount,
    root: xcr_stark::rpo::Digest,
) -> io::Result<PoolTx> {
    let net_bits = amount
        .bits()
        .checked_sub(fee.bits())
        .filter(|v| *v > 0)
        .ok_or_else(|| bad("amount must exceed the fee"))?;
    let max_two_notes = u128::from(MAX_NOTE_VALUE).saturating_mul(2);
    if net_bits > max_two_notes {
        return Err(bad(format!(
            "shield amount {} exceeds single-tx 2-note shielded capacity {} (~2.305M XCR); split across multiple shield transactions",
            Amount::from_bits(net_bits).format_symbolic(),
            Amount::from_bits(max_two_notes).format_symbolic(),
        )));
    }
    let amount_u64 = to_pool_bits(amount.bits())?;
    let fee_u64 = to_pool_bits(fee.bits())?;
    let mut outputs = Vec::with_capacity(2);
    if net_bits <= u128::from(MAX_NOTE_VALUE) {
        outputs.push(new_note(&key.tagged_address(), net_bits as u64, b"")?);
    } else {
        let first = MAX_NOTE_VALUE;
        let second = (net_bits - u128::from(first)) as u64;
        outputs.push(new_note(&key.tagged_address(), first, b"")?);
        outputs.push(new_note(&key.tagged_address(), second, b"")?);
    }
    let deposit = Deposit {
        from: from_addr,
        amount: amount_u64,
        public_key: account.public_key(),
        signature: Vec::new(),
    };
    let mut tx = build_pool_tx(
        chain,
        root,
        &[],
        &outputs,
        fee_u64,
        Some(deposit),
        None,
        entropy("XCR.WALLET.POOL.PROVE.V1"),
    )
    .map_err(|e| bad(e.to_string()))?;
    let sig = xcr_sdk::sign_self_contained(account, tx.tx_id(chain).as_bytes());
    tx.deposit
        .as_mut()
        .ok_or_else(|| bad("shield tx missing deposit"))?
        .signature = sig;
    Ok(tx)
}

/// Builds a deposit of `amount` from this wallet's Account into its own pool address (honoring any
/// persisted rotated account binding, `C-30b`). The note(s) total `amount - fee`, automatically
/// splitting into two outputs when `MAX_NOTE_VALUE < net <= 2 * MAX_NOTE_VALUE` (`[S5-M1]`).
pub fn build_shield_tx(
    wallet_path: &WalletFile,
    amount: Amount,
    fee: Amount,
    root: xcr_stark::rpo::Digest,
) -> io::Result<PoolTx> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    let (from_addr, mut account, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    build_shield_tx_for_chain(
        &crate::cli_chain(),
        &key,
        from_addr,
        &mut account,
        amount,
        fee,
        root,
    )
}

/// Shields `amount` (fee included) from the wallet's Account into its pool notes, sizing the fee
/// with [`xcr_state_transition::pq_pool::pq_pool_weight_min_fee_bits`] (`16 H-06`).
pub fn cli_pool_shield(
    wallet_path: &WalletFile,
    amount: Amount,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let view = cli_pool_scan(wallet_path, node_addr)?;
    let base_fee_bits = cli_pool_base_fee_bits(node_addr);
    let tx = build_pool_tx_with_weight_fee(base_fee_bits, fee, |eff_fee| {
        build_shield_tx(wallet_path, amount, eff_fee, view.tree.root())
    })?;
    submit(node_addr, &tx)
}

/// Picks up to two unspent notes from a single note-tree era covering `need`, largest first,
/// accumulating in `u128` (`[S5-E1]`, `C1`).
fn select_notes(view: &PoolView, need: u128) -> io::Result<Vec<(Note, u64)>> {
    select_notes_where(view, need, |_, _| true)
}

/// Picks up to two unspent notes within the same note-tree era (`pos >> TREE_DEPTH`) that pass
/// `eligible` covering `need`, largest first, accumulating in `u128` (`[S5-E1]`).
fn select_notes_where(
    view: &PoolView,
    need: u128,
    eligible: impl Fn(&Note, u64) -> bool,
) -> io::Result<Vec<(Note, u64)>> {
    let mut by_era: BTreeMap<u32, Vec<(Note, u64)>> = BTreeMap::new();
    for (n, p, s) in &view.notes {
        if *s == Some(false)
            && eligible(n, *p)
            && let Some((era, _)) = split_global_position(*p)
        {
            by_era.entry(era).or_default().push((n.clone(), *p));
        }
    }
    let mut best_two_sum = 0u128;
    for notes in by_era.values_mut() {
        notes.sort_by_key(|(n, _)| std::cmp::Reverse(n.value));
        let top2 = notes
            .iter()
            .take(2)
            .fold(0u128, |acc, (n, _)| acc.saturating_add(u128::from(n.value)));
        best_two_sum = best_two_sum.max(top2);
        for k in 1..=2.min(notes.len()) {
            let pick = &notes[..k];
            let sum = pick
                .iter()
                .try_fold(0u128, |acc, (n, _)| acc.checked_add(u128::from(n.value)))
                .ok_or_else(|| bad("selected note sum overflow"))?;
            if sum >= need {
                return Ok(pick.to_vec());
            }
        }
    }
    Err(bad(format!(
        "not enough in two notes (same era): need {}, largest two in any era hold {}",
        Amount::from_bits(need).format_symbolic(),
        Amount::from_bits(best_two_sum).format_symbolic()
    )))
}

/// Explicit-chain, explicit-spending-key spend builder attaching an optional recipient
/// [`PvwClueKey`] `b"XOMI"` OMR item (`CR-12`).
///
/// Whenever `recipient_omr_clue` is `Some((clue_key, note_index))` and `pay` is `Some(...)`,
/// constructs the canonical production `b"XOMI"` clue payload via
/// [`xcr_wire_protocol::rpc::encode_pool_note_omr_item`] (embedding it in `out_ciphertext` when it
/// fits [`MAX_OUT_CIPHERTEXT_BYTES`] and returning it in [`PoolTxWithOmrClues::omr_note_items`]).
#[allow(clippy::too_many_arguments)]
pub fn build_spend_tx_for_key_with_omr_clue(
    chain: &ChainDomain,
    key: &SpendingKey,
    view: &PoolView,
    pay: Option<(&str, Amount, &[u8])>,
    withdraw: Option<(Address, Amount)>,
    fee: Amount,
    recipient_omr_clue: Option<(&PvwClueKey, usize)>,
) -> io::Result<PoolTxWithOmrClues> {
    let pay_value = pay.map_or(0, |(_, a, _)| a.bits());
    let out_value = withdraw.map_or(0, |(_, a)| a.bits());
    let need = pay_value
        .checked_add(out_value)
        .and_then(|v| v.checked_add(fee.bits()))
        .ok_or_else(|| bad("spend amount + fee overflow"))?;
    let picked = select_notes(view, need)?;
    let (tx, _, omr_note_items) = spend_picked_with_omr(
        chain,
        key,
        view,
        &picked,
        pay,
        withdraw,
        fee,
        recipient_omr_clue,
    )?;
    Ok(PoolTxWithOmrClues { tx, omr_note_items })
}

/// Wallet-file variant of [`build_spend_tx_for_key_with_omr_clue`] (`CR-12`).
pub fn build_spend_tx_with_omr_clue(
    wallet_path: &WalletFile,
    view: &PoolView,
    pay: Option<(&str, Amount, &[u8])>,
    withdraw: Option<(Address, Amount)>,
    fee: Amount,
    recipient_omr_clue: Option<(&PvwClueKey, usize)>,
) -> io::Result<PoolTxWithOmrClues> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    build_spend_tx_for_key_with_omr_clue(
        &crate::cli_chain(),
        &key,
        view,
        pay,
        withdraw,
        fee,
        recipient_omr_clue,
    )
}

/// Explicit-chain, explicit-spending-key spend builder used by [`build_spend_tx`] and
/// [`ShieldedPoolEngine`].
pub(crate) fn build_spend_tx_for_key(
    chain: &ChainDomain,
    key: &SpendingKey,
    view: &PoolView,
    pay: Option<(&str, Amount, &[u8])>,
    withdraw: Option<(Address, Amount)>,
    fee: Amount,
) -> io::Result<PoolTx> {
    build_spend_tx_for_key_with_omr_clue(chain, key, view, pay, withdraw, fee, None).map(|r| r.tx)
}

/// Builds a spend: `pay` (to a shielded address) and/or `withdraw` (to an Account), with change
/// back to this wallet. Supports full 64-bit Era-1+ note positions (`>= 2^32`, `[S5-E1]`).
pub fn build_spend_tx(
    wallet_path: &WalletFile,
    view: &PoolView,
    pay: Option<(&str, Amount, &[u8])>,
    withdraw: Option<(Address, Amount)>,
    fee: Amount,
) -> io::Result<PoolTx> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    build_spend_tx_for_key(&crate::cli_chain(), &key, view, pay, withdraw, fee)
}

/// Builds a spend of exactly the same-era notes `picked` (supporting full 64-bit Era-1+ global
/// positions via [`GlobalSpendInput`] + [`build_pool_tx_global`], `[S5-E1]`), returning the
/// transaction and its era-local [`SpendInput`]s for optional Proof of Innocence generation.
pub fn build_spend_tx_for_picked(
    chain: &ChainDomain,
    key: &SpendingKey,
    view: &PoolView,
    picked: &[(Note, u64)],
    pay: Option<(&str, Amount, &[u8])>,
    withdraw: Option<(Address, Amount)>,
    fee: Amount,
) -> io::Result<PoolTx> {
    spend_picked(chain, key, view, picked, pay, withdraw, fee).map(|(tx, _)| tx)
}

fn spend_picked(
    chain: &ChainDomain,
    key: &SpendingKey,
    view: &PoolView,
    picked: &[(Note, u64)],
    pay: Option<(&str, Amount, &[u8])>,
    withdraw: Option<(Address, Amount)>,
    fee: Amount,
) -> io::Result<(PoolTx, Vec<SpendInput>)> {
    let (tx, inputs, _) =
        spend_picked_with_omr(chain, key, view, picked, pay, withdraw, fee, None)?;
    Ok((tx, inputs))
}

#[allow(clippy::too_many_arguments)]
fn spend_picked_with_omr(
    chain: &ChainDomain,
    key: &SpendingKey,
    view: &PoolView,
    picked: &[(Note, u64)],
    pay: Option<(&str, Amount, &[u8])>,
    withdraw: Option<(Address, Amount)>,
    fee: Amount,
    recipient_omr_clue: Option<(&PvwClueKey, usize)>,
) -> io::Result<(PoolTx, Vec<SpendInput>, Vec<Vec<u8>>)> {
    if picked.is_empty() || picked.len() > 2 {
        return Err(bad("a shielded spend requires 1 or 2 input notes"));
    }
    let pay_value = pay.map_or(0, |(_, a, _)| a.bits());
    let out_value = withdraw.map_or(0, |(_, a)| a.bits());
    let need = pay_value
        .checked_add(out_value)
        .and_then(|v| v.checked_add(fee.bits()))
        .ok_or_else(|| bad("spend amount + fee overflow"))?;
    let fee_u64 = to_pool_bits(fee.bits())?;
    let total = picked
        .iter()
        .try_fold(0u128, |acc, (n, _)| acc.checked_add(u128::from(n.value)))
        .ok_or_else(|| bad("input note sum overflow"))?;

    let mut shared_era: Option<u32> = None;
    let mut global_inputs = Vec::with_capacity(picked.len());
    let mut era_inputs = Vec::with_capacity(picked.len());
    for (note, pos) in picked {
        let (era, _) = split_global_position(*pos)
            .ok_or_else(|| bad(format!("note position {pos} exceeds maximum pool era")))?;
        if let Some(prev) = shared_era {
            if prev != era {
                return Err(bad(format!(
                    "cannot mix notes from different eras ({prev} vs {era}) in one PoolTx"
                )));
            }
        } else {
            shared_era = Some(era);
        }
        let path = view.tree.path(*pos).ok_or_else(|| {
            bad(format!(
                "note position {pos} missing Merkle authentication path"
            ))
        })?;
        let (_, spend_in) =
            SpendInput::from_global_position(note.clone(), *pos, path.clone(), key.ask, key.nk)
                .ok_or_else(|| bad(format!("note position {pos} exceeds maximum pool era")))?;
        global_inputs.push(GlobalSpendInput {
            note: note.clone(),
            global_position: *pos,
            path,
            ask: key.ask,
            nk: key.nk,
        });
        era_inputs.push(spend_in);
    }
    let era = shared_era.ok_or_else(|| bad("no input notes selected"))?;
    let anchor = view.tree.root_for_era(era);

    let mut outputs = Vec::new();
    let mut omr_note_items = Vec::new();
    if let Some((to, amount, memo)) = pay {
        let addr = address_from_uri(to).ok_or_else(|| bad("invalid address/shielded: address"))?;
        let val_bits = to_note_value_bits(amount.bits())?;
        if let Some((clue_key, note_index)) = recipient_omr_clue {
            let note_entropy = entropy("XCR.WALLET.POOL.NOTE.V1");
            let (note, enc_plain) = create_note(&addr, val_bits, memo, &note_entropy)
                .ok_or_else(|| bad("note value too large or memo too long"))?;
            let xomi = build_pool_note_omr_item(clue_key, note_index, &note.commitment())?;
            if xomi.len() <= MAX_OUT_CIPHERTEXT_BYTES {
                let (note_v3, enc_v3) =
                    create_note_v3(&addr, val_bits, memo, &note_entropy, [0u8; 4], xomi.clone())
                        .ok_or_else(|| bad("note value too large or memo too long"))?;
                outputs.push((note_v3, enc_v3));
            } else {
                outputs.push((note, enc_plain));
            }
            omr_note_items.push(xomi);
        } else {
            outputs.push(new_note(&addr, val_bits, memo)?);
        }
    }
    let change_bits = total
        .checked_sub(need)
        .ok_or_else(|| bad("selected notes do not cover spend amount + fee"))?;
    // Every transaction has at least one output; an unshield with no change sends 0 to self.
    if change_bits > 0 || outputs.is_empty() {
        if change_bits <= u128::from(MAX_NOTE_VALUE) {
            outputs.push(new_note(
                &key.tagged_address(),
                change_bits as u64,
                b"change",
            )?);
        } else if outputs.is_empty() && change_bits <= u128::from(MAX_NOTE_VALUE).saturating_mul(2)
        {
            let first = MAX_NOTE_VALUE;
            let second = (change_bits - u128::from(first)) as u64;
            outputs.push(new_note(&key.tagged_address(), first, b"change")?);
            outputs.push(new_note(&key.tagged_address(), second, b"change")?);
        } else {
            return Err(bad(format!(
                "change {} exceeds single 60-bit note cap {}; spend a larger amount or split outputs",
                Amount::from_bits(change_bits).format_symbolic(),
                Amount::from_bits(u128::from(MAX_NOTE_VALUE)).format_symbolic(),
            )));
        }
    }
    let withdrawal = withdraw
        .map(|(to, a)| {
            Ok::<_, io::Error>(Withdrawal {
                to,
                amount: to_pool_bits(a.bits())?,
            })
        })
        .transpose()?;
    let tx = build_pool_tx_global(
        chain,
        anchor,
        &global_inputs,
        &outputs,
        fee_u64,
        None,
        withdrawal,
        entropy("XCR.WALLET.POOL.PROVE.V1"),
    )
    .map_err(|e| bad(e.to_string()))?;
    Ok((tx, era_inputs, omr_note_items))
}

/// Builds a private payment of `amount` to the `address/shielded:` address `to` that spends only notes
/// in the clean-deposit set `clean`, with a Proof of Innocence for every note it spends. Supports
/// Era-0 and Era-1+ global positions (`[S5-E1]`). Notes are never merged first: a merged note is a
/// new commitment that is in no clean set.
#[allow(clippy::too_many_arguments)]
pub fn build_innocent_payment(
    chain: &ChainDomain,
    key: &SpendingKey,
    view: &PoolView,
    to: &str,
    amount: Amount,
    memo: &[u8],
    fee: Amount,
    clean: &CleanSet,
) -> io::Result<InnocentPayment> {
    let need = amount
        .bits()
        .checked_add(fee.bits())
        .ok_or_else(|| bad("spend amount + fee overflow"))?;
    let picked = select_notes_where(view, need, |n, p| {
        split_global_position(p)
            .is_some_and(|(era, local)| clean.contains_in_era(&n.commitment(), era, local))
    })
    .map_err(|e| bad(format!("in notes from the clean-deposit set: {e}")))?;
    let (tx, inputs) = spend_picked(
        chain,
        key,
        view,
        &picked,
        Some((to, amount, memo)),
        None,
        fee,
    )?;
    let leaves: Vec<CleanLeaf> = inputs
        .iter()
        .map(|i| clean.leaf_in_era(&i.note.commitment(), tx.era, i.position))
        .collect::<Option<_>>()
        .ok_or_else(|| bad("a picked note is not in the clean-deposit set"))?;
    let poi = prove_pool_innocence(
        chain,
        &tx,
        &inputs,
        &leaves,
        clean.root(),
        entropy("XCR.WALLET.POOL.POI.V1"),
    )
    .map_err(|e| bad(e.to_string()))?;
    Ok(InnocentPayment { tx, poi })
}

/// Scans the pool and builds an [`InnocentPayment`] from this wallet against the clean-deposit
/// set `clean_set` (its published leaves, 32 bytes each). Nothing is submitted.
pub fn cli_pool_pay_innocent(
    wallet_path: &WalletFile,
    to: &str,
    amount: Amount,
    memo: &str,
    fee: Amount,
    clean_set: &[u8],
    node_addr: SocketAddr,
) -> io::Result<InnocentPayment> {
    let clean = CleanSet::from_bytes(clean_set).ok_or_else(|| bad("malformed clean set"))?;
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    crate::recipient_shield::gate(
        seed.as_bytes(),
        &crate::recipient_shield::ShieldTo::text(to),
        amount,
    )?;
    let key = pool_spending_key(seed.as_bytes());
    let view = cli_pool_scan(wallet_path, node_addr)?;
    let view = ensure_view_witnesses(
        wallet_path,
        node_addr,
        &key.incoming_viewing_key(),
        Some(&key.nk),
        role.is_decoy(),
        view,
    )?;
    build_innocent_payment(
        &crate::cli_chain(),
        &key,
        &view,
        to,
        amount,
        memo.as_bytes(),
        fee,
        &clean,
    )
}

/// The recipient's side of an [`InnocentPayment`]: checks the Proof of Innocence against the
/// clean-deposit sets it accepts, checks the payment pays this wallet (`ivk`), then has the
/// network accept this very transaction with `submit`. Returns the notes received. Refused if
/// any check fails or the network refuses the transaction (for instance because the payer spent
/// the proven note in another payment).
pub fn accept_innocent_payment(
    chain: &ChainDomain,
    payment: &InnocentPayment,
    accepted_roots: &[Digest],
    ivk: &IncomingViewingKey,
    submit: impl FnOnce(&PoolTx) -> io::Result<NodeRpcResponse>,
) -> io::Result<Vec<Note>> {
    verify_pool_innocence(chain, &payment.tx, &payment.poi, accepted_roots)
        .map_err(|e| bad(format!("Proof of Innocence refused: {e}")))?;
    let received: Vec<Note> = payment
        .tx
        .outputs
        .iter()
        .filter_map(|o| ivk.decrypt(o))
        .collect();
    if received.is_empty() {
        return Err(bad("this payment pays someone else"));
    }
    match submit(&payment.tx)? {
        NodeRpcResponse::ContractReceipt { accepted: true, .. } => Ok(received),
        NodeRpcResponse::ContractReceipt { message, .. } => {
            Err(bad(format!("the network refused the payment: {message}")))
        }
        other => Err(bad(format!("unexpected response: {other:?}"))),
    }
}

/// [`accept_innocent_payment`] for this wallet, submitting through `node_addr`. `accepted_roots`
/// are the clean-deposit set roots the recipient accepts (32 bytes each, as published).
pub fn cli_pool_accept_innocent(
    wallet_path: &WalletFile,
    payment: &[u8],
    accepted_roots: &[[u8; 32]],
    node_addr: SocketAddr,
) -> io::Result<Vec<Note>> {
    let payment =
        InnocentPayment::from_bytes(payment).ok_or_else(|| bad("malformed pool payment"))?;
    let roots = accepted_roots
        .iter()
        .map(|r| digest_from_bytes(r))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| bad("malformed clean-deposit set root"))?;
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    accept_innocent_payment(
        &crate::cli_chain(),
        &payment,
        &roots,
        &key.incoming_viewing_key(),
        |tx| submit(node_addr, tx),
    )
}

// ============================================================================================== //
// Batched Parallel Multi-Input Consolidation (`[S5-C2]`)                                         //
// ============================================================================================== //

/// A single disjoint same-era `2 -> 1` consolidation pair planned for parallel proving &
/// submission in one epoch wave (`[S5-C2]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationPairPlan {
    pub era: u32,
    pub first: (Note, u64),
    pub second: (Note, u64),
    pub merged_value: u64,
}

/// Summary returned by [`consolidate_notes_batched`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationBatchReport {
    pub waves: usize,
    pub transactions_submitted: usize,
    pub notes_merged: usize,
    pub remaining_unspent_notes: usize,
}

/// Plans up to `max_pairs` disjoint same-era `2 -> 1` merge pairs from `view`'s unspent notes
/// that can all be proved and submitted **in parallel in a single epoch** (`[S5-C2]`).
///
/// Guarantees:
/// - Disjoint input positions (zero double-spend conflicts within a wave).
/// - Every pair belongs to the same note-tree era (`u64` global positions supported).
/// - Every merged output strictly obeys `0 < merged_value <= MAX_NOTE_VALUE`.
/// - Pair selection prefers smallest-first within each era when consolidating many dust/merchant
///   notes, or largest-safe-pair when `prefer_largest_first` is true.
pub fn plan_batched_consolidation(
    view: &PoolView,
    fee: Amount,
    max_pairs: usize,
    prefer_largest_first: bool,
) -> io::Result<Vec<ConsolidationPairPlan>> {
    let fee_u64 = to_pool_bits(fee.bits())?;
    let limit = max_pairs.max(1);
    let mut by_era: BTreeMap<u32, Vec<(Note, u64)>> = BTreeMap::new();
    for (n, p, s) in &view.notes {
        if *s == Some(false)
            && n.value > 0
            && let Some((era, _)) = split_global_position(*p)
        {
            by_era.entry(era).or_default().push((n.clone(), *p));
        }
    }

    let mut pairs = Vec::new();
    for (era, mut notes) in by_era {
        if notes.len() < 2 {
            continue;
        }
        if prefer_largest_first {
            notes.sort_by_key(|(n, _)| std::cmp::Reverse(n.value));
        } else {
            notes.sort_by_key(|(n, _)| n.value);
        }
        let mut used = vec![false; notes.len()];
        let mut i = 0usize;
        while i < notes.len() && pairs.len() < limit {
            if used[i] {
                i += 1;
                continue;
            }
            // Find the best partner `j > i` whose sum minus fee fits in `1..=MAX_NOTE_VALUE`.
            let mut partner = None;
            for j in (i + 1)..notes.len() {
                if used[j] {
                    continue;
                }
                let sum = u128::from(notes[i].0.value) + u128::from(notes[j].0.value);
                if let Some(net) = sum.checked_sub(u128::from(fee_u64))
                    && net > 0
                    && net <= u128::from(MAX_NOTE_VALUE)
                {
                    partner = Some((j, net as u64));
                    break;
                }
            }
            if let Some((j, merged_value)) = partner {
                used[i] = true;
                used[j] = true;
                pairs.push(ConsolidationPairPlan {
                    era,
                    first: notes[i].clone(),
                    second: notes[j].clone(),
                    merged_value,
                });
            }
            i += 1;
        }
        if pairs.len() >= limit {
            break;
        }
    }
    Ok(pairs)
}

/// Proves a batch of disjoint [`ConsolidationPairPlan`] transactions in parallel across CPU cores
/// using full 64-bit [`GlobalSpendInput`]s (`[S5-C2]`, `[S5-E1]`).
pub fn build_consolidation_wave_parallel(
    chain: &ChainDomain,
    key: &SpendingKey,
    view: &PoolView,
    pairs: &[ConsolidationPairPlan],
    fee: Amount,
) -> io::Result<Vec<PoolTx>> {
    let fee_u64 = to_pool_bits(fee.bits())?;
    let self_addr = key.tagged_address();
    let mut prepared = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let p0 = view.tree.path(pair.first.1).ok_or_else(|| {
            bad(format!(
                "note position {} missing Merkle authentication path",
                pair.first.1
            ))
        })?;
        let p1 = view.tree.path(pair.second.1).ok_or_else(|| {
            bad(format!(
                "note position {} missing Merkle authentication path",
                pair.second.1
            ))
        })?;
        let anchor = view.tree.root_for_era(pair.era);
        let inputs = vec![
            GlobalSpendInput {
                note: pair.first.0.clone(),
                global_position: pair.first.1,
                path: p0,
                ask: key.ask,
                nk: key.nk,
            },
            GlobalSpendInput {
                note: pair.second.0.clone(),
                global_position: pair.second.1,
                path: p1,
                ask: key.ask,
                nk: key.nk,
            },
        ];
        let out = new_note(&self_addr, pair.merged_value, b"merge")?;
        let prove_seed = entropy("XCR.WALLET.POOL.MERGE.V1");
        prepared.push((anchor, inputs, out, prove_seed));
    }

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 16)
        .min(prepared.len().max(1));
    if prepared.len() <= 1 || threads == 1 {
        return prepared
            .into_iter()
            .map(|(anchor, inputs, out, prove_seed)| {
                build_pool_tx_global(
                    chain,
                    anchor,
                    &inputs,
                    &[out],
                    fee_u64,
                    None,
                    None,
                    prove_seed,
                )
                .map_err(|e| bad(e.to_string()))
            })
            .collect();
    }

    let chunk_size = prepared.len().div_ceil(threads);
    let mut chunks: Vec<Vec<_>> = Vec::with_capacity(threads);
    let mut iter = prepared.into_iter();
    loop {
        let chunk: Vec<_> = iter.by_ref().take(chunk_size).collect();
        if chunk.is_empty() {
            break;
        }
        chunks.push(chunk);
    }

    std::thread::scope(|s| {
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|chunk| {
                s.spawn(move || {
                    chunk
                        .into_iter()
                        .map(|(anchor, inputs, out, prove_seed)| {
                            build_pool_tx_global(
                                chain,
                                anchor,
                                &inputs,
                                &[out],
                                fee_u64,
                                None,
                                None,
                                prove_seed,
                            )
                            .map_err(|e| bad(e.to_string()))
                        })
                        .collect::<io::Result<Vec<PoolTx>>>()
                })
            })
            .collect();
        let mut txs = Vec::with_capacity(pairs.len());
        for h in handles {
            let part = h.join().unwrap_or_else(|e| std::panic::resume_unwind(e))?;
            txs.extend(part);
        }
        Ok(txs)
    })
}

pub(crate) fn consolidate_notes_batched_for_key(
    chain: &ChainDomain,
    key: &SpendingKey,
    cache_path: Option<&Path>,
    fee: Amount,
    target_max_notes: usize,
    batch_size: usize,
    node_addr: SocketAddr,
) -> io::Result<(PoolView, ConsolidationBatchReport)> {
    let target = target_max_notes.max(1);
    let wave_limit = batch_size.clamp(1, DEFAULT_CONSOLIDATION_BATCH_TXS);
    let ivk = key.incoming_viewing_key();
    let mut view = scan_pool_with_options(
        node_addr,
        &ivk,
        Some(&key.nk),
        cache_path,
        &PoolScanOptions::standard(),
    )?;
    let mut waves = 0usize;
    let mut transactions_submitted = 0usize;
    let mut notes_merged = 0usize;

    loop {
        let unspent_count = view
            .notes
            .iter()
            .filter(|(_, _, s)| *s == Some(false))
            .count();
        if unspent_count <= target {
            break;
        }
        view = ensure_view_witnesses_at_cache(cache_path, node_addr, &ivk, Some(&key.nk), view)?;
        let pairs_needed = unspent_count.saturating_sub(target);
        let plan = plan_batched_consolidation(&view, fee, pairs_needed.min(wave_limit), false)?;
        if plan.is_empty() {
            break;
        }
        let txs = build_consolidation_wave_parallel(chain, key, &view, &plan, fee)?;
        waves += 1;
        let mut accepted_ids = Vec::with_capacity(txs.len());
        for tx in &txs {
            match submit(node_addr, tx)? {
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id,
                    ..
                } => {
                    accepted_ids.push(contract_id);
                    transactions_submitted += 1;
                    notes_merged += 2;
                }
                NodeRpcResponse::ContractReceipt { message, .. } => {
                    if accepted_ids.is_empty() {
                        return Err(bad(format!("note consolidation rejected: {message}")));
                    }
                    break;
                }
                other => {
                    return Err(bad(format!("unexpected consolidation response: {other:?}")));
                }
            }
        }
        for cid in accepted_ids {
            wait_pool_spend_settled(cid, node_addr, POOL_SETTLE_TIMEOUT)?;
        }
        view = scan_pool_with_options(
            node_addr,
            &ivk,
            Some(&key.nk),
            cache_path,
            &PoolScanOptions::standard(),
        )?;
    }

    let remaining_unspent_notes = view
        .notes
        .iter()
        .filter(|(_, _, s)| *s == Some(false))
        .count();
    let view = ensure_view_witnesses_at_cache(cache_path, node_addr, &ivk, Some(&key.nk), view)?;
    Ok((
        view,
        ConsolidationBatchReport {
            waves,
            transactions_submitted,
            notes_merged,
            remaining_unspent_notes,
        },
    ))
}

/// Consolidates a wallet's fragmented unspent shielded notes in parallel epoch waves
/// (up to `batch_size` disjoint `2 -> 1` merges per wave, collapsing 10,000 notes in
/// `O(log2(N))` waves instead of 6.94 days of sequential 1-per-epoch merges; `[S5-C2]`)
/// until at most `target_max_notes` unspent notes remain (or no more legal merges exist).
pub fn consolidate_notes_batched(
    wallet_path: &WalletFile,
    fee: Amount,
    target_max_notes: usize,
    batch_size: usize,
    node_addr: SocketAddr,
) -> io::Result<(PoolView, ConsolidationBatchReport)> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    let cache = (!role.is_decoy()).then(|| scan_cache_path(wallet_path));
    consolidate_notes_batched_for_key(
        &crate::cli_chain(),
        &key,
        cache.as_deref(),
        fee,
        target_max_notes,
        batch_size,
        node_addr,
    )
}

pub(crate) fn consolidate_until_covered_for_key(
    chain: &ChainDomain,
    key: &SpendingKey,
    cache_path: Option<&Path>,
    need: u128,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<PoolView> {
    let fee_u64 = to_pool_bits(fee.bits())?;
    let ivk = key.incoming_viewing_key();
    let mut view = scan_pool_with_options(
        node_addr,
        &ivk,
        Some(&key.nk),
        cache_path,
        &PoolScanOptions::standard(),
    )?;
    const MAX_CONSOLIDATION_WAVES: usize = 64;
    let mut waves = 0usize;
    while select_notes(&view, need).is_err() {
        waves += 1;
        if waves > MAX_CONSOLIDATION_WAVES {
            return Err(bad(
                "exceeded maximum note consolidation waves; retry after pending notes settle",
            ));
        }
        view = ensure_view_witnesses_at_cache(cache_path, node_addr, &ivk, Some(&key.nk), view)?;
        let total_unspent = view.unspent_value();
        let need_with_fee = need
            .checked_add(u128::from(fee_u64))
            .ok_or_else(|| bad("consolidation need + fee overflow"))?;
        if total_unspent < need_with_fee {
            return Err(bad(format!(
                "insufficient shielded pool balance: need {} (plus merge fee), total unspent is {}",
                Amount::from_bits(need).format_symbolic(),
                Amount::from_bits(total_unspent).format_symbolic(),
            )));
        }
        let plan = plan_batched_consolidation(&view, fee, DEFAULT_CONSOLIDATION_BATCH_TXS, true)?;
        if plan.is_empty() {
            return Err(bad(
                "unspent notes cannot be merged further (too small for fee or already at 60-bit per-note cap)",
            ));
        }
        let txs = build_consolidation_wave_parallel(chain, key, &view, &plan, fee)?;
        let mut accepted_ids = Vec::with_capacity(txs.len());
        for tx in &txs {
            match submit(node_addr, tx)? {
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id,
                    ..
                } => accepted_ids.push(contract_id),
                NodeRpcResponse::ContractReceipt { message, .. } => {
                    if accepted_ids.is_empty() {
                        return Err(bad(format!("note consolidation rejected: {message}")));
                    }
                    break;
                }
                other => {
                    return Err(bad(format!("unexpected consolidation response: {other:?}")));
                }
            }
        }
        for cid in accepted_ids {
            wait_pool_spend_settled(cid, node_addr, POOL_SETTLE_TIMEOUT)?;
        }
        view = scan_pool_with_options(
            node_addr,
            &ivk,
            Some(&key.nk),
            cache_path,
            &PoolScanOptions::standard(),
        )?;
    }
    ensure_view_witnesses_at_cache(cache_path, node_addr, &ivk, Some(&key.nk), view)
}

/// Automatically consolidates disjoint pairs of unspent shielded notes in parallel waves whenever
/// `need` cannot be covered by two same-era notes alone, until the largest two unspent notes in a
/// single era cover `need` (`[S5-E1]`, `[S5-C2]`).
pub fn consolidate_until_covered(
    wallet_path: &WalletFile,
    need: u128,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<PoolView> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    let cache = (!role.is_decoy()).then(|| scan_cache_path(wallet_path));
    consolidate_until_covered_for_key(
        &crate::cli_chain(),
        &key,
        cache.as_deref(),
        need,
        fee,
        node_addr,
    )
}

/// Sends `amount` privately to an `address/shielded:` address, auto-consolidating notes if needed
/// and sizing fees with [`xcr_state_transition::pq_pool::pq_pool_weight_min_fee_bits`] (`16 H-06`).
pub fn cli_pool_send(
    wallet_path: &WalletFile,
    to: &str,
    amount: Amount,
    memo: &str,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let shield_to = crate::recipient_shield::ShieldTo::text(to);
    crate::recipient_shield::gate(seed.as_bytes(), &shield_to, amount)?;
    let base_fee_bits = cli_pool_base_fee_bits(node_addr);
    let est_fee_bits = fee
        .bits()
        .max(cli_pool_min_fee_bits_for_len(96 * 1024, base_fee_bits));
    let est_fee = Amount::from_bits(est_fee_bits);
    let need = amount.bits().saturating_add(est_fee_bits);
    let view = consolidate_until_covered(wallet_path, need, est_fee, node_addr)?;
    let tx = build_pool_tx_with_weight_fee(base_fee_bits, fee, |eff_fee| {
        build_spend_tx(
            wallet_path,
            &view,
            Some((to, amount, memo.as_bytes())),
            None,
            eff_fee,
        )
    })?;
    let resp = submit(node_addr, &tx)?;
    if matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ) {
        crate::recipient_shield::remember_paid(seed.as_bytes(), &shield_to)?;
    }
    Ok(resp)
}

/// Unshields `amount` from the pool to a public Account, enforcing the new-recipient shield
/// whenever unshielding to a third-party address (`to != self_account_address`, `M-07`),
/// auto-consolidating notes if needed, and sizing fees with
/// [`xcr_state_transition::pq_pool::pq_pool_weight_min_fee_bits`] (`16 H-06`).
pub fn cli_pool_unshield(
    wallet_path: &WalletFile,
    to: Address,
    amount: Amount,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (self_addr, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let shield_to = crate::recipient_shield::ShieldTo {
        text: None,
        private: None,
        address: Some(to),
    };
    if to != self_addr {
        crate::recipient_shield::gate(seed.as_bytes(), &shield_to, amount)?;
    }
    let base_fee_bits = cli_pool_base_fee_bits(node_addr);
    let est_fee_bits = fee
        .bits()
        .max(cli_pool_min_fee_bits_for_len(96 * 1024, base_fee_bits));
    let est_fee = Amount::from_bits(est_fee_bits);
    let need = amount.bits().saturating_add(est_fee_bits);
    let view = consolidate_until_covered(wallet_path, need, est_fee, node_addr)?;
    let tx = build_pool_tx_with_weight_fee(base_fee_bits, fee, |eff_fee| {
        build_spend_tx(wallet_path, &view, None, Some((to, amount)), eff_fee)
    })?;
    let resp = submit(node_addr, &tx)?;
    if to != self_addr
        && matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        )
    {
        crate::recipient_shield::remember_paid(seed.as_bytes(), &shield_to)?;
    }
    Ok(resp)
}

/// Exports the restricted `xcrlegacy1_...` [`LegacySweepKey`] for an estate executor. Contains zero
/// `ask` spend secret: it can never spend while the owner is alive, and after Legacy finalization
/// can only route `100%` of shielded notes into the owner's finalized `LegacySplitPolicy`.
pub fn cli_pool_export_legacy_sweep_key(wallet_path: &WalletFile) -> io::Result<(Address, String)> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (account_addr, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let lsk = pool_spending_key(seed.as_bytes()).legacy_sweep_key();
    Ok((account_addr, lsk.to_uri()))
}

pub fn export_legacy_sweep_key_with_seed(seed: &[u8; 32]) -> (Address, String) {
    let (account_addr, _, _) = crate::key_change::resolve_active_account_for_seed(seed);
    let lsk = pool_spending_key(seed).legacy_sweep_key();
    (account_addr, lsk.to_uri())
}

/// Scans all unspent shielded notes belonging to `legacy_key_uri` (`xcrlegacy1_...`) across all
/// eras (`u64` global positions, `[S5-E1]`) and sweeps them in `1..=2`-note same-era STARK proofs
/// (`LegacySweepAir`) into `deceased_account`'s finalized on-chain `LegacySplitPolicy` percentage
/// router.
///
/// Reuses a single incremental `ScanCache` and `O(log N)` `GetPoolWitnesses` hydration across
/// all sweep rounds without any 256-round silent truncation cliff.
pub fn cli_pool_legacy_sweep(
    legacy_key_uri: &str,
    deceased_account: Address,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<Vec<(Amount, NodeRpcResponse)>> {
    legacy_sweep_for_chain(
        &crate::cli_chain(),
        legacy_key_uri,
        deceased_account,
        fee,
        node_addr,
    )
}

pub(crate) fn legacy_sweep_for_chain(
    chain: &ChainDomain,
    legacy_key_uri: &str,
    deceased_account: Address,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<Vec<(Amount, NodeRpcResponse)>> {
    let lsk = LegacySweepKey::from_uri(legacy_key_uri)
        .ok_or_else(|| bad("invalid `xcrlegacy1_...` LegacySweepKey URI"))?;
    let options = PoolScanOptions::standard();
    let base_fee_bits = cli_pool_base_fee_bits(node_addr);
    let mut results = Vec::new();
    let mut scan_cache = ScanCache::default();
    let mut prev_unspent_count: Option<usize> = None;

    loop {
        let had_cache = scan_cache.scanned_notes > 0;
        let (mut view, updated_cache, _) = match scan_to_tip(
            node_addr,
            &lsk.fvk.incoming,
            Some(&lsk.fvk.nk),
            scan_cache,
            None,
            &options,
        ) {
            Err(e) if had_cache && e.kind() == io::ErrorKind::InvalidData => scan_to_tip(
                node_addr,
                &lsk.fvk.incoming,
                Some(&lsk.fvk.nk),
                ScanCache::default(),
                None,
                &options,
            )?,
            other => other?,
        };
        scan_cache = updated_cache;
        let unspent_total = view
            .notes
            .iter()
            .filter(|(n, _, s)| *s == Some(false) && n.value > 0)
            .count();
        if unspent_total == 0 {
            break;
        }
        if prev_unspent_count.is_some_and(|prev| unspent_total >= prev) {
            return Err(bad(
                "legacy sweep made no progress across rounds; stopping to prevent infinite retry",
            ));
        }
        prev_unspent_count = Some(unspent_total);

        if !view.all_unspent_witnesses_ready() {
            let (hydrated, hydrated_cache) = hydrate_witnesses_for_spend(
                node_addr,
                &lsk.fvk.incoming,
                Some(&lsk.fvk.nk),
                scan_cache,
                None,
                Some(view),
            )?;
            view = hydrated;
            scan_cache = hydrated_cache;
        }

        // Group unspent notes by era so each `LegacySweep` transaction proves against one era root.
        let mut by_era: BTreeMap<u32, Vec<(Note, u64)>> = BTreeMap::new();
        for (n, p, s) in &view.notes {
            if *s == Some(false)
                && n.value > 0
                && let Some((era, _)) = split_global_position(*p)
            {
                by_era.entry(era).or_default().push((n.clone(), *p));
            }
        }
        let est_fee_bits = fee
            .bits()
            .max(cli_pool_min_fee_bits_for_len(96 * 1024, base_fee_bits));
        type EraSweepBatch = (u32, Vec<(Note, u64)>, u128);
        let mut chosen: Option<EraSweepBatch> = None;
        for (era, mut era_notes) in by_era {
            era_notes.sort_by_key(|(n, _)| std::cmp::Reverse(n.value));
            let batch: Vec<(Note, u64)> = era_notes.into_iter().take(2).collect();
            let batch_sum = batch
                .iter()
                .try_fold(0u128, |acc, (n, _)| acc.checked_add(u128::from(n.value)))
                .ok_or_else(|| bad("legacy sweep batch sum overflow"))?;
            if let Some(swept_bits) = batch_sum.checked_sub(est_fee_bits).filter(|&v| v > 0) {
                chosen = Some((era, batch, swept_bits));
                break;
            }
        }
        let Some((era, batch, _)) = chosen else {
            break;
        };

        let mut inputs = Vec::with_capacity(batch.len());
        let mut batch_sum = 0u128;
        for (note, pos) in &batch {
            batch_sum = batch_sum
                .checked_add(u128::from(note.value))
                .ok_or_else(|| bad("legacy sweep batch sum overflow"))?;
            let path = view
                .tree
                .path(*pos)
                .ok_or_else(|| bad(format!("note position {pos} missing Merkle path")))?;
            let (in_era, sweep_in) = LegacySweepInput::from_global_position(
                note.clone(),
                *pos,
                path,
                lsk.ak,
                lsk.fvk.nk,
                lsk.lsk,
            )
            .ok_or_else(|| bad(format!("note position {pos} exceeds maximum pool era")))?;
            if in_era != era {
                return Err(bad("legacy sweep era mismatch"));
            }
            inputs.push(sweep_in);
        }
        let tx = build_pool_tx_with_weight_fee(base_fee_bits, fee, |eff_fee| {
            let eff_fee_u64 = to_pool_bits(eff_fee.bits())?;
            if batch_sum <= u128::from(eff_fee_u64) {
                return Err(bad("legacy sweep batch does not cover weight-scaled fee"));
            }
            let dummy = new_note(&lsk.dummy_address(), 0, b"")?;
            build_legacy_sweep_pool_tx_in_era(
                chain,
                era,
                view.tree.root_for_era(era),
                deceased_account,
                &inputs,
                dummy,
                eff_fee_u64,
                entropy("XCR.WALLET.POOL.LEGACY_SWEEP.V1"),
            )
            .map_err(|e| bad(e.to_string()))
        })?;
        let swept_bits = batch_sum.saturating_sub(u128::from(tx.fee));
        let resp = submit(node_addr, &tx)?;
        let settled_id = match &resp {
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                ..
            } => Some(*contract_id),
            _ => None,
        };
        results.push((Amount::from_bits(swept_bits), resp));
        if let Some(cid) = settled_id {
            wait_pool_spend_settled(cid, node_addr, POOL_SETTLE_TIMEOUT)?;
        } else {
            break;
        }
    }
    Ok(results)
}

// ============================================================================================== //
// Retired-Era Unspent Note Revival (`SubmitEraMigrationRevival`, `[S5-E1]`)                      //
// ============================================================================================== //

/// Inputs required to revive an unspent cold-storage note from a retired shielded-pool era into
/// `active_era` (`[S5-E1]`).
#[derive(Clone, Debug)]
pub struct EraMigrationRevivalRequest {
    pub old_note: Note,
    /// Full 64-bit global note position in the retired era (`(source_era << 32) | local_idx`).
    pub retired_global_position: u64,
    /// Active pool era (`> source_era`) receiving the freshly re-emitted note.
    pub active_era: u32,
    /// Frozen note-commitment Merkle root of `source_era`.
    pub retired_era_note_root: Digest,
    /// Depth-32 Merkle inclusion path of `old_note.commitment()` in `retired_era_note_root`.
    pub note_merkle_path: Vec<Digest>,
    /// Compacted 128-bit sorted non-membership root of `source_era`'s spent nullifiers.
    pub retired_nullifier_root: Digest,
    /// Gap witness proving `old_note`'s retired spend nullifier is strictly outside the spent set.
    pub gap_witness: NullifierGapWitness,
    /// Optional recipient shielded address (defaults to the wallet's own tagged address).
    pub recipient: Option<ShieldedAddress>,
    /// Optional memo attached to the revived active-era note.
    pub memo: Vec<u8>,
}

/// Builds and STARK-proves a [`NodeRpcRequest::SubmitEraMigrationRevival`] reviving an unspent
/// note from a retired era into `req.active_era` (`[S5-E1]`), returning `(request, statement, proof)`.
pub fn build_era_migration_revival_request(
    chain: &ChainDomain,
    key: &SpendingKey,
    req: &EraMigrationRevivalRequest,
) -> io::Result<(
    NodeRpcRequest,
    EraMigrationRevivalStatement,
    EraMigrationRevivalProof,
)> {
    let (source_era, _) = split_global_position(req.retired_global_position)
        .ok_or_else(|| bad("retired_global_position exceeds maximum note era"))?;
    if req.active_era <= source_era {
        return Err(bad(format!(
            "active_era ({}) must exceed retired source_era ({source_era})",
            req.active_era
        )));
    }
    if req.old_note.asset_id != xcr_stark_circuits::pool::NATIVE_ASSET_ID {
        return Err(bad(
            "era migration revival currently supports native XCR notes (asset_id == 0)",
        ));
    }
    if req.note_merkle_path.len() != TREE_DEPTH {
        return Err(bad(format!(
            "note_merkle_path must have length {TREE_DEPTH}"
        )));
    }
    let old_nf = nullifier_global(
        &req.old_note.commitment(),
        &key.nk,
        req.retired_global_position,
    )
    .ok_or_else(|| bad("retired_global_position exceeds maximum note era"))?;
    let revival_nf = compute_revival_nullifier(&old_nf, u64::from(source_era));
    let nullifier = Hash32(digest_bytes(&revival_nf));
    let archive_root = Hash32(digest_bytes(&req.retired_nullifier_root));
    let recip = req
        .recipient
        .clone()
        .unwrap_or_else(|| key.tagged_address());
    let (new_note, new_enc) = new_note(&recip, req.old_note.value, &req.memo)?;
    let new_encrypted_note = note_bytes(&new_enc);
    let nonce = entropy("XCR.WALLET.POOL.ERA_REVIVAL.NONCE.V1");
    let tx_id = domain_hash(
        "XCR.WALLET.POOL.ERA_REVIVAL.TXID.V1",
        &[
            &source_era.to_le_bytes(),
            &req.retired_global_position.to_le_bytes(),
            nullifier.as_bytes(),
            archive_root.as_bytes(),
            &new_encrypted_note,
            &nonce,
        ],
    );
    let fee = Amount::ZERO;
    let binding = xcr_stark_circuits::era_migration_revival_binding(
        chain,
        &tx_id,
        source_era,
        req.retired_global_position,
        &nullifier,
        &archive_root,
        &new_encrypted_note,
        fee,
    );
    let statement = EraMigrationRevivalStatement {
        retired_era: u64::from(source_era),
        active_era: u64::from(req.active_era),
        retired_era_note_root: req.retired_era_note_root,
        retired_nullifier_root: req.retired_nullifier_root,
        asset_id: Hash32(req.old_note.asset_id),
        revival_nullifier: revival_nf,
        new_commitment: new_note.commitment(),
        binding,
    };
    let witness = EraMigrationRevivalWitness {
        old_note: req.old_note.clone(),
        retired_global_position: req.retired_global_position,
        note_merkle_path: req.note_merkle_path.clone(),
        ask: key.ask,
        nk: key.nk,
        gap_witness: req.gap_witness.clone(),
        new_note,
    };
    let proof = prove_era_migration_revival_pq128(
        &statement,
        &witness,
        entropy("XCR.WALLET.POOL.ERA_REVIVAL.PROVE.V1"),
    )
    .map_err(|e| bad(format!("era migration revival proof failed: {e}")))?;
    let revival_proof_bytes = proof.to_bytes();
    if revival_proof_bytes.len() > MAX_ERA_REVIVAL_PROOF_BYTES {
        return Err(bad("era migration revival proof exceeds wire limit"));
    }
    let rpc = NodeRpcRequest::SubmitEraMigrationRevival {
        tx_id,
        source_era,
        note_position: req.retired_global_position,
        nullifier,
        archive_root,
        revival_proof_bytes,
        new_encrypted_note,
        fee,
    };
    Ok((rpc, statement, proof))
}

/// Builds, proves, and submits a retired-era unspent note revival (`SubmitEraMigrationRevival`)
/// to `node_addr` (`[S5-E1]`).
pub fn revive_retired_era_note(
    wallet_path: &WalletFile,
    req: &EraMigrationRevivalRequest,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    let (rpc, _, _) = build_era_migration_revival_request(&crate::cli_chain(), &key, req)?;
    rpc_call(node_addr, &rpc, POOL_RPC_TIMEOUT)
}

// ============================================================================================== //
// Suite `0x03` Emergency Pool Exit (`SubmitEmergencyPoolExit`, `[S5-E1]`)                        //
// ============================================================================================== //

/// Encodes `(statement, proof)` into the canonical `SubmitEmergencyPoolExit::exit_proof_bytes`
/// wire payload by delegating to `xcr_state_transition::pq_pool::encode_emergency_exit_payload`.
pub fn encode_emergency_exit_payload(
    statement: &EmergencyExitStatement,
    proof: &EmergencyExitProof,
) -> io::Result<Vec<u8>> {
    let out = xcr_state_transition::pq_pool::encode_emergency_exit_payload(statement, proof)
        .map_err(bad)?;
    if out.len() > MAX_EMERGENCY_EXIT_PROOF_BYTES {
        return Err(bad(
            "emergency exit payload exceeds MAX_EMERGENCY_EXIT_PROOF_BYTES",
        ));
    }
    Ok(out)
}

/// Inputs required to execute a Year-200 Suite `0x03` (`M31/QM31` + `SHAKE256-384`) emergency
/// shielded-pool exit to a transparent L1 [`Address`] (`[S5-E1]`).
#[derive(Clone, Debug)]
pub struct EmergencyPoolExitRequest {
    pub sunset: TurnstileSunsetCondition,
    /// Full 64-bit global note position (`u64`, supports Era-1+ positions `>= 2^32`).
    pub global_position: u64,
    /// Exact gross note value (`amount + fee`).
    pub note_value: u64,
    /// Native L1 asset id (`Hash32::ZERO` = native XCR).
    pub asset_id: Hash32,
    /// Transparent L1 recipient address receiving `note_value - fee`.
    pub recipient: Address,
    /// Fee deducted from `note_value`.
    pub fee: Amount,
    /// Transparent commitment opening (`Suite03BackupRoot` or `TransparentRpoSunsetOpening`).
    pub opening: EmergencyExitOpening,
}

/// Builds and proves a Suite `0x03` (`M31/QM31` + `SHAKE256-384`) [`NodeRpcRequest::SubmitEmergencyPoolExit`]
/// from `wallet_seed` (`[S5-E1]`, `CR-10`), returning `(request, statement, proof)`.
///
/// Branches on `req.opening`:
/// - Mode A (`Suite03BackupRoot`): derives `(ask_m31, nk_m31)` via [`derive_emergency_m31_keys`].
/// - Mode B (`TransparentRpoSunsetOpening`): deterministically derives `nk_m31` via
///   [`derive_rpo_sunset_nk_m31`] bound to `(spend_nullifier_rpo, cm, global_position, frozen_rpo_era)`
///   and generates the Suite-`0x02` `ask_auth_proof` from the wallet's RPO spending key `ask` so
///   the resulting request passes `xcr_state_transition::pq_pool::submit_emergency_pool_exit`.
pub fn build_emergency_pool_exit_request(
    chain: &ChainDomain,
    wallet_seed: &[u8; 32],
    req: &EmergencyPoolExitRequest,
) -> io::Result<(NodeRpcRequest, EmergencyExitStatement, EmergencyExitProof)> {
    build_emergency_pool_exit_request_with_params(chain, wallet_seed, req, &M31_BACKUP_PARAMS)
}

/// Like [`build_emergency_pool_exit_request`] with explicit Suite-`0x03` / Mode-B STARK parameters.
pub fn build_emergency_pool_exit_request_with_params(
    chain: &ChainDomain,
    wallet_seed: &[u8; 32],
    req: &EmergencyPoolExitRequest,
    params: &xcr_stark::StarkParams,
) -> io::Result<(NodeRpcRequest, EmergencyExitStatement, EmergencyExitProof)> {
    let (era, _) = split_global_position(req.global_position)
        .ok_or_else(|| bad("emergency exit global_position exceeds maximum note era"))?;
    if req.note_value == 0 || req.note_value > MAX_NOTE_VALUE {
        return Err(bad("emergency exit note_value out of range"));
    }

    let (ask_m31, default_nk_m31) = derive_emergency_m31_keys(wallet_seed);
    let (nk_m31, rpo_ask_for_mode_b) = match &req.opening {
        EmergencyExitOpening::Suite03BackupRoot { .. } => (default_nk_m31, None),
        EmergencyExitOpening::TransparentRpoSunsetOpening {
            ak_rpo,
            nkc_rpo,
            r_rpo,
            diversifier,
            spend_nullifier_rpo,
            ..
        } => {
            let spending_key = pool_spending_key(wallet_seed);
            if spend_auth_key(&spending_key.ask) != *ak_rpo {
                return Err(bad(
                    "Mode-B emergency exit ak_rpo does not match wallet RPO spending key",
                ));
            }
            let base_owner = owner_of(ak_rpo, nkc_rpo);
            let owner_rpo = diversify_owner(&base_owner, diversifier);
            let cm = note_commitment_with_asset(&owner_rpo, req.note_value, r_rpo, &req.asset_id);
            let derived_nk_m31 = derive_rpo_sunset_nk_m31(
                spend_nullifier_rpo,
                &cm,
                req.global_position,
                req.sunset.frozen_rpo_era,
            );
            (derived_nk_m31, Some(spending_key.ask))
        }
    };

    let owner_m31 = m31_owner_commitment(&ask_m31, &nk_m31);
    let exit_nullifier_m31 =
        m31_exit_nullifier(&nk_m31, req.global_position, req.note_value, &req.asset_id);
    let nullifier = Hash32(m31_digest_to_bytes(&exit_nullifier_m31));

    // Consensus (`DA-P4-MED-03`) permits zero-fee sunset exits (`fee == 0`), while any paid
    // emergency exit MUST meet `weight_scaled_fee(MIN_BASE_FEE_BITS, &rpc)`. Deduplicated FRI
    // Merkle openings vary by a few 512-byte weight units across random Fiat-Shamir queries, so
    // iterate up to 8 times and add a 2-unit headroom on auto-bump when the note value allows.
    let mut effective_fee = req.fee;
    for _ in 0..8 {
        let amount_bits = u128::from(req.note_value)
            .checked_sub(effective_fee.bits())
            .filter(|&v| v > 0)
            .ok_or_else(|| bad("emergency exit note_value must strictly exceed fee"))?;
        let amount = Amount::from_bits(amount_bits);
        let nonce = entropy("XCR.WALLET.POOL.EMERGENCY_EXIT.NONCE.V1");
        let tx_id = domain_hash(
            "XCR.WALLET.POOL.EMERGENCY_EXIT.TXID.V1",
            &[
                &era.to_le_bytes(),
                &req.global_position.to_le_bytes(),
                nullifier.as_bytes(),
                req.recipient.as_bytes(),
                &amount.bits().to_le_bytes(),
                &effective_fee.bits().to_le_bytes(),
                &nonce,
            ],
        );
        let binding = xcr_stark_circuits::emergency_exit_binding(
            chain,
            &tx_id,
            era,
            req.global_position,
            &nullifier,
            &req.recipient,
            amount,
            effective_fee,
        );
        let mut statement = EmergencyExitStatement {
            sunset: req.sunset,
            global_position: req.global_position,
            value: req.note_value,
            asset_id: req.asset_id,
            recipient: req.recipient,
            owner_m31,
            exit_nullifier_m31,
            opening: req.opening.clone(),
            binding,
        };
        if let Some(ask_rpo) = rpo_ask_for_mode_b {
            let ask_auth_proof = prove_rpo_sunset_ask_auth(
                &ask_rpo,
                &statement,
                params,
                entropy("XCR.WALLET.POOL.EMERGENCY_EXIT.PROVE.V1"),
            )
            .map_err(|e| bad(format!("Mode-B RPO ask_auth_proof failed: {e}")))?;
            if let EmergencyExitOpening::TransparentRpoSunsetOpening {
                ask_auth_proof: ref mut slot,
                ..
            } = statement.opening
            {
                *slot = ask_auth_proof;
            }
        }
        let witness = EmergencyExitWitness { ask_m31, nk_m31 };
        let proof = prove_emergency_exit_with_params(
            &statement,
            &witness,
            params,
            entropy("XCR.WALLET.POOL.EMERGENCY_EXIT.PROVE.V1"),
        )
        .map_err(|e| bad(format!("Suite 0x03 emergency exit proof failed: {e}")))?;
        let exit_proof_bytes = encode_emergency_exit_payload(&statement, &proof)?;
        let rpc = NodeRpcRequest::SubmitEmergencyPoolExit {
            tx_id,
            proof_suite_id: xcr_stark::PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
            era,
            note_position: req.global_position,
            nullifier,
            recipient: req.recipient,
            amount,
            fee: effective_fee,
            exit_proof_bytes,
        };
        if effective_fee.is_zero() {
            return Ok((rpc, statement, proof));
        }
        let min_needed = crate::helpers::weight_scaled_fee(xcr_primitives::MIN_BASE_FEE_BITS, &rpc);
        if effective_fee >= min_needed {
            return Ok((rpc, statement, proof));
        }
        let headroom = xcr_primitives::MIN_BASE_FEE_BITS.saturating_mul(2);
        let bumped_bits = min_needed.bits().saturating_add(headroom);
        effective_fee = if bumped_bits < u128::from(req.note_value) {
            Amount::from_bits(bumped_bits)
        } else {
            min_needed
        };
    }
    Err(bad(
        "emergency pool exit fee did not converge to weight-scaled minimum",
    ))
}

/// Builds, proves (under Suite `0x03`), and submits an emergency shielded-pool exit
/// (`NodeRpcRequest::SubmitEmergencyPoolExit`) to `node_addr` (`[S5-E1]`).
pub fn emergency_exit_pool_note(
    wallet_path: &WalletFile,
    req: &EmergencyPoolExitRequest,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let (rpc, _, _) = build_emergency_pool_exit_request(&crate::cli_chain(), seed.as_bytes(), req)?;
    rpc_call(node_addr, &rpc, POOL_RPC_TIMEOUT)
}

/// Submits an already-built transaction (for tests and offline signing).
pub fn cli_pool_submit(tx: &PoolTx, node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    submit(node_addr, tx)
}

/// A clean-set publisher's side of an [`InnocentPayment`] (`docs/ZK_COMPLIANCE.md` §4 item 6):
/// checks the proofs against the roots `set` has published, has the network accept this very
/// transaction with `submit`, verifies that the receipt's settled `contract_id` matches
/// `payment.tx.tx_id(chain)`, and carries the payment's outputs forward into `output_era`
/// (`16 H-06`, supporting cross-era migration spends where `output_era >= payment.tx.era`).
pub fn admit_innocent_payment_in_era(
    chain: &ChainDomain,
    set: &mut CleanSet,
    payment: &InnocentPayment,
    expected_anchor: &Digest,
    output_era: u32,
    submit: impl FnOnce(&PoolTx) -> io::Result<NodeRpcResponse>,
    era_pool: impl FnOnce() -> io::Result<Vec<Digest>>,
) -> io::Result<usize> {
    verify_pool_innocence(chain, &payment.tx, &payment.poi, set.roots())
        .map_err(|e| bad(format!("Proof of Innocence refused: {e}")))?;
    let settled_tx_id = match submit(&payment.tx)? {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            ..
        } => contract_id,
        NodeRpcResponse::ContractReceipt { message, .. } => {
            return Err(bad(format!("the network refused the payment: {message}")));
        }
        other => return Err(bad(format!("unexpected response: {other:?}"))),
    };
    set.carry_forward(
        chain,
        &payment.tx,
        &payment.poi,
        expected_anchor,
        &settled_tx_id,
        output_era,
        &era_pool()?,
    )
    .map_err(|e| bad(format!("not carried forward: {e}")))
}

/// Same-era convenience wrapper over [`admit_innocent_payment_in_era`] using `payment.tx.root`
/// as `expected_anchor` and `payment.tx.era` as `output_era`.
pub fn admit_innocent_payment(
    chain: &ChainDomain,
    set: &mut CleanSet,
    payment: &InnocentPayment,
    submit: impl FnOnce(&PoolTx) -> io::Result<NodeRpcResponse>,
    pool: impl FnOnce() -> io::Result<Vec<Digest>>,
) -> io::Result<usize> {
    admit_innocent_payment_in_era(
        chain,
        set,
        payment,
        &payment.tx.root,
        payment.tx.era,
        submit,
        pool,
    )
}

/// Fetches the active note-tree era's commitments `(active_era, era_commitments)` starting at
/// `active_era << TREE_DEPTH` so carry-forward & clean-set publishers keep working seamlessly
/// across Era-1+ rollovers (`pos >= 2^32`, `16 H-06`).
pub fn fetch_active_era_commitments(node_addr: SocketAddr) -> io::Result<(u32, Vec<Digest>)> {
    let mut ch = PersistentRpcChannel::connect(node_addr)?;
    let (tip_total, _, tip_root) = fetch_pool_tip_meta_on_channel(&mut ch, 0)?;
    if tip_total == 0 {
        if digest_bytes(&IncrementalFrontier::default().root()) != tip_root {
            return Err(bad("node returned an inconsistent empty pool root"));
        }
        return Ok((0, Vec::new()));
    }
    let active_era = ((tip_total - 1) >> TREE_DEPTH) as u32;
    let era_start = u64::from(active_era) << TREE_DEPTH;
    let mut frontier = IncrementalFrontier::default();
    let mut out = Vec::new();
    let mut expected_total: Option<u64> = Some(tip_total);
    loop {
        let start = era_start
            .checked_add(out.len() as u64)
            .ok_or_else(|| bad("era note offset overflow"))?;
        let resp = ch.call(
            &NodeRpcRequest::GetPqPoolNotes { start_index: start },
            POOL_RPC_TIMEOUT,
        )?;
        let NodeRpcResponse::PqPoolNotes {
            total_notes,
            notes,
            root,
            ..
        } = resp
        else {
            return Err(bad(format!("unexpected node response: {resp:?}")));
        };
        if let Some(prev_total) = expected_total
            && total_notes < prev_total
        {
            return Err(bad("node shrank total_notes mid-scan"));
        }
        expected_total = Some(total_notes);
        if notes.is_empty() {
            if start != total_notes || digest_bytes(&frontier.root()) != root {
                return Err(bad("node returned an inconsistent note listing"));
            }
            return Ok((active_era, out));
        }
        let next_len = start
            .checked_add(notes.len() as u64)
            .ok_or_else(|| bad("pool note count overflow"))?;
        if next_len > total_notes {
            return Err(bad("node returned more notes than declared total_notes"));
        }
        for raw in &notes {
            let cm = note_from_bytes(raw)
                .ok_or_else(|| bad("malformed note from node"))?
                .cm;
            let _ = frontier.append(cm, &mut [], false);
            out.push(cm);
        }
    }
}

/// Every note commitment in the active pool era, in order, checked against the node's root using
/// an `O(log N)` [`IncrementalFrontier`] over a `PersistentRpcChannel`.
pub fn fetch_pool_commitments(node_addr: SocketAddr) -> io::Result<Vec<Digest>> {
    fetch_active_era_commitments(node_addr).map(|(_, cms)| cms)
}

/// [`admit_innocent_payment_in_era`] for the clean set saved at `set_path`, through `node_addr`;
/// resolves the live active output era dynamically so cross-era migration spends carry forward
/// cleanly (`16 H-06`), and saves the set if anything was added.
pub fn cli_pool_carry_forward(
    set_path: &Path,
    payment: &[u8],
    node_addr: SocketAddr,
) -> io::Result<(usize, Digest)> {
    let mut set =
        CleanSet::from_bytes(&fs::read(set_path)?).ok_or_else(|| bad("malformed clean set"))?;
    let payment =
        InnocentPayment::from_bytes(payment).ok_or_else(|| bad("malformed pool payment"))?;
    verify_pool_innocence(&crate::cli_chain(), &payment.tx, &payment.poi, set.roots())
        .map_err(|e| bad(format!("Proof of Innocence refused: {e}")))?;
    let receipt = submit(node_addr, &payment.tx)?;
    let settled_tx_id = match receipt {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            ..
        } => contract_id,
        NodeRpcResponse::ContractReceipt { message, .. } => {
            return Err(bad(format!("the network refused the payment: {message}")));
        }
        other => return Err(bad(format!("unexpected response: {other:?}"))),
    };
    let (active_era, era_cms) = fetch_active_era_commitments(node_addr)?;
    let output_era = active_era.max(payment.tx.era);
    let added = set
        .carry_forward(
            &crate::cli_chain(),
            &payment.tx,
            &payment.poi,
            &payment.tx.root,
            &settled_tx_id,
            output_era,
            &era_cms,
        )
        .map_err(|e| bad(format!("not carried forward: {e}")))?;
    if added > 0 {
        xcr_sdk::owner_only::write_owner_only_file(set_path, &set.to_bytes())?;
    }
    Ok((added, set.root()))
}

#[cfg(test)]
mod scan_cache_tests {
    use super::*;

    #[test]
    fn scan_cache_round_trips_and_only_opens_with_its_key() {
        let key = SpendingKey::from_seed(&[4; 32]);
        let other = SpendingKey::from_seed(&[5; 32]);
        let mut frontier = IncrementalFrontier::default();
        let mut witnesses = Vec::new();
        for i in 0..3u64 {
            let cm = [Fp::new(i + 1); 4];
            let (_, w) = frontier.append(cm, &mut witnesses, i == 1);
            if let Some(w) = w {
                witnesses.push(w);
            }
        }
        let mut cache = ScanCache {
            scanned_notes: 3,
            birthday_epoch: Some(42),
            birthday_start_index: 1,
            last_root: Some(digest_bytes(&frontier.root())),
            frontier,
            era_roots: BTreeMap::new(),
            own: vec![OwnedNoteCache::new(
                1,
                vec![9; 40],
                Some(witnesses[0].clone()),
            )],
            pos_index: HashMap::new(),
            cm_index: HashMap::new(),
        };
        cache.rebuild_indices();
        let dir = std::env::temp_dir().join(format!("xcr_scan_cache_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.poolcache");
        cache.save(&path, &key.incoming_viewing_key()).unwrap();
        assert!(EncryptedSegmentedLog::has_segments(&path));
        assert_eq!(
            ScanCache::load(&path, &key.incoming_viewing_key()),
            Some(cache.clone())
        );
        assert_eq!(ScanCache::load(&path, &other.incoming_viewing_key()), None);
        // The rolling segment file reveals nothing in clear, and any change to it is refused.
        let seg0 = dir.join("w.poolcache.seg.000000");
        let mut bytes = fs::read(&seg0).unwrap();
        assert!(!bytes.windows(32).any(|w| w == [9u8; 32]));
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        xcr_sdk::owner_only::write_owner_only_file(&seg0, &bytes).unwrap();
        assert_eq!(ScanCache::load(&path, &key.incoming_viewing_key()), None);

        // Legacy monolithic `XCRSC02\0` file loads and auto-migrates onto segmented storage cleanly.
        let legacy_path = dir.join("legacy.poolcache");
        cache
            .save_legacy_monolithic(&legacy_path, &key.incoming_viewing_key())
            .unwrap();
        assert!(!EncryptedSegmentedLog::has_segments(&legacy_path));
        let expected_legacy = ScanCache {
            birthday_epoch: None,
            birthday_start_index: 0,
            ..cache.clone()
        };
        assert_eq!(
            ScanCache::load(&legacy_path, &key.incoming_viewing_key()),
            Some(expected_legacy)
        );
        cache
            .append_incremental(&legacy_path, &key.incoming_viewing_key(), &[], &[], &[])
            .unwrap();
        assert!(EncryptedSegmentedLog::has_segments(&legacy_path));
        assert!(!legacy_path.exists());
        assert_eq!(
            ScanCache::load(&legacy_path, &key.incoming_viewing_key()),
            Some(cache)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_cache_migrates_legacy_v1_and_supports_u64_positions_beyond_u32() {
        // Legacy V1 blob (3 commitments, 1 own note at pos 1).
        let cms: Vec<Digest> = (0..3u64).map(|i| [Fp::new(i + 11); 4]).collect();
        let mut v1 = Vec::new();
        v1.extend_from_slice(&(cms.len() as u32).to_le_bytes());
        for cm in &cms {
            v1.extend_from_slice(&digest_bytes(cm));
        }
        v1.extend_from_slice(&1u32.to_le_bytes());
        v1.extend_from_slice(&1u32.to_le_bytes());
        v1.extend_from_slice(&5u32.to_le_bytes());
        v1.extend_from_slice(&[0xaa; 5]);

        let migrated = ScanCache::decode(&v1).expect("legacy V1 cache must decode");
        assert_eq!(migrated.scanned_notes, 3);
        assert_eq!(migrated.frontier.len(), 3);
        assert_eq!(migrated.own.len(), 1);
        assert_eq!(migrated.own[0].pos, 1u64);
        let mut full = NoteTree::new();
        for cm in &cms {
            full.append(*cm).unwrap();
        }
        assert_eq!(migrated.frontier.root(), full.root());
        let w = migrated.own[0].witness.as_ref().unwrap();
        assert_eq!(migrated.frontier.path_for(w), full.path(1));

        // High 64-bit position (> u32::MAX) round-trips without silent u32 truncation.
        let high_pos: u64 = 5_000_000_000u64;
        let mut high_cache = ScanCache {
            scanned_notes: high_pos + 10,
            birthday_epoch: None,
            birthday_start_index: 0,
            last_root: Some([0x77; 32]),
            frontier: IncrementalFrontier {
                len: high_pos + 10,
                filled: [EMPTY_DIGEST; TREE_DEPTH],
            },
            era_roots: BTreeMap::new(),
            own: vec![OwnedNoteCache::new(high_pos, vec![1, 2, 3, 4], None)],
            pos_index: HashMap::new(),
            cm_index: HashMap::new(),
        };
        high_cache.rebuild_indices();
        let encoded = high_cache.encode();
        let decoded = ScanCache::decode(&encoded).expect("high u64 cache decodes");
        assert_eq!(decoded, high_cache);
        assert_eq!(decoded.own[0].pos, high_pos);
    }

    #[test]
    fn incremental_frontier_matches_full_note_tree_for_every_leaf_and_stays_compact() {
        let mut full = NoteTree::new();
        let mut frontier = IncrementalFrontier::default();
        let mut witnesses = Vec::new();
        let mut map_frontier = IncrementalFrontier::default();
        let mut witness_map: BTreeMap<u64, IncrementalWitness> = BTreeMap::new();
        let mut leaves = Vec::new();
        // Track a mix of even, odd, power-of-2 boundary, and tail owned leaves across 130 notes.
        let owned_set: BTreeSet<u64> = [0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 99, 127, 128]
            .into_iter()
            .collect();
        for i in 0..130u64 {
            let cm = [
                Fp::new(i * 17 + 1),
                Fp::new(i * 31 + 3),
                Fp::new(i + 5),
                Fp::new(9),
            ];
            let p_full = full.append(cm).unwrap();
            let (p_inc, maybe_w) = frontier.append(cm, &mut witnesses, owned_set.contains(&i));
            let p_map = map_frontier.append_with_map(cm, &mut witness_map, owned_set.contains(&i));
            assert_eq!(p_inc, p_full);
            assert_eq!(p_map, p_full);
            if let Some(w) = maybe_w {
                witnesses.push(w);
            }
            leaves.push(cm);
            assert_eq!(frontier.root(), full.root());
            assert_eq!(map_frontier.root(), full.root());
            for w in &witnesses {
                let inc_path = frontier.path_for(w).unwrap();
                let map_path = map_frontier
                    .path_for(witness_map.get(&w.pos).unwrap())
                    .unwrap();
                let full_path = full.path(w.pos).unwrap();
                assert_eq!(inc_path, full_path);
                assert_eq!(map_path, full_path);
                assert_eq!(
                    xcr_stark_circuits::pool::root_from_path_u64(
                        &leaves[w.pos as usize],
                        w.pos,
                        &inc_path
                    ),
                    frontier.root()
                );
            }
        }
        // Cache encoded size is O(log N) + O(owned), never O(total_notes * 32).
        let mut cache = ScanCache {
            scanned_notes: frontier.len(),
            birthday_epoch: None,
            birthday_start_index: 0,
            last_root: Some(digest_bytes(&frontier.root())),
            frontier,
            era_roots: BTreeMap::new(),
            own: vec![OwnedNoteCache::new(
                0,
                vec![0xaa; 32],
                Some(witnesses[0].clone()),
            )],
            pos_index: HashMap::new(),
            cm_index: HashMap::new(),
        };
        cache.rebuild_indices();
        assert!(cache.encode().len() < 2_500);
    }

    #[test]
    fn era1_note_beyond_u32_max_builds_and_verifies_pool_tx_cleanly() {
        let chain = ChainDomain::new("xcr-wallet-era1-test", Hash32([0xe1; 32]));
        let alice = SpendingKey::from_seed(&[0x11; 32]);
        let bob = SpendingKey::from_seed(&[0x22; 32]);
        let (note, enc) =
            create_note(&alice.tagged_address(), 50_000, b"era1", &[0x33; 32]).unwrap();

        // Global position `5_000_000_000` sits squarely in Era 1 (`> u32::MAX = 4_294_967_295`).
        let era1_pos: u64 = 5_000_000_000;
        let (era, local_idx) = split_global_position(era1_pos).unwrap();
        assert_eq!(era, 1);
        assert!(era1_pos > u64::from(u32::MAX));

        // Build a valid depth-32 path for `local_idx` inside Era 1 (with empty sibling subtrees).
        let siblings: Vec<Digest> = empty_roots()[..TREE_DEPTH].to_vec();
        let era1_root = root_from_path_u64(&enc.cm, u64::from(local_idx), &siblings);
        let mut direct_paths = BTreeMap::new();
        direct_paths.insert(era1_pos, siblings);
        let tree =
            PoolTreeView::from_verified_witnesses(era1_pos + 1, era, era1_root, direct_paths);
        let view = PoolView {
            tree,
            pool_balance: Amount::from_bits(50_000),
            notes: vec![(note.clone(), era1_pos, Some(false))],
        };
        let tx = build_spend_tx_for_picked(
            &chain,
            &alice,
            &view,
            &[(note, era1_pos)],
            Some((
                &address_to_uri(&bob.tagged_address()),
                Amount::from_bits(40_000),
                b"hi",
            )),
            None,
            Amount::from_bits(1_000),
        )
        .expect("Era-1 note spend beyond u32::MAX must succeed");
        assert_eq!(tx.era, 1);
        assert_eq!(tx.root, era1_root);
        let expected_nf = nullifier_global(&enc.cm, &alice.nk, era1_pos).unwrap();
        assert_eq!(tx.nullifiers, vec![expected_nf]);
        assert_eq!(
            view.match_own_spend_global(&alice.full_viewing_key(), &expected_nf),
            Some(era1_pos)
        );
        tx.verify_proof(&chain)
            .expect("Era-1 PoolTx STARK proof must verify");
    }

    #[test]
    fn get_pool_witnesses_rpc_hydrates_and_rejects_tampered_siblings() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let alice = SpendingKey::from_seed(&[0x41; 32]);
        let (note, enc) = create_note(&alice.tagged_address(), 12_345, b"", &[0x44; 32]).unwrap();
        let era1_pos: u64 = 5_000_000_000;
        let (era, local_idx) = split_global_position(era1_pos).unwrap();
        let siblings: Vec<Digest> = empty_roots()[..TREE_DEPTH].to_vec();
        let era1_root = root_from_path_u64(&enc.cm, u64::from(local_idx), &siblings);
        let sib_hashes: Vec<Hash32> = siblings.iter().map(|d| Hash32(digest_bytes(d))).collect();
        let cm_hash = Hash32(digest_bytes(&enc.cm));

        let tamper = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let mut ep = DatagramEndpoint::bind_loopback(0xc210, Duration::from_millis(100)).unwrap();
        let server_addr = ep.local_addr();
        let tamper_bg = Arc::clone(&tamper);
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetPoolWitnesses { positions, .. } => {
                        let mut bad_sibs = sib_hashes.clone();
                        if tamper_bg.load(Ordering::Relaxed) {
                            bad_sibs[0].0[0] ^= 0xff;
                        }
                        NodeRpcResponse::PoolWitnesses {
                            era,
                            root: digest_bytes(&era1_root),
                            total_notes: era1_pos + 1,
                            witnesses: positions
                                .into_iter()
                                .map(|p| (p, cm_hash, bad_sibs.clone()))
                                .collect(),
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let expected_cms = HashMap::from([(era1_pos, digest_bytes(&note.commitment()))]);
        let batch = fetch_pool_witnesses(server_addr, &[era1_pos], Some(era), Some(&expected_cms))
            .expect("valid GetPoolWitnesses must verify");
        assert_eq!(batch.era, era);
        assert_eq!(batch.root, era1_root);
        assert_eq!(batch.paths.get(&era1_pos), Some(&siblings));

        // Tampering any sibling digest MUST be rejected locally by `root_from_path_u64`.
        tamper.store(true, Ordering::Relaxed);
        let err = fetch_pool_witnesses(server_addr, &[era1_pos], Some(era), Some(&expected_cms))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn segmented_pool_cache_exceeds_16_mib_across_rolling_segments_with_o1_append() {
        let key = SpendingKey::from_seed(&[0x77; 32]);
        let ivk = key.incoming_viewing_key();
        let dir = std::env::temp_dir().join(format!(
            "xcr_poolcache_16mib_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("merchant.poolcache");

        // 10,500 owned notes * ~1,800 bytes each > 18.9 MiB (surpasses legacy 16 MiB cap!).
        let count = 10_500usize;
        let payload = vec![0x5au8; 1_750];
        let mut cache = ScanCache {
            scanned_notes: count as u64,
            birthday_epoch: Some(100),
            birthday_start_index: 50,
            last_root: Some([0x33; 32]),
            ..ScanCache::default()
        };
        let mut new_positions = Vec::with_capacity(count);
        for i in 0..count {
            let pos = i as u64;
            cache.upsert_own(OwnedNoteCache::new(pos, payload.clone(), None));
            new_positions.push(pos);
        }
        cache
            .append_incremental(&path, &ivk, &new_positions, &[], &[])
            .expect("writing > 16 MiB segmented poolcache must succeed");

        // Verify multiple rolling 4 MiB segments were created and total bytes > 16 MiB.
        let mut seg_count = 0usize;
        let mut total_bytes = 0u64;
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("merchant.poolcache.seg.") {
                seg_count += 1;
                total_bytes += entry.metadata().unwrap().len();
            }
        }
        assert!(
            seg_count >= 5,
            "expected >= 5 rolling 4 MiB segments, got {seg_count}"
        );
        assert!(
            total_bytes > 16 * 1024 * 1024,
            "expected > 16 MiB total cache size, got {total_bytes}"
        );

        // Append 1 more note incrementally (`O(1)`) and mark 1 note spent without rewriting segments.
        let extra_pos = count as u64;
        cache.scanned_notes = extra_pos + 1;
        cache.upsert_own(OwnedNoteCache::new(extra_pos, payload, None));
        cache.mark_spent(7);
        cache
            .append_incremental(&path, &ivk, &[extra_pos], &[7], &[])
            .unwrap();

        let loaded = ScanCache::load(&path, &ivk).expect("reloading > 16 MiB cache must succeed");
        assert_eq!(loaded.own.len(), count + 1);
        assert_eq!(loaded.birthday_epoch, Some(100));
        assert_eq!(loaded.birthday_start_index, 50);
        assert_eq!(loaded.own[loaded.pos_index[&7]].spent, Some(true));
        assert!(loaded.has_own_pos(extra_pos));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ten_thousand_owned_notes_index_fast_and_plan_parallel_consolidation_waves() {
        let alice = SpendingKey::from_seed(&[0x91; 32]);
        let (base_note, _) = create_note(&alice.address(), 1_000, b"", &[0x92; 32]).unwrap();
        let n = 10_000usize;
        let mut frontier = IncrementalFrontier::default();
        let mut witness_map: BTreeMap<u64, IncrementalWitness> = BTreeMap::new();
        let mut notes = Vec::with_capacity(n);

        let started = Instant::now();
        for i in 0..n as u64 {
            let mut note = base_note.clone();
            note.value = 1_000 + (i % 17);
            note.r[0] = Fp::new(i + 1);
            let cm = note.commitment();
            let pos = frontier.append_with_map(cm, &mut witness_map, true);
            notes.push((note, pos, Some(false)));
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "10,000-note append_with_map took {elapsed:?} (expected O(N + M log N) milliseconds)"
        );

        let view = PoolView {
            tree: PoolTreeView {
                total_len: frontier.len(),
                known_root: frontier.root(),
                frontier,
                witnesses: witness_map,
                era_roots: BTreeMap::new(),
                direct_paths: BTreeMap::new(),
                witnesses_ready: true,
            },
            pool_balance: Amount::from_bits(10_100_000),
            notes,
        };
        let cm_idx = view.commitment_index();
        let pos_idx = view.position_index();
        assert_eq!(cm_idx.len(), n);
        assert_eq!(pos_idx.len(), n);

        // Plan a 64-tx disjoint parallel consolidation wave (`128` inputs merged in one epoch!).
        let plan = plan_batched_consolidation(
            &view,
            Amount::from_bits(10),
            DEFAULT_CONSOLIDATION_BATCH_TXS,
            false,
        )
        .unwrap();
        assert_eq!(plan.len(), DEFAULT_CONSOLIDATION_BATCH_TXS);
        let mut seen = BTreeSet::new();
        for pair in &plan {
            assert_eq!(pair.era, 0);
            assert!(
                seen.insert(pair.first.1),
                "duplicate input position in wave"
            );
            assert!(
                seen.insert(pair.second.1),
                "duplicate input position in wave"
            );
            assert_eq!(
                pair.merged_value,
                pair.first.0.value + pair.second.0.value - 10
            );
            assert!(pair.merged_value <= MAX_NOTE_VALUE);
        }
    }

    #[test]
    fn compact_header_v3_pq_view_tag_is_never_dropped() {
        let alice = SpendingKey::from_seed(&[0xa3; 32]);
        let ivk = alice.incoming_viewing_key();
        // Sentinel V3 header with zeroed `eph_pk` and `PQ_VIEW_TAG_SHARD_FLAG` MUST pass filter.
        assert!(compact_header_matches_or_needs_pq_trial(
            &ivk, 0x7b, [0u8; 32], 0,
        ));
        assert!(compact_header_matches_or_needs_pq_trial(
            &ivk,
            0x7b,
            [0x55u8; 32],
            PQ_VIEW_TAG_SHARD_FLAG | 3,
        ));
    }

    #[test]
    fn era_migration_revival_and_suite03_emergency_exit_and_omr_round_trip() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};
        use xcr_stark_circuits::pool::{
            BackupNoteTree384, SunsetTrigger, backup_note_commitment, verify_emergency_exit,
        };
        use xcr_stark_circuits::pool_air::{RetiredEraNullifierSet, verify_era_migration_revival};

        let chain = ChainDomain::new("xcr-wallet-revival-exit-test", Hash32([0x99; 32]));
        let seed = [0x4c; 32];
        let key = pool_spending_key(&seed);

        // 1. Retired-Era Revival (`SubmitEraMigrationRevival`): Era 0 -> Era 1
        let (old_note, old_enc) =
            create_note(&key.tagged_address(), 25_000, b"cold", &[0x12; 32]).unwrap();
        let mut era0_tree = NoteTree::new();
        let pos0 = era0_tree.append(old_enc.cm).unwrap();
        let spent_set = RetiredEraNullifierSet::with_depth(4, []);
        let old_nf = nullifier_global(&old_note.commitment(), &key.nk, pos0).unwrap();
        let gap = spent_set.prove_non_membership(&old_nf).unwrap();
        let revival_req = EraMigrationRevivalRequest {
            old_note,
            retired_global_position: pos0,
            active_era: 1,
            retired_era_note_root: era0_tree.root(),
            note_merkle_path: era0_tree.path(pos0).unwrap(),
            retired_nullifier_root: spent_set.root(),
            gap_witness: gap,
            recipient: None,
            memo: b"revived".to_vec(),
        };
        let (rpc, stmt, proof) =
            build_era_migration_revival_request(&chain, &key, &revival_req).unwrap();
        verify_era_migration_revival(&stmt, &proof)
            .expect("wallet EraMigrationRevivalProof must verify");
        assert!(matches!(
            rpc,
            NodeRpcRequest::SubmitEraMigrationRevival {
                source_era: 0,
                fee,
                ..
            } if fee.is_zero()
        ));

        // 2. Year-200 Suite `0x03` Emergency Pool Exit (`SubmitEmergencyPoolExit`)
        let (ask_m31, nk_m31) = derive_emergency_m31_keys(&seed);
        let owner_m31 = m31_owner_commitment(&ask_m31, &nk_m31);
        let backup_salt = [0x88; 32];
        let mut btree = BackupNoteTree384::with_depth(8);
        let note_value = 500_000_000_000u64;
        let bcm = backup_note_commitment(&owner_m31, note_value, &backup_salt, &Hash32::ZERO);
        let bpos = btree.append(bcm).unwrap();
        let sunset = TurnstileSunsetCondition {
            trigger: SunsetTrigger::UserSuite03Exit,
            sunset_epoch: 1_000_000,
            frozen_pool_balance: 1_000_000_000_000,
            frozen_total_notes: 10,
            frozen_rpo_era: 0,
            frozen_rpo_root: era0_tree.root(),
            frozen_backup_root: btree.root(),
        };
        let exit_req = EmergencyPoolExitRequest {
            sunset,
            global_position: bpos,
            note_value,
            asset_id: Hash32::ZERO,
            recipient: Address([0xee; 32]),
            fee: Amount::from_bits(500),
            opening: EmergencyExitOpening::Suite03BackupRoot {
                backup_salt,
                backup_merkle_path: btree.path(bpos).unwrap(),
            },
        };
        let (exit_rpc, exit_stmt, exit_proof) =
            build_emergency_pool_exit_request(&chain, &seed, &exit_req).unwrap();
        verify_emergency_exit(&exit_stmt, &exit_proof)
            .expect("wallet Suite 0x03 EmergencyExitProof must verify");
        let min_exit_fee =
            crate::helpers::weight_scaled_fee(xcr_primitives::MIN_BASE_FEE_BITS, &exit_rpc);
        assert!(matches!(
            exit_rpc,
            NodeRpcRequest::SubmitEmergencyPoolExit {
                proof_suite_id,
                amount,
                fee,
                ..
            } if proof_suite_id == xcr_stark::PROOF_SUITE_BACKUP_M31_SHAKE256_V1
                && fee >= min_exit_fee
                && amount.bits() + fee.bits() == u128::from(note_value)
        ));

        // 3. OMR `SubmitOmrHint` (tag 251) + `FetchOmrDigest` (tag 252) RPC round-trip (`C-C10`):
        //    strictly sends real RNS-BFV `DetectionKey` / `PvwClueKey` and decodes real `b"XOMR"`
        //    `OmrDigest` bytes while rejecting non-`XOMR` / plaintext payloads.
        let (omr_sk, omr_ck, omr_dk) =
            derive_omr_keys(&seed, WIRE_OMR_PARAMS).expect("WIRE_OMR_PARAMS OMR keygen");
        let (_, other_ck, _) =
            derive_omr_keys(&[0x99; 32], WIRE_OMR_PARAMS).expect("other OMR keygen");
        let omr_items = vec![
            xcr_crypto::omr::build_item_from_seed(&other_ck, 0, b"other-note".to_vec(), [0x11; 32])
                .expect("other OMR item"),
            xcr_crypto::omr::build_item_from_seed(&omr_ck, 1, b"owned-note".to_vec(), [0x22; 32])
                .expect("owned OMR item"),
        ];
        let real_digest = xcr_crypto::omr::detect_and_compress(&omr_dk, &omr_items, 2, [0x33; 32])
            .expect("RNS-BFV detect_and_compress");
        let real_digest_bytes = real_digest.to_bytes();
        assert!(real_digest_bytes.starts_with(b"XOMR"));

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv_digest = real_digest_bytes.clone();
        let bad_digest_hint_id = Hash32([0xee; 32]);
        let mut ep = DatagramEndpoint::bind_loopback(0xc211, Duration::from_millis(100)).unwrap();
        let server_addr = ep.local_addr();
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::SubmitOmrHint {
                        hint_id,
                        from_epoch,
                        ..
                    } => NodeRpcResponse::OmrHintAck {
                        accepted: true,
                        hint_id,
                        ready_at_epoch: from_epoch + 10,
                        message: "registered".into(),
                    },
                    NodeRpcRequest::FetchOmrDigest {
                        hint_id,
                        from_epoch,
                        to_epoch,
                    } => {
                        let digest_bytes = if hint_id == bad_digest_hint_id {
                            // Deliberate plaintext `XCROMR01` / non-OmrDigest payload: MUST be rejected!
                            let mut forged = b"XOMR".to_vec();
                            forged.extend_from_slice(b"XCROMR01_NOT_A_REAL_BFV_DIGEST");
                            forged
                        } else {
                            srv_digest.clone()
                        };
                        NodeRpcResponse::OmrDigestResponse {
                            found: true,
                            hint_id,
                            covered_from_epoch: from_epoch,
                            covered_to_epoch: to_epoch,
                            digest_bytes,
                        }
                    }
                    other => panic!("unexpected OMR RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });
        // Non-XOMR hint key MUST be rejected before touching the wire.
        let bad_hint =
            submit_omr_hint(server_addr, vec![0x01; 128], 100, 16, Amount::from_bits(50));
        assert!(bad_hint.is_err(), "non-XOMR OMR hint key must be rejected");
        let sub_dk =
            submit_omr_detection_key(server_addr, &omr_dk, 100, 16, Amount::from_bits(50)).unwrap();
        assert!(sub_dk.accepted);
        assert_eq!(sub_dk.ready_at_epoch, 110);
        let sub_ck =
            submit_omr_clue_key(server_addr, &omr_ck, 100, 16, Amount::from_bits(50)).unwrap();
        assert!(sub_ck.accepted);

        // Valid `b"XOMR"` RNS-BFV `OmrDigest` fetches and recovers the exact owned payload.
        let fetched = fetch_omr_digest(server_addr, sub_dk.hint_id, 100, 200).unwrap();
        assert!(fetched.found);
        assert_eq!(fetched.digest_bytes, real_digest_bytes);
        let recovered = recover_omr_digest(&omr_sk, &fetched.digest_bytes).unwrap();
        assert_eq!(
            recovered,
            vec![xcr_crypto::omr::RecoveredMessage {
                index: 1,
                payload: b"owned-note".to_vec(),
            }]
        );
        // Non-RNS-BFV / forged payload MUST be rejected fail-closed by both `fetch_omr_digest` and
        // `recover_omr_digest`.
        assert!(
            fetch_omr_digest(server_addr, bad_digest_hint_id, 100, 200).is_err(),
            "non-OmrDigest payload must be rejected by fetch_omr_digest"
        );
        assert!(recover_omr_digest(&omr_sk, b"XCROMR01_BAD").is_err());

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn pool_view_accumulates_u128_totals_beyond_u64_max_without_overflow() {
        let alice = SpendingKey::from_seed(&[0x61; 32]);
        // Each shielded note value must satisfy `v < 2^60` (~1.152M XCR under 12-decimal bits).
        // 20 unspent notes of 1,000,000 XCR each sum to 20,000,000 XCR = 2 * 10^19 > u64::MAX!
        let one_million_xcr_bits: u64 = 1_000_000 * (xcr_primitives::BITS_PER_CREDIT as u64);
        assert!(u128::from(one_million_xcr_bits) * 20 > u128::from(u64::MAX));
        let mut notes = Vec::new();
        let mut tree = NoteTree::new();
        let mut positions = Vec::new();
        for i in 0u8..21 {
            let spent = Some(i == 20);
            let (note, enc) =
                create_note(&alice.address(), one_million_xcr_bits, b"", &[i + 1; 32]).unwrap();
            let pos = tree.append(enc.cm).unwrap();
            positions.push(pos);
            notes.push((note, pos, spent));
        }
        let view = PoolView {
            tree: PoolTreeView::from_note_tree(&tree, &positions),
            pool_balance: Amount::from_bits(u128::from(one_million_xcr_bits) * 21),
            notes,
        };
        assert_eq!(view.unspent_value(), u128::from(one_million_xcr_bits) * 20);
        assert_eq!(view.received_value(), u128::from(one_million_xcr_bits) * 21);
        let picked = select_notes(&view, u128::from(one_million_xcr_bits) + 1).unwrap();
        assert_eq!(picked.len(), 2);
        // Requesting more than two notes can cover still accumulates the > u64::MAX total
        // cleanly in u128 and asks to consolidate rather than overflowing or panicking.
        let need_three = u128::from(one_million_xcr_bits) * 3;
        let err = select_notes(&view, need_three).unwrap_err();
        assert!(err.to_string().contains("two notes"), "{err}");
    }

    #[test]
    fn compact_headers_scan_fetches_full_notes_only_on_view_tag_hits_and_never_falls_back_on_timeout()
     {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};
        use xcr_stark_circuits::pool_tx::note_bytes;

        let alice = SpendingKey::from_seed(&[0xa1; 32]);
        let bob = SpendingKey::from_seed(&[0xb2; 32]);
        let alice_addr = alice.tagged_address();
        let bob_addr = bob.tagged_address();

        // Build 32 notes: 30 for Bob, 2 for Alice (indices 5 and 27).
        let mut tree = NoteTree::new();
        let mut raw_notes = Vec::new();
        let mut headers = Vec::new();
        for i in 0..32u64 {
            let recip = if i == 5 || i == 27 {
                &alice_addr
            } else {
                &bob_addr
            };
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i + 100).to_le_bytes());
            let (_, enc) = create_note(recip, 1_000 + i, b"hi", &seed).unwrap();
            tree.append(enc.cm).unwrap();
            let hdr = if let Some(h) = enc.compact_header(0) {
                (h.view_tag, h.eph_pk, h.shard_hint)
            } else {
                (enc.view_tag, [0u8; 32], PQ_VIEW_TAG_SHARD_FLAG)
            };
            headers.push(hdr);
            raw_notes.push(note_bytes(&enc));
        }
        let expected_root = digest_bytes(&tree.root());
        let compact_calls = Arc::new(AtomicUsize::new(0));
        let full_note_calls = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let mut ep = DatagramEndpoint::bind_loopback(0xc201, Duration::from_millis(100)).unwrap();
        let server_addr = ep.local_addr();
        let cc = Arc::clone(&compact_calls);
        let fc = Arc::clone(&full_note_calls);
        let st = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !st.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetPqPoolCompactHeaders {
                        start_index, limit, ..
                    } => {
                        cc.fetch_add(1, Ordering::Relaxed);
                        let start = (start_index as usize).min(headers.len());
                        let end = (start + usize::from(limit)).min(headers.len());
                        NodeRpcResponse::PqPoolCompactHeaders {
                            total_notes: headers.len() as u64,
                            start_index,
                            headers: headers[start..end].to_vec(),
                        }
                    }
                    NodeRpcRequest::GetPqPoolNotes { start_index } => {
                        fc.fetch_add(1, Ordering::Relaxed);
                        let start = (start_index as usize).min(raw_notes.len());
                        let end = (start + COMPACT_HIT_PAGE_ALIGN as usize).min(raw_notes.len());
                        let slice = raw_notes[start..end].to_vec();
                        NodeRpcResponse::PqPoolNotes {
                            total_notes: raw_notes.len() as u64,
                            start_index,
                            pool_balance: Amount::from_bits(50_000),
                            root: expected_root,
                            notes: slice,
                        }
                    }
                    NodeRpcRequest::CheckPqNullifiers { nullifiers } => {
                        NodeRpcResponse::PqNullifierStatus {
                            spent: vec![false; nullifiers.len()],
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let view = scan_pool(
            server_addr,
            &alice.incoming_viewing_key(),
            Some(&alice.nk),
            None,
        )
        .unwrap();
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        assert_eq!(view.tree.len(), 32);
        assert_eq!(view.notes.len(), 2);
        assert_eq!(view.notes[0].1, 5);
        assert_eq!(view.notes[1].1, 27);
        assert_eq!(view.unspent_value(), 1_005 + 1_027);
        assert!(
            compact_calls.load(Ordering::Relaxed) >= 1,
            "expected at least 1 compact header call"
        );
        // Only the view-tag hits (2 for Alice + at most rare 1/256 false positives) + 0/1 tip meta:
        // far fewer than 32 full-note fetches!
        assert!(
            full_note_calls.load(Ordering::Relaxed) <= 6,
            "expected compact filter to avoid full-note fetches; saw {} calls",
            full_note_calls.load(Ordering::Relaxed)
        );

        // 2. Legacy peer explicitly returning Error on GetPqPoolCompactHeaders falls back cleanly
        //    to GetPqPoolNotes and finds Alice's notes:
        let stop_legacy = Arc::new(AtomicBool::new(false));
        let stop_legacy_bg = Arc::clone(&stop_legacy);
        let mut legacy_ep =
            DatagramEndpoint::bind_loopback(0xc202, Duration::from_millis(100)).unwrap();
        let legacy_addr = legacy_ep.local_addr();
        let mut legacy_tree = NoteTree::new();
        let (_, enc_leg) = create_note(&alice_addr, 7_777, b"legacy", &[0x55; 32]).unwrap();
        legacy_tree.append(enc_leg.cm).unwrap();
        let legacy_root = digest_bytes(&legacy_tree.root());
        let legacy_raw = note_bytes(&enc_leg);
        let legacy_srv = std::thread::spawn(move || {
            while !stop_legacy_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = legacy_ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetPqPoolCompactHeaders { .. } => {
                        NodeRpcResponse::Error("unknown tag 245".to_owned())
                    }
                    NodeRpcRequest::GetPqPoolNotes { start_index } => {
                        NodeRpcResponse::PqPoolNotes {
                            total_notes: 1,
                            start_index,
                            pool_balance: Amount::from_bits(7_777),
                            root: legacy_root,
                            notes: if start_index == 0 {
                                vec![legacy_raw.clone()]
                            } else {
                                Vec::new()
                            },
                        }
                    }
                    NodeRpcRequest::CheckPqNullifiers { nullifiers } => {
                        NodeRpcResponse::PqNullifierStatus {
                            spent: vec![false; nullifiers.len()],
                        }
                    }
                    other => panic!("unexpected legacy RPC: {other:?}"),
                };
                let _ = legacy_ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });
        let legacy_view = scan_pool(
            legacy_addr,
            &alice.incoming_viewing_key(),
            Some(&alice.nk),
            None,
        )
        .unwrap();
        stop_legacy.store(true, Ordering::Relaxed);
        legacy_srv.join().unwrap();
        assert_eq!(legacy_view.tree.len(), 1);
        assert_eq!(legacy_view.unspent_value(), 7_777);
    }

    /// The pool commands open the wallet the way every other command does: an encrypted wallet
    /// opens with its passphrase, and without it nothing is derived.
    #[test]
    fn pool_keys_come_from_an_encrypted_wallet_opened_with_its_passphrase() {
        let dir = std::env::temp_dir().join(format!("xcr_pq_sealed_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sealed.wallet");
        let master = [0x3c; 32];
        let wallet = WalletFile::with_passphrase(&path, "correct horse battery".into());
        crate::save_wallet_seed(&wallet, &master).unwrap();
        assert!(xcr_sdk::is_encrypted_wallet_bytes(
            &fs::read(&path).unwrap()
        ));

        let key = pool_spending_key(&crate::cli_keys_seed(&master));
        let (address, ivk, fvk) = cli_pool_keys(&wallet).unwrap();
        assert_eq!(address, address_to_uri(&key.tagged_address()));
        assert_eq!(
            ivk,
            format!(
                "{IVK_PREFIX}{}",
                hex(&key.incoming_viewing_key().to_bytes())
            )
        );
        assert!(fvk.starts_with(FVK_PREFIX));

        assert!(cli_pool_keys(&WalletFile::new(&path)).is_err());
        let wrong = WalletFile::with_passphrase(&path, "wrong".into());
        assert!(cli_pool_keys(&wrong).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod innocence_tests {
    use super::*;
    use xcr_primitives::Hash32;

    const CHAIN: ChainDomain = ChainDomain::new("xcr-wallet-poi-test", Hash32([0x4e; 32]));

    fn receipt(accepted: bool) -> NodeRpcResponse {
        NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id: Hash32::ZERO,
            amount: Amount::ZERO,
            new_state_root: Hash32::ZERO,
            message: if accepted { "ok" } else { "double spend" }.into(),
        }
    }

    /// Alice's wallet holds a clean note (in the published set) and a dirty one.
    fn alice_view(alice: &SpendingKey) -> (PoolView, CleanSet, NoteTree) {
        let mut tree = NoteTree::new();
        let mut notes = Vec::new();
        let mut clean_notes = Vec::new();
        let mut owned_positions = Vec::new();
        for (value, seed, clean) in [(5_000u64, 1u8, true), (90_000, 2, false)] {
            let (note, enc) = create_note(&alice.address(), value, b"", &[seed; 32]).unwrap();
            let pos = tree.append(enc.cm).unwrap();
            if clean {
                clean_notes.push((enc.cm, u32::try_from(pos).unwrap()));
            }
            owned_positions.push(pos);
            notes.push((note, pos, Some(false)));
        }
        let view = PoolView {
            tree: PoolTreeView::from_note_tree(&tree, &owned_positions),
            pool_balance: Amount::ZERO,
            notes,
        };
        (view, CleanSet::from_notes(&clean_notes), tree)
    }

    /// Proves CLAIM-PRIV-02: the wallet attaches the zero-knowledge proof, spending only clean
    /// notes, and the recipient's wallet verifies it before the payment is accepted; a payment it
    /// cannot vouch for is refused at each end.
    #[test]
    fn the_wallet_attaches_the_clean_origin_proof_and_the_recipient_verifies_it() {
        let alice = SpendingKey::from_seed(&[0x51; 32]);
        let bob = SpendingKey::from_seed(&[0x52; 32]);
        let carol = SpendingKey::from_seed(&[0x53; 32]);
        let (view, clean, full_tree) = alice_view(&alice);
        let bob_uri = address_to_uri(&bob.address());
        let fee = Amount::from_bits(10);

        // Allowed: 4,000 fits in the clean note; the proof travels with the payment.
        let paid = build_innocent_payment(
            &CHAIN,
            &alice,
            &view,
            &bob_uri,
            Amount::from_bits(4_000),
            b"order 7",
            fee,
            &clean,
        )
        .unwrap();
        let wire = InnocentPayment::from_bytes(&paid.to_bytes()).unwrap();
        assert_eq!(wire, paid);
        let mut submitted = false;
        let got = accept_innocent_payment(
            &CHAIN,
            &wire,
            &[clean.root()],
            &bob.incoming_viewing_key(),
            |_| {
                submitted = true;
                Ok(receipt(true))
            },
        )
        .unwrap();
        assert!(submitted);
        assert_eq!(got.iter().map(|n| n.value).sum::<u64>(), 4_000);

        // Refused by the payer's wallet: 20,000 needs the dirty note.
        assert!(
            build_innocent_payment(
                &CHAIN,
                &alice,
                &view,
                &bob_uri,
                Amount::from_bits(20_000),
                b"",
                fee,
                &clean,
            )
            .is_err()
        );

        // Refused by the recipient, before anything is submitted: a set it does not accept,
        // a payment to someone else, or a proof from another payment.
        let never = |_: &PoolTx| -> io::Result<NodeRpcResponse> { panic!("must not submit") };
        let other_set = CleanSet::from_notes(&[([xcr_stark::Fp::ONE; 4], 0)]).root();
        let refused = [
            accept_innocent_payment(
                &CHAIN,
                &wire,
                &[other_set],
                &bob.incoming_viewing_key(),
                never,
            ),
            accept_innocent_payment(
                &CHAIN,
                &wire,
                &[clean.root()],
                &carol.incoming_viewing_key(),
                never,
            ),
        ];
        assert!(refused.iter().all(|r| r.is_err()));
        let another = build_innocent_payment(
            &CHAIN,
            &alice,
            &view,
            &bob_uri,
            Amount::from_bits(3_000),
            b"",
            fee,
            &clean,
        )
        .unwrap();
        let swapped = InnocentPayment {
            tx: another.tx,
            poi: paid.poi.clone(),
        };
        assert!(
            accept_innocent_payment(
                &CHAIN,
                &swapped,
                &[clean.root()],
                &bob.incoming_viewing_key(),
                never
            )
            .is_err()
        );

        // The publisher carries the accepted payment forward to its outputs, once; it needs no
        // key, only the payment, the proofs and the pool's public commitments.
        let mut set = clean.clone();
        let pool = || {
            let mut cms: Vec<Digest> = (0..full_tree.len() as u64)
                .map(|p| full_tree.leaf(p).unwrap())
                .collect();
            cms.extend(wire.tx.outputs.iter().map(|o| o.cm));
            Ok(cms)
        };
        let ok = |tx: &PoolTx| {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: tx.tx_id(&CHAIN),
                amount: Amount::ZERO,
                new_state_root: Hash32::ZERO,
                message: "ok".into(),
            })
        };
        // Spoofed receipt with zero / mismatched contract_id must be rejected (`16 H-06`):
        assert!(
            admit_innocent_payment(&CHAIN, &mut set, &wire, |_| Ok(receipt(true)), pool).is_err()
        );
        assert_eq!(
            admit_innocent_payment(&CHAIN, &mut set, &wire, ok, pool).unwrap(),
            wire.tx.outputs.len()
        );
        assert_eq!(
            admit_innocent_payment(&CHAIN, &mut set, &wire, ok, pool).unwrap(),
            0
        );
        let restored = CleanSet::from_bytes(&set.to_bytes()).unwrap();
        assert_eq!(restored.roots(), set.roots());
        // Refused by a publisher whose set the proof is not against, before submitting.
        let mut foreign = CleanSet::from_notes(&[([xcr_stark::Fp::ONE; 4], 0)]);
        assert!(admit_innocent_payment(&CHAIN, &mut foreign, &wire, never, pool).is_err());

        // Refused when the network will not accept this very transaction.
        assert!(
            accept_innocent_payment(
                &CHAIN,
                &wire,
                &[clean.root()],
                &bob.incoming_viewing_key(),
                |_| Ok(receipt(false))
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod disclosure_tests {
    use super::*;
    use xcr_stark_circuits::pool_tx::note_bytes;

    /// Proves CLAIM-PRIV-12.
    #[test]
    fn only_the_recipients_viewing_key_opens_what_a_payment_paid() {
        let bob = SpendingKey::from_seed(&[0xb0; 32]);
        let carol = SpendingKey::from_seed(&[0xc0; 32]);
        let alice = SpendingKey::from_seed(&[0xa0; 32]);
        let (_, to_bob) = create_note(&bob.address(), 600, b"rent", &[1; 32]).unwrap();
        let (_, change) = create_note(&alice.address(), 390, b"change", &[2; 32]).unwrap();
        let outputs = vec![note_bytes(&to_bob), note_bytes(&change)];

        // Bob's incoming viewing key opens his payment and nothing else.
        let seen = notes_received(&bob.incoming_viewing_key(), &outputs);
        assert_eq!(seen.len(), 1);
        assert_eq!(
            (seen[0].value, seen[0].memo.as_slice()),
            (600, &b"rent"[..])
        );
        // The full viewing key Bob may give an auditor opens the same, and still cannot spend.
        let fvk = parse_viewing_key(&format!(
            "{FVK_PREFIX}{}",
            hex(&bob.full_viewing_key().to_bytes())
        ));
        let Some(ViewingKey::Full(fvk)) = fvk else {
            panic!("a full viewing key parses");
        };
        assert_eq!(notes_received(&fvk.incoming, &outputs), seen);
        // Anyone else, including a node holding the same bytes, opens nothing of Bob's.
        assert!(notes_received(&carol.incoming_viewing_key(), &outputs).is_empty());
        let alices = notes_received(&alice.incoming_viewing_key(), &outputs);
        assert_eq!(alices.iter().map(|n| n.value).collect::<Vec<_>>(), [390]);
        // A damaged output opens for no one.
        let mut damaged = outputs[0].clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert!(notes_received(&bob.incoming_viewing_key(), &[damaged]).is_empty());
    }

    #[test]
    fn compact_scan_rejects_mismatched_note_header_pads_nullifiers_and_uses_weight_fee() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        // 1. `pq_pool_weight_min_fee_bits` delegation (`16 H-06`, `BI-H06`):
        assert_eq!(
            cli_pool_min_fee_bits_for_len(96 * 1024, MIN_BASE_FEE_BITS),
            xcr_state_transition::pq_pool::pq_pool_weight_min_fee_bits(
                96 * 1024,
                MIN_BASE_FEE_BITS
            )
        );

        let alice = SpendingKey::from_seed(&[0xd1; 32]);
        let decoy = SpendingKey::from_seed(&[0xd2; 32]);
        let (_, enc_alice) =
            create_note(&alice.tagged_address(), 2_000, b"a", &[0x11; 32]).unwrap();
        let (_, enc_decoy) =
            create_note(&decoy.tagged_address(), 3_000, b"d", &[0x22; 32]).unwrap();
        // Synthesize a legacy V2 X25519 compact header matching Alice's IVK so `scan_pool` fetches
        // the note and rejects a mismatched full note returned by a hostile node (`16 H-06`).
        let eph_sk = [0x33u8; 32];
        let eph_pk = xcr_crypto::x25519_basepoint(&eph_sk);
        let x_ss = xcr_crypto::x25519(&eph_sk, &alice.scan_pub());
        let hdr_v2_alice = (
            xcr_stark_circuits::pool::cheap_kex_view_tag(&x_ss, &eph_pk, &enc_alice.cm),
            eph_pk,
            0u16,
        );
        let hdr_v3_alice = (enc_alice.view_tag, [0u8; 32], PQ_VIEW_TAG_SHARD_FLAG);

        let mut tree = NoteTree::new();
        tree.append(enc_alice.cm).unwrap();
        let root_ok = digest_bytes(&tree.root());
        let raw_alice = note_bytes(&enc_alice);
        let raw_decoy = note_bytes(&enc_decoy);

        // 2. Hostile node returning a full note whose compact header disagrees with
        //    `GetPqPoolCompactHeaders` is rejected immediately (`16 H-06`)!
        let mut ep = DatagramEndpoint::bind_loopback(0xc751, Duration::from_millis(100)).unwrap();
        let bad_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let raw_decoy_srv = raw_decoy.clone();
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetPqPoolCompactHeaders { start_index, .. } => {
                        NodeRpcResponse::PqPoolCompactHeaders {
                            total_notes: 1,
                            start_index,
                            headers: vec![hdr_v2_alice],
                        }
                    }
                    NodeRpcRequest::GetPqPoolNotes { start_index } => {
                        NodeRpcResponse::PqPoolNotes {
                            total_notes: 1,
                            start_index,
                            pool_balance: Amount::from_bits(2_000),
                            root: root_ok,
                            notes: vec![raw_decoy_srv.clone()],
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });
        let err = match scan_pool(
            bad_addr,
            &alice.incoming_viewing_key(),
            Some(&alice.nk),
            None,
        ) {
            Ok(_) => panic!("mismatched compact header note must be rejected"),
            Err(e) => e,
        };
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("disagreeing with compact header"));

        // 3. Honest scan pads & shuffles `CheckPqNullifiers` batches (`>= 8` entries for 1 real note, `16 H-06`)!
        let mut ep2 = DatagramEndpoint::bind_loopback(0xc752, Duration::from_millis(100)).unwrap();
        let ok_addr = ep2.local_addr();
        let stop2 = Arc::new(AtomicBool::new(false));
        let stop2_bg = Arc::clone(&stop2);
        let nf_batch_len = Arc::new(AtomicUsize::new(0));
        let nf_len_bg = Arc::clone(&nf_batch_len);
        let srv2 = std::thread::spawn(move || {
            while !stop2_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep2.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetPqPoolCompactHeaders { start_index, .. } => {
                        NodeRpcResponse::PqPoolCompactHeaders {
                            total_notes: 1,
                            start_index,
                            headers: vec![hdr_v3_alice],
                        }
                    }
                    NodeRpcRequest::GetPqPoolNotes { start_index } => {
                        NodeRpcResponse::PqPoolNotes {
                            total_notes: 1,
                            start_index,
                            pool_balance: Amount::from_bits(2_000),
                            root: root_ok,
                            notes: if start_index == 0 {
                                vec![raw_alice.clone()]
                            } else {
                                Vec::new()
                            },
                        }
                    }
                    NodeRpcRequest::CheckPqNullifiers { nullifiers } => {
                        nf_len_bg.store(nullifiers.len(), Ordering::Relaxed);
                        NodeRpcResponse::PqNullifierStatus {
                            spent: vec![false; nullifiers.len()],
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep2.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });
        let view = scan_pool(
            ok_addr,
            &alice.incoming_viewing_key(),
            Some(&alice.nk),
            None,
        )
        .unwrap();
        stop2.store(true, Ordering::Relaxed);
        srv2.join().unwrap();
        assert_eq!(view.unspent_value(), 2_000);
        assert!(
            nf_batch_len.load(Ordering::Relaxed) >= 8,
            "CheckPqNullifiers batch must be padded with decoys (got {})",
            nf_batch_len.load(Ordering::Relaxed)
        );
    }

    #[test]
    fn cr10_mode_b_emergency_pool_exit_built_by_wallet_passes_state_transition_validation() {
        use xcr_consensus::{NetworkProfile, RuleSchedule};
        use xcr_primitives::AccountState;
        use xcr_stark_circuits::pool::{SunsetTrigger, nullifier_key_commitment};
        use xcr_state::{LedgerState, PoolSunsetState, WalRecord};
        use xcr_state_transition::pq_pool::submit_emergency_pool_exit;
        use xcr_state_transition::{Ctx, Outcome, Reply};

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let wallet_seed = [0x6Au8; 32];
        let sk = pool_spending_key(&wallet_seed);
        let addr = sk.tagged_address();
        let note_value = 500_000_000_000u64;
        let fee = Amount::from_bits(500);
        let (note, _enc) = create_note(&addr, note_value, b"sunset", &[0x7Bu8; 32]).unwrap();
        let cm = note.commitment();

        let mut tree = NoteTree::new();
        let pos = tree.append(cm).unwrap();
        let path = tree.path(pos).unwrap();
        let root = tree.root();
        let spend_nullifier_rpo = nullifier_global(&cm, &sk.nk, pos).unwrap();

        let recipient_kp = xcr_sdk::account_keypair(&[0x6Cu8; 32]);
        let recipient = recipient_kp.address();

        let sunset = TurnstileSunsetCondition {
            trigger: SunsetTrigger::CryptographicSunset,
            sunset_epoch: 100,
            frozen_pool_balance: 1_000_000_000_000,
            frozen_total_notes: 1,
            frozen_rpo_era: 0,
            frozen_rpo_root: root,
            frozen_backup_root: [0u8; 48],
        };
        let opening = EmergencyExitOpening::TransparentRpoSunsetOpening {
            ak_rpo: spend_auth_key(&sk.ask),
            nkc_rpo: nullifier_key_commitment(&sk.nk),
            nk_rpo: sk.nk,
            r_rpo: note.r,
            diversifier: note.diversifier,
            note_merkle_path: path,
            spend_nullifier_rpo,
            ask_auth_proof: Vec::new(),
        };
        let req = EmergencyPoolExitRequest {
            sunset,
            global_position: pos,
            note_value,
            asset_id: Hash32::ZERO,
            recipient,
            fee,
            opening,
        };

        let (rpc, stmt, _proof) = build_emergency_pool_exit_request(&chain, &wallet_seed, &req)
            .expect("CR-10: Mode-B emergency pool exit request must build cleanly");
        assert!(stmt.verify_opening());

        // Set up on-chain LedgerState with active consensus sunset & registered recipient.
        let mut state = LedgerState::default();
        state.pq_pool_balance = Amount::from_bits(1_000_000_000_000);
        state.pq_pool_total_notes = 1;
        state.pq_pool_active_era = 0;
        let root_anchor = xcr_state::pq_pool_era_anchor_key(0, &Hash32(digest_bytes(&root)));
        state.pq_pool_roots.insert(root_anchor);
        state.apply_in_memory(
            WalRecord::SetPqPoolSunset {
                sunset: PoolSunsetState {
                    activated_epoch: EpochId(100),
                    frozen_rpo_era: 0,
                    frozen_pool_balance_bits: 1_000_000_000_000,
                    reason_code: SunsetTrigger::CryptographicSunset as u8,
                },
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: recipient,
                public_key: recipient_kp.public_key(),
                state: AccountState::new(Amount::ZERO, Amount::from_credits(1_000).unwrap()),
            },
            true,
        );

        let rules = *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(100));
        let ctx = Ctx::new(&rules, 1_800_000_000);
        let outcome = submit_emergency_pool_exit(&chain, &rpc, &state, &ctx)
            .expect("submit_emergency_pool_exit must not fail with CorruptFrontier");
        match outcome {
            Outcome::Write(ch) => {
                assert!(
                    matches!(ch.reply, Reply::Receipt { .. }),
                    "CR-10: Mode-B request built by wallet must be accepted: {:?}",
                    ch.reply
                );
            }
            Outcome::Answer(resp) => {
                panic!("CR-10: Mode-B request rejected by state transition: {resp:?}");
            }
        }

        // Wrong wallet seed MUST be refused before proving.
        assert!(build_emergency_pool_exit_request(&chain, &[0x99u8; 32], &req).is_err());
    }

    #[test]
    fn cr12_chunked_omr_split_reassembly_and_xomi_note_emission() {
        // 1. Verify chunk split/reassembly of a synthetic multi-chunk `XOMRK2` compressed payload
        //    (> 2 × OMR_WIRE_CHUNK_BYTES = 1.1 MiB -> 3 chunks) and wire roundtrip of tag 223/224.
        let mut synthetic_xomrk2 = Vec::with_capacity(OMR_WIRE_CHUNK_BYTES * 2 + 12_345);
        synthetic_xomrk2.extend_from_slice(&OMR_COMPRESSED_DK_MAGIC);
        for i in 0..(OMR_WIRE_CHUNK_BYTES * 2 + 12_345 - OMR_COMPRESSED_DK_MAGIC.len()) {
            synthetic_xomrk2.push((i.wrapping_mul(31) ^ (i >> 8)) as u8);
        }
        let hint_id = Hash32([0x42; 32]);
        let frames = split_omr_compressed_dk_chunks(
            hint_id,
            &synthetic_xomrk2,
            16,
            OMR_PARAMS_PROFILE_PRODUCTION,
        )
        .expect("3-chunk XOMRK2 split must succeed");
        assert_eq!(frames.len(), 3);

        let mut received = Vec::new();
        for (expected_idx, frame) in frames.iter().enumerate() {
            let encoded = frame.try_encode().expect("tag 223 frame must encode");
            let decoded = NodeRpcRequest::decode(&encoded).expect("tag 223 frame must decode");
            assert_eq!(&decoded, frame);
            let NodeRpcRequest::SubmitOmrHintChunk {
                hint_id: got_id,
                total_bytes,
                chunk_index,
                total_chunks,
                k_max,
                params_profile,
                chunk_data,
            } = decoded
            else {
                panic!("expected SubmitOmrHintChunk");
            };
            assert_eq!(got_id, hint_id);
            assert_eq!(total_bytes as usize, synthetic_xomrk2.len());
            assert_eq!(chunk_index, expected_idx as u16);
            assert_eq!(total_chunks, 3);
            assert_eq!(k_max, 16);
            assert_eq!(params_profile, OMR_PARAMS_PROFILE_PRODUCTION);
            assert!(chunk_data.len() <= OMR_WIRE_CHUNK_BYTES);
            received.push((chunk_index, chunk_data));
        }

        // Reassemble out-of-order chunks bit-identically.
        received.reverse();
        let reassembled = reassemble_omr_chunks(
            synthetic_xomrk2.len() as u32,
            3,
            &received,
            MAX_OMR_COMPRESSED_DK_BYTES,
            MAX_OMR_HINT_CHUNKS,
        )
        .expect("out-of-order chunk reassembly must succeed");
        assert_eq!(reassembled, synthetic_xomrk2);

        // Missing or duplicate chunks or unknown profile MUST fail closed.
        assert!(
            reassemble_omr_chunks(
                synthetic_xomrk2.len() as u32,
                3,
                &received[..2],
                MAX_OMR_COMPRESSED_DK_BYTES,
                MAX_OMR_HINT_CHUNKS,
            )
            .is_err()
        );
        assert!(
            split_omr_compressed_dk_chunks(hint_id, &synthetic_xomrk2, 16, 99).is_err(),
            "unknown params_profile must fail closed"
        );
        assert!(
            split_omr_compressed_dk_chunks(
                hint_id,
                b"NOTXOMRK2",
                16,
                OMR_PARAMS_PROFILE_PRODUCTION
            )
            .is_err(),
            "non-XOMRK2 payload must fail closed"
        );

        // 2. Real `XOMRK2` compressed `DetectionKey` roundtrip + chunk split/reassemble (using
        //    `WIRE_OMR_PARAMS` so keygen runs in milliseconds in unit tests).
        let (_sk_wire, _ck_wire, dk_wire) =
            derive_omr_keys(&[0x51; 32], WIRE_OMR_PARAMS).expect("wire OMR keygen");
        let compressed_dk = dk_wire.to_compressed_bytes().expect("XOMRK2 compression");
        assert!(compressed_dk.starts_with(&OMR_COMPRESSED_DK_MAGIC));
        let dk_frames = split_omr_compressed_dk_chunks(
            Hash32([0x52; 32]),
            &compressed_dk,
            8,
            OMR_PARAMS_PROFILE_PRODUCTION,
        )
        .unwrap();
        let dk_chunks: Vec<(u16, Vec<u8>)> = dk_frames
            .into_iter()
            .map(|f| match f {
                NodeRpcRequest::SubmitOmrHintChunk {
                    chunk_index,
                    chunk_data,
                    ..
                } => (chunk_index, chunk_data),
                _ => unreachable!(),
            })
            .collect();
        let rebuilt_dk_bytes = reassemble_omr_chunks(
            compressed_dk.len() as u32,
            dk_chunks.len() as u16,
            &dk_chunks,
            MAX_OMR_COMPRESSED_DK_BYTES,
            MAX_OMR_HINT_CHUNKS,
        )
        .unwrap();
        let dk_back =
            DetectionKey::from_compressed_bytes_for_params(&rebuilt_dk_bytes, &WIRE_OMR_PARAMS)
                .expect("rebuilt XOMRK2 DetectionKey must decompress identically");
        assert_eq!(dk_back.to_bytes(), dk_wire.to_bytes());

        // 3. Verify production `b"XOMI"` note emission via `build_pool_note_omr_item` +
        //    `build_spend_tx_for_key_with_omr_clue` embeds natively into `enc.out_ciphertext`
        //    (`<= 2352 = MAX_OUT_CIPHERTEXT_BYTES`, `RB2-H4`), decodes cleanly with production
        //    decoder, and round-trips bit-identically through `PoolTx::try_to_bytes()` ->
        //    `PoolTx::from_bytes()`!
        assert_eq!(MAX_OUT_CIPHERTEXT_BYTES, 2352);
        let prod = OmrParams::PRODUCTION;
        let prod_ck = xcr_crypto::omr::PvwClueKey {
            params: prod,
            seed: [0x11; 32],
            b: vec![7u16; prod.pvw_m * prod.pvw_ell],
            tag_pk: xcr_crypto::x25519_basepoint(&[0x21; 32]),
            tag_kem_ek: xcr_crypto::ML_KEM_768
                .keygen_internal(&[0x22; 32], &[0x23; 32])
                .0,
        };
        let alice = pool_spending_key(&[0x61; 32]);
        let bob = pool_spending_key(&[0x62; 32]);
        let bob_uri = address_to_uri(&bob.tagged_address());
        let mut note_tree = NoteTree::new();
        let (alice_note, alice_enc) =
            create_note(&alice.tagged_address(), 5_000, b"", &[0x63; 32]).unwrap();
        let alice_pos = note_tree.append(alice_enc.cm).unwrap();
        let view = PoolView {
            tree: PoolTreeView::from_note_tree(&note_tree, &[alice_pos]),
            pool_balance: Amount::from_bits(5_000),
            notes: vec![(alice_note, alice_pos, Some(false))],
        };
        let built = build_spend_tx_for_key_with_omr_clue(
            &xcr_consensus::NetworkProfile::LocalDevnet.chain_domain(),
            &alice,
            &view,
            Some((&bob_uri, Amount::from_bits(1_000), b"omr-note")),
            None,
            Amount::from_bits(100),
            Some((&prod_ck, 0)),
        )
        .expect("spend with production OMR clue key must build");
        assert_eq!(built.omr_note_items.len(), 1);
        assert_eq!(
            &built.omr_note_items[0][..4],
            &xcr_wire_protocol::rpc::POOL_NOTE_OMR_ITEM_MAGIC
        );
        // RB2-H4: Native embedding in `out_ciphertext` + full `PoolTx` wire round-trip!
        let enc_out = &built.tx.outputs[0];
        assert!(
            enc_out.out_ciphertext.starts_with(b"XOMI"),
            "RB2-H4: OmrParams::PRODUCTION b\"XOMI\" must embed natively in enc.out_ciphertext"
        );
        assert!(enc_out.out_ciphertext.len() <= MAX_OUT_CIPHERTEXT_BYTES);
        assert_eq!(enc_out.out_ciphertext, built.omr_note_items[0]);
        let tx_bytes = built
            .tx
            .try_to_bytes()
            .expect("PoolTx with embedded production XOMI must encode cleanly");
        let tx_decoded = PoolTx::from_bytes(&tx_bytes)
            .expect("PoolTx with embedded production XOMI must decode cleanly");
        assert_eq!(tx_decoded, built.tx);
        assert!(tx_decoded.outputs[0].out_ciphertext.starts_with(b"XOMI"));
        let decoded_xomi = xcr_wire_protocol::rpc::decode_pool_note_omr_item(
            &tx_decoded.outputs[0].out_ciphertext,
        )
        .expect("emitted b\"XOMI\" payload must pass production decode_pool_note_omr_item");
        assert_eq!(decoded_xomi.params, prod);
        assert_eq!(decoded_xomi.item.payload.len(), 32);

        // RB2-L1: Chunked hint_id domain is distinct from single-frame hint_id domain.
        assert_ne!(
            domain_hash(
                "XCR.WALLET.OMR.CHUNKED_HINT_ID.V1",
                &[
                    &compressed_dk,
                    &[OMR_PARAMS_PROFILE_PRODUCTION],
                    &8u16.to_le_bytes()
                ]
            ),
            domain_hash(
                "XCR.WALLET.OMR.HINT_ID.V1",
                &[
                    &compressed_dk,
                    &[OMR_PARAMS_PROFILE_PRODUCTION],
                    &8u16.to_le_bytes()
                ]
            )
        );

        // Toy `WIRE_OMR_PARAMS` clue key MUST be rejected fail-closed by production `b"XOMI"` builder!
        assert!(build_pool_note_omr_item(&_ck_wire, 0, &[Fp::ONE; 4]).is_err());

        // 4. Verify `InnocentPayment` is canonically re-exported from `xcr_stark_circuits` (`CR-19`).
        assert_eq!(
            INNOCENT_PAYMENT_MAGIC,
            xcr_stark_circuits::association_set_proof::INNOCENT_PAYMENT_MAGIC
        );
    }
}
