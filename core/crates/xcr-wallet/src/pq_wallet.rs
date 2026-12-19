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

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::node_rpc::rpc_call;
use xcr_crypto::domain_hash;
pub use xcr_crypto::wallet_derivation::{
    POOL_FVK_PREFIX as FVK_PREFIX, POOL_IVK_PREFIX as IVK_PREFIX, POOL_KEYS_TAG,
};
use xcr_crypto::wallet_derivation::{
    PoolViewingKeyBytes, format_pool_fvk_uri, format_pool_ivk_uri, open_pool_scan_cache,
    parse_pool_viewing_key_uri, pool_spending_seed, seal_pool_scan_cache,
};
use xcr_p2p::{
    MAX_COMPACT_HEADERS_PER_REPLY, MAX_PQ_NULLIFIER_QUERY, NodeRpcRequest, NodeRpcResponse,
    fetch_pq_pool_compact_headers,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_stark::field::Fp;
use xcr_stark::rpo::{self, Digest};
use xcr_stark_circuits::association_set_proof::{
    CleanLeaf, CleanSet, PoolInnocence, prove_pool_innocence, verify_pool_innocence,
};
use xcr_stark_circuits::pool::{
    CompactNoteHeader, EncryptedNote, FullViewingKey, IncomingViewingKey, LegacySweepKey, Note,
    NoteTree, SpendingKey, TREE_DEPTH, create_note, digest_bytes, digest_from_bytes,
    nullifier_in_era,
};
use xcr_stark_circuits::pool_air::{LegacySweepInput, SpendInput};
use xcr_stark_circuits::pool_tx::{
    Deposit, PoolTx, Withdrawal, address_from_uri, address_to_uri, build_legacy_sweep_pool_tx,
    build_pool_tx, note_from_bytes,
};

use crate::{WalletFile, load_wallet_seed_with_role_zeroizing, load_wallet_seed_zeroizing};

/// Proving takes a second or more; verifying a few milliseconds.
const POOL_RPC_TIMEOUT: Duration = Duration::from_secs(20);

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

/// Compact view of the shielded pool note tree returned inside [`PoolView`] (`C2`).
///
/// Holds only the `O(log N)` [`IncrementalFrontier`] and witnesses for this wallet's own notes
/// (never storing all global commitments in RAM). When populated by a compact-header-only scan
/// before spend-witness hydration, `total_len` and `known_root` reflect the node's authenticated
/// tip and [`Self::has_witnesses`] returns `false` until witnesses are hydrated for spending.
#[derive(Clone, Debug)]
pub struct PoolTreeView {
    total_len: u64,
    known_root: Digest,
    frontier: IncrementalFrontier,
    witnesses: BTreeMap<u64, IncrementalWitness>,
    /// `true` iff `frontier.len() == total_len` and every owned note has a live witness against
    /// `known_root`.
    witnesses_ready: bool,
}

impl Default for PoolTreeView {
    fn default() -> Self {
        let frontier = IncrementalFrontier::default();
        let known_root = frontier.root();
        Self {
            total_len: 0,
            known_root,
            frontier,
            witnesses: BTreeMap::new(),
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
        let mut witnesses = Vec::with_capacity(owned_set.len());
        for i in 0..(tree.len() as u64) {
            let cm = tree.leaf(i).expect("leaf within tree len");
            let track = owned_set.contains(&i);
            let (_, maybe_w) = frontier.append(cm, &mut witnesses, track);
            if let Some(w) = maybe_w {
                witnesses.push(w);
            }
        }
        let known_root = frontier.root();
        let witness_map = witnesses.into_iter().map(|w| (w.pos, w)).collect();
        Self {
            total_len: frontier.len(),
            known_root,
            frontier,
            witnesses: witness_map,
            witnesses_ready: true,
        }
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

    /// Current RPO Merkle root of the note tree.
    #[inline]
    pub fn root(&self) -> Digest {
        self.known_root
    }

    /// `true` when incremental Merkle witnesses are hydrated up to [`Self::len`].
    #[inline]
    pub fn has_witnesses(&self) -> bool {
        self.witnesses_ready && self.frontier.len() == self.total_len
    }

    /// Merkle authentication path for an owned note at 64-bit global leaf `position`.
    pub fn path(&self, position: u64) -> Option<Vec<Digest>> {
        if !self.has_witnesses() {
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
}

/// Where a wallet keeps its pool scan cache: beside the wallet file, scoped by network.
pub fn scan_cache_path(wallet_path: &Path) -> PathBuf {
    crate::cli_sidecar_path(wallet_path, "poolcache")
}

const SCAN_CACHE_V2_MAGIC: [u8; 8] = *b"XCRSC02\0";

#[derive(Clone, Debug, PartialEq, Eq)]
struct OwnedNoteCache {
    pos: u64,
    raw: Vec<u8>,
    witness: Option<IncrementalWitness>,
}

/// Compact `O(log N)` encrypted scan cache (`C2`):
/// - `scanned_notes`: monotonic 64-bit note cursor scanned via 35-byte `GetPqPoolCompactHeaders`
///   (or legacy `GetPqPoolNotes`).
/// - `last_root`: last node root verified at `scanned_notes`.
/// - `frontier`: compact 32-hash [`IncrementalFrontier`] (no unbounded global `Vec<[u8; 32]>`!).
/// - `own`: this wallet's encrypted notes at 64-bit leaf positions with incrementally maintained
///   Merkle witnesses.
///
/// Backwards-compatible: [`Self::decode`] transparently upgrades legacy V1 commitment-list caches
/// into the compact V2 incremental frontier on load.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
struct ScanCache {
    scanned_notes: u64,
    last_root: Option<[u8; 32]>,
    frontier: IncrementalFrontier,
    own: Vec<OwnedNoteCache>,
}

impl ScanCache {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            8 + 8 + 1 + 32 + (8 + TREE_DEPTH * 32) + 4 + self.own.len() * (8 + 4 + 32 * TREE_DEPTH),
        );
        out.extend_from_slice(&SCAN_CACHE_V2_MAGIC);
        out.extend_from_slice(&self.scanned_notes.to_le_bytes());
        match self.last_root {
            Some(r) => {
                out.push(1);
                out.extend_from_slice(&r);
            }
            None => out.push(0),
        }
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
            Self::decode_v2(&b[SCAN_CACHE_V2_MAGIC.len()..])
        } else {
            Self::decode_legacy_v1(b)
        }
    }

    fn decode_v2(b: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = b.get(pos..pos.checked_add(n)?)?;
            pos += n;
            Some(s)
        };
        let scanned_notes = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let last_root = match take(1)?[0] {
            0 => None,
            1 => Some(take(32)?.try_into().ok()?),
            _ => return None,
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
            own.push(OwnedNoteCache {
                pos: at,
                raw,
                witness,
            });
        }
        (pos == b.len()).then_some(Self {
            scanned_notes,
            last_root,
            frontier,
            own,
        })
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
        let mut witnesses = Vec::with_capacity(own_raw_by_pos.len());
        for (i, cm) in commitments.into_iter().enumerate() {
            let track = own_raw_by_pos.contains_key(&(i as u64));
            let (_, maybe_w) = frontier.append(cm, &mut witnesses, track);
            if let Some(w) = maybe_w {
                witnesses.push(w);
            }
        }
        let mut witness_by_pos: BTreeMap<u64, IncrementalWitness> =
            witnesses.into_iter().map(|w| (w.pos, w)).collect();
        let own = own_raw_by_pos
            .into_iter()
            .map(|(at, raw)| OwnedNoteCache {
                pos: at,
                raw,
                witness: witness_by_pos.remove(&at),
            })
            .collect();
        let last_root = Some(digest_bytes(&frontier.root()));
        Some(Self {
            scanned_notes: frontier.len(),
            last_root,
            frontier,
            own,
        })
    }

    fn has_own_pos(&self, pos: u64) -> bool {
        self.own.iter().any(|o| o.pos == pos)
    }

    fn build_tree_view(&self, total_notes: u64, node_root: Digest) -> PoolTreeView {
        let witnesses_ready =
            self.frontier.len() == total_notes && self.own.iter().all(|o| o.witness.is_some());
        let witnesses = if witnesses_ready {
            self.own
                .iter()
                .filter_map(|o| o.witness.clone().map(|w| (w.pos, w)))
                .collect()
        } else {
            BTreeMap::new()
        };
        PoolTreeView {
            total_len: total_notes,
            known_root: node_root,
            frontier: self.frontier.clone(),
            witnesses,
            witnesses_ready,
        }
    }

    /// Reads and decrypts the cache; `None` if it is missing, from another key, or damaged.
    fn load(path: &Path, ivk: &IncomingViewingKey) -> Option<Self> {
        let file = xcr_sdk::owner_only::read_owner_only_file(path).ok()?;
        let mut ivk_bytes = ivk.to_bytes();
        let mut body = open_pool_scan_cache(&ivk_bytes, &file);
        xcr_sdk::wipe_bytes(&mut ivk_bytes);
        let body = body.as_mut()?;
        let decoded = Self::decode(body);
        xcr_sdk::wipe_vec(body);
        decoded
    }

    /// Encrypts and writes the cache atomically.
    fn save(&self, path: &Path, ivk: &IncomingViewingKey) -> io::Result<()> {
        let mut nonce = [0u8; 12];
        xcr_crypto::os_random_fill(&mut nonce);
        let mut body = self.encode();
        let mut ivk_bytes = ivk.to_bytes();
        let file = seal_pool_scan_cache(&ivk_bytes, &nonce, &body);
        xcr_sdk::wipe_bytes(&mut ivk_bytes);
        xcr_sdk::wipe_vec(&mut body);
        xcr_sdk::owner_only::write_owner_only_file(path, &file)
    }
}

/// Per-chunk page budget for bounded scan progress with checkpointed cursor continuation (`C2`).
///
/// At 4,096 compact headers per page, one chunk scans up to `16,777,216` notes before checkpointing
/// the cache and continuing — eliminating any hard abort cliff above 16.7M notes.
const MAX_SCAN_PAGES_PER_CHECKPOINT: usize = 4_096;

/// Returns `true` ONLY when `fetch_pq_pool_compact_headers` failed because a legacy peer
/// explicitly does not support tag `245` (`GetPqPoolCompactHeaders`). Network timeouts and
/// malicious cursor/limit errors MUST return `false` so we never fall back on timeout.
fn is_compact_headers_unsupported(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Unsupported
        || (e.kind() == io::ErrorKind::InvalidData
            && e.to_string()
                .contains("unexpected GetPqPoolCompactHeaders reply"))
}

/// Downloads the notes published since the last scan (all of them without a cache), updates the
/// compact incremental frontier/cursor, and finds this key's notes. With `cache`, checkpoints
/// progress cleanly across arbitrary pool sizes (no 16.7M cliff) and saves the result.
pub fn scan_pool(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    cache: Option<&Path>,
) -> io::Result<PoolView> {
    let saved = cache.and_then(|p| ScanCache::load(p, ivk));
    let from_cache = saved.is_some();
    match scan_to_tip(node_addr, ivk, nk, saved.unwrap_or_default(), cache) {
        // The node's root disagrees with what the cache holds: start again from nothing.
        Err(e) if from_cache && e.kind() == io::ErrorKind::InvalidData => {
            scan_to_tip(node_addr, ivk, nk, ScanCache::default(), cache)
        }
        other => other,
    }
    .and_then(|(view, updated)| {
        if let Some(path) = cache {
            updated.save(path, ivk)?;
        }
        Ok(view)
    })
}

fn scan_to_tip(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    mut cache: ScanCache,
    checkpoint_path: Option<&Path>,
) -> io::Result<(PoolView, ScanCache)> {
    loop {
        match scan_from_bounded(node_addr, ivk, nk, cache, MAX_SCAN_PAGES_PER_CHECKPOINT)? {
            ScanStep::Complete(view, updated) => return Ok((*view, *updated)),
            ScanStep::Checkpoint(partial) => {
                if let Some(path) = checkpoint_path {
                    partial.save(path, ivk)?;
                }
                cache = *partial;
            }
        }
    }
}

enum ScanStep {
    Complete(Box<PoolView>, Box<ScanCache>),
    Checkpoint(Box<ScanCache>),
}

/// Trial-decrypts `encs` with `ivk` across the machine's cores. Tagged V2 notes pre-filter via
/// ephemeral X25519 + a 1-byte view tag before running `ML-KEM-768` decapsulation (bypassing
/// ~255/256 decapsulations for unrelated notes while keeping payload encryption 100% ML-KEM-768
/// keyed and legacy V1 untagged notes readable); work runs side by side across cores
/// (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.4).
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

fn check_nullifiers_for_notes(
    node_addr: SocketAddr,
    nk: Option<&[xcr_stark::Fp; 4]>,
    found: Vec<(Note, u64)>,
) -> io::Result<Vec<(Note, u64, Option<bool>)>> {
    let mut notes = Vec::with_capacity(found.len());
    for chunk in found.chunks(MAX_PQ_NULLIFIER_QUERY) {
        let status: Vec<Option<bool>> = match nk {
            None => vec![None; chunk.len()],
            Some(nk) => {
                let mut nfs = Vec::with_capacity(chunk.len());
                for (n, pos) in chunk {
                    let era = u32::try_from(*pos >> TREE_DEPTH)
                        .map_err(|_| bad("note era overflows u32"))?;
                    let local_idx = (*pos & ((1u64 << TREE_DEPTH) - 1)) as u32;
                    nfs.push(digest_bytes(&nullifier_in_era(
                        &n.commitment(),
                        nk,
                        era,
                        local_idx,
                    )));
                }
                match rpc_call(
                    node_addr,
                    &NodeRpcRequest::CheckPqNullifiers { nullifiers: nfs },
                    POOL_RPC_TIMEOUT,
                )? {
                    NodeRpcResponse::PqNullifierStatus { spent } if spent.len() == chunk.len() => {
                        spent.into_iter().map(Some).collect()
                    }
                    other => return Err(bad(format!("unexpected node response: {other:?}"))),
                }
            }
        };
        notes.extend(
            chunk
                .iter()
                .cloned()
                .zip(status)
                .map(|((n, p), s)| (n, p, s)),
        );
    }
    Ok(notes)
}

fn fetch_pool_tip_meta(
    node_addr: SocketAddr,
    start_index: u64,
) -> io::Result<(u64, Amount, [u8; 32])> {
    let resp = rpc_call(
        node_addr,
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

fn decrypt_cached_own_notes(
    ivk: &IncomingViewingKey,
    own: &[OwnedNoteCache],
    limit: u64,
) -> Vec<(Note, u64)> {
    own.iter()
        .filter(|entry| entry.pos < limit)
        .filter_map(|entry| {
            note_from_bytes(&entry.raw)
                .and_then(|enc| ivk.decrypt(&enc))
                .map(|n| (n, entry.pos))
        })
        .collect()
}

/// Advances `cache.frontier` and updates owned-note witnesses across a slice of full encrypted
/// notes starting at `start_pos == cache.frontier.len()`.
fn ingest_contiguous_notes_into_frontier(
    cache: &mut ScanCache,
    start_pos: u64,
    notes: &[Vec<u8>],
    encs: &[EncryptedNote],
    decrypted: &[Option<Note>],
) -> io::Result<()> {
    if cache.frontier.len() != start_pos {
        return Ok(());
    }
    let mut existing_witnesses: Vec<IncrementalWitness> =
        cache.own.iter().filter_map(|o| o.witness.clone()).collect();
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
        let (pos, maybe_w) = cache
            .frontier
            .append(enc.cm, &mut existing_witnesses, is_own);
        debug_assert_eq!(pos, expected_pos);
        if let Some(w) = maybe_w {
            existing_witnesses.push(w);
        }
        if maybe_note.is_some() && !already_owned {
            new_own_entries.push(OwnedNoteCache {
                pos,
                raw: raw.clone(),
                witness: None,
            });
        }
    }
    let mut witness_by_pos: BTreeMap<u64, IncrementalWitness> =
        existing_witnesses.into_iter().map(|w| (w.pos, w)).collect();
    for entry in &mut cache.own {
        if let Some(w) = witness_by_pos.remove(&entry.pos) {
            entry.witness = Some(w);
        }
    }
    for mut entry in new_own_entries {
        entry.witness = witness_by_pos.remove(&entry.pos);
        cache.own.push(entry);
    }
    Ok(())
}

/// Primary shielded-pool scan using 35-byte [`fetch_pq_pool_compact_headers`] (`tag 245/148`,
/// up to 4,096 headers/page), fetching full ciphertexts ONLY on compact view-tag hits, and
/// falling back to legacy `GetPqPoolNotes` ONLY when a legacy peer explicitly rejects tag `245`.
fn scan_from_bounded(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    mut cache: ScanCache,
    max_pages: usize,
) -> io::Result<ScanStep> {
    let prev_scanned = cache.scanned_notes;
    let mut cursor = prev_scanned;
    let mut pages = 0usize;
    let mut expected_total: Option<u64> = None;
    let mut hit_positions: Vec<u64> = Vec::new();
    let mut used_compact_headers = false;
    let mut reached_tip = false;

    loop {
        if pages >= max_pages {
            break;
        }
        pages += 1;
        let res = match fetch_pq_pool_compact_headers(
            node_addr,
            cursor,
            None,
            MAX_COMPACT_HEADERS_PER_REPLY as u16,
            POOL_RPC_TIMEOUT,
        ) {
            Ok(r) => {
                used_compact_headers = true;
                r
            }
            Err(e) if !used_compact_headers && is_compact_headers_unsupported(&e) => {
                return scan_from_legacy_notes_bounded(node_addr, ivk, nk, cache, max_pages);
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
            let is_untagged_sentinel = xcr_crypto::ct_eq_slice(&eph_pk, &[0u8; 32]);
            let hdr = CompactNoteHeader {
                view_tag,
                eph_pk,
                shard_hint,
            };
            if is_untagged_sentinel || ivk.matches_compact_header(&hdr) {
                hit_positions.push(pos);
            }
        }
        cursor = res.next_index;
        if cursor >= res.total_notes {
            reached_tip = true;
            break;
        }
    }

    // Fetch full ciphertexts ONLY for compact view-tag hits (skipping hits already covered by an
    // earlier hit's returned page window).
    let hit_set: BTreeSet<u64> = hit_positions.iter().copied().collect();
    let mut fetched_window_end: u64 = 0;
    let mut tip_meta: Option<(u64, Amount, [u8; 32])> = None;

    for hit_pos in hit_positions {
        if hit_pos < fetched_window_end {
            continue;
        }
        let resp = rpc_call(
            node_addr,
            &NodeRpcRequest::GetPqPoolNotes {
                start_index: hit_pos,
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
        if start_index != hit_pos || notes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "node returned empty or misaligned note page for compact header hit",
            ));
        }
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

        // Only trial-decrypt notes that actually hit the compact view-tag filter (or all notes in
        // a contiguous frontier page if we are advancing the frontier seamlessly).
        let mut decrypted: Vec<Option<Note>> = vec![None; encs.len()];
        let candidate_indices: Vec<usize> = (0..encs.len())
            .filter(|&off| hit_set.contains(&(hit_pos + off as u64)))
            .collect();
        let candidate_encs: Vec<EncryptedNote> =
            candidate_indices.iter().map(|&i| encs[i].clone()).collect();
        let candidate_plain = decrypt_in_parallel(ivk, &candidate_encs);
        for (idx, plain) in candidate_indices.into_iter().zip(candidate_plain) {
            decrypted[idx] = plain;
        }

        if cache.frontier.len() == hit_pos {
            ingest_contiguous_notes_into_frontier(&mut cache, hit_pos, &notes, &encs, &decrypted)?;
        } else {
            for (offset, (raw, maybe_note)) in notes.into_iter().zip(decrypted).enumerate() {
                if maybe_note.is_some() {
                    let pos = hit_pos
                        .checked_add(offset as u64)
                        .ok_or_else(|| bad("pool note position overflow"))?;
                    if !cache.has_own_pos(pos) {
                        cache.own.push(OwnedNoteCache {
                            pos,
                            raw,
                            witness: None,
                        });
                    }
                }
            }
        }
        fetched_window_end = hit_pos.saturating_add(encs.len() as u64);
    }

    cache.scanned_notes = cursor;
    if !reached_tip {
        return Ok(ScanStep::Checkpoint(Box::new(cache)));
    }

    let total_notes = expected_total.unwrap_or(cursor);
    let (meta_total, pool_balance, node_root) = match tip_meta {
        Some((t, bal, r)) if t == total_notes => (t, bal, r),
        _ => fetch_pool_tip_meta(node_addr, total_notes)?,
    };
    if meta_total < total_notes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "node shrank total_notes at tip",
        ));
    }
    if meta_total > total_notes {
        // New notes arrived during our scan; checkpoint and continue scanning the tail.
        return Ok(ScanStep::Checkpoint(Box::new(cache)));
    }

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
    cache.last_root = Some(node_root);

    let root_digest = digest_from_bytes(&node_root)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed node pool root"))?;
    let tree = cache.build_tree_view(total_notes, root_digest);
    let found = decrypt_cached_own_notes(ivk, &cache.own, total_notes);
    let notes = check_nullifiers_for_notes(node_addr, nk, found)?;
    Ok(ScanStep::Complete(
        Box::new(PoolView {
            tree,
            pool_balance,
            notes,
        }),
        Box::new(cache),
    ))
}

/// Legacy `GetPqPoolNotes` fallback used ONLY when a peer explicitly returns unsupported/unknown
/// tag for `GetPqPoolCompactHeaders`. Streams commitments straight into [`IncrementalFrontier`]
/// (`O(log N)` memory) with bounded per-chunk pages and zero hard 16.7M abort cliff (`C2`).
fn scan_from_legacy_notes_bounded(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    mut cache: ScanCache,
    max_pages: usize,
) -> io::Result<ScanStep> {
    let mut pages = 0usize;
    let mut expected_total: Option<u64> = None;
    let (pool_balance, node_root, total_notes) = loop {
        if pages >= max_pages {
            cache.scanned_notes = cache.frontier.len();
            return Ok(ScanStep::Checkpoint(Box::new(cache)));
        }
        pages += 1;
        let start = cache.frontier.len();
        let resp = rpc_call(
            node_addr,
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
        ingest_contiguous_notes_into_frontier(&mut cache, start, &notes, &encs, &mine)?;
    };
    if digest_bytes(&cache.frontier.root()) != node_root {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "note tree doesn't match the node's root",
        ));
    }
    cache.scanned_notes = total_notes;
    cache.last_root = Some(node_root);
    let root_digest = digest_from_bytes(&node_root)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed node pool root"))?;
    let tree = cache.build_tree_view(total_notes, root_digest);
    let found = decrypt_cached_own_notes(ivk, &cache.own, total_notes);
    let notes = check_nullifiers_for_notes(node_addr, nk, found)?;
    Ok(ScanStep::Complete(
        Box::new(PoolView {
            tree,
            pool_balance,
            notes,
        }),
        Box::new(cache),
    ))
}

/// Hydrates incremental Merkle witnesses in `cache` (and refreshes `view.tree`) when a compact
/// header scan skipped non-hit commitments and the wallet now needs Merkle authentication paths
/// to prove a shielded spend (`C2`). Keeps only `O(log N)` frontier + owned-note witnesses in RAM.
fn hydrate_witnesses_for_spend(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    mut cache: ScanCache,
    cache_path: Option<&Path>,
) -> io::Result<(PoolView, ScanCache)> {
    loop {
        match scan_from_legacy_notes_bounded(
            node_addr,
            ivk,
            nk,
            cache,
            MAX_SCAN_PAGES_PER_CHECKPOINT,
        )? {
            ScanStep::Complete(view, updated) => {
                if let Some(p) = cache_path {
                    updated.save(p, ivk)?;
                }
                return Ok((*view, *updated));
            }
            ScanStep::Checkpoint(partial) => {
                if let Some(p) = cache_path {
                    partial.save(p, ivk)?;
                }
                cache = *partial;
            }
        }
    }
}

fn ensure_view_witnesses(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    role_is_decoy: bool,
    view: PoolView,
) -> io::Result<PoolView> {
    if view.tree.has_witnesses() {
        return Ok(view);
    }
    let cache_path = (!role_is_decoy).then(|| scan_cache_path(wallet_path));
    let saved = cache_path
        .as_deref()
        .and_then(|p| ScanCache::load(p, ivk))
        .unwrap_or_default();
    let (hydrated, _) =
        hydrate_witnesses_for_spend(node_addr, ivk, nk, saved, cache_path.as_deref())?;
    Ok(hydrated)
}

/// Scans with this wallet's own keys. When unlocked under a duress PIN (`SlotRole::Decoy`),
/// never reads or overwrites the real wallet's `<wallet>.poolcache` (`H3`).
pub fn cli_pool_scan(wallet_path: &WalletFile, node_addr: SocketAddr) -> io::Result<PoolView> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    let cache = (!role.is_decoy()).then(|| scan_cache_path(wallet_path));
    scan_pool(
        node_addr,
        &key.incoming_viewing_key(),
        Some(&key.nk),
        cache.as_deref(),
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
    u64::try_from(bits).map_err(|_| bad("amount exceeds shielded pool note capacity (u64 bits)"))
}

fn new_note(
    to: &xcr_stark_circuits::pool::ShieldedAddress,
    value: u64,
    memo: &[u8],
) -> io::Result<(Note, EncryptedNote)> {
    create_note(to, value, memo, &entropy("XCR.WALLET.POOL.NOTE.V1"))
        .ok_or_else(|| bad("note value too large or memo too long"))
}

/// Builds a deposit of `amount` from this wallet's Account into its own pool address. The note
/// is worth `amount - fee`.
pub fn build_shield_tx(
    wallet_path: &WalletFile,
    amount: Amount,
    fee: Amount,
    root: xcr_stark::rpo::Digest,
) -> io::Result<PoolTx> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    let mut account = xcr_sdk::account_keypair(seed.as_bytes());
    let value = to_pool_bits(
        amount
            .bits()
            .checked_sub(fee.bits())
            .filter(|v| *v > 0)
            .ok_or_else(|| bad("amount must exceed the fee"))?,
    )?;
    let amount_u64 = to_pool_bits(amount.bits())?;
    let fee_u64 = to_pool_bits(fee.bits())?;
    let out = new_note(&key.tagged_address(), value, b"")?;
    let deposit = Deposit {
        from: account.address(),
        amount: amount_u64,
        public_key: account.public_key(),
        signature: Vec::new(),
    };
    let mut tx = build_pool_tx(
        &crate::cli_chain(),
        root,
        &[],
        &[out],
        fee_u64,
        Some(deposit),
        None,
        entropy("XCR.WALLET.POOL.PROVE.V1"),
    )
    .map_err(|e| bad(e.to_string()))?;
    let sig = xcr_sdk::sign_self_contained(&mut account, tx.tx_id(&crate::cli_chain()).as_bytes());
    tx.deposit.as_mut().unwrap().signature = sig;
    Ok(tx)
}

/// Shields `amount` (fee included) from the wallet's Account into its pool notes.
pub fn cli_pool_shield(
    wallet_path: &WalletFile,
    amount: Amount,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let view = cli_pool_scan(wallet_path, node_addr)?;
    let tx = build_shield_tx(wallet_path, amount, fee, view.tree.root())?;
    submit(node_addr, &tx)
}

/// Picks up to two unspent notes covering `need`, largest first, accumulating in `u128` (`C1`).
fn select_notes(view: &PoolView, need: u128) -> io::Result<Vec<(Note, u64)>> {
    select_notes_where(view, need, |_, _| true)
}

/// Picks up to two unspent notes that pass `eligible` covering `need`, largest first,
/// accumulating in `u128` (`C1`).
fn select_notes_where(
    view: &PoolView,
    need: u128,
    eligible: impl Fn(&Note, u64) -> bool,
) -> io::Result<Vec<(Note, u64)>> {
    let mut unspent: Vec<(Note, u64)> = view
        .notes
        .iter()
        .filter(|(n, p, s)| *s == Some(false) && eligible(n, *p))
        .map(|(n, p, _)| (n.clone(), *p))
        .collect();
    unspent.sort_by_key(|(n, _)| std::cmp::Reverse(n.value));
    for k in 1..=2.min(unspent.len()) {
        let pick = &unspent[..k];
        let sum = pick
            .iter()
            .try_fold(0u128, |acc, (n, _)| acc.checked_add(u128::from(n.value)))
            .ok_or_else(|| bad("selected note sum overflow"))?;
        if sum >= need {
            return Ok(pick.to_vec());
        }
    }
    Err(bad(format!(
        "not enough in two notes: need {}, largest two hold {}",
        Amount::from_bits(need).format_symbolic(),
        Amount::from_bits(
            unspent
                .iter()
                .take(2)
                .fold(0u128, |acc, (n, _)| acc.saturating_add(u128::from(n.value)))
        )
        .format_symbolic()
    )))
}

/// Builds a spend: `pay` (to a shielded address) and/or `withdraw` (to an Account), with change
/// back to this wallet.
pub fn build_spend_tx(
    wallet_path: &WalletFile,
    view: &PoolView,
    pay: Option<(&str, Amount, &[u8])>,
    withdraw: Option<(Address, Amount)>,
    fee: Amount,
) -> io::Result<PoolTx> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    let pay_value = pay.map_or(0, |(_, a, _)| a.bits());
    let out_value = withdraw.map_or(0, |(_, a)| a.bits());
    let need = pay_value
        .checked_add(out_value)
        .and_then(|v| v.checked_add(fee.bits()))
        .ok_or_else(|| bad("spend amount + fee overflow"))?;
    let picked = select_notes(view, need)?;
    spend_picked(&crate::cli_chain(), &key, view, &picked, pay, withdraw, fee).map(|(tx, _)| tx)
}

/// Builds a spend of exactly the notes `picked`, returning the transaction and its inputs.
fn spend_picked(
    chain: &ChainDomain,
    key: &SpendingKey,
    view: &PoolView,
    picked: &[(Note, u64)],
    pay: Option<(&str, Amount, &[u8])>,
    withdraw: Option<(Address, Amount)>,
    fee: Amount,
) -> io::Result<(PoolTx, Vec<SpendInput>)> {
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
    let mut inputs = Vec::with_capacity(picked.len());
    for (note, pos) in picked {
        let local_pos = u32::try_from(*pos)
            .map_err(|_| bad(format!("note position {pos} exceeds era-0 u32 range")))?;
        let path = view
            .tree
            .path(*pos)
            .ok_or_else(|| bad(format!("note position {pos} out of tree bounds")))?;
        inputs.push(SpendInput {
            note: note.clone(),
            position: local_pos,
            path,
            ask: key.ask,
            nk: key.nk,
        });
    }
    let mut outputs = Vec::new();
    if let Some((to, amount, memo)) = pay {
        let addr = address_from_uri(to).ok_or_else(|| bad("invalid address/shielded: address"))?;
        outputs.push(new_note(&addr, to_pool_bits(amount.bits())?, memo)?);
    }
    let change_bits = total
        .checked_sub(need)
        .ok_or_else(|| bad("selected notes do not cover spend amount + fee"))?;
    // Every transaction has at least one output; an unshield with no change sends 0 to self.
    if change_bits > 0 || outputs.is_empty() {
        outputs.push(new_note(
            &key.tagged_address(),
            to_pool_bits(change_bits)?,
            b"change",
        )?);
    }
    let withdrawal = withdraw
        .map(|(to, a)| {
            Ok::<_, io::Error>(Withdrawal {
                to,
                amount: to_pool_bits(a.bits())?,
            })
        })
        .transpose()?;
    let tx = build_pool_tx(
        chain,
        view.tree.root(),
        &inputs,
        &outputs,
        fee_u64,
        None,
        withdrawal,
        entropy("XCR.WALLET.POOL.PROVE.V1"),
    )
    .map_err(|e| bad(e.to_string()))?;
    Ok((tx, inputs))
}

/// A pool payment with its zero-knowledge Proof of Innocence (`docs/ZK_COMPLIANCE.md` §4), as
/// the payer hands it to the recipient. The payer does not submit it: the recipient checks the
/// proof first and then has the network accept this very transaction
/// ([`accept_innocent_payment`]), so funds that fail the check never arrive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InnocentPayment {
    pub tx: PoolTx,
    pub poi: PoolInnocence,
}

const INNOCENT_PAYMENT_MAGIC: [u8; 4] = *b"XPP1";

impl InnocentPayment {
    pub fn to_bytes(&self) -> Vec<u8> {
        let tx = self.tx.to_bytes();
        let mut out = INNOCENT_PAYMENT_MAGIC.to_vec();
        out.extend_from_slice(&(tx.len() as u32).to_le_bytes());
        out.extend_from_slice(&tx);
        out.extend_from_slice(&self.poi.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let rest = bytes.strip_prefix(&INNOCENT_PAYMENT_MAGIC)?;
        let len = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let tx = PoolTx::from_bytes(rest.get(4..4usize.checked_add(len)?)?)?;
        let poi = PoolInnocence::from_bytes(rest.get(4 + len..)?)?;
        Some(Self { tx, poi })
    }
}

/// Builds a private payment of `amount` to the `address/shielded:` address `to` that spends only notes
/// in the clean-deposit set `clean`, with a Proof of Innocence for every note it spends. Notes
/// are never merged first: a merged note is a new commitment that is in no clean set.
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
        u32::try_from(p).is_ok_and(|p32| clean.contains(&n.commitment(), p32))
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
        .map(|i| clean.leaf(&i.note.commitment(), i.position))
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

/// Automatically consolidates pairs of unspent shielded notes (`2 -> 1` self-transfers) whenever
/// `need` cannot be covered by two notes alone, until the largest two unspent notes cover `need`.
pub fn consolidate_until_covered(
    wallet_path: &WalletFile,
    need: u128,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<PoolView> {
    let fee_u64 = to_pool_bits(fee.bits())?;
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let key = pool_spending_key(seed.as_bytes());
    let ivk = key.incoming_viewing_key();
    let self_addr = key.tagged_address();
    let mut view = cli_pool_scan(wallet_path, node_addr)?;
    const MAX_CONSOLIDATION_ROUNDS: usize = 64;
    let mut rounds = 0usize;
    while select_notes(&view, need).is_err() {
        rounds += 1;
        if rounds > MAX_CONSOLIDATION_ROUNDS {
            return Err(bad(
                "exceeded maximum note consolidation rounds; retry after pending notes settle",
            ));
        }
        view = ensure_view_witnesses(
            wallet_path,
            node_addr,
            &ivk,
            Some(&key.nk),
            role.is_decoy(),
            view,
        )?;
        let mut unspent: Vec<(Note, u64)> = view
            .notes
            .iter()
            .filter(|(_, _, s)| *s == Some(false))
            .map(|(n, p, _)| (n.clone(), *p))
            .collect();
        if unspent.len() <= 2 {
            break;
        }
        let total_unspent = unspent
            .iter()
            .try_fold(0u128, |acc, (n, _)| acc.checked_add(u128::from(n.value)))
            .ok_or_else(|| bad("unspent note sum overflow"))?;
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
        // Merge the two largest notes first so fewer consolidation rounds are needed.
        unspent.sort_by_key(|(n, _)| std::cmp::Reverse(n.value));
        let pair = &unspent[..2];
        let pair_sum = u128::from(pair[0].0.value)
            .checked_add(u128::from(pair[1].0.value))
            .ok_or_else(|| bad("consolidation pair sum overflow"))?;
        let Some(merged_bits) = pair_sum.checked_sub(u128::from(fee_u64)).filter(|&v| v > 0) else {
            return Err(bad(
                "unspent notes are too small to cover consolidation fee",
            ));
        };
        let merged_val = to_pool_bits(merged_bits)?;
        let mut inputs = Vec::with_capacity(pair.len());
        for (note, pos) in pair {
            let local_pos = u32::try_from(*pos)
                .map_err(|_| bad(format!("note position {pos} exceeds era-0 u32 range")))?;
            let path = view
                .tree
                .path(*pos)
                .ok_or_else(|| bad(format!("note position {pos} out of tree bounds")))?;
            inputs.push(SpendInput {
                note: note.clone(),
                position: local_pos,
                path,
                ask: key.ask,
                nk: key.nk,
            });
        }
        let out = new_note(&self_addr, merged_val, b"merge")?;
        let merge_tx = build_pool_tx(
            &crate::cli_chain(),
            view.tree.root(),
            &inputs,
            &[out],
            fee_u64,
            None,
            None,
            entropy("XCR.WALLET.POOL.MERGE.V1"),
        )
        .map_err(|e| bad(e.to_string()))?;
        match submit(node_addr, &merge_tx)? {
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                ..
            } => {
                // The merged note can be spent once the seal has placed it in the tree.
                wait_pool_spend_settled(contract_id, node_addr, POOL_SETTLE_TIMEOUT)?;
                view = cli_pool_scan(wallet_path, node_addr)?;
            }
            NodeRpcResponse::ContractReceipt { message, .. } => {
                return Err(bad(format!("note consolidation rejected: {message}")));
            }
            other => {
                return Err(bad(format!("unexpected consolidation response: {other:?}")));
            }
        }
    }
    ensure_view_witnesses(
        wallet_path,
        node_addr,
        &ivk,
        Some(&key.nk),
        role.is_decoy(),
        view,
    )
}

/// Sends `amount` privately to an `address/shielded:` address, auto-consolidating notes if needed.
pub fn cli_pool_send(
    wallet_path: &WalletFile,
    to: &str,
    amount: Amount,
    memo: &str,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    crate::recipient_shield::gate(
        seed.as_bytes(),
        &crate::recipient_shield::ShieldTo::text(to),
        amount,
    )?;
    let need = amount.bits().saturating_add(fee.bits());
    let view = consolidate_until_covered(wallet_path, need, fee, node_addr)?;
    let tx = build_spend_tx(
        wallet_path,
        &view,
        Some((to, amount, memo.as_bytes())),
        None,
        fee,
    )?;
    submit(node_addr, &tx)
}

/// Unshields `amount` from the pool to a public Account, auto-consolidating notes if needed.
pub fn cli_pool_unshield(
    wallet_path: &WalletFile,
    to: Address,
    amount: Amount,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let need = amount.bits().saturating_add(fee.bits());
    let view = consolidate_until_covered(wallet_path, need, fee, node_addr)?;
    let tx = build_spend_tx(wallet_path, &view, None, Some((to, amount)), fee)?;
    submit(node_addr, &tx)
}

/// Exports the restricted `xcrlegacy1_...` [`LegacySweepKey`] for an estate executor. Contains zero
/// `ask` spend secret: it can never spend while the owner is alive, and after Legacy finalization
/// can only route `100%` of shielded notes into the owner's finalized `LegacySplitPolicy`.
pub fn cli_pool_export_legacy_sweep_key(wallet_path: &WalletFile) -> io::Result<(Address, String)> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    Ok(export_legacy_sweep_key_with_seed(seed.as_bytes()))
}

pub fn export_legacy_sweep_key_with_seed(seed: &[u8; 32]) -> (Address, String) {
    let account_addr = xcr_sdk::account_keypair(seed).address();
    let lsk = pool_spending_key(seed).legacy_sweep_key();
    (account_addr, lsk.to_uri())
}

/// Scans all unspent shielded notes belonging to `legacy_key_uri` (`xcrlegacy1_...`) and sweeps
/// them in `1..=2`-note STARK proofs (`LegacySweepAir`) into `deceased_account`'s finalized
/// on-chain `LegacySplitPolicy` percentage router.
///
/// Reuses a single incremental [`ScanCache`] across all sweep rounds so each round fetches only
/// newly appended notes instead of rescanning from leaf `0` (`C2`).
pub fn cli_pool_legacy_sweep(
    legacy_key_uri: &str,
    deceased_account: Address,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<Vec<(Amount, NodeRpcResponse)>> {
    let lsk = LegacySweepKey::from_uri(legacy_key_uri)
        .ok_or_else(|| bad("invalid `xcrlegacy1_...` LegacySweepKey URI"))?;
    const MAX_LEGACY_SWEEP_ROUNDS: usize = 256;
    let mut results = Vec::new();
    let mut scan_cache = ScanCache::default();
    for _ in 0..MAX_LEGACY_SWEEP_ROUNDS {
        let had_cache = scan_cache.scanned_notes > 0;
        let (mut view, updated_cache) = match scan_to_tip(
            node_addr,
            &lsk.fvk.incoming,
            Some(&lsk.fvk.nk),
            scan_cache,
            None,
        ) {
            Err(e) if had_cache && e.kind() == io::ErrorKind::InvalidData => scan_to_tip(
                node_addr,
                &lsk.fvk.incoming,
                Some(&lsk.fvk.nk),
                ScanCache::default(),
                None,
            )?,
            other => other?,
        };
        scan_cache = updated_cache;
        let mut unspent: Vec<(Note, u64)> = view
            .notes
            .iter()
            .filter(|(_, _, s)| *s == Some(false))
            .map(|(n, p, _)| (n.clone(), *p))
            .filter(|(n, _)| n.value > 0)
            .collect();
        if unspent.is_empty() {
            break;
        }
        if !view.tree.has_witnesses() {
            let (hydrated, hydrated_cache) = hydrate_witnesses_for_spend(
                node_addr,
                &lsk.fvk.incoming,
                Some(&lsk.fvk.nk),
                scan_cache,
                None,
            )?;
            view = hydrated;
            scan_cache = hydrated_cache;
            unspent = view
                .notes
                .iter()
                .filter(|(_, _, s)| *s == Some(false))
                .map(|(n, p, _)| (n.clone(), *p))
                .filter(|(n, _)| n.value > 0)
                .collect();
            if unspent.is_empty() {
                break;
            }
        }
        unspent.sort_by_key(|(n, _)| std::cmp::Reverse(n.value));
        let batch: Vec<(Note, u64)> = unspent.into_iter().take(2).collect();
        let batch_sum = batch
            .iter()
            .try_fold(0u128, |acc, (n, _)| acc.checked_add(u128::from(n.value)))
            .ok_or_else(|| bad("legacy sweep batch sum overflow"))?;
        let fee_u64 = to_pool_bits(fee.bits())?;
        let Some(swept_bits) = batch_sum
            .checked_sub(u128::from(fee_u64))
            .filter(|&v| v > 0)
        else {
            break;
        };
        let mut inputs = Vec::with_capacity(batch.len());
        for (note, pos) in &batch {
            let local_pos = u32::try_from(*pos)
                .map_err(|_| bad(format!("note position {pos} exceeds era-0 u32 range")))?;
            let path = view
                .tree
                .path(*pos)
                .ok_or_else(|| bad(format!("note position {pos} out of tree bounds")))?;
            inputs.push(LegacySweepInput {
                note: note.clone(),
                position: local_pos,
                path,
                ak: lsk.ak,
                nk: lsk.fvk.nk,
                lsk: lsk.lsk,
            });
        }
        let dummy = new_note(&lsk.dummy_address(), 0, b"")?;
        let tx = build_legacy_sweep_pool_tx(
            &crate::cli_chain(),
            view.tree.root(),
            deceased_account,
            &inputs,
            dummy,
            fee_u64,
            entropy("XCR.WALLET.POOL.LEGACY_SWEEP.V1"),
        )
        .map_err(|e| bad(e.to_string()))?;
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

/// Submits an already-built transaction (for tests and offline signing).
pub fn cli_pool_submit(tx: &PoolTx, node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    submit(node_addr, tx)
}

/// A clean-set publisher's side of an [`InnocentPayment`] (`docs/ZK_COMPLIANCE.md` §4 item 6):
/// checks the proofs against the roots `set` has published, has the network accept this very
/// transaction with `submit`, then adds the payment's outputs at their positions in the pool
/// (`pool` returns the pool's note commitments in order). Returns how many outputs were added; a
/// payment carried forward before adds none. The publisher needs no key and learns only what is
/// public and the zero-knowledge proofs.
pub fn admit_innocent_payment(
    chain: &ChainDomain,
    set: &mut CleanSet,
    payment: &InnocentPayment,
    submit: impl FnOnce(&PoolTx) -> io::Result<NodeRpcResponse>,
    pool: impl FnOnce() -> io::Result<Vec<Digest>>,
) -> io::Result<usize> {
    verify_pool_innocence(chain, &payment.tx, &payment.poi, set.roots())
        .map_err(|e| bad(format!("Proof of Innocence refused: {e}")))?;
    match submit(&payment.tx)? {
        NodeRpcResponse::ContractReceipt { accepted: true, .. } => {}
        NodeRpcResponse::ContractReceipt { message, .. } => {
            return Err(bad(format!("the network refused the payment: {message}")));
        }
        other => return Err(bad(format!("unexpected response: {other:?}"))),
    }
    set.carry_forward(chain, &payment.tx, &payment.poi, payment.tx.era, &pool()?)
        .map_err(|e| bad(format!("not carried forward: {e}")))
}

/// Every note commitment in the pool, in order, checked against the node's root using an
/// `O(log N)` [`IncrementalFrontier`] with no hard 16.7M abort cliff (`C2`).
///
/// Probes `fetch_pq_pool_compact_headers` first (short-circuiting empty pools and failing fast on
/// timeouts without redundant fallback; falling back to `GetPqPoolNotes` cleanly on explicit
/// unsupported-tag errors or to retrieve commitments for non-empty pools).
pub fn fetch_pool_commitments(node_addr: SocketAddr) -> io::Result<Vec<Digest>> {
    match fetch_pq_pool_compact_headers(node_addr, 0, None, 1, POOL_RPC_TIMEOUT) {
        Ok(hdr) if hdr.total_notes == 0 => {
            let (total, _, root) = fetch_pool_tip_meta(node_addr, 0)?;
            if total == 0 {
                if digest_bytes(&IncrementalFrontier::default().root()) != root {
                    return Err(bad("node returned an inconsistent empty pool root"));
                }
                return Ok(Vec::new());
            }
        }
        Ok(_) => {}
        Err(e) if is_compact_headers_unsupported(&e) => {}
        Err(e) => return Err(e),
    }

    let mut frontier = IncrementalFrontier::default();
    let mut out = Vec::new();
    let mut expected_total: Option<u64> = None;
    loop {
        let start = out.len() as u64;
        let resp = rpc_call(
            node_addr,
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
            return Ok(out);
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

/// [`admit_innocent_payment`] for the clean set saved at `set_path`, through `node_addr`; saves
/// the set if anything was added.
pub fn cli_pool_carry_forward(
    set_path: &Path,
    payment: &[u8],
    node_addr: SocketAddr,
) -> io::Result<(usize, Digest)> {
    let mut set =
        CleanSet::from_bytes(&fs::read(set_path)?).ok_or_else(|| bad("malformed clean set"))?;
    let payment =
        InnocentPayment::from_bytes(payment).ok_or_else(|| bad("malformed pool payment"))?;
    let added = admit_innocent_payment(
        &crate::cli_chain(),
        &mut set,
        &payment,
        |tx| submit(node_addr, tx),
        || fetch_pool_commitments(node_addr),
    )?;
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
        let cache = ScanCache {
            scanned_notes: 3,
            last_root: Some(digest_bytes(&frontier.root())),
            frontier,
            own: vec![OwnedNoteCache {
                pos: 1,
                raw: vec![9; 40],
                witness: Some(witnesses[0].clone()),
            }],
        };
        let dir = std::env::temp_dir().join(format!("xcr_scan_cache_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.poolcache");
        cache.save(&path, &key.incoming_viewing_key()).unwrap();
        assert_eq!(
            ScanCache::load(&path, &key.incoming_viewing_key()),
            Some(cache)
        );
        assert_eq!(ScanCache::load(&path, &other.incoming_viewing_key()), None);
        // The file reveals nothing in clear, and any change to it is refused.
        let mut bytes = fs::read(&path).unwrap();
        assert!(!bytes.windows(32).any(|w| w == [9u8; 32]));
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        xcr_sdk::owner_only::write_owner_only_file(&path, &bytes).unwrap();
        assert_eq!(ScanCache::load(&path, &key.incoming_viewing_key()), None);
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
        let high_pos: u64 = (1u64 << 32) + 42;
        let high_cache = ScanCache {
            scanned_notes: high_pos + 10,
            last_root: Some([0x77; 32]),
            frontier: IncrementalFrontier {
                len: high_pos + 10,
                filled: [EMPTY_DIGEST; TREE_DEPTH],
            },
            own: vec![OwnedNoteCache {
                pos: high_pos,
                raw: vec![1, 2, 3, 4],
                witness: None,
            }],
        };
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
            assert_eq!(p_inc, p_full);
            if let Some(w) = maybe_w {
                witnesses.push(w);
            }
            leaves.push(cm);
            assert_eq!(
                frontier.root(),
                full.root(),
                "root mismatch at len {}",
                i + 1
            );
            for w in &witnesses {
                let inc_path = frontier.path_for(w).unwrap();
                let full_path = full.path(w.pos).unwrap();
                assert_eq!(
                    inc_path,
                    full_path,
                    "path mismatch for leaf {} at len {}",
                    w.pos,
                    i + 1
                );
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
        let cache = ScanCache {
            scanned_notes: frontier.len(),
            last_root: Some(digest_bytes(&frontier.root())),
            frontier,
            own: vec![OwnedNoteCache {
                pos: 0,
                raw: vec![0xaa; 32],
                witness: Some(witnesses[0].clone()),
            }],
        };
        assert!(cache.encode().len() < 2_500);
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
            let hdr = enc
                .compact_header(0)
                .expect("tagged V2 note has compact header");
            headers.push((hdr.view_tag, hdr.eph_pk, hdr.shard_hint));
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
                        let slice = if start < raw_notes.len() {
                            vec![raw_notes[start].clone()]
                        } else {
                            Vec::new()
                        };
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
        assert_eq!(compact_calls.load(Ordering::Relaxed), 1);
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
        let ok = |_: &PoolTx| Ok(receipt(true));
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
}
