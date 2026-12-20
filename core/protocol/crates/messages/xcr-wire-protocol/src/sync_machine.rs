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

//! Pure, zero-I/O WAN state-sync pagination state machine and checkpoint handover vote
//! aggregator.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: MTU-safe `<= 1,200`-byte chunk cursor pagination, stall/retry budgets,
//!   and bounded handover slot aggregation drive wire message sequencing without performing I/O.
//! - `[CONSENSUS-FROZEN]`: Streamed snapshot item digests (`XCR.NODE.SNAPSHOT_ITEMS.V1`), attested
//!   snapshot root commitments (`XCR.NODE.SNAPSHOT_ROOT.V1`), and checkpoint handover quorum
//!   certificates (`seal_handover_message` / `HandoverCertificate`) verify consensus state.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use xcr_consensus::{HandoverCertificate, HandoverVote, QuorumCommittee, seal_handover_message};
use xcr_crypto::{Sha256, ct_eq_slice, domain_hash};
use xcr_primitives::{Address, ChainDomain, EpochId, Hash32};

use crate::MAX_SINGLE_UDP_DATAGRAM_BYTES;
use crate::p2p::SyncItem;

// ── WAN State-Sync Constants & Canonical Digests ────────────────────────────────────────────────

/// Maximum framed item payload per single-datagram MTU-safe WAN sync chunk (`<= 1,200` bytes).
pub const MAX_SYNC_PAGE_BYTES: usize = MAX_SINGLE_UDP_DATAGRAM_BYTES;
const _: () = assert!(MAX_SYNC_PAGE_BYTES <= 1_200);

/// Default per-chunk retry interval in milliseconds (`300 ms`).
pub const DEFAULT_SYNC_RETRY_INTERVAL_MS: u64 = 300;
/// Default overall stall timeout without forward cursor progress (`2,000 ms`).
pub const DEFAULT_SYNC_STALL_TIMEOUT_MS: u64 = 2_000;
/// Default maximum retries for a single stalled cursor before aborting.
pub const DEFAULT_MAX_SYNC_RETRIES_PER_CURSOR: u32 = 8;
/// Default cap on total pages accepted in one sync session (`u64`, `[H-01]`).
pub const DEFAULT_MAX_SYNC_PAGES: u64 = 65_536;
/// Default pre-certificate byte budget (`4 MiB`).
pub const DEFAULT_MAX_SYNC_TOTAL_BYTES: usize = 4 * 1024 * 1024;

/// Registered domain tag for V1 256-bit streamed snapshot item digests (`xcr-epoch-kernel`).
const SNAPSHOT_ITEMS_V1_DOMAIN: &str = "XCR.NODE.SNAPSHOT_ITEMS.V1";
/// Registered domain tag for V1 256-bit attested snapshot roots (`xcr-epoch-kernel`).
const SNAPSHOT_ROOT_V1_DOMAIN: &str = "XCR.NODE.SNAPSHOT_ROOT.V1";

/// Returns whether `item` is covered by the canonical snapshot items digest.
///
/// Matches `xcr_epoch_kernel::snapshot_commitment::digest_seal_snapshot_for_width` 1:1: covers
/// consensus-certified ledger state items while leaving out items proven independently
/// (`KeyBundle` against account commitments, `ValidatorKeyBundle` against certified seal-chain
/// committees, `SealLink` variants against quorum certificates, `StealthOutputV3` hot sidecar
/// announcements against `LedgerState::stealth_utxos` + recipient `janus_tag`) and unrecognized
/// extensions.
#[must_use]
pub fn sync_item_covered_by_digest(item: &SyncItem) -> bool {
    !matches!(
        item,
        SyncItem::KeyBundle { .. }
            | SyncItem::ValidatorKeyBundle(_)
            | SyncItem::StealthOutputV3 { .. }
            | SyncItem::GenesisSealLink { .. }
            | SyncItem::SealLink { .. }
            | SyncItem::HandoverSealLink { .. }
            | SyncItem::Unrecognized { .. }
    )
}

/// Computes the canonical `XCR.NODE.SNAPSHOT_ITEMS.V1` digest over `items` in stream order.
#[must_use]
pub fn compute_sync_items_digest(items: &[SyncItem]) -> Hash32 {
    let mut acc = StreamingSyncDigest::new();
    for item in items {
        acc.add(item);
    }
    acc.finish()
}

/// Computes the canonical V1 attested snapshot root over `(ledger_root, items_digest)`.
#[must_use]
pub fn attested_snapshot_root(ledger_root: &Hash32, items_digest: &Hash32) -> Hash32 {
    domain_hash(
        SNAPSHOT_ROOT_V1_DOMAIN,
        &[ledger_root.as_bytes(), items_digest.as_bytes()],
    )
}

/// Splits `items` into MTU-safe `[start, end)` ranges whose framed byte lengths each stay
/// `<= max_chunk_bytes` (clamped to [`MAX_SYNC_PAGE_BYTES`]). Returns `None` if any single item's
/// framed length exceeds `max_chunk_bytes`.
#[must_use]
pub fn paginate_mtu_sync_items(
    items: &[SyncItem],
    max_chunk_bytes: usize,
) -> Option<Vec<(usize, usize)>> {
    let cap = max_chunk_bytes.clamp(1, MAX_SYNC_PAGE_BYTES);
    if items.is_empty() {
        return Some(Vec::new());
    }
    let mut pages = Vec::new();
    let mut start = 0usize;
    let mut used = 0usize;
    for (idx, item) in items.iter().enumerate() {
        let len = item.framed_len();
        if len > cap {
            return None;
        }
        if idx > start && used.saturating_add(len) > cap {
            pages.push((start, idx));
            start = idx;
            used = len;
        } else {
            used = used.saturating_add(len);
        }
    }
    pages.push((start, items.len()));
    Some(pages)
}

#[derive(Clone)]
struct StreamingSyncDigest {
    hasher: Sha256,
    scratch: Vec<u8>,
}

impl StreamingSyncDigest {
    fn new() -> Self {
        let mut hasher = Sha256::new();
        hasher.update(&(SNAPSHOT_ITEMS_V1_DOMAIN.len() as u32).to_le_bytes());
        hasher.update(SNAPSHOT_ITEMS_V1_DOMAIN.as_bytes());
        Self {
            hasher,
            scratch: Vec::new(),
        }
    }

    fn add(&mut self, item: &SyncItem) {
        if !sync_item_covered_by_digest(item) {
            return;
        }
        self.scratch.clear();
        item.encode_into(&mut self.scratch);
        let len_le = (self.scratch.len() as u64).to_le_bytes();
        self.hasher.update(&len_le);
        self.hasher.update(&self.scratch);
    }

    fn finish(self) -> Hash32 {
        Hash32(self.hasher.finalize())
    }
}

// ── Pure Sans-I/O WAN Sync State Machine ────────────────────────────────────────────────────────

/// Verified consensus target that [`WanSyncMachine`] syncs toward.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncTarget {
    pub target_epoch: EpochId,
    pub expected_state_root: Hash32,
    pub expected_items_digest: Hash32,
}

/// Configuration bounds and retry/stall timeouts for [`WanSyncMachine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WanSyncConfig {
    /// Maximum framed bytes accepted in one chunk (strictly clamped to `<= MAX_SYNC_PAGE_BYTES`).
    pub max_chunk_bytes: usize,
    pub max_pages: u64,
    pub max_total_bytes: usize,
    pub retry_interval_ms: u64,
    pub stall_timeout_ms: u64,
    pub max_retries_per_cursor: u32,
}

impl Default for WanSyncConfig {
    fn default() -> Self {
        Self {
            max_chunk_bytes: MAX_SYNC_PAGE_BYTES,
            max_pages: DEFAULT_MAX_SYNC_PAGES,
            max_total_bytes: DEFAULT_MAX_SYNC_TOTAL_BYTES,
            retry_interval_ms: DEFAULT_SYNC_RETRY_INTERVAL_MS,
            stall_timeout_ms: DEFAULT_SYNC_STALL_TIMEOUT_MS,
            max_retries_per_cursor: DEFAULT_MAX_SYNC_RETRIES_PER_CURSOR,
        }
    }
}

/// Reason [`WanSyncMachine`] aborted an active sync session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncAbortReason {
    EmptyChunk,
    InvalidSnapshotHeader,
    TotalPagesMismatch,
    PageLimitExceeded,
    ChunkExceedsMtu { bytes: usize, max: usize },
    TotalByteLimitExceeded,
    UnrecognizedCriticalItem(u8),
    EpochMismatch { expected: EpochId, got: EpochId },
    StateRootMismatch { expected: Hash32, got: Hash32 },
    ItemsDigestMismatch { expected: Hash32, got: Hash32 },
    RetryBudgetExhausted,
    Stalled,
}

impl fmt::Display for SyncAbortReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyChunk => f.write_str("peer delivered an empty sync chunk"),
            Self::InvalidSnapshotHeader => f.write_str("peer returned invalid snapshot metadata"),
            Self::TotalPagesMismatch => f.write_str("peer changed total_pages mid-snapshot"),
            Self::PageLimitExceeded => f.write_str("snapshot total_pages exceeds configured cap"),
            Self::ChunkExceedsMtu { bytes, max } => {
                write!(
                    f,
                    "sync chunk of {bytes} bytes exceeds MTU cap of {max} bytes"
                )
            }
            Self::TotalByteLimitExceeded => {
                f.write_str("accumulated sync bytes exceeded configured byte budget")
            }
            Self::UnrecognizedCriticalItem(tag) => {
                write!(
                    f,
                    "sync stream contains unrecognized critical item tag {tag}"
                )
            }
            Self::EpochMismatch { expected, got } => {
                write!(f, "sync header epoch {} != target {}", got.0, expected.0)
            }
            Self::StateRootMismatch { .. } => {
                f.write_str("sync state root does not match expected target state root")
            }
            Self::ItemsDigestMismatch { .. } => {
                f.write_str("sync items digest does not match expected target items digest")
            }
            Self::RetryBudgetExhausted => {
                f.write_str("sync cursor retry budget exhausted without progress")
            }
            Self::Stalled => f.write_str("sync stalled past stall_timeout_ms"),
        }
    }
}

impl core::error::Error for SyncAbortReason {}

/// Action emitted by [`WanSyncMachine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncAction {
    RequestChunk { cursor: u64 },
    Complete { verified_items: Vec<SyncItem> },
    Abort { reason: SyncAbortReason },
}

/// Lifecycle phase of [`WanSyncMachine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncPhase {
    Idle,
    Syncing,
    Completed,
    Aborted(SyncAbortReason),
}

/// Pure Sans-I/O MTU-bounded WAN state-sync cursor machine.
#[derive(Clone)]
pub struct WanSyncMachine {
    config: WanSyncConfig,
    phase: SyncPhase,
    target: Option<SyncTarget>,
    snapshot_id: Option<u64>,
    total_pages: Option<u64>,
    next_cursor: u64,
    received_items: Vec<SyncItem>,
    accumulated_bytes: usize,
    digest: StreamingSyncDigest,
    observed_header_epoch: Option<EpochId>,
    observed_target_state_root: Option<Hash32>,
    last_progress_ms: u64,
    last_request_ms: u64,
    retries_for_cursor: u32,
}

impl fmt::Debug for WanSyncMachine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WanSyncMachine")
            .field("config", &self.config)
            .field("phase", &self.phase)
            .field("target", &self.target)
            .field("snapshot_id", &self.snapshot_id)
            .field("total_pages", &self.total_pages)
            .field("next_cursor", &self.next_cursor)
            .field("received_items_len", &self.received_items.len())
            .field("accumulated_bytes", &self.accumulated_bytes)
            .field("last_progress_ms", &self.last_progress_ms)
            .field("retries_for_cursor", &self.retries_for_cursor)
            .finish()
    }
}

impl Default for WanSyncMachine {
    fn default() -> Self {
        Self::new(WanSyncConfig::default())
    }
}

impl WanSyncMachine {
    /// Creates an idle WAN sync state machine, clamping `config.max_chunk_bytes` to
    /// `<= MAX_SYNC_PAGE_BYTES` (`1,200` bytes).
    #[must_use]
    pub fn new(mut config: WanSyncConfig) -> Self {
        config.max_chunk_bytes = config.max_chunk_bytes.clamp(1, MAX_SYNC_PAGE_BYTES);
        Self {
            config,
            phase: SyncPhase::Idle,
            target: None,
            snapshot_id: None,
            total_pages: None,
            next_cursor: 0,
            received_items: Vec::new(),
            accumulated_bytes: 0,
            digest: StreamingSyncDigest::new(),
            observed_header_epoch: None,
            observed_target_state_root: None,
            last_progress_ms: 0,
            last_request_ms: 0,
            retries_for_cursor: 0,
        }
    }

    /// Starts syncing toward `target` at `now_ms`, returning the initial chunk request at cursor 0.
    pub fn start(&mut self, target: SyncTarget, now_ms: u64) -> SyncAction {
        self.phase = SyncPhase::Syncing;
        self.target = Some(target);
        self.snapshot_id = None;
        self.total_pages = None;
        self.next_cursor = 0;
        self.received_items.clear();
        self.accumulated_bytes = 0;
        self.digest = StreamingSyncDigest::new();
        self.observed_header_epoch = None;
        self.observed_target_state_root = None;
        self.last_progress_ms = now_ms;
        self.last_request_ms = now_ms;
        self.retries_for_cursor = 0;
        SyncAction::RequestChunk { cursor: 0 }
    }

    /// Feeds an incoming `SyncChunkResponse` page into the state machine at `now_ms`.
    ///
    /// Returns `None` for benign stale/duplicate/out-of-order pages that do not advance or abort
    /// the sync, or `Some(SyncAction)` for the next chunk request, completion, or abort.
    pub fn on_chunk(
        &mut self,
        snapshot_id: u64,
        page: u64,
        total_pages: u64,
        items: Vec<SyncItem>,
        now_ms: u64,
    ) -> Option<SyncAction> {
        if self.phase != SyncPhase::Syncing {
            return None;
        }
        let target = self.target?;

        if items.is_empty() {
            return Some(self.abort(SyncAbortReason::EmptyChunk));
        }
        if snapshot_id == 0 || total_pages == 0 {
            return Some(self.abort(SyncAbortReason::InvalidSnapshotHeader));
        }
        if total_pages > self.config.max_pages {
            return Some(self.abort(SyncAbortReason::PageLimitExceeded));
        }

        // Pin snapshot metadata on page 0; ignore responses from unrelated snapshots or wrong cursor.
        match (self.snapshot_id, self.total_pages) {
            (None, None) => {
                if page != 0 {
                    return None;
                }
                self.snapshot_id = Some(snapshot_id);
                self.total_pages = Some(total_pages);
            }
            (Some(expected_sid), Some(expected_total)) => {
                if snapshot_id != expected_sid {
                    return None;
                }
                if total_pages != expected_total {
                    return Some(self.abort(SyncAbortReason::TotalPagesMismatch));
                }
                if page != self.next_cursor {
                    return None;
                }
            }
            _ => return Some(self.abort(SyncAbortReason::InvalidSnapshotHeader)),
        }

        let chunk_bytes = items
            .iter()
            .fold(0usize, |acc, item| acc.saturating_add(item.framed_len()));
        if chunk_bytes > self.config.max_chunk_bytes {
            return Some(self.abort(SyncAbortReason::ChunkExceedsMtu {
                bytes: chunk_bytes,
                max: self.config.max_chunk_bytes,
            }));
        }
        let Some(new_total_bytes) = self.accumulated_bytes.checked_add(chunk_bytes) else {
            return Some(self.abort(SyncAbortReason::TotalByteLimitExceeded));
        };
        if new_total_bytes > self.config.max_total_bytes {
            return Some(self.abort(SyncAbortReason::TotalByteLimitExceeded));
        }

        for item in &items {
            match item {
                SyncItem::Unrecognized {
                    critical: true,
                    body,
                } => {
                    let tag = body.first().copied().unwrap_or(0);
                    return Some(self.abort(SyncAbortReason::UnrecognizedCriticalItem(tag)));
                }
                SyncItem::Header { active_epoch, .. } => {
                    self.observed_header_epoch = Some(*active_epoch);
                }
                SyncItem::GenesisSealLink { header, .. }
                | SyncItem::SealLink { header, .. }
                | SyncItem::HandoverSealLink { header, .. }
                    if header.epoch == target.target_epoch =>
                {
                    self.observed_target_state_root = Some(header.state_root);
                }
                _ => {}
            }
        }

        for item in items {
            self.digest.add(&item);
            self.received_items.push(item);
        }
        self.accumulated_bytes = new_total_bytes;
        self.next_cursor = self.next_cursor.saturating_add(1);
        self.retries_for_cursor = 0;
        self.last_progress_ms = self.last_progress_ms.max(now_ms);
        self.last_request_ms = now_ms;

        if self.next_cursor >= total_pages {
            return Some(self.finalize_sync(target));
        }

        Some(SyncAction::RequestChunk {
            cursor: self.next_cursor,
        })
    }

    /// Evaluates retry and stall timers at `now_ms`.
    pub fn on_tick(&mut self, now_ms: u64) -> Option<SyncAction> {
        if self.phase != SyncPhase::Syncing {
            return None;
        }
        if self.config.stall_timeout_ms > 0
            && now_ms.saturating_sub(self.last_progress_ms) >= self.config.stall_timeout_ms
        {
            return Some(self.abort(SyncAbortReason::Stalled));
        }
        if self.config.retry_interval_ms > 0
            && now_ms.saturating_sub(self.last_request_ms) >= self.config.retry_interval_ms
        {
            if self.retries_for_cursor >= self.config.max_retries_per_cursor {
                return Some(self.abort(SyncAbortReason::RetryBudgetExhausted));
            }
            self.retries_for_cursor = self.retries_for_cursor.saturating_add(1);
            self.last_request_ms = now_ms;
            return Some(SyncAction::RequestChunk {
                cursor: self.next_cursor,
            });
        }
        None
    }

    fn finalize_sync(&mut self, target: SyncTarget) -> SyncAction {
        if let Some(got_epoch) = self.observed_header_epoch
            && got_epoch != target.target_epoch
        {
            return self.abort(SyncAbortReason::EpochMismatch {
                expected: target.target_epoch,
                got: got_epoch,
            });
        }
        if let Some(got_root) = self.observed_target_state_root
            && !ct_eq_slice(got_root.as_bytes(), target.expected_state_root.as_bytes())
        {
            return self.abort(SyncAbortReason::StateRootMismatch {
                expected: target.expected_state_root,
                got: got_root,
            });
        }
        let finished = core::mem::replace(&mut self.digest, StreamingSyncDigest::new()).finish();
        if !ct_eq_slice(finished.as_bytes(), target.expected_items_digest.as_bytes()) {
            return self.abort(SyncAbortReason::ItemsDigestMismatch {
                expected: target.expected_items_digest,
                got: finished,
            });
        }
        self.phase = SyncPhase::Completed;
        let verified_items = core::mem::take(&mut self.received_items);
        SyncAction::Complete { verified_items }
    }

    fn abort(&mut self, reason: SyncAbortReason) -> SyncAction {
        self.phase = SyncPhase::Aborted(reason);
        self.received_items.clear();
        self.accumulated_bytes = 0;
        SyncAction::Abort { reason }
    }

    /// Current sync phase.
    #[must_use]
    pub const fn phase(&self) -> SyncPhase {
        self.phase
    }

    /// Active sync target, if started.
    #[must_use]
    pub const fn target(&self) -> Option<SyncTarget> {
        self.target
    }

    /// Next expected chunk cursor.
    #[must_use]
    pub const fn next_cursor(&self) -> u64 {
        self.next_cursor
    }

    /// Framed bytes accumulated so far in the active sync session.
    #[must_use]
    pub const fn accumulated_bytes(&self) -> usize {
        self.accumulated_bytes
    }

    /// Active snapshot ID learned from page 0, if any.
    #[must_use]
    pub const fn snapshot_id(&self) -> Option<u64> {
        self.snapshot_id
    }
}

// ── Checkpoint Handover Vote Aggregator ─────────────────────────────────────────────────────────

/// Default maximum distinct checkpoint handover slots tracked concurrently.
pub const DEFAULT_MAX_HANDOVER_SLOTS: usize = 4;
/// Default maximum completed `(from_epoch, to_epoch)` pairs remembered to suppress duplicate
/// re-emission of already-formed certificates.
pub const DEFAULT_MAX_COMPLETED_HANDOVERS: usize = 64;

/// Canonical checkpoint transition pair `(from_checkpoint, to_checkpoint)` keyed in
/// [`HandoverAggregator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HandoverCheckpointPair {
    pub to_epoch: EpochId,
    pub from_epoch: EpochId,
    pub from_seal_id: Hash32,
    pub to_seal_id: Hash32,
}

/// Outcome of submitting a verified [`HandoverVote`] to [`HandoverAggregator`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandoverVoteOutcome {
    Accepted {
        accumulated_weight: u128,
        required_weight: u128,
    },
    Duplicate,
    AlreadyCompleted,
    CertificateFormed(HandoverCertificate),
}

/// Why [`HandoverAggregator::add_vote`] rejected a [`HandoverVote`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoverRejectReason {
    InvalidEpochOrder,
    InvalidCheckpointInterval,
    CommitteeEpochMismatch,
    InvalidSignatureOrNonMember,
    /// Validator already signed a conflicting `(from_seal_id, to_seal_id)` pair for the same
    /// `(from_epoch, to_epoch)` span (`07 HIGH-02`).
    Equivocation,
    /// All handover slots are occupied by equal-or-higher-weight slots for the same or newer
    /// checkpoint epochs.
    SlotCapacityExceeded,
}

impl fmt::Display for HandoverRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEpochOrder => f.write_str("handover to_epoch must exceed from_epoch"),
            Self::InvalidCheckpointInterval => {
                f.write_str("handover epoch span does not match required checkpoint interval")
            }
            Self::CommitteeEpochMismatch => {
                f.write_str("committee epoch must equal from_epoch + 1")
            }
            Self::InvalidSignatureOrNonMember => {
                f.write_str("handover vote signature failed verification against quorum committee")
            }
            Self::Equivocation => f.write_str(
                "validator equivocated on conflicting handover seals for the same epoch span",
            ),
            Self::SlotCapacityExceeded => {
                f.write_str("handover aggregator slots full with higher-or-equal weight candidates")
            }
        }
    }
}

impl core::error::Error for HandoverRejectReason {}

/// Maximum tracked `(from_epoch, to_epoch, validator)` equivocation records retained in memory.
const MAX_TRACKED_HANDOVER_VOTES: usize = 1_024;

/// Pure Sans-I/O checkpoint handover vote collector and [`HandoverCertificate`] assembler.
#[derive(Clone, Debug)]
pub struct HandoverAggregator {
    max_slots: usize,
    checkpoint_interval: Option<u64>,
    slots: BTreeMap<HandoverCheckpointPair, BTreeMap<Address, (u64, HandoverVote)>>,
    /// Tracks `(to_epoch, from_epoch, validator) -> (from_seal_id, to_seal_id)` to detect and
    /// reject cross-slot equivocation across the same checkpoint span.
    seen_votes: BTreeMap<(EpochId, EpochId, Address), (Hash32, Hash32)>,
    completed: BTreeSet<(EpochId, EpochId)>,
}

impl Default for HandoverAggregator {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_HANDOVER_SLOTS, None)
    }
}

impl HandoverAggregator {
    /// Creates an empty aggregator retaining at most `max_slots` open checkpoint slots and
    /// optionally enforcing a fixed `checkpoint_interval` between `from_epoch` and `to_epoch`.
    #[must_use]
    pub fn new(max_slots: usize, checkpoint_interval: Option<u64>) -> Self {
        Self {
            max_slots: max_slots.max(1),
            checkpoint_interval: checkpoint_interval.filter(|&i| i > 0),
            slots: BTreeMap::new(),
            seen_votes: BTreeMap::new(),
            completed: BTreeSet::new(),
        }
    }

    /// Verifies `vote` against `committee` over [`seal_handover_message`], detects cross-slot
    /// equivocation per `(from_epoch, to_epoch, validator)`, evicts only lowest-accumulated-weight
    /// slots at capacity, and emits a verified [`HandoverCertificate`] once quorum weight is met.
    pub fn add_vote(
        &mut self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        vote: HandoverVote,
    ) -> Result<HandoverVoteOutcome, HandoverRejectReason> {
        if vote.to_epoch <= vote.from_epoch {
            return Err(HandoverRejectReason::InvalidEpochOrder);
        }
        if let Some(interval) = self.checkpoint_interval
            && vote.to_epoch.0.checked_sub(vote.from_epoch.0) != Some(interval)
        {
            return Err(HandoverRejectReason::InvalidCheckpointInterval);
        }
        if vote.from_epoch.0.checked_add(1) != Some(committee.epoch.0) {
            return Err(HandoverRejectReason::CommitteeEpochMismatch);
        }

        // Verify the vote commits to the canonical `seal_handover_message` digest and valid
        // committee member signature.
        let expected_digest = seal_handover_message(
            chain,
            vote.from_epoch,
            &vote.from_seal_id,
            vote.to_epoch,
            &vote.to_seal_id,
        );
        if vote.signing_message(chain) != expected_digest {
            return Err(HandoverRejectReason::InvalidSignatureOrNonMember);
        }
        let Some(weight) = vote.verify(chain, committee) else {
            return Err(HandoverRejectReason::InvalidSignatureOrNonMember);
        };

        let epoch_pair = (vote.from_epoch, vote.to_epoch);
        if self.completed.contains(&epoch_pair) {
            return Ok(HandoverVoteOutcome::AlreadyCompleted);
        }

        let vote_span_key = (vote.to_epoch, vote.from_epoch, vote.validator);
        let seal_pair = (vote.from_seal_id, vote.to_seal_id);
        if let Some(&prior_seals) = self.seen_votes.get(&vote_span_key) {
            if prior_seals == seal_pair {
                return Ok(HandoverVoteOutcome::Duplicate);
            }
            return Err(HandoverRejectReason::Equivocation);
        }

        let key = HandoverCheckpointPair {
            to_epoch: vote.to_epoch,
            from_epoch: vote.from_epoch,
            from_seal_id: vote.from_seal_id,
            to_seal_id: vote.to_seal_id,
        };

        if !self.slots.contains_key(&key) && self.slots.len() >= self.max_slots {
            // Evict strictly the lowest-accumulated-weight slot (breaking ties by oldest
            // `to_epoch`), never letting lower-weight or same-epoch noise displace an honest slot.
            let weakest = self
                .slots
                .iter()
                .map(|(pair, votes)| {
                    let w: u128 = votes.values().map(|(vw, _)| u128::from(*vw)).sum();
                    (w, *pair)
                })
                .min();
            match weakest {
                Some((weak_w, weak_pair))
                    if weak_w < u128::from(weight)
                        || (weak_w == u128::from(weight) && key.to_epoch > weak_pair.to_epoch) =>
                {
                    self.slots.remove(&weak_pair);
                }
                _ => return Err(HandoverRejectReason::SlotCapacityExceeded),
            }
        }

        if self.seen_votes.len() >= MAX_TRACKED_HANDOVER_VOTES {
            self.seen_votes.pop_first();
        }
        self.seen_votes.insert(vote_span_key, seal_pair);

        let slot = self.slots.entry(key).or_default();
        if slot.contains_key(&vote.validator) {
            return Ok(HandoverVoteOutcome::Duplicate);
        }
        slot.insert(vote.validator, (weight, vote));

        let accumulated_weight: u128 = slot.values().map(|(w, _)| u128::from(*w)).sum();
        let required_weight = committee.quorum_threshold_u128();
        if accumulated_weight >= required_weight {
            let gathered: Vec<HandoverVote> = slot.values().map(|(_, v)| v.clone()).collect();
            if let Some(certificate) = HandoverCertificate::from_votes(chain, committee, &gathered)
            {
                self.slots.remove(&key);
                self.seen_votes
                    .retain(|&(to_ep, from_ep, _), _| (from_ep, to_ep) != epoch_pair);
                self.mark_completed(epoch_pair);
                return Ok(HandoverVoteOutcome::CertificateFormed(certificate));
            }
        }

        Ok(HandoverVoteOutcome::Accepted {
            accumulated_weight,
            required_weight,
        })
    }

    fn mark_completed(&mut self, pair: (EpochId, EpochId)) {
        self.completed.insert(pair);
        while self.completed.len() > DEFAULT_MAX_COMPLETED_HANDOVERS {
            self.completed.pop_first();
        }
    }

    /// Number of currently open checkpoint handover slots.
    #[must_use]
    pub fn open_slots(&self) -> usize {
        self.slots.len()
    }

    /// Number of distinct verified votes collected so far for `pair`.
    #[must_use]
    pub fn vote_count(&self, pair: &HandoverCheckpointPair) -> usize {
        self.slots.get(pair).map_or(0, BTreeMap::len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use xcr_consensus::QuorumMember;
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_primitives::Amount;

    fn sample_sync_items(count: usize) -> Vec<SyncItem> {
        let mut items = Vec::with_capacity(count + 1);
        items.push(SyncItem::Header {
            active_epoch: EpochId(42),
            settled_epoch: EpochId(41),
            active_epoch_seed: Hash32([0x11; 32]),
            circulating_supply: Amount::from_bits(1_000_000),
            total_burned: Amount::from_bits(500),
            endurance_balance: Amount::from_bits(25_000),
            unsettled_fee_bits: 0,
            seal_time_unix: 1_700_000_000,
        });
        for i in 0..count {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&(i as u64).to_le_bytes());
            items.push(SyncItem::SpentNullifier(Hash32(b)));
        }
        items
    }

    #[test]
    fn wan_sync_machine_paginates_mtu_chunks_and_completes_verified() {
        let items = sample_sync_items(50);
        let pages = paginate_mtu_sync_items(&items, MAX_SYNC_PAGE_BYTES).expect("fits MTU");
        assert!(pages.len() >= 2, "expected multiple <=1,200 B MTU chunks");
        for &(s, e) in &pages {
            let chunk_bytes: usize = items[s..e].iter().map(SyncItem::framed_len).sum();
            assert!(chunk_bytes <= MAX_SYNC_PAGE_BYTES);
        }

        let items_digest = compute_sync_items_digest(&items);
        let target = SyncTarget {
            target_epoch: EpochId(42),
            expected_state_root: attested_snapshot_root(&Hash32([0xaa; 32]), &items_digest),
            expected_items_digest: items_digest,
        };

        let mut machine = WanSyncMachine::default();
        assert_eq!(
            machine.start(target, 1_000),
            SyncAction::RequestChunk { cursor: 0 }
        );

        let total_pages = pages.len() as u64;
        let mut final_items = None;
        for (idx, &(s, e)) in pages.iter().enumerate() {
            let page_items = items[s..e].to_vec();
            let action = machine
                .on_chunk(
                    77,
                    idx as u64,
                    total_pages,
                    page_items,
                    1_000 + idx as u64 * 50,
                )
                .expect("expected sync action");
            if idx + 1 < pages.len() {
                assert_eq!(
                    action,
                    SyncAction::RequestChunk {
                        cursor: (idx + 1) as u64
                    }
                );
            } else {
                match action {
                    SyncAction::Complete { verified_items } => final_items = Some(verified_items),
                    other => panic!("expected Complete, got {other:?}"),
                }
            }
        }
        assert_eq!(final_items.unwrap(), items);
        assert_eq!(machine.phase(), SyncPhase::Completed);
    }

    #[test]
    fn wan_sync_machine_rejects_oversized_mtu_corrupted_digest_retries_and_stall() {
        let items = sample_sync_items(40);
        let good_digest = compute_sync_items_digest(&items);
        let target = SyncTarget {
            target_epoch: EpochId(42),
            expected_state_root: Hash32([0xbb; 32]),
            expected_items_digest: good_digest,
        };

        // 1. Oversized (> 1,200 B) chunk is aborted immediately.
        let mut mtu_check = WanSyncMachine::default();
        mtu_check.start(target, 0);
        let action = mtu_check.on_chunk(1, 0, 1, items.clone(), 10).unwrap();
        assert!(matches!(
            action,
            SyncAction::Abort {
                reason: SyncAbortReason::ChunkExceedsMtu { .. }
            }
        ));

        // 2. Tampered item causes ItemsDigestMismatch on final page.
        let mut tampered = sample_sync_items(5);
        let tampered_pages = paginate_mtu_sync_items(&tampered, MAX_SYNC_PAGE_BYTES).unwrap();
        let expected_good = compute_sync_items_digest(&tampered);
        tampered[1] = SyncItem::SpentNullifier(Hash32([0xff; 32]));
        let mut digest_check = WanSyncMachine::default();
        digest_check.start(
            SyncTarget {
                target_epoch: EpochId(42),
                expected_state_root: Hash32::ZERO,
                expected_items_digest: expected_good,
            },
            0,
        );
        let action = digest_check
            .on_chunk(2, 0, tampered_pages.len() as u64, tampered, 10)
            .unwrap();
        assert!(matches!(
            action,
            SyncAction::Abort {
                reason: SyncAbortReason::ItemsDigestMismatch { .. }
            }
        ));

        // 3. Unrecognized critical item aborts immediately.
        let mut crit_check = WanSyncMachine::default();
        crit_check.start(target, 0);
        let crit_action = crit_check
            .on_chunk(
                3,
                0,
                1,
                vec![SyncItem::Unrecognized {
                    critical: true,
                    body: vec![0x99, 1, 2],
                }],
                10,
            )
            .unwrap();
        assert_eq!(
            crit_action,
            SyncAction::Abort {
                reason: SyncAbortReason::UnrecognizedCriticalItem(0x99)
            }
        );

        // 4. Retries exhaust retry budget, and stall timeout triggers Abort::Stalled.
        let mut retry_machine = WanSyncMachine::new(WanSyncConfig {
            retry_interval_ms: 100,
            stall_timeout_ms: 1_000,
            max_retries_per_cursor: 2,
            ..WanSyncConfig::default()
        });
        retry_machine.start(target, 0);
        assert_eq!(retry_machine.on_tick(50), None);
        assert_eq!(
            retry_machine.on_tick(100),
            Some(SyncAction::RequestChunk { cursor: 0 })
        );
        assert_eq!(
            retry_machine.on_tick(200),
            Some(SyncAction::RequestChunk { cursor: 0 })
        );
        assert_eq!(
            retry_machine.on_tick(300),
            Some(SyncAction::Abort {
                reason: SyncAbortReason::RetryBudgetExhausted
            })
        );

        let mut stall_machine = WanSyncMachine::new(WanSyncConfig {
            retry_interval_ms: 500,
            stall_timeout_ms: 400,
            max_retries_per_cursor: 5,
            ..WanSyncConfig::default()
        });
        stall_machine.start(target, 1_000);
        assert_eq!(
            stall_machine.on_tick(1_400),
            Some(SyncAction::Abort {
                reason: SyncAbortReason::Stalled
            })
        );

        // 5. Epoch mismatch in Header item aborts on finalize.
        let wrong_epoch_items = sample_sync_items(2);
        let wrong_epoch_digest = compute_sync_items_digest(&wrong_epoch_items);
        let mut epoch_machine = WanSyncMachine::default();
        epoch_machine.start(
            SyncTarget {
                target_epoch: EpochId(99),
                expected_state_root: Hash32::ZERO,
                expected_items_digest: wrong_epoch_digest,
            },
            0,
        );
        let ep_act = epoch_machine
            .on_chunk(10, 0, 1, wrong_epoch_items, 10)
            .unwrap();
        assert_eq!(
            ep_act,
            SyncAction::Abort {
                reason: SyncAbortReason::EpochMismatch {
                    expected: EpochId(99),
                    got: EpochId(42),
                }
            }
        );

        // 6. Changing total_pages mid-snapshot aborts; stale/duplicate page is ignored.
        let two_page_items = sample_sync_items(40);
        let two_pages = paginate_mtu_sync_items(&two_page_items, MAX_SYNC_PAGE_BYTES).unwrap();
        assert!(two_pages.len() >= 2);
        let mut mismatch_machine = WanSyncMachine::default();
        mismatch_machine.start(target, 0);
        let (s0, e0) = two_pages[0];
        let (s1, e1) = two_pages[1];
        assert_eq!(
            mismatch_machine.on_chunk(
                55,
                0,
                two_pages.len() as u64,
                two_page_items[s0..e0].to_vec(),
                10
            ),
            Some(SyncAction::RequestChunk { cursor: 1 })
        );
        // Duplicate page 0 is ignored.
        assert_eq!(
            mismatch_machine.on_chunk(
                55,
                0,
                two_pages.len() as u64,
                two_page_items[s0..e0].to_vec(),
                20
            ),
            None
        );
        // Conflicting total_pages on page 1 aborts.
        assert_eq!(
            mismatch_machine.on_chunk(
                55,
                1,
                two_pages.len() as u64 + 1,
                two_page_items[s1..e1].to_vec(),
                30
            ),
            Some(SyncAction::Abort {
                reason: SyncAbortReason::TotalPagesMismatch
            })
        );
    }

    fn make_vote(
        chain: &ChainDomain,
        kp: &mut Keypair,
        from_epoch: u64,
        from_id: Hash32,
        to_epoch: u64,
        to_id: Hash32,
    ) -> HandoverVote {
        let msg = seal_handover_message(
            chain,
            EpochId(from_epoch),
            &from_id,
            EpochId(to_epoch),
            &to_id,
        );
        let sig = kp.sign(msg.as_bytes()).to_bytes();
        HandoverVote {
            from_epoch: EpochId(from_epoch),
            from_seal_id: from_id,
            to_epoch: EpochId(to_epoch),
            to_seal_id: to_id,
            validator: kp.address(),
            signature: sig,
        }
    }

    #[test]
    fn handover_aggregator_verifies_deduplicates_bounds_slots_and_forms_certificate() {
        let chain = ChainDomain::new("xcr-test", Hash32([0x55; 32]));
        let mut kps: Vec<Keypair> = (1..=4u8)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
            .collect();
        let mut outsider = Keypair::from_seed(SignatureScheme::Ed25519, [0x99; 32]);

        let members: Vec<QuorumMember> = kps
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 25,
            })
            .collect();
        // Committee elected by checkpoint epoch 100 has epoch 101.
        let committee = QuorumCommittee::new(EpochId(101), members);
        let from_id = Hash32([0x10; 32]);
        let to_id = Hash32([0x20; 32]);

        let mut agg = HandoverAggregator::new(2, Some(100));

        // Non-member & invalid interval & bad signature are rejected.
        let outsider_vote = make_vote(&chain, &mut outsider, 100, from_id, 200, to_id);
        assert_eq!(
            agg.add_vote(&chain, &committee, outsider_vote),
            Err(HandoverRejectReason::InvalidSignatureOrNonMember)
        );
        let bad_interval = make_vote(&chain, &mut kps[0], 100, from_id, 150, to_id);
        assert_eq!(
            agg.add_vote(&chain, &committee, bad_interval),
            Err(HandoverRejectReason::InvalidCheckpointInterval)
        );
        let mut forged = make_vote(&chain, &mut kps[0], 100, from_id, 200, to_id);
        forged.signature[0] ^= 0xff;
        assert_eq!(
            agg.add_vote(&chain, &committee, forged),
            Err(HandoverRejectReason::InvalidSignatureOrNonMember)
        );

        // Vote 1 accepted (weight 100 / 267).
        let v0 = make_vote(&chain, &mut kps[0], 100, from_id, 200, to_id);
        assert_eq!(
            agg.add_vote(&chain, &committee, v0.clone()),
            Ok(HandoverVoteOutcome::Accepted {
                accumulated_weight: 100,
                required_weight: 267,
            })
        );
        // Duplicate vote from same validator is ignored.
        assert_eq!(
            agg.add_vote(&chain, &committee, v0),
            Ok(HandoverVoteOutcome::Duplicate)
        );

        // Vote 2 accepted (weight 200 / 267).
        let v1 = make_vote(&chain, &mut kps[1], 100, from_id, 200, to_id);
        assert_eq!(
            agg.add_vote(&chain, &committee, v1),
            Ok(HandoverVoteOutcome::Accepted {
                accumulated_weight: 200,
                required_weight: 267,
            })
        );

        // Vote 3 meets quorum (300 >= 267) and immediately emits a verified HandoverCertificate.
        let v2 = make_vote(&chain, &mut kps[2], 100, from_id, 200, to_id);
        let cert = match agg.add_vote(&chain, &committee, v2) {
            Ok(HandoverVoteOutcome::CertificateFormed(cert)) => cert,
            other => panic!("expected CertificateFormed, got {other:?}"),
        };
        assert!(cert.verify_with_interval(&chain, &committee, 100));
        assert_eq!(cert.signatures.len(), 3);
        assert_eq!(agg.open_slots(), 0);

        // Subsequent vote for already-completed handover reports AlreadyCompleted.
        let v3 = make_vote(&chain, &mut kps[3], 100, from_id, 200, to_id);
        assert_eq!(
            agg.add_vote(&chain, &committee, v3),
            Ok(HandoverVoteOutcome::AlreadyCompleted)
        );

        // Bounded checkpoint slots (max_slots = 2) evict oldest slot deterministically.
        for step in 1..=3u64 {
            let from_ep = step * 1_000;
            let to_ep = from_ep + 100;
            let c_members: Vec<QuorumMember> = kps
                .iter()
                .map(|kp| QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: 100,
                    wan_rtt_ms: 20,
                })
                .collect();
            let c = QuorumCommittee::new(EpochId(from_ep + 1), c_members);
            let vote = make_vote(
                &chain,
                &mut kps[0],
                from_ep,
                Hash32([step as u8; 32]),
                to_ep,
                Hash32([(step + 10) as u8; 32]),
            );
            assert!(matches!(
                agg.add_vote(&chain, &c, vote),
                Ok(HandoverVoteOutcome::Accepted { .. })
            ));
        }
        assert_eq!(agg.open_slots(), 2);
    }

    #[test]
    fn handover_aggregator_blocks_byzantine_equivocation_and_protects_highest_weight_slot() {
        let chain = ChainDomain::new("xcr-test", Hash32([0x66; 32]));
        let mut kps: Vec<Keypair> = (10..=15u8)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
            .collect();
        let members: Vec<QuorumMember> = kps
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 20,
            })
            .collect();
        let committee = QuorumCommittee::new(EpochId(501), members);
        let mut agg = HandoverAggregator::new(2, Some(100));

        // Honest slot accumulates 2 votes (weight 200) on lexicographically SMALL seal IDs.
        let honest_from = Hash32([0x01; 32]);
        let honest_to = Hash32([0x02; 32]);
        let honest_pair = HandoverCheckpointPair {
            to_epoch: EpochId(600),
            from_epoch: EpochId(500),
            from_seal_id: honest_from,
            to_seal_id: honest_to,
        };
        assert!(matches!(
            agg.add_vote(
                &chain,
                &committee,
                make_vote(&chain, &mut kps[0], 500, honest_from, 600, honest_to),
            ),
            Ok(HandoverVoteOutcome::Accepted {
                accumulated_weight: 100,
                ..
            })
        ));
        assert!(matches!(
            agg.add_vote(
                &chain,
                &committee,
                make_vote(&chain, &mut kps[1], 500, honest_from, 600, honest_to),
            ),
            Ok(HandoverVoteOutcome::Accepted {
                accumulated_weight: 200,
                ..
            })
        ));

        // Byzantine validator 2 votes on a lexicographically GREATER bogus seal (0xff..01), then
        // tries to equivocate with 0xff..02, 0xff..03 to evict the honest slot -> rejected!
        let byz_v1 = make_vote(
            &chain,
            &mut kps[2],
            500,
            honest_from,
            600,
            Hash32([0xf1; 32]),
        );
        assert!(matches!(
            agg.add_vote(&chain, &committee, byz_v1),
            Ok(HandoverVoteOutcome::Accepted { .. })
        ));
        let byz_equiv = make_vote(
            &chain,
            &mut kps[2],
            500,
            honest_from,
            600,
            Hash32([0xf2; 32]),
        );
        assert_eq!(
            agg.add_vote(&chain, &committee, byz_equiv),
            Err(HandoverRejectReason::Equivocation)
        );

        // Even a DIFFERENT Byzantine validator (weight 100) trying to open a 3rd same-epoch slot
        // CANNOT evict the 200-weight honest slot (nor the equal-weight same-epoch slot).
        let byz_other = make_vote(
            &chain,
            &mut kps[3],
            500,
            honest_from,
            600,
            Hash32([0xf9; 32]),
        );
        assert_eq!(
            agg.add_vote(&chain, &committee, byz_other),
            Err(HandoverRejectReason::SlotCapacityExceeded)
        );
        assert_eq!(agg.vote_count(&honest_pair), 2);
    }
}
