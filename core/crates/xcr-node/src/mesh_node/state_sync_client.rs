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

//! Client-side WAN state sync: bounded page windowing, in-flight snapshot assembly, reward tally
//! reconciliation, and contract record parsing/import.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Paged WAN state-sync bounds, retry/stall intervals, item-digest
//!   coverage (`xcr_wire_protocol::sync_machine`), and `SyncItem` record decoding must stay
//!   wire-compatible with live snapshot servers; breaking changes strand joining nodes.

use std::borrow::Cow;

use super::*;
use xcr_epoch_kernel::seal_chain::{
    ChainTip, EpochWorkWitness, backs_rival_genesis, check_seal_link, check_seal_link_with_clock,
};
use xcr_epoch_kernel::snapshot_commitment::{
    MAX_SNAPSHOT_PAGE_PROOF_DEPTH, SnapshotPageManifest, SnapshotPageProof,
    compute_snapshot_page_hash, verify_snapshot_page_proof,
};
use xcr_wal_store::{DiskSnapshotHandle, DiskStateStore, TempStagingDiskStateStore};
use xcr_wire_protocol::SyncEpochWorkWitness;
use xcr_wire_protocol::sync_machine::{
    DEFAULT_MAX_SYNC_TOTAL_BYTES, DEFAULT_SYNC_RETRY_INTERVAL_MS, DEFAULT_SYNC_STALL_TIMEOUT_MS,
    MAX_SYNC_PAGE_BYTES as MTU_SYNC_PAGE_BYTES, SyncAbortReason, SyncAction as MachineSyncAction,
    SyncTarget as MachineSyncTarget, WanSyncConfig, WanSyncMachine, sync_item_covered_by_digest,
};

const MAX_SYNC_WORK_WITNESSES: usize =
    xcr_consensus::MAINNET_GENESIS_CONVERGENCE_EPOCHS as usize + 4;

/// Converts protocol [`EpochWorkWitness`] into wire [`SyncEpochWorkWitness`] (`CR-19`).
pub(super) fn epoch_work_witness_to_wire(witness: &EpochWorkWitness) -> SyncEpochWorkWitness {
    SyncEpochWorkWitness {
        ops: witness.ops.clone(),
        reserves: witness.reserves.clone(),
        settled_fees: witness.settled_fees,
        shares: witness.shares.clone(),
        trailing_fee_ems_after_bits: witness.trailing_fee_ems_after_bits,
        prev_difficulty_q8: witness.prev_difficulty_q8,
        prev_seal_shares: witness.prev_seal_shares.clone(),
        silent_intervals: witness.silent_intervals,
    }
}

/// Converts wire [`SyncEpochWorkWitness`] into protocol [`EpochWorkWitness`] (`CR-19`).
pub(super) fn wire_to_epoch_work_witness(witness: SyncEpochWorkWitness) -> EpochWorkWitness {
    EpochWorkWitness {
        ops: witness.ops,
        reserves: witness.reserves,
        settled_fees: witness.settled_fees,
        shares: witness.shares,
        trailing_fee_ems_after_bits: witness.trailing_fee_ems_after_bits,
        prev_difficulty_q8: witness.prev_difficulty_q8,
        prev_seal_shares: witness.prev_seal_shares,
        silent_intervals: witness.silent_intervals,
    }
}

/// Encodes `(epoch, witness)` as a first-class [`SyncItem::EpochWorkWitness`] (`tag 22`, `CR-19`,
/// `RB3-CRIT-05`).
pub(super) fn encode_work_witness_item(epoch: EpochId, witness: &EpochWorkWitness) -> SyncItem {
    SyncItem::EpochWorkWitness {
        epoch,
        witness: epoch_work_witness_to_wire(witness),
    }
}

/// Encodes `(manifest_root, proof)` as a first-class [`SyncItem::SnapshotPageProof`] (`tag 21`,
/// `CR-19`, `[C-25]`).
pub(super) fn encode_page_proof_item(
    manifest_root: &Hash32,
    proof: &SnapshotPageProof,
) -> Option<SyncItem> {
    if proof.siblings.len() > MAX_SNAPSHOT_PAGE_PROOF_DEPTH || proof.page_index >= proof.page_count
    {
        return None;
    }
    Some(SyncItem::SnapshotPageProof {
        snapshot_pages_root: *manifest_root,
        total_pages: proof.page_count,
        page_index: proof.page_index,
        siblings: proof.siblings.clone(),
    })
}

/// Strips and decodes a trailing first-class [`SyncItem::SnapshotPageProof`] (`tag 21`) from
/// `items`, failing closed on malformed proof bounds (`CR-19`, `[C-25]`).
pub(super) fn extract_page_proof_item(
    items: &mut Vec<SyncItem>,
) -> Result<Option<(Hash32, SnapshotPageProof)>, &'static str> {
    if !matches!(items.last(), Some(SyncItem::SnapshotPageProof { .. })) {
        return Ok(None);
    }
    let Some(SyncItem::SnapshotPageProof {
        snapshot_pages_root,
        total_pages,
        page_index,
        siblings,
    }) = items.pop()
    else {
        return Ok(None);
    };
    if siblings.len() > MAX_SNAPSHOT_PAGE_PROOF_DEPTH || page_index >= total_pages {
        return Err("snapshot page proof exceeds bounds");
    }
    Ok(Some((
        snapshot_pages_root,
        SnapshotPageProof {
            page_count: total_pages,
            page_index,
            siblings,
        },
    )))
}

/// Staging SST key prefix for synced stealth UTXOs (`b"sync_utxo:" || addr[32]`).
pub(super) const STAGING_UTXO_PREFIX: &[u8] = b"sync_utxo:";
/// Staging SST key prefix for synced spent nullifiers (`b"sync_null:" || nf[32]`).
pub(super) const STAGING_NULLIFIER_PREFIX: &[u8] = b"sync_null:";
/// Staging SST key prefix for synced finalized tx IDs (`b"sync_tx:" || tx_id[32]`).
pub(super) const STAGING_TX_PREFIX: &[u8] = b"sync_tx:";
/// Staging SST key prefix for synced V3 stealth outputs (`b"sync_sv3:" || seq_be[8]`, `CR-14`).
pub(super) const STAGING_STEALTH_V3_PREFIX: &[u8] = b"sync_sv3:";
/// Staging SST key prefix for synced contract records (`b"sync_ctr:" || seq_be[8]`, `CR-14`).
pub(super) const STAGING_CONTRACT_PREFIX: &[u8] = b"sync_ctr:";
/// Staging SST key prefix for synced account hybrid key bundles (`b"sync_kb:" || addr[32]`, `CR-14`, `RB1-H3`).
pub(super) const STAGING_KEY_BUNDLE_PREFIX: &[u8] = b"sync_kb:";
/// Staging SST key prefix for synced miner balances (`b"sync_mb:" || addr[32]`, `CR-14`, `RB1-H3`).
pub(super) const STAGING_MINER_BALANCE_PREFIX: &[u8] = b"sync_mb:";

/// The contents of the seal a snapshot was taken right after: its epoch, contract operations,
/// reserves, settled fees and shares.
pub(super) type SyncedSealBody = (
    EpochId,
    Vec<Hash32>,
    SealReserves,
    Amount,
    Vec<(ComputeShare, PublicKey, PublicKey)>,
);

/// Synced V3 stealth output sidecar carried via `SyncItem::StealthOutputV3` (`C-10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SyncedStealthOutputV3 {
    pub(super) one_time_address: Address,
    pub(super) kem_ciphertext: Vec<u8>,
    pub(super) ephemeral_x25519: [u8; 32],
    pub(super) view_tag: u8,
    pub(super) memo_encrypted: Vec<u8>,
    pub(super) janus_tag: [u8; 16],
    pub(super) out_ciphertext: Vec<u8>,
    pub(super) epoch: EpochId,
}

/// Owns either a caller-provided shared [`DiskStateStore`] (unit tests) or an RAII
/// [`TempStagingDiskStateStore`] that closes handles and deletes `sync_stage_sst/` automatically
/// on drop / abort (`C-C01`).
pub(super) enum StagingStoreHandle {
    #[cfg_attr(not(test), allow(dead_code))]
    Shared(Arc<DiskStateStore>),
    Temp(Box<TempStagingDiskStateStore>),
}

impl StagingStoreHandle {
    pub(super) fn as_store(&self) -> Option<&DiskStateStore> {
        match self {
            Self::Shared(s) => Some(s.as_ref()),
            Self::Temp(t) => t.store(),
        }
    }

    pub(super) fn ingest_staging_ssts(&self, paths: &[PathBuf]) -> io::Result<usize> {
        let Some(store) = self.as_store() else {
            return Err(io::Error::other("staging state store unavailable"));
        };
        store.ingest_staging_ssts(paths)
    }

    pub(super) fn for_each_range<F>(
        &self,
        start: Option<&[u8]>,
        end: Option<&[u8]>,
        f: F,
    ) -> io::Result<u64>
    where
        F: FnMut(&[u8], &[u8]) -> io::Result<bool>,
    {
        let Some(store) = self.as_store() else {
            return Err(io::Error::other("staging state store unavailable"));
        };
        store.for_each_range(start, end, f)
    }
}

/// Maximum `SyncItem::StealthOutputV3` sidecar announcements absorbed during one catch-up sync (`C-10`).
pub(super) const MAX_SYNC_STEALTH_V3_ITEMS: usize = MAX_HOT_STEALTH_CACHE;

#[derive(Default)]
pub(super) struct InFlightWanSync {
    /// The digest of the state items received so far, in order ([`MultiWidthSnapshotDigest`]);
    /// taken when the last page is in.
    pub(super) items_digest: Option<MultiWidthSnapshotDigest>,
    /// 256-bit V1 [`Self::items_digest`] once every page is in.
    pub(super) digest: Hash32,
    /// 384-bit V2 [`Self::items_digest`] once every page is in (`CLAIM-SAFE-14`).
    pub(super) digest_384: Option<[u8; 48]>,
    /// 512-bit V3 [`Self::items_digest`] once every page is in (`CLAIM-SAFE-14`).
    pub(super) digest_512: Option<[u8; 64]>,
    pub(super) peer: Option<SocketAddr>,
    /// The source peer's snapshot being paged through; 0 until its first page arrives.
    pub(super) snapshot_id: u64,
    /// Pages in the snapshot, known from its first page (`u64` internally for >4B-item scale, `C-3`).
    pub(super) total_pages: u64,
    /// The next page to apply. Pages are applied strictly in order.
    pub(super) next_apply: u64,
    /// The next page not yet requested.
    pub(super) next_request: u64,
    /// Pages that arrived ahead of `next_apply`, waiting their turn.
    pub(super) received: BTreeMap<u64, Vec<SyncItem>>,
    /// Additional ready peers verified to serve an identical snapshot (`(peer, peer_snapshot_id)`)
    /// for multi-peer pipelined page fetching (`C-3`).
    pub(super) mirror_peers: BTreeMap<SocketAddr, u64>,
    /// Peers currently probed with page 0 to check whether they mirror this snapshot (`C-3`).
    pub(super) mirror_probes: BTreeSet<SocketAddr>,
    /// Rotating cursor striping page requests across `[primary] + mirror_peers` (`C-3`).
    pub(super) mirror_cursor: usize,
    /// Expected page-0 digest so mirror peers are admitted only when their page 0 is bit-identical.
    pub(super) page0_digest: Option<Hash32>,
    /// Per-page peer assignment for multi-peer mirror fetching (`C-25` / `NODE-C3`): unsolicited
    /// mirror pages not assigned to `src` are dropped, and corruption attribution blames the
    /// guilty mirror peer rather than an honest final-page peer.
    pub(super) page_assignee: BTreeMap<u64, SocketAddr>,
    /// Actual peer that delivered each absorbed page (`C-25` / `NODE-C3`).
    #[allow(dead_code)]
    pub(super) page_deliverer: BTreeMap<u64, SocketAddr>,
    /// Distinct peers that delivered at least one absorbed page during this sync session.
    pub(super) contributors: BTreeSet<SocketAddr>,
    /// Whether mirror peering is suppressed for this session (e.g., clean retry on primary after a
    /// corrupted multi-peer mirror sync, `C-25`).
    pub(super) disable_mirrors: bool,
    /// Optional verified [`SnapshotPageManifest`] Merkle root for immediate per-page verification
    /// (`C-25`).
    pub(super) page_manifest_root: Option<Hash32>,
    /// Optional local [`SnapshotPageManifest`] when known from a peer manifest/checkpoint (`C-25`).
    pub(super) page_manifest: Option<SnapshotPageManifest>,
    /// Per-page hashes computed immediately as each page arrives (`compute_snapshot_page_hash`).
    pub(super) page_hashes: BTreeMap<u64, Hash32>,
    /// Live Sans-I/O [`WanSyncMachine`] driver tracking canonical cursor/retry/stall transitions
    /// (`BI-H07` / `C-25`).
    pub(super) sync_machine: WanSyncMachine,
    /// Optional explicit pinned [`MachineSyncTarget`] (real epoch, expected state root, and
    /// expected items digest) verified strictly by [`Self::sync_machine`].
    pub(super) pinned_sync_target: Option<MachineSyncTarget>,
    /// Most recent abort reason emitted by [`Self::sync_machine`], if any.
    pub(super) last_machine_abort: Option<SyncAbortReason>,
    /// Whether `sync_machine` has continuously tracked every in-order page from page 0.
    pub(super) sync_machine_exact_stream: bool,
    /// Monotonic start instant anchoring `WanSyncMachine` millisecond ticks.
    pub(super) started_at: Option<Instant>,
    /// Synced V3 stealth outputs (preserving `janus_tag` + `out_ciphertext` across catch-up, `C-10`).
    pub(super) stealth_outputs_v3: Vec<SyncedStealthOutputV3>,
    /// Bytes of sync items kept for this snapshot, whether applied or still waiting.
    /// See [`MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES`].
    pub(super) held_bytes: usize,
    /// Wire bytes of `SealLink`s (and the `ValidatorKeyBundle`s they elect) already
    /// cryptographically verified during streaming. Deducted from [`Self::held_bytes`] when
    /// enforcing [`MAX_PRE_CERT_SYNC_BYTES`] so long Mainnet chains (>78 hybrid links) stream
    /// without tripping `OverLimit` while unverified bytes stay bounded by 4 MiB (`C-1`).
    pub(super) verified_link_bytes: usize,
    /// Framed wire length of each absorbed `SealLink` in [`Self::links`], 1:1 by index.
    pub(super) link_framed_lens: Vec<usize>,
    /// Framed wire length of each first-seen `ValidatorKeyBundle` not yet credited by a
    /// verified `SealLink`, keyed by validator address.
    pub(super) unverified_bundle_bytes: BTreeMap<Address, usize>,
    /// Validator addresses elected in at least one verified `SealLink`.
    pub(super) elected_verified_addrs: BTreeSet<Address>,
    /// Validator addresses whose `ValidatorKeyBundle` wire bytes have already been credited once
    /// (preventing duplicate-bundle spam from bypassing the unverified budget).
    pub(super) credited_bundle_addrs: BTreeSet<Address>,
    /// Epochs whose `SealLink`s have already been cryptographically verified and credited, used to
    /// credit accompanying convergence-window `EpochWorkWitness` wire bytes (`RB5-HIGH-01`).
    pub(super) verified_link_epochs: BTreeSet<EpochId>,
    /// Framed wire length of first-seen convergence `EpochWorkWitness` items awaiting verification
    /// of their corresponding `SealLink` (`RB5-HIGH-01`).
    pub(super) unverified_work_witness_bytes: BTreeMap<EpochId, usize>,
    /// Epochs whose convergence `EpochWorkWitness` wire bytes have already been credited once
    /// (`RB5-HIGH-01`).
    pub(super) credited_work_witness_epochs: BTreeSet<EpochId>,
    /// Number of leading entries in [`Self::links`] already cryptographically verified (or
    /// matched against a locally trusted seal).
    pub(super) verified_links: usize,
    /// Running [`ChainTip`] after `links[..verified_links]`.
    pub(super) verified_tip: Option<ChainTip>,
    /// Whether `verified_tip` is anchored to a trusted tip (or rival genesis backed by >1/3 of
    /// our provisional committee). Unbacked rival-genesis chains are not credited against
    /// `MAX_PRE_CERT_SYNC_BYTES` until `backs_rival_genesis` holds.
    pub(super) verified_matches_trusted: bool,
    /// Indices of links verified on a provisional rival-genesis branch awaiting
    /// `backs_rival_genesis` before their bytes are credited.
    pub(super) deferred_credit_links: Vec<usize>,
    /// Pages asked for and not yet received, with when they were last asked for.
    pub(super) requested: BTreeMap<u64, Instant>,
    pub(super) last_progress_at: Option<Instant>,
    /// Effective stall timeout for this sync session (`Duration::ZERO` defaults to
    /// [`SYNC_STALL_TIMEOUT`], preserving fast devnet/test timeouts while allowing `10s` on WAN).
    pub(super) stall_timeout: Duration,
    pub(super) active_epoch: EpochId,
    pub(super) settled_epoch: EpochId,
    pub(super) active_epoch_seed: Hash32,
    pub(super) circulating_supply: Amount,
    pub(super) total_burned: Amount,
    pub(super) endurance_balance: Amount,
    pub(super) unsettled_fee_bits: i128,
    /// The time of the seal that opened `active_epoch`.
    pub(super) seal_time_unix: u64,
    pub(super) accounts: BTreeMap<Address, StoredAccount>,
    pub(super) stealth_utxos: BTreeMap<Address, Amount>,
    pub(super) spent_nullifiers: BTreeSet<Hash32>,
    pub(super) finalized_txs: BTreeSet<Hash32>,
    pub(super) key_bundles: BTreeMap<Address, HybridKeyBundle>,
    /// Validator key bundles the chain's certificates need, by address.
    pub(super) validator_bundles: BTreeMap<Address, HybridKeyBundle>,
    pub(super) contract_records: Vec<Vec<u8>>,
    pub(super) miner_balances: BTreeMap<Address, Amount>,
    /// The chain of seals from Epoch 0 through the seal after the snapshot's.
    pub(super) links: Vec<SealLink>,
    /// Certified convergence-window [`EpochWorkWitness`] entries carried with the snapshot
    /// (`RB3-CRIT-05`).
    pub(super) work_witnesses: BTreeMap<EpochId, EpochWorkWitness>,
    pub(super) seal_body: Option<SyncedSealBody>,
    /// Tag of the first critical item the peer sent that this release doesn't know.
    pub(super) unrecognized_critical_tag: Option<u8>,
    /// Whether the peer's leading `SealLink` / `HandoverSealLink` chain has already been
    /// cryptographically verified before staging multi-megabyte ledger chunks (`NODE-06`).
    pub(super) chain_verified: bool,
    /// Set as soon as any non-link / non-validator-bundle item arrives on the sync stream.
    pub(super) saw_state_item: bool,
    /// Preserved account arrival order for `AccountIndexRegistry` ID fidelity on adoption.
    pub(super) account_order: Vec<Address>,
    /// Optional disk-backed staging [`StagingStoreHandle`] receiving verified sync chunks as
    /// immutable `XCRSST02` SSTables so total synced state can exceed RAM without ever hitting
    /// an `OverLimit` cap (`[S2-EXIST-3]`), with RAII directory cleanup via
    /// [`TempStagingDiskStateStore`] (`C-C01`).
    pub(super) staging_store: Option<StagingStoreHandle>,
    /// Immutable staging SSTable paths written during this sync session.
    pub(super) staged_sst_paths: Vec<PathBuf>,
    /// Monotonic counter for staging SSTable IDs.
    pub(super) next_staging_id: u64,
    /// In-flight RAM byte threshold at which verified absorbed records flush into a staging SST.
    pub(super) staging_flush_threshold_bytes: usize,
    /// Cumulative verified item bytes already flushed from RAM onto staging SSTs on disk.
    pub(super) staged_bytes_flushed: u64,
    /// Actual on-disk SSTable bytes written into `sync_stage_sst` during this sync session (`C-25`).
    pub(super) staged_disk_bytes: u64,
    /// Hard byte cap on total disk bytes allowed in `sync_stage_sst` (`0` = [`MAX_STAGED_SYNC_DISK_BYTES`]).
    pub(super) max_staged_disk_bytes: u64,
    /// Hard cap on total state records allowed in `sync_stage_sst` (`0` = [`MAX_STAGED_SYNC_RECORDS`]).
    pub(super) max_staged_records: u64,
    /// Number of state records flushed into staging SSTs during this sync session.
    pub(super) staged_records_count: u64,
    /// Monotonic sequence counter for staged `StealthOutputV3` records (`CR-14`).
    pub(super) staged_sv3_seq: u64,
    /// Monotonic sequence counter for staged `ContractRecord` records (`CR-14`).
    pub(super) staged_contract_seq: u64,
    /// Total `StealthOutputV3` items absorbed (RAM + staged) enforcing `MAX_SYNC_STEALTH_V3_ITEMS`.
    pub(super) total_stealth_v3_seen: usize,
    /// Latest `WalRecord::SetTrailingFeeEms` observed during `absorb()` so pre-rehydration
    /// `seal_body_digest_v3` verification works even after `contract_records` flush to disk (`CR-14`).
    pub(super) synced_trailing_fee_ems_bits: Option<u128>,
    /// Set if any absorbed `SyncItem::ContractRecord` failed `WalRecord::from_tagged_bytes` (`CR-14`).
    pub(super) invalid_contract_record: bool,
    /// Current in-RAM byte estimate of absorbed accounts/utxos/nullifiers/txs/stealth_v3/contracts
    /// eligible for staging SST flush.
    pub(super) flushable_ram_bytes: usize,
}

impl InFlightWanSync {
    pub(super) fn effective_stall_timeout(&self) -> Duration {
        if self.stall_timeout.is_zero() {
            SYNC_STALL_TIMEOUT
        } else {
            self.stall_timeout
        }
    }

    fn effective_stall_timeout_ms(&self) -> u64 {
        u64::try_from(self.effective_stall_timeout().as_millis())
            .unwrap_or(DEFAULT_SYNC_STALL_TIMEOUT_MS)
            .max(1)
    }

    fn build_sync_machine(
        target: MachineSyncTarget,
        now_ms: u64,
        stall_timeout_ms: u64,
    ) -> WanSyncMachine {
        let mut sync_machine = WanSyncMachine::new(WanSyncConfig {
            max_chunk_bytes: MTU_SYNC_PAGE_BYTES,
            max_pages: MAX_SYNC_PAGES,
            max_total_bytes: MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES,
            retry_interval_ms: DEFAULT_SYNC_RETRY_INTERVAL_MS,
            stall_timeout_ms,
            ..WanSyncConfig::default()
        });
        let _ = sync_machine.start(target, now_ms);
        sync_machine
    }

    fn current_machine_target(&self) -> MachineSyncTarget {
        if let Some(pinned) = self.pinned_sync_target {
            return pinned;
        }
        let observed_root = self
            .links
            .last()
            .map_or(Hash32::ZERO, |l| l.header.state_root);
        MachineSyncTarget {
            target_epoch: self.active_epoch,
            expected_state_root: observed_root,
            expected_items_digest: self.digest,
        }
    }

    fn elapsed_ms_at(&self, now: Instant) -> u64 {
        self.started_at.map_or(0, |s| {
            u64::try_from(now.saturating_duration_since(s).as_millis()).unwrap_or(u64::MAX)
        })
    }

    /// Starts syncing from `peer`. The caller sends the first request (page 0 of a new
    /// snapshot), which this records as in flight.
    pub(super) fn begin(&mut self, peer: SocketAddr) {
        self.begin_with_mirror_mode(peer, false);
    }

    /// Starts syncing from `peer`, optionally suppressing mirror peering (e.g., on retry after a
    /// mirror-tainted sync failure, `C-25`).
    pub(super) fn begin_with_mirror_mode(&mut self, peer: SocketAddr, disable_mirrors: bool) {
        self.begin_with_options(peer, disable_mirrors, SYNC_STALL_TIMEOUT);
    }

    /// Starts syncing from `peer` with explicit mirror-suppression and stall-timeout configuration.
    pub(super) fn begin_with_options(
        &mut self,
        peer: SocketAddr,
        disable_mirrors: bool,
        stall_timeout: Duration,
    ) {
        self.cleanup_staged_ssts();
        let now = Instant::now();
        let effective_timeout = if stall_timeout.is_zero() {
            SYNC_STALL_TIMEOUT
        } else {
            stall_timeout
        };
        let stall_timeout_ms = u64::try_from(effective_timeout.as_millis())
            .unwrap_or(DEFAULT_SYNC_STALL_TIMEOUT_MS)
            .max(1);
        let target = MachineSyncTarget {
            target_epoch: EpochId(0),
            expected_state_root: Hash32::ZERO,
            expected_items_digest: Hash32::ZERO,
        };
        let sync_machine = Self::build_sync_machine(target, 0, stall_timeout_ms);
        *self = Self {
            peer: Some(peer),
            last_progress_at: Some(now),
            stall_timeout: effective_timeout,
            started_at: Some(now),
            requested: BTreeMap::from([(0, now)]),
            page_assignee: BTreeMap::from([(0, peer)]),
            disable_mirrors,
            sync_machine,
            sync_machine_exact_stream: true,
            max_staged_disk_bytes: MAX_STAGED_SYNC_DISK_BYTES,
            max_staged_records: MAX_STAGED_SYNC_RECORDS,
            ..Self::default()
        };
    }

    /// Pins a concrete [`MachineSyncTarget`] (`target_epoch`, `expected_state_root`,
    /// `expected_items_digest`) onto [`Self::sync_machine`] so any mismatch aborts immediately.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn set_sync_target(&mut self, target: MachineSyncTarget, now: Instant) {
        self.pinned_sync_target = Some(target);
        let now_ms = self.elapsed_ms_at(now);
        let timeout_ms = self.effective_stall_timeout_ms();
        self.sync_machine = Self::build_sync_machine(target, now_ms, timeout_ms);
        self.sync_machine_exact_stream = true;
    }

    /// Refreshes [`Self::sync_machine`]'s progress clock and target metadata when a verified
    /// multi-KiB page (`> 1,200 B`, fragmented over UDP) genuinely advances catch-up progress so
    /// [`Self::poll_sync_machine_tick`] tracks real stalls without false-aborting healthy 48 KiB
    /// page streams.
    pub(super) fn note_verified_large_page_progress(&mut self, now: Instant) {
        if self.sync_machine_exact_stream {
            return;
        }
        let now_ms = self.elapsed_ms_at(now);
        let target = self.current_machine_target();
        let timeout_ms = self.effective_stall_timeout_ms();
        self.sync_machine = Self::build_sync_machine(target, now_ms, timeout_ms);
    }

    /// Evaluates the underlying Sans-I/O [`WanSyncMachine`] stall/retry tick at `now` (`BI-H07`).
    pub(super) fn poll_sync_machine_tick(&mut self, now: Instant) -> Option<MachineSyncAction> {
        let start = self.started_at?;
        let elapsed_ms =
            u64::try_from(now.saturating_duration_since(start).as_millis()).unwrap_or(u64::MAX);
        let action = self.sync_machine.on_tick(elapsed_ms);
        if let Some(MachineSyncAction::Abort { reason }) = action {
            self.last_machine_abort = Some(reason);
        }
        action
    }

    /// Verifies a page's items immediately against a pinned [`SnapshotPageManifest`] root using a
    /// [`SnapshotPageProof`] (`C-25`).
    pub(super) fn verify_page_with_proof(
        &self,
        page_index: u64,
        items: &[SyncItem],
        proof: &SnapshotPageProof,
    ) -> bool {
        let Some(root) = self.page_manifest_root else {
            return false;
        };
        verify_snapshot_page_proof(&root, page_index, items, proof)
    }

    /// Verifies that every received page `0..total_pages` reconstructs [`Self::page_manifest_root`]
    /// when a manifest root was pinned (`C-25`), preventing proof omission on later pages.
    pub(super) fn verify_completed_page_manifest(&self) -> bool {
        let Some(expected_root) = self.page_manifest_root else {
            return true;
        };
        let Ok(total) = usize::try_from(self.total_pages) else {
            return false;
        };
        if total == 0 || self.page_hashes.len() != total {
            return false;
        }
        let mut hashes = Vec::with_capacity(total);
        for idx in 0..self.total_pages {
            let Some(&h) = self.page_hashes.get(&idx) else {
                return false;
            };
            hashes.push(h);
        }
        SnapshotPageManifest::from_page_hashes(hashes).root() == expected_root
    }

    /// Effective hard disk cap for `sync_stage_sst` (`C-25`).
    pub(super) fn effective_max_staged_disk_bytes(&self) -> u64 {
        if self.max_staged_disk_bytes == 0 {
            MAX_STAGED_SYNC_DISK_BYTES
        } else {
            self.max_staged_disk_bytes
        }
    }

    /// Effective hard record count cap for `sync_stage_sst` (`C-25`).
    pub(super) fn effective_max_staged_records(&self) -> u64 {
        if self.max_staged_records == 0 {
            MAX_STAGED_SYNC_RECORDS
        } else {
            self.max_staged_records
        }
    }

    /// Removes all staged `XCRSST02` files written for this in-flight sync and drops the staging
    /// store handle so aborted/rejected syncs never leave junk on disk (`C-25`).
    pub(super) fn cleanup_staged_ssts(&mut self) {
        self.staging_store = None;
        for old_sst in self.staged_sst_paths.drain(..) {
            let _ = fs::remove_file(old_sst);
        }
        self.staged_disk_bytes = 0;
        self.staged_bytes_flushed = 0;
        self.staged_records_count = 0;
    }

    /// Mirror peers (strictly excluding `self.peer`) that delivered at least one absorbed page
    /// during this sync (`C-25` / `NODE-C3`).
    pub(super) fn mirror_contributors(&self) -> Vec<SocketAddr> {
        self.contributors
            .iter()
            .copied()
            .filter(|addr| Some(*addr) != self.peer)
            .collect()
    }

    /// Starts over on snapshot `snapshot_id`, dropping everything gathered so far. Every
    /// item must come from one snapshot, or the joiner could miss or repeat state.
    pub(super) fn restart_on_snapshot(&mut self, snapshot_id: u64, total_pages: u64) {
        let (
            peer,
            progress,
            stall_timeout,
            started_at,
            disable_mirrors,
            staging_store,
            flush_threshold,
            pinned_sync_target,
            max_staged_disk_bytes,
            max_staged_records,
        ) = (
            self.peer,
            self.last_progress_at,
            self.effective_stall_timeout(),
            self.started_at,
            self.disable_mirrors,
            self.staging_store.take(),
            self.staging_flush_threshold_bytes,
            self.pinned_sync_target,
            self.effective_max_staged_disk_bytes(),
            self.effective_max_staged_records(),
        );
        for old_sst in self.staged_sst_paths.drain(..) {
            let _ = fs::remove_file(old_sst);
        }
        let target = pinned_sync_target.unwrap_or(MachineSyncTarget {
            target_epoch: EpochId(0),
            expected_state_root: Hash32::ZERO,
            expected_items_digest: Hash32::ZERO,
        });
        let now_ms = started_at.map_or(0, |s| {
            u64::try_from(Instant::now().saturating_duration_since(s).as_millis())
                .unwrap_or(u64::MAX)
        });
        let stall_timeout_ms = u64::try_from(stall_timeout.as_millis())
            .unwrap_or(DEFAULT_SYNC_STALL_TIMEOUT_MS)
            .max(1);
        let sync_machine = Self::build_sync_machine(target, now_ms, stall_timeout_ms);
        *self = Self {
            peer,
            snapshot_id,
            total_pages,
            next_request: 1,
            last_progress_at: progress,
            stall_timeout,
            started_at,
            disable_mirrors,
            sync_machine,
            pinned_sync_target,
            sync_machine_exact_stream: true,
            staging_store,
            staging_flush_threshold_bytes: flush_threshold,
            max_staged_disk_bytes,
            max_staged_records,
            ..Self::default()
        };
    }

    /// Attaches a disk-backed staging [`DiskStateStore`] so verified state records stream onto
    /// immutable `XCRSST02` SSTables whenever in-flight RAM reaches `flush_threshold_bytes`
    /// (`[S2-EXIST-3]`), bounded strictly by [`MAX_STAGED_SYNC_DISK_BYTES`] (`[C-25]`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn attach_staging_store(
        &mut self,
        store: Arc<DiskStateStore>,
        flush_threshold_bytes: usize,
    ) {
        self.attach_staging_store_with_cap(
            store,
            flush_threshold_bytes,
            MAX_STAGED_SYNC_DISK_BYTES,
            MAX_STAGED_SYNC_RECORDS,
        );
    }

    /// Attaches an RAII [`TempStagingDiskStateStore`] so `sync_stage_sst/` is guaranteed to be
    /// removed cleanly on abort, error, or drop (`C-C01`).
    pub(super) fn attach_temp_staging_store(
        &mut self,
        store: TempStagingDiskStateStore,
        flush_threshold_bytes: usize,
    ) {
        self.staging_store = Some(StagingStoreHandle::Temp(Box::new(store)));
        self.staging_flush_threshold_bytes = flush_threshold_bytes.max(4 * 1024);
        self.max_staged_disk_bytes = MAX_STAGED_SYNC_DISK_BYTES;
        self.max_staged_records = MAX_STAGED_SYNC_RECORDS;
    }

    /// [`Self::attach_staging_store`] with explicit staging disk-byte and record caps so tests can
    /// prove exact fail-closed enforcement without writing hundreds of megabytes (`[C-25]`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn attach_staging_store_with_cap(
        &mut self,
        store: Arc<DiskStateStore>,
        flush_threshold_bytes: usize,
        max_staged_disk_bytes: u64,
        max_staged_records: u64,
    ) {
        self.staging_store = Some(StagingStoreHandle::Shared(store));
        self.staging_flush_threshold_bytes = flush_threshold_bytes.max(4 * 1024);
        self.max_staged_disk_bytes = max_staged_disk_bytes.max(1);
        self.max_staged_records = max_staged_records.max(1);
    }

    /// Current un-flushed RAM bytes held for this in-flight sync (`[S2-EXIST-3]`, `CR-14`).
    ///
    /// Excludes BOTH bytes already flushed into disk staging SSTs (`staged_bytes_flushed`) AND
    /// cryptographically verified `SealLink` / `ValidatorKeyBundle` / `EpochWorkWitness` bytes
    /// (`verified_link_bytes`), so post-cert RAM accounting strictly bounds unflushed state items
    /// and NEVER bricks past 16 MiB on long chains or large stealth sets!
    pub(super) fn in_flight_ram_bytes(&self) -> usize {
        let flushed = usize::try_from(self.staged_bytes_flushed).unwrap_or(usize::MAX);
        self.held_bytes
            .saturating_sub(flushed)
            .saturating_sub(self.verified_link_bytes)
    }

    /// Streams verified absorbed state maps (`accounts`, `stealth_utxos`, `spent_nullifiers`,
    /// `finalized_txs`, `stealth_outputs_v3`, `contract_records`, `key_bundles`, `miner_balances`)
    /// straight into an immutable staging `XCRSST02` SSTable on disk and clears those RAM maps so
    /// `in_flight_ram_bytes()` stays strictly bounded (`[S2-EXIST-3]`, `CR-14`, `RB1-H3`), while
    /// enforcing [`Self::effective_max_staged_disk_bytes`] and [`Self::effective_max_staged_records`]
    /// (`[C-25]`).
    pub(super) fn flush_verified_records_to_staging_sst(&mut self) -> io::Result<usize> {
        if !self.chain_verified {
            return Ok(0);
        }
        if self
            .staging_store
            .as_ref()
            .and_then(StagingStoreHandle::as_store)
            .is_none()
        {
            return Ok(0);
        }
        let max_disk_bytes = self.effective_max_staged_disk_bytes();
        let max_records = self.effective_max_staged_records();
        let pending_records = (self.accounts.len()
            + self.stealth_utxos.len()
            + self.spent_nullifiers.len()
            + self.finalized_txs.len()
            + self.stealth_outputs_v3.len()
            + self.contract_records.len()
            + self.key_bundles.len()
            + self.miner_balances.len()) as u64;
        if pending_records == 0 {
            return Ok(0);
        }
        if self.staged_records_count.saturating_add(pending_records) > max_records {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "staged sync record count exceeds MAX_STAGED_SYNC_RECORDS",
            ));
        }
        let mut records: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(pending_records as usize);
        let mut raw_kv_bytes = 0u64;
        for (address, stored) in std::mem::take(&mut self.accounts) {
            let mut key = Vec::with_capacity(5 + 32);
            key.extend_from_slice(xcr_wal_store::COLD_ACCOUNT_PREFIX);
            key.extend_from_slice(address.as_bytes());
            let rec = WalRecord::UpsertAccount {
                address,
                public_key: stored.public_key,
                state: stored.state,
            };
            let mut val = Vec::with_capacity(256);
            let _tag = rec.encode_payload_into(&mut val);
            raw_kv_bytes = raw_kv_bytes.saturating_add((key.len() + val.len()) as u64);
            records.push((key, val));
        }
        for (address, amount) in std::mem::take(&mut self.stealth_utxos) {
            let mut key = Vec::with_capacity(STAGING_UTXO_PREFIX.len() + 32);
            key.extend_from_slice(STAGING_UTXO_PREFIX);
            key.extend_from_slice(address.as_bytes());
            let val = amount.bits().to_le_bytes().to_vec();
            raw_kv_bytes = raw_kv_bytes.saturating_add((key.len() + val.len()) as u64);
            records.push((key, val));
        }
        for nf in std::mem::take(&mut self.spent_nullifiers) {
            let mut key = Vec::with_capacity(STAGING_NULLIFIER_PREFIX.len() + 32);
            key.extend_from_slice(STAGING_NULLIFIER_PREFIX);
            key.extend_from_slice(nf.as_bytes());
            raw_kv_bytes = raw_kv_bytes.saturating_add(key.len() as u64);
            records.push((key, Vec::new()));
        }
        for tx_id in std::mem::take(&mut self.finalized_txs) {
            let mut key = Vec::with_capacity(STAGING_TX_PREFIX.len() + 32);
            key.extend_from_slice(STAGING_TX_PREFIX);
            key.extend_from_slice(tx_id.as_bytes());
            raw_kv_bytes = raw_kv_bytes.saturating_add(key.len() as u64);
            records.push((key, Vec::new()));
        }
        for v3 in std::mem::take(&mut self.stealth_outputs_v3) {
            let seq = self.staged_sv3_seq;
            self.staged_sv3_seq = self.staged_sv3_seq.saturating_add(1);
            let mut key = Vec::with_capacity(STAGING_STEALTH_V3_PREFIX.len() + 8);
            key.extend_from_slice(STAGING_STEALTH_V3_PREFIX);
            key.extend_from_slice(&seq.to_be_bytes());
            let item = SyncItem::StealthOutputV3 {
                one_time_address: v3.one_time_address,
                kem_ciphertext: v3.kem_ciphertext,
                ephemeral_x25519: v3.ephemeral_x25519,
                view_tag: v3.view_tag,
                memo_encrypted: v3.memo_encrypted,
                janus_tag: v3.janus_tag,
                out_ciphertext: v3.out_ciphertext,
                epoch: v3.epoch,
            };
            let mut val = Vec::with_capacity(item.framed_len());
            if item.try_encode_into(&mut val).is_err() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "failed to encode staged StealthOutputV3",
                ));
            }
            raw_kv_bytes = raw_kv_bytes.saturating_add((key.len() + val.len()) as u64);
            records.push((key, val));
        }
        for raw_rec in std::mem::take(&mut self.contract_records) {
            let seq = self.staged_contract_seq;
            self.staged_contract_seq = self.staged_contract_seq.saturating_add(1);
            let mut key = Vec::with_capacity(STAGING_CONTRACT_PREFIX.len() + 8);
            key.extend_from_slice(STAGING_CONTRACT_PREFIX);
            key.extend_from_slice(&seq.to_be_bytes());
            raw_kv_bytes = raw_kv_bytes.saturating_add((key.len() + raw_rec.len()) as u64);
            records.push((key, raw_rec));
        }
        for (address, bundle) in std::mem::take(&mut self.key_bundles) {
            let mut key = Vec::with_capacity(STAGING_KEY_BUNDLE_PREFIX.len() + 32);
            key.extend_from_slice(STAGING_KEY_BUNDLE_PREFIX);
            key.extend_from_slice(address.as_bytes());
            let item = SyncItem::KeyBundle { address, bundle };
            let mut val = Vec::with_capacity(item.framed_len());
            if item.try_encode_into(&mut val).is_err() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "failed to encode staged KeyBundle",
                ));
            }
            raw_kv_bytes = raw_kv_bytes.saturating_add((key.len() + val.len()) as u64);
            records.push((key, val));
        }
        for (address, amount) in std::mem::take(&mut self.miner_balances) {
            let mut key = Vec::with_capacity(STAGING_MINER_BALANCE_PREFIX.len() + 32);
            key.extend_from_slice(STAGING_MINER_BALANCE_PREFIX);
            key.extend_from_slice(address.as_bytes());
            let val = amount.bits().to_le_bytes().to_vec();
            raw_kv_bytes = raw_kv_bytes.saturating_add((key.len() + val.len()) as u64);
            records.push((key, val));
        }
        if self.staged_disk_bytes.saturating_add(raw_kv_bytes) > max_disk_bytes {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "staged sync disk bytes exceed MAX_STAGED_SYNC_DISK_BYTES",
            ));
        }
        records.sort_by(|a, b| a.0.cmp(&b.0));
        let count = records.len();
        self.next_staging_id = self.next_staging_id.saturating_add(1);
        let staging_id = self.next_staging_id;
        let Some(store) = self
            .staging_store
            .as_ref()
            .and_then(StagingStoreHandle::as_store)
        else {
            return Ok(0);
        };
        if let Some(info) = store.write_verified_sync_chunk_to_staging_sst(staging_id, records)? {
            let actual_file_bytes = fs::metadata(&info.path)
                .map(|m| m.len())
                .unwrap_or(raw_kv_bytes)
                .max(raw_kv_bytes);
            if self.staged_disk_bytes.saturating_add(actual_file_bytes) > max_disk_bytes {
                let _ = fs::remove_file(&info.path);
                return Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    "staged sync SSTable size exceeds MAX_STAGED_SYNC_DISK_BYTES",
                ));
            }
            self.staged_disk_bytes = self.staged_disk_bytes.saturating_add(actual_file_bytes);
            self.staged_sst_paths.push(info.path);
            self.staged_records_count = self.staged_records_count.saturating_add(count as u64);
            self.staged_bytes_flushed = self
                .staged_bytes_flushed
                .saturating_add(self.flushable_ram_bytes as u64);
            self.flushable_ram_bytes = 0;
        }
        Ok(count)
    }

    /// Whether `src` is participating in this sync (primary peer, confirmed mirror, or active probe).
    pub(super) fn accepts_peer(&self, src: SocketAddr) -> bool {
        self.peer == Some(src)
            || self.mirror_peers.contains_key(&src)
            || self.mirror_probes.contains(&src)
    }

    /// Computes a deterministic hash of a page's framed items so mirror peers are enrolled only
    /// when their page 0 matches the primary peer's page 0 bit-for-bit (`CR-19`, `MD-10`).
    pub(super) fn page_items_digest(items: &[SyncItem]) -> Hash32 {
        let mut buf = Vec::new();
        for item in items {
            if item.try_encode_framed(&mut buf).is_err() {
                return Hash32::ZERO;
            }
        }
        domain_hash(xcr_crypto::SYNC_PAGE0_MATCH_DOMAIN, &[&buf])
    }

    /// Takes one page from the source peer. Pages may arrive in any order; they are applied
    /// in order, and the sync is complete once the last one is applied.
    ///
    /// A page more than [`SYNC_PAGE_WINDOW`] ahead of the next one to apply is ignored, so a
    /// peer cannot fill memory with pages it was never going to be asked for yet. A snapshot
    /// that names more than [`MAX_SYNC_PAGES`] pages, or whose items pass
    /// [`MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES`] before the last page, is [`SyncProgress::OverLimit`]:
    /// the certificate check runs only when the snapshot is complete, and until then this is
    /// the peer's word. An empty page is ignored. Page 0 of a different snapshot replaces
    /// what was gathered, but it does not count as progress: the stall timer stays where the
    /// previous snapshot left it, so a peer cannot postpone the stall by restarting forever.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn accept(
        &mut self,
        snapshot_id: u64,
        page: u64,
        total_pages: u64,
        items: Vec<SyncItem>,
        now: Instant,
    ) -> SyncProgress {
        self.accept_bounded(
            snapshot_id,
            page,
            total_pages,
            items,
            now,
            MAX_SYNC_PAGES,
            MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES,
        )
    }

    /// [`Self::accept`] with the page-count and byte caps passed in, so tests can trip them
    /// without building a snapshot of hundreds of megabytes.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn accept_bounded(
        &mut self,
        snapshot_id: u64,
        page: u64,
        total_pages: u64,
        items: Vec<SyncItem>,
        now: Instant,
        max_pages: u64,
        max_bytes: usize,
    ) -> SyncProgress {
        self.accept_bounded_u64(
            snapshot_id,
            page,
            total_pages,
            items,
            now,
            max_pages,
            max_bytes,
        )
    }

    /// `u64`-indexed core page ingestion (`C-3`, `C-25`, `BI-H07`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn accept_bounded_u64(
        &mut self,
        snapshot_id: u64,
        page: u64,
        total_pages: u64,
        mut items: Vec<SyncItem>,
        now: Instant,
        max_pages: u64,
        max_bytes: usize,
    ) -> SyncProgress {
        // Strip and validate any trailing non-critical per-page `SnapshotPageProof` (`C-25`)
        // BEFORE hashing or absorbing items so tampered pages fail closed immediately.
        // RB1-H2: NEVER call `self.cleanup_staged_ssts()` inside `accept_bounded_u64` — a
        // malicious mirror peer triggering `OverLimit` MUST NOT wipe the honest primary's staged
        // SSTables! Callers (`sync_handlers.rs::on_sync_chunk_response`) clean up staged SSTs
        // strictly when aborting the primary sync (`!is_mirror_sender`).
        let attached_proof = match extract_page_proof_item(&mut items) {
            Ok(opt) => opt,
            Err(_) => {
                return SyncProgress::OverLimit;
            }
        };
        // A page with nothing in it is not a snapshot. Honest pages always carry at least
        // one item (`paginate_sync_items` only opens a page for an item).
        if items.is_empty() {
            return SyncProgress::Ignored;
        }
        let page_bytes = items
            .iter()
            .fold(0usize, |n, item| n.saturating_add(item.framed_len()));
        // A snapshot already under way is being replaced. `restart_on_snapshot` keeps the
        // stall time; this page must not move it forward either.
        let replacing = self.snapshot_id != 0 && snapshot_id != self.snapshot_id;
        if snapshot_id != self.snapshot_id {
            // The first page, or the peer no longer has our snapshot and sent page 0 of a
            // new one. Either way, start again from it — unless the new snapshot is already
            // past what this node will hold before a certificate.
            if snapshot_id == 0 || page != 0 {
                return SyncProgress::Ignored;
            }
            if total_pages == 0
                || total_pages > max_pages
                || page_bytes > max_bytes
                || (page_bytes as u64) > self.effective_max_staged_disk_bytes()
            {
                return SyncProgress::OverLimit;
            }
            let p0_digest = Self::page_items_digest(&items);
            self.restart_on_snapshot(snapshot_id, total_pages);
            self.page0_digest = Some(p0_digest);
        } else if total_pages != self.total_pages
            || page < self.next_apply
            || self.received.contains_key(&page)
            || page.saturating_sub(self.next_apply) >= SYNC_PAGE_WINDOW as u64
        {
            return SyncProgress::Ignored;
        } else {
            let over_ram_budget = if self.chain_verified {
                // Once the quorum seal-link chain is verified, enforce `max_bytes` strictly on
                // **in-flight RAM buffers** while bounding total staged disk bytes separately by
                // `MAX_STAGED_SYNC_DISK_BYTES` (`C-25`, `[S2-EXIST-3]`).
                self.in_flight_ram_bytes().saturating_add(page_bytes) > max_bytes
            } else {
                self.unverified_bytes().saturating_add(page_bytes) > max_bytes
            };
            let prospective_disk = self
                .staged_disk_bytes
                .max(self.staged_bytes_flushed)
                .saturating_add(self.flushable_ram_bytes as u64)
                .saturating_add(page_bytes as u64);
            if over_ram_budget || prospective_disk > self.effective_max_staged_disk_bytes() {
                return SyncProgress::OverLimit;
            }
        }
        // Immediate per-page Merkle inclusion verification (`C-25`, `DA-C3 F-10`): whenever a
        // manifest root is already pinned, REQUIRE a valid trailing `SnapshotPageProof` on EVERY
        // page (rejecting proof-omitting malicious mirrors immediately with `OverLimit` before
        // absorbing ANY item into RAM or staging SSTs!).
        if let Some((manifest_root, proof)) = attached_proof {
            if proof.page_count != self.total_pages || proof.page_index != page {
                return SyncProgress::OverLimit;
            }
            if let Some(pinned_root) = self.page_manifest_root {
                if pinned_root != manifest_root {
                    return SyncProgress::OverLimit;
                }
            } else if page == 0 {
                self.page_manifest_root = Some(manifest_root);
            } else {
                return SyncProgress::OverLimit;
            }
            if !self.verify_page_with_proof(page, &items, &proof) {
                return SyncProgress::OverLimit;
            }
        } else if self.page_manifest_root.is_some()
            && !single_item_page_cannot_fit_proof(&items, page_bytes, self.total_pages)
        {
            return SyncProgress::OverLimit;
        }
        if let Some(manifest) = &self.page_manifest
            && !manifest.verify_page(page, &items)
        {
            return SyncProgress::OverLimit;
        }
        let page_hash = compute_snapshot_page_hash(page, &items);
        self.held_bytes = self.held_bytes.saturating_add(page_bytes);
        self.page_hashes.insert(page, page_hash);
        self.requested.remove(&page);
        self.page_assignee.remove(&page);
        self.received.insert(page, items);
        let elapsed_ms = self.elapsed_ms_at(now);
        while let Some(items) = self.received.remove(&self.next_apply) {
            let cur_page = self.next_apply;
            let cur_bytes = items
                .iter()
                .fold(0usize, |n, item| n.saturating_add(item.framed_len()));
            // Drive live `WanSyncMachine::on_chunk(...)` strictly in cursor order and honor EVERY
            // returned `SyncAction` (zero discarded `let _ =` errors!).
            if self.sync_machine_exact_stream && cur_bytes <= MTU_SYNC_PAGE_BYTES {
                match self.sync_machine.on_chunk(
                    self.snapshot_id,
                    cur_page,
                    self.total_pages,
                    items.clone(),
                    elapsed_ms,
                ) {
                    Some(MachineSyncAction::Abort { reason }) => {
                        self.last_machine_abort = Some(reason);
                        match reason {
                            SyncAbortReason::UnrecognizedCriticalItem(tag) => {
                                self.unrecognized_critical_tag.get_or_insert(tag);
                            }
                            SyncAbortReason::EpochMismatch { .. }
                            | SyncAbortReason::StateRootMismatch { .. }
                            | SyncAbortReason::ItemsDigestMismatch { .. }
                                if self.pinned_sync_target.is_none() =>
                            {
                                // Exploratory catch-up without a pre-pinned digest: certificate
                                // verification in `adopt_certified_snapshot_at` proves the real
                                // target commitment once all pages are in.
                            }
                            _ => {
                                return SyncProgress::OverLimit;
                            }
                        }
                    }
                    Some(MachineSyncAction::RequestChunk { .. })
                    | Some(MachineSyncAction::Complete { .. })
                    | None => {}
                }
            } else {
                self.sync_machine_exact_stream = false;
            }
            self.absorb(items);
            self.next_apply += 1;
        }
        if self.chain_verified
            && self.staging_store.is_some()
            && self.flushable_ram_bytes >= self.staging_flush_threshold_bytes
            && self.flush_verified_records_to_staging_sst().is_err()
        {
            return SyncProgress::OverLimit;
        }
        if !replacing {
            self.last_progress_at = Some(now);
        }
        if self.next_apply >= self.total_pages {
            if !self.verify_completed_page_manifest() {
                return SyncProgress::OverLimit;
            }
            if let Some(digest) = self.items_digest.take() {
                let (d256, d384, d512) = digest.finish();
                self.digest = d256;
                self.digest_384 = Some(d384);
                self.digest_512 = Some(d512);
            }
            SyncProgress::Complete
        } else {
            SyncProgress::Progress
        }
    }

    /// Returns the finished items digest matching `width`.
    pub(super) fn items_digest_for_width(
        &self,
        width: xcr_primitives::DigestWidth,
    ) -> SnapshotItemsDigest {
        match width {
            xcr_primitives::DigestWidth::Bits256 => SnapshotItemsDigest::Bits256(self.digest),
            xcr_primitives::DigestWidth::Bits384 => {
                SnapshotItemsDigest::Bits384(self.digest_384.unwrap_or([0u8; 48]))
            }
            xcr_primitives::DigestWidth::Bits512 => {
                SnapshotItemsDigest::Bits512(self.digest_512.unwrap_or([0u8; 64]))
            }
        }
    }

    /// The page requests to send now: pages asked for over `SYNC_PAGE_RETRY` ago again, then
    /// new pages until `SYNC_PAGE_WINDOW` are outstanding.
    pub(super) fn requests_due(&mut self, now: Instant) -> Vec<P2pMessage> {
        let mut out = Vec::new();
        for (&page, asked) in &mut self.requested {
            if now.saturating_duration_since(*asked) >= SYNC_PAGE_RETRY {
                *asked = now;
                out.push(P2pMessage::SyncChunkRequest {
                    snapshot_id: self.snapshot_id,
                    page,
                });
            }
        }
        if self.snapshot_id == 0 {
            return out; // the first page tells us the snapshot and its size
        }
        while self.next_request < self.total_pages
            && self.requested.len() + self.received.len() < SYNC_PAGE_WINDOW
        {
            let page = self.next_request;
            self.next_request += 1;
            self.requested.insert(page, now);
            out.push(P2pMessage::SyncChunkRequest {
                snapshot_id: self.snapshot_id,
                page,
            });
        }
        out
    }

    /// Multi-peer pipelined version of [`Self::requests_due`] (`C-3`): probes up to 3 eligible
    /// ready peers once `chain_verified` is true and stripes page fetches round-robin across
    /// `[primary] + mirror_peers` up to [`SYNC_PAGE_WINDOW`] (`16`) pages in flight.
    pub(super) fn requests_due_multi_peer(
        &mut self,
        now: Instant,
        eligible_peers: &[SocketAddr],
    ) -> Vec<(SocketAddr, P2pMessage)> {
        let Some(primary) = self.peer else {
            return Vec::new();
        };
        let mut out = Vec::new();
        // Probe up to 3 additional ready peers when the snapshot spans more than one window
        // (suppressed if `self.disable_mirrors` is set after a mirror-tainted retry, `C-25`).
        if !self.disable_mirrors
            && (self.chain_verified || (self.verified_links > 0 && self.verified_matches_trusted))
            && self.page0_digest.is_some()
            && self.total_pages > SYNC_PAGE_WINDOW as u64
            && self.mirror_peers.len() + self.mirror_probes.len() < 3
        {
            for &peer in eligible_peers {
                if peer == primary
                    || self.mirror_peers.contains_key(&peer)
                    || self.mirror_probes.contains(&peer)
                {
                    continue;
                }
                self.mirror_probes.insert(peer);
                out.push((
                    peer,
                    P2pMessage::SyncChunkRequest {
                        snapshot_id: 0,
                        page: 0,
                    },
                ));
                if self.mirror_peers.len() + self.mirror_probes.len() >= 3 {
                    break;
                }
            }
        }
        let mut pool: Vec<(SocketAddr, u64)> = Vec::with_capacity(1 + self.mirror_peers.len());
        pool.push((primary, self.snapshot_id));
        if !self.disable_mirrors {
            for (&peer, &sid) in &self.mirror_peers {
                pool.push((peer, sid));
            }
        }
        let base_msgs = self.requests_due(now);
        for msg in base_msgs {
            if let P2pMessage::SyncChunkRequest { page, .. } = msg {
                let idx = self.mirror_cursor % pool.len();
                self.mirror_cursor = self.mirror_cursor.wrapping_add(1);
                let (target_peer, target_sid) = pool[idx];
                self.page_assignee.insert(page, target_peer);
                out.push((
                    target_peer,
                    P2pMessage::SyncChunkRequest {
                        snapshot_id: target_sid,
                        page,
                    },
                ));
            }
        }
        out
    }

    /// Bytes held in RAM for this snapshot that have not yet been cryptographically verified by a
    /// streaming `SealLink` check (`C-1`) or streamed to staging SSTs (`[S2-EXIST-3]`, `CR-14`).
    pub(super) fn unverified_bytes(&self) -> usize {
        self.in_flight_ram_bytes()
    }

    /// Credits `link_idx`'s wire bytes and any `ValidatorKeyBundle`s for members it elects
    /// toward [`Self::verified_link_bytes`], deducting them from [`Self::unverified_bytes`].
    fn credit_verified_link(&mut self, link_idx: usize) {
        if let Some(&len) = self.link_framed_lens.get(link_idx) {
            self.verified_link_bytes = self.verified_link_bytes.saturating_add(len);
        }
        if let Some(link) = self.links.get(link_idx) {
            let link_epoch = link.header.epoch;
            self.verified_link_epochs.insert(link_epoch);
            if let Some(wit_len) = self.unverified_work_witness_bytes.remove(&link_epoch)
                && self.credited_work_witness_epochs.insert(link_epoch)
            {
                self.verified_link_bytes = self.verified_link_bytes.saturating_add(wit_len);
            }
            for (addr, _, _) in &link.next_committee {
                self.elected_verified_addrs.insert(*addr);
                if let Some(bundle_len) = self.unverified_bundle_bytes.remove(addr)
                    && self.credited_bundle_addrs.insert(*addr)
                {
                    self.verified_link_bytes = self.verified_link_bytes.saturating_add(bundle_len);
                }
            }
        }
    }

    /// Incrementally verifies newly absorbed `SealLink`s against the running [`ChainTip`] as
    /// pages stream in, deducting verified link/bundle bytes from [`Self::unverified_bytes`]
    /// (`C-1`).
    ///
    /// Pauses (returning `Ok`) if a link references a hybrid signer whose `ValidatorKeyBundle`
    /// has not arrived yet (preserving backward compatibility with peers that send bundles after
    /// links), leaving those bytes counted against [`MAX_PRE_CERT_SYNC_BYTES`]. Returns `Err` if
    /// a link with all required bundles fails verification or forks an applied seal.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn verify_pending_links<F>(
        &mut self,
        chain: &ChainDomain,
        rules: &RuleSchedule,
        min_quorum_peers: usize,
        trusted: &[ChainTip],
        provisional_own: Option<&QuorumCommittee>,
        local_link_at: F,
    ) -> Result<usize, &'static str>
    where
        F: Fn(EpochId) -> Option<SealLink>,
    {
        self.verify_pending_links_inner(
            chain,
            rules,
            min_quorum_peers,
            None,
            None,
            None,
            trusted,
            provisional_own,
            local_link_at,
        )
    }

    /// Wall-clock- and operational-pin-bound [`Self::verify_pending_links`] (`C-C05`, `P-C02`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn verify_pending_links_with_clock<F>(
        &mut self,
        chain: &ChainDomain,
        rules: &RuleSchedule,
        min_quorum_peers: usize,
        expected_genesis_seal_id: Option<Hash32>,
        btc_genesis_unlock_unix: Option<u64>,
        now_unix: u64,
        trusted: &[ChainTip],
        provisional_own: Option<&QuorumCommittee>,
        local_link_at: F,
    ) -> Result<usize, &'static str>
    where
        F: Fn(EpochId) -> Option<SealLink>,
    {
        self.verify_pending_links_inner(
            chain,
            rules,
            min_quorum_peers,
            expected_genesis_seal_id,
            btc_genesis_unlock_unix,
            Some(now_unix),
            trusted,
            provisional_own,
            local_link_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_pending_links_inner<F>(
        &mut self,
        chain: &ChainDomain,
        rules: &RuleSchedule,
        min_quorum_peers: usize,
        expected_genesis_seal_id: Option<Hash32>,
        btc_genesis_unlock_unix: Option<u64>,
        now_unix: Option<u64>,
        trusted: &[ChainTip],
        provisional_own: Option<&QuorumCommittee>,
        local_link_at: F,
    ) -> Result<usize, &'static str>
    where
        F: Fn(EpochId) -> Option<SealLink>,
    {
        let has_only_provisional_genesis = provisional_own.is_some();
        let mut newly_verified = 0usize;
        while self.verified_links < self.links.len() {
            let idx = self.verified_links;
            let link = &self.links[idx];
            let Some(link_next_epoch) = link.header.epoch.0.checked_add(1).map(EpochId) else {
                return Err("seal epoch overflow");
            };
            let link_id = link.seal_id(chain);

            // Fast path: link matches one of our trusted tips (latest applied or last checkpoint).
            if let Some(trusted_tip) = trusted
                .iter()
                .find(|t| t.next_epoch != EpochId(0) && t.next_epoch == link_next_epoch)
            {
                if link_id == trusted_tip.seal_id {
                    self.verified_tip = Some(trusted_tip.clone());
                    self.verified_matches_trusted = true;
                    let deferred = std::mem::take(&mut self.deferred_credit_links);
                    for prev_idx in deferred {
                        self.credit_verified_link(prev_idx);
                    }
                    self.credit_verified_link(idx);
                    self.verified_links += 1;
                    newly_verified += 1;
                    continue;
                }
                if !(has_only_provisional_genesis && link.header.epoch == EpochId(0)) {
                    return Err("the chain forks from the seals this node has applied");
                }
            }

            // Fast path: link matches an earlier seal already recorded locally.
            if let Some(local) = local_link_at(link.header.epoch) {
                if local.seal_id(chain) == link_id {
                    self.verified_tip = Some(ChainTip::after(chain, &local));
                    self.credit_verified_link(idx);
                    self.verified_links += 1;
                    newly_verified += 1;
                    continue;
                }
                if !(has_only_provisional_genesis && link.header.epoch == EpochId(0)) {
                    return Err("the chain forks from the seals this node has applied");
                }
            }

            let base_tip = if let Some(tip) = self.verified_tip.as_ref() {
                tip
            } else if let Some(genesis) = trusted.iter().find(|t| t.next_epoch == EpochId(0)) {
                genesis
            } else {
                return Err("the chain does not reach the last seal this node trusts");
            };

            if missing_required_bundle(base_tip, link, &self.validator_bundles) {
                break;
            }

            let next_tip = match now_unix {
                Some(now) => check_seal_link_with_clock(
                    chain,
                    rules,
                    min_quorum_peers,
                    expected_genesis_seal_id,
                    btc_genesis_unlock_unix,
                    now,
                    base_tip,
                    link,
                    &self.validator_bundles,
                ),
                None => check_seal_link(
                    chain,
                    rules,
                    min_quorum_peers,
                    base_tip,
                    link,
                    &self.validator_bundles,
                ),
            }
            .map_err(|rejected| rejected.0)?;

            if self.verified_links == 0 && trusted.len() == 1 && trusted[0].next_epoch == EpochId(0)
            {
                self.verified_matches_trusted = true;
            } else if !self.verified_matches_trusted
                && let Some(own) = provisional_own
                && backs_rival_genesis(chain, own, &self.links[..=idx])
            {
                self.verified_matches_trusted = true;
                let deferred = std::mem::take(&mut self.deferred_credit_links);
                for prev_idx in deferred {
                    self.credit_verified_link(prev_idx);
                }
            }

            self.verified_tip = Some(next_tip);
            if self.verified_matches_trusted {
                self.credit_verified_link(idx);
            } else {
                self.deferred_credit_links.push(idx);
            }
            self.verified_links += 1;
            newly_verified += 1;
        }
        Ok(newly_verified)
    }

    /// Adds one page's items to the state being gathered.
    pub(super) fn absorb(&mut self, items: Vec<SyncItem>) {
        let digest = self
            .items_digest
            .get_or_insert_with(MultiWidthSnapshotDigest::new);
        for item in items {
            let item_len = item.framed_len();
            let covered_state_item = sync_item_covered_by_digest(&item);
            if covered_state_item || matches!(item, SyncItem::KeyBundle { .. }) {
                self.saw_state_item = true;
            }
            if covered_state_item {
                digest.add(&item);
            }
            match item {
                SyncItem::Header {
                    active_epoch: ae,
                    settled_epoch: se,
                    active_epoch_seed: seed,
                    circulating_supply,
                    total_burned,
                    endurance_balance,
                    unsettled_fee_bits: synced_fee_bits,
                    seal_time_unix,
                } => {
                    self.active_epoch = ae;
                    self.settled_epoch = se;
                    self.active_epoch_seed = seed;
                    self.circulating_supply = circulating_supply;
                    self.total_burned = total_burned;
                    self.endurance_balance = endurance_balance;
                    self.unsettled_fee_bits = synced_fee_bits;
                    self.seal_time_unix = seal_time_unix;
                }
                // The committee comes from the chain of seals, and shares of the epoch from
                // gossip: a peer's word for either is not taken.
                SyncItem::CommitteeMember { .. } | SyncItem::ActiveShare { .. } => {}
                SyncItem::Account {
                    address,
                    public_key,
                    state,
                } => {
                    if !self.accounts.contains_key(&address) && self.account_order.len() < 1_000_000
                    {
                        self.account_order.push(address);
                    }
                    self.accounts
                        .insert(address, StoredAccount { public_key, state });
                    self.flushable_ram_bytes = self.flushable_ram_bytes.saturating_add(item_len);
                }
                SyncItem::StealthUtxo { address, amount } => {
                    self.stealth_utxos.insert(address, amount);
                    self.flushable_ram_bytes = self.flushable_ram_bytes.saturating_add(item_len);
                }
                SyncItem::SpentNullifier(h) => {
                    self.spent_nullifiers.insert(h);
                    self.flushable_ram_bytes = self.flushable_ram_bytes.saturating_add(item_len);
                }
                SyncItem::FinalizedTx(h) => {
                    self.finalized_txs.insert(h);
                    self.flushable_ram_bytes = self.flushable_ram_bytes.saturating_add(item_len);
                }
                SyncItem::KeyBundle { address, bundle } => {
                    self.key_bundles.insert(address, bundle);
                    self.flushable_ram_bytes = self.flushable_ram_bytes.saturating_add(item_len);
                }
                SyncItem::ValidatorKeyBundle(bundle) => {
                    let addr = seal_chain_store::bundle_address(&bundle);
                    // C-25: Strictly bound `validator_bundles` at `MAX_VALIDATOR_BUNDLES_CACHE`
                    // and refuse unattested bundles once the seal-link chain is verified.
                    let allowed_post_verify =
                        !self.chain_verified || self.elected_verified_addrs.contains(&addr);
                    if allowed_post_verify
                        && (self.validator_bundles.contains_key(&addr)
                            || self.validator_bundles.len() < MAX_VALIDATOR_BUNDLES)
                    {
                        self.validator_bundles.insert(addr, bundle);
                        if self.elected_verified_addrs.contains(&addr)
                            && self.credited_bundle_addrs.insert(addr)
                        {
                            self.verified_link_bytes =
                                self.verified_link_bytes.saturating_add(item_len);
                        } else if !self.credited_bundle_addrs.contains(&addr) {
                            self.unverified_bundle_bytes.entry(addr).or_insert(item_len);
                        }
                    }
                }
                SyncItem::StealthOutputV3 {
                    one_time_address,
                    kem_ciphertext,
                    ephemeral_x25519,
                    view_tag,
                    memo_encrypted,
                    janus_tag,
                    out_ciphertext,
                    epoch,
                } => {
                    if self.total_stealth_v3_seen < MAX_SYNC_STEALTH_V3_ITEMS
                        && xcr_ledger_executor::is_valid_stealth_announcement(
                            &ephemeral_x25519,
                            &kem_ciphertext,
                        )
                        && memo_encrypted.len() <= xcr_crypto::MAX_SEALED_STEALTH_MEMO_V2_BYTES
                        && out_ciphertext.len() <= xcr_crypto::MAX_STEALTH_OUT_CIPHERTEXT_BYTES
                    {
                        self.total_stealth_v3_seen = self.total_stealth_v3_seen.saturating_add(1);
                        self.stealth_outputs_v3.push(SyncedStealthOutputV3 {
                            one_time_address,
                            kem_ciphertext,
                            ephemeral_x25519,
                            view_tag,
                            memo_encrypted,
                            janus_tag,
                            out_ciphertext,
                            epoch,
                        });
                        self.flushable_ram_bytes =
                            self.flushable_ram_bytes.saturating_add(item_len);
                    } else {
                        // Rejected/capped optional V3 sidecar is not retained in RAM; deduct its
                        // bytes from `held_bytes` so post-cert RAM accounting stays exact.
                        self.held_bytes = self.held_bytes.saturating_sub(item_len);
                    }
                }
                SyncItem::ContractRecord(rec) => {
                    match WalRecord::from_tagged_bytes(&rec) {
                        Some(WalRecord::SetTrailingFeeEms {
                            trailing_fee_ems_bits,
                            ..
                        }) => {
                            self.synced_trailing_fee_ems_bits = Some(trailing_fee_ems_bits);
                        }
                        Some(_) => {}
                        None => {
                            self.invalid_contract_record = true;
                        }
                    }
                    self.contract_records.push(rec);
                    self.flushable_ram_bytes = self.flushable_ram_bytes.saturating_add(item_len);
                }
                SyncItem::MinerBalance { address, amount } => {
                    self.miner_balances.insert(address, amount);
                    self.flushable_ram_bytes = self.flushable_ram_bytes.saturating_add(item_len);
                }
                SyncItem::SealBody {
                    epoch,
                    ops,
                    reserves,
                    settled_fees,
                    shares,
                } => {
                    self.seal_body = Some((epoch, ops, reserves, settled_fees, shares));
                }
                link @ (SyncItem::GenesisSealLink { .. }
                | SyncItem::SealLink { .. }
                | SyncItem::HandoverSealLink { .. }) => {
                    if let Some(parsed) = seal_chain_store::item_link(link) {
                        self.links.push(parsed);
                        self.link_framed_lens.push(item_len);
                    }
                }
                // First-class per-page proof (`tag 21`) is normally stripped in `accept_bounded_u64`;
                // ignore any non-trailing copy safely without consuming RAM (`CR-19`).
                SyncItem::SnapshotPageProof { .. } => {
                    self.held_bytes = self.held_bytes.saturating_sub(item_len);
                }
                // First-class convergence-window `EpochWorkWitness` (`tag 22`, `CR-19`, `RB3-CRIT-05`):
                // credit wire bytes against `MAX_PRE_CERT_SYNC_BYTES` once the corresponding
                // convergence `SealLink` verifies.
                SyncItem::EpochWorkWitness { epoch, witness } => {
                    if self.work_witnesses.len() < MAX_SYNC_WORK_WITNESSES {
                        self.work_witnesses
                            .insert(epoch, wire_to_epoch_work_witness(witness));
                        if self.verified_link_epochs.contains(&epoch)
                            && self.credited_work_witness_epochs.insert(epoch)
                        {
                            self.verified_link_bytes =
                                self.verified_link_bytes.saturating_add(item_len);
                        } else if !self.credited_work_witness_epochs.contains(&epoch) {
                            self.unverified_work_witness_bytes
                                .entry(epoch)
                                .or_insert(item_len);
                        }
                    }
                }
                // State this release can't read: importing without it would leave this node
                // with wrong state, so the sync is refused once complete (`on_sync_chunk_response`).
                SyncItem::Unrecognized {
                    critical: true,
                    body,
                } => {
                    self.unrecognized_critical_tag
                        .get_or_insert(body.first().copied().unwrap_or(0));
                }
                // Optional data from a newer release: safe to go without.
                SyncItem::Unrecognized {
                    critical: false, ..
                } => {}
            }
        }
    }
}

/// Whether `link` carries a signature from a hybrid member of `tip.committee` whose
/// `HybridKeyBundle` has not yet arrived in `bundles`.
fn missing_required_bundle(
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> bool {
    let Some(committee) = &tip.committee else {
        return false;
    };
    let missing: BTreeSet<Address> = committee
        .members_missing_key_bundles()
        .into_iter()
        .filter(|addr| !bundles.contains_key(addr))
        .collect();
    if missing.is_empty() {
        return false;
    }
    match &link.proof {
        SealProof::Genesis(_) => false,
        SealProof::Certified(cert) => cert
            .precommits
            .iter()
            .any(|p| missing.contains(&p.validator)),
        SealProof::Handover(ho) => ho.signatures.iter().any(|s| missing.contains(&s.validator)),
    }
}

/// What to add to `local` lifetime reward tallies so they match a peer's `synced` ones.
/// Tallies only grow, so a peer's lower or equal tally adds nothing.
pub(super) fn tally_deltas(
    local: &BTreeMap<Address, Amount>,
    synced: &BTreeMap<Address, Amount>,
) -> Vec<(Address, Amount)> {
    synced
        .iter()
        .filter_map(|(addr, &theirs)| {
            let ours = local.get(addr).copied().unwrap_or(Amount::ZERO);
            theirs
                .checked_sub(ours)
                .filter(|d| !d.is_zero())
                .map(|d| (*addr, d))
        })
        .collect()
}

/// What a catch-up page did to the sync in progress.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SyncProgress {
    /// Not part of this sync (wrong snapshot, a duplicate, already applied, or too far ahead).
    Ignored,
    Progress,
    Complete,
    /// The peer's snapshot is larger than this node will hold before a certificate proves it.
    /// The page that crossed the limit was not kept.
    OverLimit,
}

/// Catch-up pages a joiner keeps in flight at once across primary + mirror peers (`C-3`).
pub(super) const SYNC_PAGE_WINDOW: usize = 16;
/// Most pages one catch-up snapshot may name (`u64::MAX / 2` post-cert / `16,777,216` pre-cert
/// default; widened to `u64` for 1B-account state while rejecting `u32::MAX` unverified claims).
pub(super) const MAX_SYNC_PAGES: u64 = 16_777_216;
/// Strict cap on **in-flight unverified RAM buffers** (`16 MiB`, `[C-25]` / `[S2-EXIST-3]`) once
/// the peer's seal-link quorum chain is verified and verified chunks stream to disk staging
/// SSTables (never 16 GiB!).
pub(super) const MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES: usize = 16 * 1024 * 1024;
/// Hard cap on total disk bytes staged in `sync_stage_sst` during one catch-up sync (`256 MiB`,
/// `[C-25]`): prevents a malicious peer replaying public `SealLink`s from filling local disks with
/// gigabytes of unverified junk before certificate adoption.
pub(super) const MAX_STAGED_SYNC_DISK_BYTES: u64 = 256 * 1024 * 1024;
/// Hard cap on total records staged in `sync_stage_sst` (`1,000,000` records, `[C-25]`) so
/// rehydration memory stays strictly bounded prior to WAL adoption.
pub(super) const MAX_STAGED_SYNC_RECORDS: u64 = 1_000_000;
/// Default in-flight RAM flush threshold (`4 MiB`) triggering a verified staging SST write.
pub(super) const DEFAULT_STAGING_FLUSH_THRESHOLD_BYTES: usize = 4 * 1024 * 1024;
/// Pre-certificate byte bound (`64 MiB`, `DEFAULT_MAX_SYNC_TOTAL_BYTES`, `S4-05`) allowed before
/// the peer's leading `SealLink` quorum certificates have been verified (`NODE-06`).
pub(super) const MAX_PRE_CERT_SYNC_BYTES: usize = DEFAULT_MAX_SYNC_TOTAL_BYTES;
/// How long a joiner waits for a page before asking for it again.
pub(super) const SYNC_PAGE_RETRY: Duration = Duration::from_millis(DEFAULT_SYNC_RETRY_INTERVAL_MS);
/// How long a joiner waits without forward cursor progress before dropping a stalled sync peer.
pub(super) const SYNC_STALL_TIMEOUT: Duration =
    Duration::from_millis(DEFAULT_SYNC_STALL_TIMEOUT_MS);

/// Returns `true` iff a single-item page (`items.len() == 1`) is too large for a server to
/// attach a trailing `SnapshotPageProof` under frozen `MAX_SYNC_PAGE_BYTES` (`49,152 B`).
fn single_item_page_cannot_fit_proof(
    items: &[SyncItem],
    page_bytes: usize,
    total_pages: u64,
) -> bool {
    if items.len() != 1 || total_pages == 0 {
        return false;
    }
    const SYNC_PAGE_HEADER_BUDGET: usize = 64;
    let depth = if total_pages <= 1 {
        0usize
    } else {
        total_pages.next_power_of_two().trailing_zeros() as usize
    };
    let min_proof_len = SyncItem::SnapshotPageProof {
        snapshot_pages_root: Hash32::ZERO,
        total_pages,
        page_index: 0,
        siblings: vec![Hash32::ZERO; depth.min(MAX_SNAPSHOT_PAGE_PROOF_DEPTH)],
    }
    .framed_len();
    SYNC_PAGE_HEADER_BUDGET
        .saturating_add(page_bytes)
        .saturating_add(min_proof_len)
        > xcr_wire_protocol::p2p::MAX_SYNC_PAGE_BYTES
}

/// A catch-up snapshot split into pages once, backed either by an immutable on-disk `XCRSNP01`
/// [`DiskSnapshotHandle`] (`O(1)` RAM, `[S2-EXIST-4]`) or an in-memory item slice for unit tests,
/// together with its canonical [`SnapshotPageManifest`] for per-page Merkle proofs (`[C-25]`).
pub(super) enum SyncPages {
    InMemory {
        items: Vec<SyncItem>,
        starts: Vec<u64>,
        manifest: SnapshotPageManifest,
    },
    DiskBacked {
        handle: DiskSnapshotHandle,
        cleanup_on_drop: bool,
        manifest: Option<SnapshotPageManifest>,
    },
}

impl SyncPages {
    pub(super) fn new(items: Vec<SyncItem>) -> Self {
        let starts = paginate_sync_items(&items);
        let page_count = starts.len().saturating_sub(1);
        let mut page_hashes = Vec::with_capacity(page_count);
        for p in 0..page_count {
            let from = starts[p] as usize;
            let to = starts[p + 1] as usize;
            let slice = items.get(from..to).unwrap_or(&[]);
            page_hashes.push(compute_snapshot_page_hash(p as u64, slice));
        }
        let manifest = SnapshotPageManifest::from_page_hashes(page_hashes);
        Self::InMemory {
            items,
            starts,
            manifest,
        }
    }

    pub(super) fn from_disk_handle_with_manifest(
        handle: DiskSnapshotHandle,
        cleanup_on_drop: bool,
        manifest: Option<SnapshotPageManifest>,
    ) -> Self {
        Self::DiskBacked {
            handle,
            cleanup_on_drop,
            manifest,
        }
    }

    pub(super) fn page_count(&self) -> u64 {
        match self {
            Self::InMemory { starts, .. } => (starts.len().saturating_sub(1)) as u64,
            Self::DiskBacked { handle, .. } => handle.page_count(),
        }
    }

    pub(super) fn manifest_root(&self) -> Hash32 {
        match self {
            Self::InMemory { manifest, .. } => manifest.root(),
            Self::DiskBacked { manifest, .. } => {
                manifest.as_ref().map_or(Hash32::ZERO, SnapshotPageManifest::root)
            }
        }
    }

    pub(super) fn page_proof(&self, page: u64) -> Option<SnapshotPageProof> {
        match self {
            Self::InMemory { manifest, .. } => manifest.prove_page(page),
            Self::DiskBacked { manifest, .. } => {
                manifest.as_ref().and_then(|m| m.prove_page(page))
            }
        }
    }

    pub(super) fn page(&self, page: u64) -> Option<Cow<'_, [SyncItem]>> {
        match self {
            Self::InMemory { items, starts, .. } => {
                let p = usize::try_from(page).ok()?;
                let (from, to) = (*starts.get(p)?, *starts.get(p + 1)?);
                items.get(from as usize..to as usize).map(Cow::Borrowed)
            }
            Self::DiskBacked { handle, .. } => {
                let raw = handle.read_page(page).ok()?;
                snapshot_server::decode_disk_snapshot_sync_page(&raw)
                    .ok()
                    .map(Cow::Owned)
            }
        }
    }
}

impl Drop for SyncPages {
    fn drop(&mut self) {
        if let Self::DiskBacked {
            handle,
            cleanup_on_drop: true,
            ..
        } = self
        {
            let _ = fs::remove_file(handle.path());
        }
    }
}

/// Parses a peer's contract-state records (see `build_sync_items`). `None` if any record
/// doesn't parse: a newer release wrote it, or it is of a retired kind
/// ([`xcr_wal_store::is_retired_wal_tag`]), and importing the rest without it would leave this node
/// with wrong contract state.
pub(super) fn parse_synced_contracts(records: &[Vec<u8>]) -> Option<Vec<WalRecord>> {
    records
        .iter()
        .map(|raw| WalRecord::from_tagged_bytes(raw))
        .collect()
}

/// Applies parsed contract-state records after a catch-up sync, including snapshot records.
pub(super) fn import_synced_contracts(
    ledger: &mut PersistentLedger,
    records: Vec<WalRecord>,
) -> io::Result<()> {
    for rec in records {
        ledger.append_snapshot_nosync(rec)?;
    }
    Ok(())
}
