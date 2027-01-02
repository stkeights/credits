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

//! Serving attested catch-up snapshots to joining peers: snapshot digests, pinned snapshot cache,
//! and building sync item streams from sealed ledger state.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pure canonical snapshot item ordering, digests, and attested state-root
//!   commitments (`StateCommitment`) delegate to `xcr_epoch_kernel::snapshot_commitment`; this
//!   module retains local CoW snapshot caching and serving orchestration.

use super::*;
pub(super) use xcr_epoch_kernel::snapshot_commitment::{
    MultiWidthSnapshotDigest, SnapshotItemsDigest, SnapshotPageManifest,
    attested_snapshot_commitment, commitment_root_prefix, compute_snapshot_page_hash,
    snapshot_contract_anchor,
};
#[cfg(test)]
pub(super) use xcr_epoch_kernel::snapshot_commitment::{SnapshotDigest, attested_snapshot_root};
use xcr_primitives::{DigestWidth, StateCommitment};
use xcr_wal_store::{DiskSnapshotHandle, StreamingSnapshotWriter};

/// The ledger as it stood right after one seal this node applied, kept to serve joiners once
/// the next seal's certificate attests its commitment.
///
/// Spent nullifiers and finalized txs are held as CoW [`xcr_state::SharedSet`]s frozen at pin
/// time (`O(1)` clone) so sealing does not materialize one [`SyncItem`] per historical entry
/// until a joiner is served or a snapshot file is written.
pub(super) struct SealSnapshot {
    /// The epoch of the seal it was taken right after.
    pub(super) epoch: EpochId,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) root: Hash32,
    pub(super) commitment: StateCommitment,
    /// Header through stealth UTXOs (before spent nullifiers in serve order).
    pub(super) head: Arc<Vec<SyncItem>>,
    pub(super) spent_nullifiers: xcr_state::SharedSet<Hash32>,
    /// Contract records and miner balances (between nullifiers and finalized txs).
    pub(super) mid: Arc<Vec<SyncItem>>,
    pub(super) finalized_txs: xcr_state::SharedSet<Hash32>,
    /// Lazily expanded full item list for serving / disk encode, shared across shallow clones
    /// so background persistence never materializes `O(|State|)` items on the consensus thread (`C-3`).
    materialized: Arc<std::sync::OnceLock<Arc<Vec<SyncItem>>>>,
    /// Optional immutable `O(1)`-RAM on-disk paged checkpoint handle (`XCRSNP01`, `[S2-EXIST-4]`).
    pub(super) disk_handle: Option<DiskSnapshotHandle>,
}

impl SealSnapshot {
    /// `O(1)` shallow clone sharing `Arc` slices and CoW [`xcr_state::SharedSet`]s so the
    /// background snapshot writer can serialize off the main consensus loop (`C-3`).
    pub(super) fn clone_shallow(&self) -> Self {
        Self {
            epoch: self.epoch,
            root: self.root,
            commitment: self.commitment,
            head: Arc::clone(&self.head),
            spent_nullifiers: self.spent_nullifiers.clone(),
            mid: Arc::clone(&self.mid),
            finalized_txs: self.finalized_txs.clone(),
            materialized: Arc::clone(&self.materialized),
            disk_handle: self.disk_handle.clone(),
        }
    }

    /// Streams every [`SyncItem`] in canonical attested order straight into `emit` in `O(page)`
    /// RAM, reading directly from [`Self::disk_handle`] when present instead of materializing a
    /// duplicate `Vec<SyncItem>` (`[S2-EXIST-4]`).
    pub(super) fn stream_items_into(
        &self,
        mut emit: impl FnMut(SyncItem) -> io::Result<()>,
    ) -> io::Result<()> {
        if let Some(handle) = &self.disk_handle {
            let mut reader = handle.open_streaming_reader()?;
            while let Some((_page_idx, page_bytes)) = reader.next_page()? {
                for item in decode_disk_snapshot_sync_page(&page_bytes)? {
                    emit(item)?;
                }
            }
            return Ok(());
        }
        if let Some(items) = self.materialized.get() {
            for item in items.iter() {
                emit(item.clone())?;
            }
            return Ok(());
        }
        for item in self.head.iter() {
            emit(item.clone())?;
        }
        for &nf in self.spent_nullifiers.iter() {
            emit(SyncItem::SpentNullifier(nf))?;
        }
        for item in self.mid.iter() {
            emit(item.clone())?;
        }
        for &tx in self.finalized_txs.iter() {
            emit(SyncItem::FinalizedTx(tx))?;
        }
        Ok(())
    }

    /// Creates an `O(1)`-RAM disk-backed [`SealSnapshot`] from an immutable [`DiskSnapshotHandle`].
    pub(super) fn from_disk_handle(
        epoch: EpochId,
        commitment: StateCommitment,
        handle: DiskSnapshotHandle,
    ) -> Self {
        Self {
            epoch,
            root: commitment_root_prefix(&commitment),
            commitment,
            head: Arc::new(Vec::new()),
            spent_nullifiers: xcr_state::SharedSet::new(),
            mid: Arc::new(Vec::new()),
            finalized_txs: xcr_state::SharedSet::new(),
            materialized: Arc::new(std::sync::OnceLock::new()),
            disk_handle: Some(handle),
        }
    }

    /// Total number of [`SyncItem`]s carried by this snapshot (`u64`) without forcing
    /// materialization.
    pub(super) fn item_count(&self) -> u64 {
        if let Some(handle) = &self.disk_handle {
            return handle.header().item_count;
        }
        if let Some(items) = self.materialized.get() {
            return items.len() as u64;
        }
        (self.head.len() as u64)
            .saturating_add(self.spent_nullifiers.len() as u64)
            .saturating_add(self.mid.len() as u64)
            .saturating_add(self.finalized_txs.len() as u64)
    }
    /// Full sync item list in attested order (builds once).
    pub(super) fn items(&self) -> Arc<Vec<SyncItem>> {
        Arc::clone(self.materialized.get_or_init(|| {
            if let Some(handle) = &self.disk_handle {
                let mut all = Vec::with_capacity(handle.header().item_count.min(65_536) as usize);
                if let Ok(mut reader) = handle.open_streaming_reader() {
                    while let Ok(Some((_, page_bytes))) = reader.next_page() {
                        if let Ok(page_items) = decode_disk_snapshot_sync_page(&page_bytes) {
                            all.extend(page_items);
                        }
                    }
                }
                return Arc::new(all);
            }
            let mut all = Vec::with_capacity(
                self.head.len()
                    + self.spent_nullifiers.len()
                    + self.mid.len()
                    + self.finalized_txs.len(),
            );
            all.extend(self.head.iter().cloned());
            all.extend(
                self.spent_nullifiers
                    .iter()
                    .copied()
                    .map(SyncItem::SpentNullifier),
            );
            all.extend(self.mid.iter().cloned());
            all.extend(
                self.finalized_txs
                    .iter()
                    .copied()
                    .map(SyncItem::FinalizedTx),
            );
            Arc::new(all)
        }))
    }

    /// Snapshot whose full item list is already known (disk load / tests, V1 256-bit root).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn from_materialized_items(
        epoch: EpochId,
        root: Hash32,
        items: Arc<Vec<SyncItem>>,
    ) -> Self {
        Self::from_materialized_commitment(epoch, StateCommitment::v1(root), items)
    }

    /// Snapshot whose full item list and versioned [`StateCommitment`] are already known.
    pub(super) fn from_materialized_commitment(
        epoch: EpochId,
        commitment: StateCommitment,
        items: Arc<Vec<SyncItem>>,
    ) -> Self {
        let snap = Self {
            epoch,
            root: commitment_root_prefix(&commitment),
            commitment,
            head: Arc::clone(&items),
            spent_nullifiers: xcr_state::SharedSet::new(),
            mid: Arc::new(Vec::new()),
            finalized_txs: xcr_state::SharedSet::new(),
            materialized: Arc::new(std::sync::OnceLock::new()),
            disk_handle: None,
        };
        let _ = snap.materialized.set(items);
        snap
    }
}

/// Snapshots kept: the one the latest certificate attests, and the one the next will.
pub(super) const SEAL_SNAPSHOTS_KEPT: usize = 2;

/// Digests a sealed catch-up snapshot at `width` without allocating SyncItems for every nullifier / tx,
/// streaming merged hot RAM + cold-evicted disk accounts in strictly ascending canonical `Address`
/// order via [`xcr_epoch_kernel::snapshot_commitment::try_digest_seal_snapshot_for_width_with_accounts`]
/// (`DA-C3 F-01C`). Item order matches [`try_build_seal_snapshot`] and [`stream_seal_snapshot_to_disk`].
#[allow(clippy::too_many_arguments)]
pub(super) fn digest_seal_snapshot_for_width(
    width: DigestWidth,
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: &SyncItem,
) -> io::Result<SnapshotItemsDigest> {
    let anchor = snapshot_contract_anchor(ledger);
    let contract_records = ledger.contract_snapshot_records(anchor);
    xcr_epoch_kernel::snapshot_commitment::try_digest_seal_snapshot_for_width_with_accounts(
        width,
        active_epoch,
        active_epoch_seed,
        endurance_pool,
        unsettled_fee_bits,
        seal_time_unix,
        ledger,
        body,
        &contract_records,
        |visit| {
            ledger
                .for_each_account_hot_and_cold(|addr, sp| visit(addr, sp))
                .map(|_| ())
        },
    )
}

/// Digests a sealed catch-up snapshot at 256-bit V1 width (used by legacy/V1 tests), streaming
/// merged hot + cold accounts (`DA-C3 F-01C`).
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn digest_seal_snapshot(
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: &SyncItem,
) -> Hash32 {
    match digest_seal_snapshot_for_width(
        DigestWidth::Bits256,
        active_epoch,
        active_epoch_seed,
        endurance_pool,
        unsettled_fee_bits,
        seal_time_unix,
        ledger,
        body,
    ) {
        Ok(SnapshotItemsDigest::Bits256(h)) => h,
        Ok(other) => other.prefix_hash32(),
        Err(err) => {
            let anchor = snapshot_contract_anchor(ledger);
            let contract_records = ledger.contract_snapshot_records(anchor);
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "snapshot",
                &format!("hot+cold account stream error during digest_seal_snapshot: {err}"),
            );
            xcr_epoch_kernel::snapshot_commitment::digest_seal_snapshot(
                active_epoch,
                active_epoch_seed,
                endurance_pool,
                unsettled_fee_bits,
                seal_time_unix,
                ledger,
                body,
                &contract_records,
            )
        }
    }
}

/// How long a catch-up snapshot stays pinned after its last page was requested.
pub(super) const SYNC_SNAPSHOT_IDLE: Duration = Duration::from_secs(30);
/// The most catch-up snapshots a node keeps at once.
pub(super) const MAX_PINNED_SYNC_SNAPSHOTS: usize = 4;

/// The catch-up snapshots this node is serving.
///
/// A joiner pages through one snapshot from start to finish. New transactions keep changing
/// the ledger meanwhile, so each snapshot stays pinned, under its own id, while joiners use it.
/// New joiners share the latest snapshot while the state it was built from is unchanged.
pub(super) struct SyncSnapshotCache<K, V> {
    pub(super) next_id: u64,
    pub(super) latest: Option<(K, u64)>,
    pub(super) pinned: BTreeMap<u64, (Arc<V>, Instant)>,
}

/// One page request's answer from [`SyncSnapshotCache::serve`].
pub(super) struct ServedSnapshot<V> {
    pub(super) id: u64,
    pub(super) items: Arc<V>,
    /// True when the joiner must start this snapshot from index 0.
    pub(super) restart: bool,
}

impl<K: PartialEq, V> SyncSnapshotCache<K, V> {
    pub(super) fn new(first_id: u64) -> Self {
        Self {
            next_id: first_id.max(1),
            latest: None,
            pinned: BTreeMap::new(),
        }
    }

    /// Serves a request for snapshot `requested` (0 asks for a new one). The joiner keeps
    /// its pinned snapshot if it still exists; otherwise it gets the latest snapshot, built
    /// with `build` only if the state, as described by `key`, has changed.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn serve(
        &mut self,
        requested: u64,
        now: Instant,
        key: impl FnOnce() -> K,
        build: impl FnOnce() -> V,
    ) -> ServedSnapshot<V> {
        self.serve_with_limits(
            requested,
            now,
            SYNC_SNAPSHOT_IDLE,
            MAX_PINNED_SYNC_SNAPSHOTS,
            key,
            build,
        )
    }

    /// Like [`Self::serve`], allowing disk-backed `O(1)`-RAM snapshot handles to stay pinned
    /// much longer (`idle_ttl`, `max_pinned`) so multi-hour 1B-account catch-up syncs never hit
    /// snapshot eviction livelock (`[S2-EXIST-3]`, `[S2-EXIST-4]`).
    pub(super) fn serve_with_limits(
        &mut self,
        requested: u64,
        now: Instant,
        idle_ttl: Duration,
        max_pinned: usize,
        key: impl FnOnce() -> K,
        build: impl FnOnce() -> V,
    ) -> ServedSnapshot<V> {
        self.pinned
            .retain(|_, (_, used)| now.saturating_duration_since(*used) < idle_ttl);
        if requested != 0
            && let Some((items, used)) = self.pinned.get_mut(&requested)
        {
            *used = now;
            return ServedSnapshot {
                id: requested,
                items: Arc::clone(items),
                restart: false,
            };
        }
        let key = key();
        if let Some((latest_key, id)) = &self.latest
            && *latest_key == key
            && let Some((items, used)) = self.pinned.get_mut(id)
        {
            *used = now;
            return ServedSnapshot {
                id: *id,
                items: Arc::clone(items),
                restart: true,
            };
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let items = Arc::new(build());
        let cap = max_pinned.max(1);
        while self.pinned.len() >= cap {
            let Some(oldest) = self
                .pinned
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(id, _)| *id)
            else {
                break;
            };
            self.pinned.remove(&oldest);
        }
        self.pinned.insert(id, (Arc::clone(&items), now));
        self.latest = Some((key, id));
        ServedSnapshot {
            id,
            items,
            restart: true,
        }
    }
}

/// Builds a catch-up [`SealSnapshot`] body using CoW-frozen nullifier / tx sets and merging
/// hot RAM + cold-evicted disk accounts cleanly in canonical ascending `Address` order
/// (`DA-C3 F-01C`).
#[allow(clippy::too_many_arguments)]
pub(super) fn try_build_seal_snapshot(
    epoch: EpochId,
    commitment: StateCommitment,
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: SyncItem,
) -> io::Result<SealSnapshot> {
    let mut head = Vec::with_capacity(2 + ledger.accounts.len() + ledger.stealth_utxos.len() + 8);
    head.push(SyncItem::Header {
        active_epoch,
        settled_epoch: ledger.latest_epoch,
        active_epoch_seed,
        circulating_supply: ledger.circulating_supply,
        total_burned: ledger.total_burned,
        endurance_balance: endurance_pool.balance,
        unsettled_fee_bits,
        seal_time_unix,
    });
    head.push(body);
    ledger.for_each_account_hot_and_cold(|address, sp| {
        head.push(SyncItem::Account {
            address,
            public_key: sp.public_key,
            state: sp.state.clone(),
        });
        Ok(())
    })?;
    for (&address, bundle) in &ledger.key_bundles {
        head.push(SyncItem::KeyBundle {
            address,
            bundle: bundle.clone(),
        });
    }
    for (&address, &amount) in &ledger.stealth_utxos {
        head.push(SyncItem::StealthUtxo { address, amount });
    }

    let spent_nullifiers = ledger.spent_nullifiers.clone();
    let finalized_txs = ledger.finalized_txs.clone();

    let anchor = snapshot_contract_anchor(ledger);
    let mut mid = Vec::new();
    for rec in ledger.contract_snapshot_records(anchor) {
        mid.push(SyncItem::ContractRecord(rec.to_tagged_bytes()));
    }
    for (&address, &amount) in &ledger.miner_balances {
        mid.push(SyncItem::MinerBalance { address, amount });
    }

    Ok(SealSnapshot {
        epoch,
        root: commitment_root_prefix(&commitment),
        commitment,
        head: Arc::new(head),
        spent_nullifiers,
        mid: Arc::new(mid),
        finalized_txs,
        materialized: Arc::new(std::sync::OnceLock::new()),
        disk_handle: None,
    })
}

/// Test convenience wrapper around [`try_build_seal_snapshot`].
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn build_seal_snapshot(
    epoch: EpochId,
    commitment: StateCommitment,
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: SyncItem,
) -> SealSnapshot {
    try_build_seal_snapshot(
        epoch,
        commitment,
        active_epoch,
        active_epoch_seed,
        endurance_pool,
        unsettled_fee_bits,
        seal_time_unix,
        ledger,
        body,
    )
    .expect("build_seal_snapshot merges hot and cold accounts cleanly")
}

/// Streams wire-encoded [`SyncItem`] pages directly into an immutable `XCRSNP01` disk snapshot
/// (`[S2-EXIST-4]`) in `O(MAX_SYNC_PAGE_BYTES)` RAM — **ZERO** full-`LedgerState` cloning or
/// `Vec<SyncItem>` materialization — while accumulating the per-page [`SnapshotPageManifest`]
/// hashes (`[C-25]`).
pub(super) struct SyncItemDiskPageWriter {
    writer: StreamingSnapshotWriter,
    page_buf: Vec<u8>,
    page_items: Vec<SyncItem>,
    page_hashes: Vec<Hash32>,
    items_in_page: u64,
    max_page_bytes: usize,
    max_page_items: usize,
    has_oversized_page: bool,
}

/// Byte headroom reserved per multi-item sync page so `on_sync_chunk_request` can attach a
/// trailing non-critical `SnapshotPageProof` (`<= 32` Merkle siblings) without crossing
/// `MAX_SYNC_PAGE_BYTES` (`[C-25]`).
pub(super) const SYNC_PAGE_PROOF_HEADROOM_BYTES: usize = 1_152;

impl SyncItemDiskPageWriter {
    pub(super) fn create(
        dest_path: impl AsRef<Path>,
        epoch: EpochId,
        commitment: StateCommitment,
        circulating_supply: Amount,
        total_burned: Amount,
    ) -> io::Result<Self> {
        let comm_bytes = commitment.to_bytes();
        let writer = StreamingSnapshotWriter::create(
            dest_path,
            epoch,
            commitment_root_prefix(&commitment),
            comm_bytes,
            circulating_supply,
            total_burned,
            xcr_wire_protocol::p2p::MAX_SYNC_PAGE_BYTES,
        )?;
        Ok(Self {
            writer,
            page_buf: Vec::with_capacity(xcr_wire_protocol::p2p::MAX_SYNC_PAGE_BYTES),
            page_items: Vec::new(),
            page_hashes: Vec::new(),
            items_in_page: 0,
            max_page_bytes: xcr_wire_protocol::p2p::MAX_SYNC_PAGE_BYTES
                .saturating_sub(SYNC_PAGE_PROOF_HEADROOM_BYTES)
                .max(1_200),
            max_page_items: xcr_wire_protocol::p2p::MAX_SYNC_PAGE_ITEMS
                .saturating_sub(1)
                .max(1),
            has_oversized_page: false,
        })
    }

    pub(super) fn push(&mut self, item: &SyncItem) -> io::Result<()> {
        let framed_len = item.framed_len();
        if self.items_in_page > 0
            && (self.items_in_page as usize >= self.max_page_items
                || self.page_buf.len().saturating_add(framed_len) > self.max_page_bytes)
        {
            self.flush_page()?;
        }
        item.encode_framed(&mut self.page_buf);
        self.page_items.push(item.clone());
        self.items_in_page = self.items_in_page.saturating_add(1);
        Ok(())
    }

    fn flush_page(&mut self) -> io::Result<()> {
        if self.items_in_page == 0 {
            return Ok(());
        }
        if self.page_buf.len() > self.max_page_bytes {
            self.has_oversized_page = true;
        }
        let page_index = self.page_hashes.len() as u64;
        let page_hash = compute_snapshot_page_hash(page_index, &self.page_items);
        self.writer
            .push_raw_page(&self.page_buf, self.items_in_page)?;
        self.page_hashes.push(page_hash);
        self.page_buf.clear();
        self.page_items.clear();
        self.items_in_page = 0;
        Ok(())
    }

    pub(super) fn finish_with_manifest(
        mut self,
    ) -> io::Result<(DiskSnapshotHandle, SnapshotPageManifest)> {
        self.flush_page()?;
        let manifest = SnapshotPageManifest::from_page_hashes(self.page_hashes);
        let handle = self.writer.finish()?;
        Ok((handle, manifest))
    }

    /// Finishes writing the snapshot and returns `None` for the per-page manifest whenever any
    /// single-item page exceeded `max_page_bytes` (`48,000 B`, e.g. a `K >= 14` hybrid `SealLink`)
    /// so Page 0 does not pin a manifest root that oversized pages cannot attach a proof for under
    /// frozen `MAX_SYNC_PAGE_BYTES` (`49,152 B`).
    pub(super) fn finish_with_manifest_checked(
        mut self,
    ) -> io::Result<(DiskSnapshotHandle, Option<SnapshotPageManifest>)> {
        self.flush_page()?;
        let manifest = (!self.has_oversized_page)
            .then(|| SnapshotPageManifest::from_page_hashes(self.page_hashes));
        let handle = self.writer.finish()?;
        Ok((handle, manifest))
    }

    pub(super) fn finish(self) -> io::Result<DiskSnapshotHandle> {
        self.finish_with_manifest().map(|(handle, _)| handle)
    }
}

/// Decodes one `XCRSNP01` raw page previously written by [`SyncItemDiskPageWriter`] back into
/// wire [`SyncItem`]s in `O(page_bytes)` RAM (`[S2-EXIST-4]`).
pub(super) fn decode_disk_snapshot_sync_page(page_bytes: &[u8]) -> io::Result<Vec<SyncItem>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < page_bytes.len() {
        let item = SyncItem::decode_framed(page_bytes, &mut pos).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt framed SyncItem inside XCRSNP01 disk snapshot page",
            )
        })?;
        out.push(item);
    }
    Ok(out)
}

/// Streams a sealed catch-up snapshot directly from `ledger` (+ any cold-evicted accounts in
/// `DiskStateStore`) into an immutable `XCRSNP01` [`DiskSnapshotHandle`] at `dest_path` using
/// strictly `O(48 KiB)` RAM (`[S2-EXIST-4]`).
#[allow(clippy::too_many_arguments)]
pub(super) fn stream_seal_snapshot_to_disk(
    dest_path: impl AsRef<Path>,
    epoch: EpochId,
    commitment: StateCommitment,
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: &SyncItem,
) -> io::Result<DiskSnapshotHandle> {
    let mut writer = SyncItemDiskPageWriter::create(
        dest_path,
        epoch,
        commitment,
        ledger.circulating_supply,
        ledger.total_burned,
    )?;
    writer.push(&SyncItem::Header {
        active_epoch,
        settled_epoch: ledger.latest_epoch,
        active_epoch_seed,
        circulating_supply: ledger.circulating_supply,
        total_burned: ledger.total_burned,
        endurance_balance: endurance_pool.balance,
        unsettled_fee_bits,
        seal_time_unix,
    })?;
    writer.push(body)?;
    // [DA-C3 F-01C]: Merge hot RAM accounts with any cold-evicted accounts in `DiskStateStore`
    // using the exact same canonical `PersistentLedger::for_each_account_hot_and_cold` stream as
    // `digest_seal_snapshot_for_width` and `try_build_seal_snapshot`.
    ledger.for_each_account_hot_and_cold(|address, stored| {
        writer.push(&SyncItem::Account {
            address,
            public_key: stored.public_key,
            state: stored.state.clone(),
        })
    })?;
    for (&address, bundle) in &ledger.key_bundles {
        writer.push(&SyncItem::KeyBundle {
            address,
            bundle: bundle.clone(),
        })?;
    }
    for (&address, &amount) in &ledger.stealth_utxos {
        writer.push(&SyncItem::StealthUtxo { address, amount })?;
    }
    for &nf in ledger.spent_nullifiers.iter() {
        writer.push(&SyncItem::SpentNullifier(nf))?;
    }
    let anchor = snapshot_contract_anchor(ledger);
    for rec in ledger.contract_snapshot_records(anchor) {
        writer.push(&SyncItem::ContractRecord(rec.to_tagged_bytes()))?;
    }
    for (&address, &amount) in &ledger.miner_balances {
        writer.push(&SyncItem::MinerBalance { address, amount })?;
    }
    for &tx in ledger.finalized_txs.iter() {
        writer.push(&SyncItem::FinalizedTx(tx))?;
    }
    writer.finish()
}

/// Test helper: materialize the full item list as a `Vec<SyncItem>`.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn build_sync_items(
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: SyncItem,
) -> Vec<SyncItem> {
    let snap = build_seal_snapshot(
        EpochId(0),
        StateCommitment::v1(Hash32::ZERO),
        active_epoch,
        active_epoch_seed,
        endurance_pool,
        unsettled_fee_bits,
        seal_time_unix,
        ledger,
        body,
    );
    snap.items().as_ref().clone()
}
