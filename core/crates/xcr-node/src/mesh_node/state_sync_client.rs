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

//! Client-side WAN state sync: bounded page windowing, in-flight snapshot assembly, reward tally
//! reconciliation, and contract record parsing/import.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Paged WAN state-sync bounds, retry/stall intervals, item-digest
//!   coverage (`xcr_wire_protocol::sync_machine`), and `SyncItem` record decoding must stay
//!   wire-compatible with live snapshot servers; breaking changes strand joining nodes.

use std::borrow::Cow;

use super::*;
use xcr_epoch_kernel::seal_chain::{ChainTip, backs_rival_genesis, check_seal_link};
use xcr_wal_store::{DiskSnapshotHandle, DiskStateStore};
use xcr_wire_protocol::sync_machine::{
    DEFAULT_MAX_SYNC_TOTAL_BYTES, DEFAULT_SYNC_RETRY_INTERVAL_MS, DEFAULT_SYNC_STALL_TIMEOUT_MS,
    sync_item_covered_by_digest,
};

/// Staging SST key prefix for synced stealth UTXOs (`b"sync_utxo:" || addr[32]`).
pub(super) const STAGING_UTXO_PREFIX: &[u8] = b"sync_utxo:";
/// Staging SST key prefix for synced spent nullifiers (`b"sync_null:" || nf[32]`).
pub(super) const STAGING_NULLIFIER_PREFIX: &[u8] = b"sync_null:";
/// Staging SST key prefix for synced finalized tx IDs (`b"sync_tx:" || tx_id[32]`).
pub(super) const STAGING_TX_PREFIX: &[u8] = b"sync_tx:";

/// The contents of the seal a snapshot was taken right after: its epoch, contract operations,
/// reserves, settled fees and shares.
pub(super) type SyncedSealBody = (
    EpochId,
    Vec<Hash32>,
    SealReserves,
    Amount,
    Vec<(ComputeShare, PublicKey, PublicKey)>,
);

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
    /// Bytes of sync items kept for this snapshot, whether applied or still waiting.
    /// See [`MAX_UNCERTIFIED_SYNC_BYTES`].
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
    /// Optional disk-backed staging [`DiskStateStore`] receiving verified sync chunks as
    /// immutable `XCRSST02` SSTables so total synced state can exceed RAM without ever hitting
    /// an `OverLimit` cap (`[S2-EXIST-3]`).
    pub(super) staging_store: Option<Arc<DiskStateStore>>,
    /// Immutable staging SSTable paths written during this sync session.
    pub(super) staged_sst_paths: Vec<PathBuf>,
    /// Monotonic counter for staging SSTable IDs.
    pub(super) next_staging_id: u64,
    /// In-flight RAM byte threshold at which verified absorbed records flush into a staging SST.
    pub(super) staging_flush_threshold_bytes: usize,
    /// Cumulative verified item bytes already flushed from RAM onto staging SSTs on disk.
    pub(super) staged_bytes_flushed: u64,
    /// Number of state records flushed into staging SSTs during this sync session.
    pub(super) staged_records_count: u64,
    /// Current in-RAM byte estimate of absorbed accounts/utxos/nullifiers/txs eligible for flush.
    pub(super) flushable_ram_bytes: usize,
}

impl InFlightWanSync {
    /// Starts syncing from `peer`. The caller sends the first request (page 0 of a new
    /// snapshot), which this records as in flight.
    pub(super) fn begin(&mut self, peer: SocketAddr) {
        let now = Instant::now();
        *self = Self {
            peer: Some(peer),
            last_progress_at: Some(now),
            requested: BTreeMap::from([(0, now)]),
            ..Self::default()
        };
    }

    /// Starts over on snapshot `snapshot_id`, dropping everything gathered so far. Every
    /// item must come from one snapshot, or the joiner could miss or repeat state.
    pub(super) fn restart_on_snapshot(&mut self, snapshot_id: u64, total_pages: u64) {
        let (peer, progress, staging_store, flush_threshold) = (
            self.peer,
            self.last_progress_at,
            self.staging_store.clone(),
            self.staging_flush_threshold_bytes,
        );
        for old_sst in self.staged_sst_paths.drain(..) {
            let _ = fs::remove_file(old_sst);
        }
        *self = Self {
            peer,
            snapshot_id,
            total_pages,
            next_request: 1,
            last_progress_at: progress,
            staging_store,
            staging_flush_threshold_bytes: flush_threshold,
            ..Self::default()
        };
    }

    /// Attaches a disk-backed staging [`DiskStateStore`] so verified state records stream onto
    /// immutable `XCRSST02` SSTables whenever in-flight RAM reaches `flush_threshold_bytes`
    /// (`[S2-EXIST-3]`).
    pub(super) fn attach_staging_store(
        &mut self,
        store: Arc<DiskStateStore>,
        flush_threshold_bytes: usize,
    ) {
        self.staging_store = Some(store);
        self.staging_flush_threshold_bytes = flush_threshold_bytes.max(4 * 1024);
    }

    /// Current un-flushed RAM bytes held for this in-flight sync (`[S2-EXIST-3]`).
    pub(super) fn in_flight_ram_bytes(&self) -> usize {
        let flushed = usize::try_from(self.staged_bytes_flushed).unwrap_or(usize::MAX);
        self.held_bytes.saturating_sub(flushed)
    }

    /// Streams verified absorbed state maps (`accounts`, `stealth_utxos`, `spent_nullifiers`,
    /// `finalized_txs`) straight into an immutable staging `XCRSST02` SSTable on disk and clears
    /// those RAM maps so `in_flight_ram_bytes()` stays strictly bounded (`[S2-EXIST-3]`).
    pub(super) fn flush_verified_records_to_staging_sst(&mut self) -> io::Result<usize> {
        let Some(store) = self.staging_store.as_ref().cloned() else {
            return Ok(0);
        };
        if !self.chain_verified {
            return Ok(0);
        }
        let mut records: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(
            self.accounts.len()
                + self.stealth_utxos.len()
                + self.spent_nullifiers.len()
                + self.finalized_txs.len(),
        );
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
            records.push((key, val));
        }
        for (address, amount) in std::mem::take(&mut self.stealth_utxos) {
            let mut key = Vec::with_capacity(STAGING_UTXO_PREFIX.len() + 32);
            key.extend_from_slice(STAGING_UTXO_PREFIX);
            key.extend_from_slice(address.as_bytes());
            records.push((key, amount.bits().to_le_bytes().to_vec()));
        }
        for nf in std::mem::take(&mut self.spent_nullifiers) {
            let mut key = Vec::with_capacity(STAGING_NULLIFIER_PREFIX.len() + 32);
            key.extend_from_slice(STAGING_NULLIFIER_PREFIX);
            key.extend_from_slice(nf.as_bytes());
            records.push((key, Vec::new()));
        }
        for tx_id in std::mem::take(&mut self.finalized_txs) {
            let mut key = Vec::with_capacity(STAGING_TX_PREFIX.len() + 32);
            key.extend_from_slice(STAGING_TX_PREFIX);
            key.extend_from_slice(tx_id.as_bytes());
            records.push((key, Vec::new()));
        }
        if records.is_empty() {
            return Ok(0);
        }
        records.sort_by(|a, b| a.0.cmp(&b.0));
        let count = records.len();
        self.next_staging_id = self.next_staging_id.saturating_add(1);
        let staging_id = self.next_staging_id;
        if let Some(info) = store.write_verified_sync_chunk_to_staging_sst(staging_id, records)? {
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
    /// when their page 0 matches the primary peer's page 0 bit-for-bit.
    pub(super) fn page_items_digest(items: &[SyncItem]) -> Hash32 {
        let mut buf = Vec::new();
        for item in items {
            item.encode_framed(&mut buf);
        }
        domain_hash("XCR.SYNC.PAGE0_MATCH.V1", &[&buf])
    }

    /// Takes one page from the source peer. Pages may arrive in any order; they are applied
    /// in order, and the sync is complete once the last one is applied.
    ///
    /// A page more than [`SYNC_PAGE_WINDOW`] ahead of the next one to apply is ignored, so a
    /// peer cannot fill memory with pages it was never going to be asked for yet. A snapshot
    /// that names more than [`MAX_SYNC_PAGES`] pages, or whose items pass
    /// [`MAX_UNCERTIFIED_SYNC_BYTES`] before the last page, is [`SyncProgress::OverLimit`]:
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
            MAX_UNCERTIFIED_SYNC_BYTES,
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

    /// `u64`-indexed core page ingestion (`C-3`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn accept_bounded_u64(
        &mut self,
        snapshot_id: u64,
        page: u64,
        total_pages: u64,
        items: Vec<SyncItem>,
        now: Instant,
        max_pages: u64,
        max_bytes: usize,
    ) -> SyncProgress {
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
            if total_pages == 0 || total_pages > max_pages || page_bytes > max_bytes {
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
            let over_budget = if self.chain_verified {
                // Once the quorum seal-link chain is verified, enforce the byte cap strictly on
                // **in-flight RAM buffers** (never cumulative bytes already flushed to staging
                // SSTables on disk), eliminating the 16 GiB total-state abort (`[S2-EXIST-3]`).
                self.in_flight_ram_bytes().saturating_add(page_bytes) > max_bytes
            } else {
                self.unverified_bytes().saturating_add(page_bytes) > max_bytes
            };
            if over_budget {
                return SyncProgress::OverLimit;
            }
        }
        self.held_bytes = self.held_bytes.saturating_add(page_bytes);
        self.requested.remove(&page);
        self.received.insert(page, items);
        while let Some(items) = self.received.remove(&self.next_apply) {
            self.absorb(items);
            self.next_apply += 1;
        }
        if self.chain_verified
            && self.staging_store.is_some()
            && self.flushable_ram_bytes >= self.staging_flush_threshold_bytes
        {
            let _ = self.flush_verified_records_to_staging_sst();
        }
        if !replacing {
            self.last_progress_at = Some(now);
        }
        if self.next_apply >= self.total_pages {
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

    /// Returns the finished items digest matching `width` (`CLAIM-SAFE-14`).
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
        // Probe up to 3 additional ready peers when the snapshot spans more than one window.
        if self.chain_verified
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
        for (&peer, &sid) in &self.mirror_peers {
            pool.push((peer, sid));
        }
        let base_msgs = self.requests_due(now);
        for msg in base_msgs {
            if let P2pMessage::SyncChunkRequest { page, .. } = msg {
                let idx = self.mirror_cursor % pool.len();
                self.mirror_cursor = self.mirror_cursor.wrapping_add(1);
                let (target_peer, target_sid) = pool[idx];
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
    /// streaming `SealLink` check (`C-1`) or streamed to staging SSTs (`[S2-EXIST-3]`).
    pub(super) fn unverified_bytes(&self) -> usize {
        self.in_flight_ram_bytes()
            .saturating_sub(self.verified_link_bytes)
    }

    /// Credits `link_idx`'s wire bytes and any `ValidatorKeyBundle`s for members it elects
    /// toward [`Self::verified_link_bytes`], deducting them from [`Self::unverified_bytes`].
    fn credit_verified_link(&mut self, link_idx: usize) {
        if let Some(&len) = self.link_framed_lens.get(link_idx) {
            self.verified_link_bytes = self.verified_link_bytes.saturating_add(len);
        }
        if let Some(link) = self.links.get(link_idx) {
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

            let next_tip = check_seal_link(
                chain,
                rules,
                min_quorum_peers,
                base_tip,
                link,
                &self.validator_bundles,
            )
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
            if sync_item_covered_by_digest(&item) || matches!(item, SyncItem::KeyBundle { .. }) {
                self.saw_state_item = true;
            }
            digest.add(&item);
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
                }
                SyncItem::ValidatorKeyBundle(bundle) => {
                    let addr = seal_chain_store::bundle_address(&bundle);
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
                SyncItem::ContractRecord(rec) => self.contract_records.push(rec),
                SyncItem::MinerBalance { address, amount } => {
                    self.miner_balances.insert(address, amount);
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
/// Strict cap on **in-flight unverified RAM buffers** (`64 MiB`, `[S2-EXIST-3]`) once the peer's
/// seal-link quorum chain is verified and verified chunks stream to disk staging SSTables.
pub(super) const MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES: usize = 64 * 1024 * 1024;
/// Default in-flight RAM flush threshold (`4 MiB`) triggering a verified staging SST write.
pub(super) const DEFAULT_STAGING_FLUSH_THRESHOLD_BYTES: usize = 4 * 1024 * 1024;
/// Legacy constant preserved for test call-sites; live sync enforces
/// [`MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES`] on RAM while streaming unlimited verified state to disk.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const MAX_UNCERTIFIED_SYNC_BYTES: usize = MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES;
/// Tight pre-certificate byte bound (`4 MiB`) allowed before the peer's leading `SealLink`
/// quorum certificates have been verified (`NODE-06`).
pub(super) const MAX_PRE_CERT_SYNC_BYTES: usize = DEFAULT_MAX_SYNC_TOTAL_BYTES;
/// How long a joiner waits for a page before asking for it again.
pub(super) const SYNC_PAGE_RETRY: Duration = Duration::from_millis(DEFAULT_SYNC_RETRY_INTERVAL_MS);
/// How long a joiner waits without forward cursor progress before dropping a stalled sync peer.
pub(super) const SYNC_STALL_TIMEOUT: Duration =
    Duration::from_millis(DEFAULT_SYNC_STALL_TIMEOUT_MS);

/// A catch-up snapshot split into pages once, backed either by an immutable on-disk `XCRSNP01`
/// [`DiskSnapshotHandle`] (`O(1)` RAM, `[S2-EXIST-4]`) or an in-memory item slice for unit tests.
pub(super) enum SyncPages {
    InMemory {
        items: Vec<SyncItem>,
        starts: Vec<u64>,
    },
    DiskBacked {
        handle: DiskSnapshotHandle,
        cleanup_on_drop: bool,
    },
}

impl SyncPages {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn new(items: Vec<SyncItem>) -> Self {
        let starts = paginate_sync_items(&items);
        Self::InMemory { items, starts }
    }

    pub(super) fn from_disk_handle(handle: DiskSnapshotHandle, cleanup_on_drop: bool) -> Self {
        Self::DiskBacked {
            handle,
            cleanup_on_drop,
        }
    }

    pub(super) fn page_count(&self) -> u64 {
        match self {
            Self::InMemory { starts, .. } => (starts.len().saturating_sub(1)) as u64,
            Self::DiskBacked { handle, .. } => handle.page_count(),
        }
    }

    pub(super) fn page(&self, page: u64) -> Option<Cow<'_, [SyncItem]>> {
        match self {
            Self::InMemory { items, starts } => {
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
