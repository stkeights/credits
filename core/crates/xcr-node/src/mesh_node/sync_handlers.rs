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

//! Serving and receiving ledger sync chunks.

use super::*;
use xcr_epoch_kernel::seal::seal_body_digest_v3;
use xcr_epoch_kernel::seal_chain::{
    ChainRejected, ChainTip, backs_rival_genesis, check_certified_snapshot_commitment,
};
use xcr_primitives::StateCommitment;

/// Idle retention window for `O(1)`-RAM on-disk served sync snapshots (`[S2-EXIST-3]`).
const DISK_SYNC_SNAPSHOT_IDLE: Duration = Duration::from_secs(3_600);
/// Maximum concurrent `O(1)`-RAM on-disk served sync snapshots pinned without RAM blowup.
const MAX_PINNED_DISK_SYNC_SNAPSHOTS: usize = 16;

impl NodeState {
    pub(super) fn on_sync_chunk_request(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SyncChunkRequest { snapshot_id, page } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.standby_locked || !self.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        // Only a snapshot whose root the next seal's certificate attests is served: a joiner
        // adopts nothing else. A node that has none yet says so with an empty answer, and the
        // joiner asks again a little later.
        let Some((at, commitment, snapshot_idx)) = self.attested_seal_snapshot_index() else {
            let not_ready = P2pMessage::SyncChunkResponse {
                snapshot_id: 0,
                page: 0,
                total_pages: 0,
                items: Vec::new(),
            };
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &not_ready);
            return Ok(Flow::Continue);
        };
        // O(1) cache key check — NEVER clones the entire seal chain per sync packet (`[S2-EXIST-5]`)!
        let Some((_, chain_key)) = self.seal_chain.chain_shape_key(at) else {
            return Ok(Flow::Continue);
        };
        let next_served_id = self.sync_snapshots.next_id;
        let data_dir = self.cfg.data_dir.clone();
        let seal_chain = &self.seal_chain;
        let snapshot_ref = &self.seal_snapshots[snapshot_idx];
        let circulating_supply = self.ledger.circulating_supply;
        let total_burned = self.ledger.total_burned;
        let served = self.sync_snapshots.serve_with_limits(
            snapshot_id,
            now,
            DISK_SYNC_SNAPSHOT_IDLE,
            MAX_PINNED_DISK_SYNC_SNAPSHOTS,
            || (at, commitment, chain_key),
            || {
                // Stream ValidatorKeyBundles + SealLinks + snapshot state directly into an
                // immutable `XCRSNP01` DiskSnapshotHandle in `O(48 KiB)` RAM (`[S2-EXIST-4]`).
                let path =
                    seal_snapshot_store::served_disk_snapshot_path(&data_dir, next_served_id);
                if let Ok(mut writer) = SyncItemDiskPageWriter::create(
                    &path,
                    at,
                    commitment,
                    circulating_supply,
                    total_burned,
                ) {
                    let mut emitted = BTreeSet::new();
                    let chain_ok = seal_chain.stream_chain_for(at, |link| {
                        for (address, _, _) in &link.next_committee {
                            if emitted.insert(*address)
                                && let Some(bundle) = seal_chain.bundles.get(address)
                            {
                                writer.push(&SyncItem::ValidatorKeyBundle(bundle.clone()))?;
                            }
                        }
                        writer.push(&seal_chain_store::link_item(link))
                    });
                    let state_ok = chain_ok.and_then(|ok| {
                        if !ok {
                            return Err(io::Error::new(
                                io::ErrorKind::NotFound,
                                "missing seal link while streaming snapshot",
                            ));
                        }
                        snapshot_ref.stream_items_into(|item| writer.push(&item))
                    });
                    if state_ok.is_ok()
                        && let Ok(handle) = writer.finish()
                    {
                        return SyncPages::from_disk_handle(handle, true);
                    }
                    let _ = fs::remove_file(&path);
                }
                // Fallback if disk temp file cannot be created.
                let mut all = Vec::new();
                let mut emitted = BTreeSet::new();
                let _ = seal_chain.stream_chain_for(at, |link| {
                    for (address, _, _) in &link.next_committee {
                        if emitted.insert(*address)
                            && let Some(bundle) = seal_chain.bundles.get(address)
                        {
                            all.push(SyncItem::ValidatorKeyBundle(bundle.clone()));
                        }
                    }
                    all.push(seal_chain_store::link_item(link));
                    Ok(())
                });
                let _ = snapshot_ref.stream_items_into(|item| {
                    all.push(item);
                    Ok(())
                });
                SyncPages::new(all)
            },
        );
        let page = if served.restart { 0 } else { page };
        let Some(items) = served.items.page(page) else {
            return Ok(Flow::Continue);
        };
        let resp = P2pMessage::SyncChunkResponse {
            snapshot_id: served.id,
            page,
            total_pages: served.items.page_count(),
            items: items.into_owned(),
        };
        if !self
            .p2p_request_budget
            .allow_response_bytes(src, resp.encoded_size_hint(), true, now)
        {
            return Ok(Flow::Continue);
        }
        let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &resp);
        Ok(Flow::Continue)
    }

    /// Serves resumable Merkle-range snap-sync requests (`P2pMessage::SyncRangeRequest`, tag 79)
    /// directly from [`PersistentLedger::snapshot_range_stream`] + hot RAM accounts (`[S2-EXIST-2]`).
    pub(super) fn on_sync_range_request(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SyncRangeRequest {
            root,
            shard_id: _,
            start_key,
            end_key,
            max_items,
            max_bytes,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.standby_locked || !self.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        let current_root = self.ledger.state_merkle_root();
        if root != Hash32::ZERO && root != current_root && root != self.seal_chain.last_root() {
            return Ok(Flow::Continue);
        }
        let item_cap = (max_items as usize).clamp(1, xcr_wire_protocol::p2p::MAX_SYNC_RANGE_ITEMS);
        let byte_cap =
            (max_bytes as usize).clamp(1024, xcr_wire_protocol::p2p::MAX_SYNC_RANGE_BYTES);

        let start_addr = Address::from_bytes(*start_key.as_bytes());
        let end_addr = Address::from_bytes(*end_key.as_bytes());
        let mut merged: BTreeMap<Address, StoredAccount> = BTreeMap::new();
        for (&addr, stored) in self.ledger.accounts.range(start_addr..=end_addr) {
            merged.insert(addr, stored.clone());
            if merged.len() > item_cap {
                break;
            }
        }
        let mut disk_has_more = false;
        if self.ledger.has_cold_evicted_accounts() {
            let mut k_start = Vec::with_capacity(37);
            k_start.extend_from_slice(xcr_wal_store::COLD_ACCOUNT_PREFIX);
            k_start.extend_from_slice(start_addr.as_bytes());
            let mut k_end = Vec::with_capacity(37);
            k_end.extend_from_slice(xcr_wal_store::COLD_ACCOUNT_PREFIX);
            k_end.extend_from_slice(end_addr.as_bytes());
            if let Ok(page) =
                self.ledger
                    .snapshot_range_stream(Some(&k_start), Some(&k_end), item_cap + 1)
            {
                disk_has_more = page.has_more;
                for (_k, v) in page.entries {
                    if let Some(WalRecord::UpsertAccount {
                        address,
                        public_key,
                        state,
                    }) = WalRecord::decode(xcr_wal_store::TAG_UPSERT_ACCOUNT, &v)
                    {
                        merged
                            .entry(address)
                            .or_insert(StoredAccount { public_key, state });
                    }
                }
            }
        }

        let mut items = Vec::new();
        let mut kv_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut used_bytes = 0usize;
        let mut has_more = disk_has_more;
        for (address, stored) in merged {
            let item = SyncItem::Account {
                address,
                public_key: stored.public_key,
                state: stored.state.clone(),
            };
            let item_len = item.framed_len();
            if items.len() >= item_cap
                || (!items.is_empty() && used_bytes.saturating_add(item_len) > byte_cap)
            {
                has_more = true;
                break;
            }
            let mut k = Vec::with_capacity(37);
            k.extend_from_slice(xcr_wal_store::COLD_ACCOUNT_PREFIX);
            k.extend_from_slice(address.as_bytes());
            let mut v = Vec::new();
            item.encode_framed(&mut v);
            kv_entries.push((k, v));
            used_bytes = used_bytes.saturating_add(item_len);
            items.push(item);
        }
        let range_root = xcr_wal_store::compute_kv_range_merkle_root(&kv_entries);
        let resp = P2pMessage::SyncRangeResponse {
            root: current_root,
            items,
            boundary_proof: range_root.as_bytes().to_vec(),
            has_more,
        };
        if !self
            .p2p_request_budget
            .allow_response_bytes(src, resp.encoded_size_hint(), true, now)
        {
            return Ok(Flow::Continue);
        }
        let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &resp);
        Ok(Flow::Continue)
    }

    /// Index into `self.seal_snapshots` of the newest snapshot whose commitment the certificate
    /// of the next seal attests, without forcing materialization of `Vec<SyncItem>`.
    fn attested_seal_snapshot_index(&self) -> Option<(EpochId, StateCommitment, usize)> {
        self.seal_snapshots
            .iter()
            .enumerate()
            .rev()
            .find_map(|(idx, snapshot)| {
                let next = self.seal_chain.get(EpochId(snapshot.epoch.0 + 1))?;
                let at = self.seal_chain.get(snapshot.epoch)?;
                let SealProof::Certified(certificate) = &next.proof else {
                    return None;
                };
                certificate
                    .attests_state_commitment(&at.elected_committee(), &snapshot.commitment)
                    .then_some((snapshot.epoch, snapshot.commitment, idx))
            })
    }

    /// The newest snapshot this node keeps whose commitment the certificate of the next seal
    /// attests: the epoch of the seal it was taken after, its commitment and its items.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn attested_seal_snapshot(
        &self,
    ) -> Option<(EpochId, StateCommitment, Arc<Vec<SyncItem>>)> {
        let (epoch, commitment, idx) = self.attested_seal_snapshot_index()?;
        Some((epoch, commitment, self.seal_snapshots[idx].items()))
    }

    /// Keeps the ledger as it stands right after the seal of `epoch` (just applied, with these
    /// contents) as an immutable `O(1)`-RAM `XCRSNP01` disk snapshot (`[S2-EXIST-4]`, `[MED-2]`),
    /// and returns the commitment this node's precommits attest: `ledger_commitment` together with
    /// every other value the snapshot carries ([`attested_snapshot_commitment`]).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pin_seal_snapshot(
        &mut self,
        epoch: EpochId,
        ledger_commitment: StateCommitment,
        time_unix: u64,
        ops: &[Hash32],
        reserves: &SealReserves,
        settled_fees: Amount,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
    ) -> StateCommitment {
        let body = SyncItem::SealBody {
            epoch,
            ops: ops.to_vec(),
            reserves: reserves.clone(),
            settled_fees,
            shares: shares.to_vec(),
        };
        // Digest first without materializing O(|nullifiers|+|txs|) SyncItems.
        let width = ledger_commitment.digest_width();
        let items_digest = digest_seal_snapshot_for_width(
            width,
            self.active_epoch,
            self.active_epoch_seed,
            &self.endurance_pool,
            self.unsettled_fee_bits,
            time_unix,
            &self.ledger,
            &body,
        );
        let commitment = attested_snapshot_commitment(&ledger_commitment, &items_digest);

        // Stream directly to an immutable `XCRSNP01` disk snapshot in `O(48 KiB)` RAM (`[S2-EXIST-4]`,
        // `[MED-2]`), eliminating full-`LedgerState` cloning and async `SIGKILL` snapshot loss!
        let disk_path = seal_snapshot_store::disk_snapshot_path(&self.cfg.data_dir, epoch);
        let pinned_snap = match stream_seal_snapshot_to_disk(
            &disk_path,
            epoch,
            commitment,
            self.active_epoch,
            self.active_epoch_seed,
            &self.endurance_pool,
            self.unsettled_fee_bits,
            time_unix,
            &self.ledger,
            &body,
        ) {
            Ok(handle) => SealSnapshot::from_disk_handle(epoch, commitment, handle),
            Err(e) => {
                eprintln!(
                    "[node] streaming disk snapshot for epoch {} failed ({e}); falling back to CoW snapshot",
                    epoch.0
                );
                build_seal_snapshot(
                    epoch,
                    commitment,
                    self.active_epoch,
                    self.active_epoch_seed,
                    &self.endurance_pool,
                    self.unsettled_fee_bits,
                    time_unix,
                    &self.ledger,
                    body,
                )
            }
        };
        let wrote_disk_snp = pinned_snap.disk_handle.is_some();
        self.seal_snapshots.push_back(pinned_snap);
        while self.seal_snapshots.len() > SEAL_SNAPSHOTS_KEPT {
            self.seal_snapshots.pop_front();
        }
        let keep_epochs: Vec<EpochId> = self.seal_snapshots.iter().map(|s| s.epoch).collect();
        seal_snapshot_store::prune_disk_snapshots_except(&self.cfg.data_dir, &keep_epochs);
        // Certified payments this sealed state has passed are dropped once every snapshot
        // served holds them.
        let ledger = &self.ledger;
        self.commit_tracker
            .note_sealed_state(|sender| ledger.accounts.get(sender).map(|p| p.state.nonce));
        if !wrote_disk_snp && let Some(pinned) = self.seal_snapshots.back() {
            self.seal_snapshot_writer.save(pinned, &self.seal_snapshots);
        }
        commitment
    }

    pub(super) fn on_sync_chunk_response(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SyncChunkResponse {
            snapshot_id,
            page,
            total_pages,
            items,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if (self.standby_locked && !self.can_transitively_unlock_now())
                || !self.wan_sync.accepts_peer(src)
            {
                return Ok(Flow::Continue);
            }
            // C-3: Handle mirror-peer probe response (page 0) separately without disturbing primary.
            if self.wan_sync.peer != Some(src) {
                if self.wan_sync.mirror_probes.remove(&src) {
                    if snapshot_id != 0
                        && page == 0
                        && total_pages == self.wan_sync.total_pages
                        && self.wan_sync.page0_digest
                            == Some(InFlightWanSync::page_items_digest(&items))
                    {
                        self.wan_sync.mirror_peers.insert(src, snapshot_id);
                    }
                    return Ok(Flow::Continue);
                }
                if self.wan_sync.mirror_peers.get(&src) != Some(&snapshot_id) {
                    self.wan_sync.mirror_peers.remove(&src);
                    return Ok(Flow::Continue);
                }
            }
            if snapshot_id == 0 && total_pages == 0 {
                // The peer has no attested snapshot yet: ask again in a while. If we are still
                // on Epoch 0 and only held `proven_behind` from this peer's provisional Epoch 0
                // link, clear it so we are never permanently deadlocked waiting for a snapshot
                // that cannot be certified without Epoch 0 peers progressing.
                self.wan_sync = InFlightWanSync::default();
                self.clear_provisional_epoch0_behind(src);
                let retry = self
                    .cfg
                    .epoch_interval
                    .clamp(Duration::from_secs(1), Duration::from_secs(30));
                self.back_off_sync_peer(src, retry);
                return Ok(Flow::Continue);
            }
            let effective_snapshot_id = if self.wan_sync.peer == Some(src) {
                snapshot_id
            } else {
                self.wan_sync.snapshot_id
            };
            let now_page = Instant::now();
            let byte_cap = if self.wan_sync.chain_verified {
                MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES
            } else {
                MAX_PRE_CERT_SYNC_BYTES
            };
            // Link-only, bundle-only, and unrecognized pages are not catch-up progress.
            // No duration cap for how long `wan_sync` may suppress sealing lives next to
            // this handler, so the stall timer stays put until a state page has a verified
            // seal-link chain. `drive_sync` then drops a peer that never sends one.
            let state_page = sync_page_carries_state(&items);
            let stall_before = self.wan_sync.last_progress_at;
            let verified_links_before = self.wan_sync.verified_links;
            let progress = self.wan_sync.accept_bounded(
                effective_snapshot_id,
                page,
                total_pages,
                items,
                now_page,
                MAX_SYNC_PAGES,
                byte_cap,
            );
            match progress {
                SyncProgress::Ignored => return Ok(Flow::Continue),
                SyncProgress::OverLimit => {
                    eprintln!(
                        "[sync] not adopting the state {src} sent: it is larger than this node will hold before a certificate proves it"
                    );
                    self.record_failed_sync_peer(src, Instant::now());
                    self.wan_sync = InFlightWanSync::default();
                    return Ok(Flow::Continue);
                }
                SyncProgress::Progress | SyncProgress::Complete => {}
            }
            // C-1: Verify absorbed `SealLink`s incrementally against the running `ChainTip` as
            // pages arrive, deducting verified link/bundle bytes from the `MAX_PRE_CERT_SYNC_BYTES`
            // unverified budget so long Mainnet chains (>78 hybrid links) stream cleanly.
            if !self.wan_sync.chain_verified
                && self.wan_sync.verified_links < self.wan_sync.links.len()
            {
                let trusted = if self.standby_locked && self.can_transitively_unlock_now() {
                    let seed = self
                        .wan_sync
                        .links
                        .first()
                        .filter(|l| l.header.epoch == EpochId(0))
                        .map_or(self.epoch0_seed, |l| l.header.epoch_seed);
                    vec![ChainTip::genesis(seed)]
                } else {
                    self.seal_chain.trusted_tips(&self.chain, self.epoch0_seed)
                };
                let provisional_own = self.provisional_committee(&self.wan_sync.validator_bundles);
                let seal_chain = &self.seal_chain;
                if let Err(reason) = self.wan_sync.verify_pending_links(
                    &self.chain,
                    &self.rules,
                    self.cfg.min_quorum_peers,
                    &trusted,
                    provisional_own.as_ref(),
                    |epoch| seal_chain.get(epoch),
                ) {
                    // During the Genesis Convergence Window (`[LB-1]`), incremental link checking
                    // against our local island tip will fail on a rival island's chain; defer
                    // final acceptance to `verify_sync_seal_chain_pre_stage` once state starts.
                    if !self.in_genesis_convergence_window() {
                        eprintln!(
                            "[sync] refusing uncertified sync stream from {src} during link verification: {reason}"
                        );
                        self.record_failed_sync_peer(src, Instant::now());
                        self.wan_sync = InFlightWanSync::default();
                        return Ok(Flow::Continue);
                    }
                }
            }
            // `NODE-06`: Verify the target `SealHeader` / `SealLink` quorum certificate chain as
            // soon as state items begin arriving, BEFORE buffering or staging multi-megabyte chunks!
            if !self.wan_sync.chain_verified
                && (self.wan_sync.saw_state_item || matches!(progress, SyncProgress::Complete))
            {
                match self.verify_sync_seal_chain_pre_stage(&self.wan_sync) {
                    Ok(()) => {
                        self.wan_sync.chain_verified = true;
                        // Attach a disk-backed staging `DiskStateStore` so verified state records
                        // stream directly to `XCRSST02` SSTables on disk (`[S2-EXIST-3]`),
                        // bounding RAM to `<= 64 MiB` with zero 16 GiB total-state abort.
                        if self.wan_sync.staging_store.is_none() {
                            let stage_dir = self.cfg.data_dir.join("sync_stage_sst");
                            let _ = fs::remove_dir_all(&stage_dir);
                            if let Ok(store) = xcr_wal_store::DiskStateStore::open(
                                &stage_dir,
                                xcr_wal_store::DiskStateStoreConfig::default(),
                            ) {
                                self.wan_sync.attach_staging_store(
                                    Arc::new(store),
                                    DEFAULT_STAGING_FLUSH_THRESHOLD_BYTES,
                                );
                                let _ = self.wan_sync.flush_verified_records_to_staging_sst();
                            }
                        }
                    }
                    Err(SyncRefused::NotNewer) => {
                        self.back_off_sync_peer(src, Duration::from_secs(3));
                        self.wan_sync = InFlightWanSync::default();
                        return Ok(Flow::Continue);
                    }
                    Err(SyncRefused::Invalid(reason)) => {
                        eprintln!(
                            "[sync] refusing uncertified sync stream from {src} before staging: {reason}"
                        );
                        self.record_failed_sync_peer(src, Instant::now());
                        self.wan_sync = InFlightWanSync::default();
                        return Ok(Flow::Continue);
                    }
                }
            }
            let local_next_epoch = self
                .seal_chain
                .tip(&self.chain, self.epoch0_seed)
                .next_epoch;
            let verified_new_link = self.wan_sync.verified_links > verified_links_before
                && self.wan_sync.verified_matches_trusted
                && self
                    .wan_sync
                    .verified_tip
                    .as_ref()
                    .is_some_and(|tip| tip.next_epoch > local_next_epoch);
            if !verified_new_link
                && !sync_page_advances_stall(state_page, self.wan_sync.chain_verified)
            {
                self.wan_sync.last_progress_at = stall_before;
            }
            if matches!(progress, SyncProgress::Progress) {
                let eligible = self.eligible_sync_peers();
                for (target_peer, request) in
                    self.wan_sync.requests_due_multi_peer(now_page, &eligible)
                {
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        target_peer,
                        &request,
                    );
                }
                return Ok(Flow::Continue);
            }
            // Every page is in: check the snapshot and adopt it only if certified seals prove it.
            let finished = std::mem::take(&mut self.wan_sync);
            let r = self.adopt_certified_snapshot(finished);
            match r {
                Ok(()) => {
                    // `NODE-06`: Clear `awaiting_initial_sync` ONLY after certified snapshot check
                    // AND `import_synced_state` / `adopt_staged_wal` succeed!
                    self.awaiting_initial_sync = false;
                }
                Err(SyncRefused::NotNewer) => {
                    self.back_off_sync_peer(src, Duration::from_secs(3));
                }
                Err(SyncRefused::Invalid(reason)) => {
                    eprintln!("[sync] not adopting the state {src} sent: {reason}");
                    self.record_failed_sync_peer(src, Instant::now());
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// Ready peer sockets not currently quarantined from sync (`C-3`).
    pub(super) fn eligible_sync_peers(&self) -> Vec<SocketAddr> {
        self.sessions
            .iter()
            .filter_map(|(&addr, p)| {
                (p.hello.is_some()
                    && !self
                        .failed_sync_peers
                        .get(&addr)
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(120)))
                .then_some(addr)
            })
            .collect()
    }

    /// Keeps catch-up from `peer` from starting again for `wait`.
    pub(super) fn back_off_sync_peer(&mut self, peer: SocketAddr, wait: Duration) {
        let quarantine = Duration::from_secs(120);
        let since = Instant::now()
            .checked_sub(quarantine.saturating_sub(wait))
            .unwrap_or_else(Instant::now);
        self.record_failed_sync_peer(peer, since);
    }

    /// Inserts `peer` into `self.failed_sync_peers` under a strict `MAX_FAILED_SYNC_PEERS` cap (`H-4`).
    pub(super) fn record_failed_sync_peer(&mut self, peer: SocketAddr, since: Instant) {
        const MAX_FAILED_SYNC_PEERS: usize = 4_096;
        if !self.failed_sync_peers.contains_key(&peer)
            && self.failed_sync_peers.len() >= MAX_FAILED_SYNC_PEERS
        {
            self.failed_sync_peers
                .retain(|_, t| t.elapsed() < Duration::from_secs(120));
            if self.failed_sync_peers.len() >= MAX_FAILED_SYNC_PEERS
                && let Some(oldest) = self
                    .failed_sync_peers
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(&k, _)| k)
            {
                self.failed_sync_peers.remove(&oldest);
            }
        }
        self.failed_sync_peers.insert(peer, since);
    }

    /// Resolves trusted starting tips for verifying an incoming sync seal chain, handling:
    /// - `[CRIT-5]` Year 1–1000 transitive standby unlock from a certified `epoch > 0` chain,
    /// - `[LB-1]` Genesis Convergence Window disjoint-island convergence via physical PoNC work
    ///   (`SealChain::replace_chain_if_better`), and
    /// - `[LB-2]` Bitcoin 6th-confirmation `min_genesis_open_secs` window validation.
    ///
    /// Returns `(trusted_tips, is_convergence_reorg, transitive_epoch0_seed)`.
    fn sync_trusted_tips_at(
        &self,
        sync: &InFlightWanSync,
        now_unix: u64,
    ) -> Result<(Vec<ChainTip>, bool, Option<Hash32>), SyncRefused> {
        if sync.links.is_empty() {
            return Err(SyncRefused::Invalid("missing certified seal chain"));
        }
        let expected_pin = if self.cfg.network == NetworkProfile::Mainnet {
            xcr_epoch_kernel::seal_chain::MAINNET_GENESIS_SEAL_ID
        } else {
            None
        };
        // [CRIT-5]: Fresh Mainnet node in Year 1–1000 booting in standby without 2026 Bitcoin
        // headers can transitively unlock ONLY from a certified chain spanning Epoch 0 -> Epoch > 0
        // under the canonical `ChainDomain` (never before `MAINNET_GENESIS_UNIX`).
        if self.standby_locked {
            if !self.can_transitively_unlock_at(now_unix) {
                return Err(SyncRefused::Invalid(
                    "node is in pre-genesis standby and cannot transitively unlock yet",
                ));
            }
            let Some(first) = sync.links.first() else {
                return Err(SyncRefused::Invalid("missing certified seal chain"));
            };
            let has_certified_post_genesis = sync
                .links
                .iter()
                .any(|l| l.header.epoch > EpochId(0) && !matches!(l.proof, SealProof::Genesis(_)));
            if first.header.epoch != EpochId(0)
                || !matches!(first.proof, SealProof::Genesis(_))
                || !has_certified_post_genesis
            {
                return Err(SyncRefused::Invalid(
                    "transitive standby unlock requires a certified chain from Epoch 0 through Epoch 1+",
                ));
            }
            let e0_seed = first.header.epoch_seed;
            return Ok((vec![ChainTip::genesis(e0_seed)], false, Some(e0_seed)));
        }

        let mut trusted = self.seal_chain.trusted_tips(&self.chain, self.epoch0_seed);
        let rival_epoch0 = sync.links.first().is_some_and(|first| {
            first.header.epoch == EpochId(0)
                && Some(first.seal_id(&self.chain))
                    != self
                        .seal_chain
                        .get(EpochId(0))
                        .map(|l| l.seal_id(&self.chain))
        });

        // [LB-1]: Inside the Genesis Convergence Window, disjoint zero-seed islands converge
        // deterministically onto the strictly heavier physical-PoNC-work chain using protocol
        // `SealChain::replace_chain_if_better`!
        if rival_epoch0 && self.in_genesis_convergence_window() {
            let mut local_links = Vec::new();
            let _ = self.seal_chain.stream_chain_for(self.active_epoch, |link| {
                local_links.push(link.clone());
                Ok(())
            });
            let mut proto_chain = xcr_epoch_kernel::seal_chain::SealChain::new(
                self.chain,
                self.rules.clone(),
                self.cfg.min_quorum_peers,
                self.epoch0_seed,
            )
            .with_expected_genesis_seal(expected_pin)
            .with_genesis_convergence_epochs(self.cfg.network.genesis_convergence_epochs());
            if let Some(unlock_unix) = self.btc_genesis_unlock_unix {
                proto_chain = proto_chain.with_btc_genesis_unlock_unix(unlock_unix);
            }
            let mut merged_bundles = self.seal_chain.bundles.clone();
            for (addr, b) in &self.validator_bundles {
                merged_bundles.entry(*addr).or_insert_with(|| b.clone());
            }
            for (addr, b) in &sync.validator_bundles {
                merged_bundles.entry(*addr).or_insert_with(|| b.clone());
            }
            if !local_links.is_empty()
                && proto_chain
                    .replace_chain_if_better(&local_links, &merged_bundles, 0)
                    .is_ok()
            {
                match proto_chain.replace_chain_if_better(&sync.links, &merged_bundles, 0) {
                    Ok(true) => {
                        return Ok((vec![ChainTip::genesis(self.epoch0_seed)], true, None));
                    }
                    Ok(false) => return Err(SyncRefused::NotNewer),
                    Err(rejected) => return Err(SyncRefused::Invalid(rejected.0)),
                }
            }
        }

        // Post-convergence (or LocalDevnet where convergence window is 0): preserve strict
        // `backs_rival_genesis` (`> 1/3` own-committee overlap) for unfinalized Epoch 0 only.
        if let Some(own) = self.provisional_committee(&sync.validator_bundles)
            && rival_epoch0
            && backs_rival_genesis(&self.chain, &own, &sync.links)
        {
            trusted = vec![ChainTip::genesis(self.epoch0_seed)];
        }
        Ok((trusted, false, None))
    }

    /// Verifies the peer's `SealLink` quorum certificate chain BEFORE staging multi-megabyte
    /// ledger chunks to RAM or disk (`NODE-06`, `[LB-1]`, `[LB-2]`, `[CRIT-5]`).
    pub(super) fn verify_sync_seal_chain_pre_stage(
        &self,
        sync: &InFlightWanSync,
    ) -> Result<(), SyncRefused> {
        self.verify_sync_seal_chain_pre_stage_at(sync, current_unix_secs())
    }

    pub(super) fn verify_sync_seal_chain_pre_stage_at(
        &self,
        sync: &InFlightWanSync,
        now_unix: u64,
    ) -> Result<(), SyncRefused> {
        let from = self.seal_chain.tip(&self.chain, self.epoch0_seed);
        let (trusted, convergence_reorg, transitive_e0) =
            self.sync_trusted_tips_at(sync, now_unix)?;
        let expected_pin = if self.cfg.network == NetworkProfile::Mainnet {
            xcr_epoch_kernel::seal_chain::MAINNET_GENESIS_SEAL_ID
        } else {
            None
        };
        let chain_end = if !convergence_reorg
            && transitive_e0.is_none()
            && self.btc_genesis_unlock_unix.is_none()
            && sync.verified_links == sync.links.len()
            && sync.verified_matches_trusted
            && let Some(tip) = sync.verified_tip.clone()
        {
            tip
        } else {
            let tips = xcr_epoch_kernel::seal_chain::check_seal_chain_with_genesis_unlock_time(
                &self.chain,
                &self.rules,
                self.cfg.min_quorum_peers,
                expected_pin,
                self.btc_genesis_unlock_unix,
                &trusted,
                &sync.links,
                &sync.validator_bundles,
            )
            .map_err(|rejected| SyncRefused::Invalid(rejected.0))?;
            let Some(end) = tips.into_iter().last() else {
                return Err(SyncRefused::NotNewer);
            };
            end
        };
        if !convergence_reorg && chain_end.next_epoch <= from.next_epoch {
            return Err(SyncRefused::NotNewer);
        }
        if sync.saw_state_item && sync.active_epoch > EpochId(0) {
            let newer = convergence_reorg
                || sync.active_epoch > self.active_epoch
                || (self.committee.is_none() && sync.active_epoch >= self.active_epoch);
            if !newer || (!convergence_reorg && sync.active_epoch <= from.next_epoch) {
                return Err(SyncRefused::NotNewer);
            }
            // A snapshot of `active_epoch` requires at least the certificate of `active_epoch`
            // (`chain_end.next_epoch > sync.active_epoch`) to attest its post-seal root.
            if chain_end.next_epoch <= sync.active_epoch {
                return Err(SyncRefused::Invalid(
                    "seal chain does not reach the certificate attesting the snapshot",
                ));
            }
        }
        Ok(())
    }

    /// Checks a complete snapshot and adopts it if, and only if, certified seals prove it
    /// (`xcr_epoch_kernel::seal_chain::check_certified_snapshot`).
    pub(super) fn adopt_certified_snapshot(
        &mut self,
        finished: InFlightWanSync,
    ) -> Result<(), SyncRefused> {
        self.adopt_certified_snapshot_at(finished, current_unix_secs())
    }

    /// Time-parameterized [`Self::adopt_certified_snapshot`] enabling deterministic verification
    /// of post-genesis transitive standby unlock (`[CRIT-5]`) and convergence-window reorgs (`[LB-1]`).
    pub(super) fn adopt_certified_snapshot_at(
        &mut self,
        finished: InFlightWanSync,
        now_unix: u64,
    ) -> Result<(), SyncRefused> {
        if let Some(tag) = finished.unrecognized_critical_tag {
            eprintln!(
                "[upgrade] UPGRADE REQUIRED: a peer sent catch-up state (sync item tag {tag}) that this release can't read, so none of it was imported. Update this node (docs/UPGRADES.md)."
            );
            return Err(SyncRefused::Invalid("state this release can't read"));
        }
        // `NODE-06`: Verify quorum certificates on `finished.links` FIRST, before parsing contract
        // state, touching `credit.sync_stage.wal` on disk, or rebuilding Merkle roots!
        self.verify_sync_seal_chain_pre_stage_at(&finished, now_unix)?;
        // Nothing newer than what this node holds: no need to look further.
        let from = self.seal_chain.tip(&self.chain, self.epoch0_seed);
        let (trusted, convergence_reorg, transitive_e0_seed) =
            self.sync_trusted_tips_at(&finished, now_unix)?;
        let newer = convergence_reorg
            || finished.active_epoch > self.active_epoch
            || (self.committee.is_none() && finished.active_epoch >= self.active_epoch);
        if !newer || (!convergence_reorg && finished.active_epoch <= from.next_epoch) {
            return Err(SyncRefused::NotNewer);
        }
        let mut finished = finished;
        // Rehydrate any verified records that were streamed to staging SSTs during multi-GB
        // download so full validation & atomic adoption operate on the complete state (`[S2-EXIST-3]`).
        let staged_sst_paths = std::mem::take(&mut finished.staged_sst_paths);
        let staging_store = finished.staging_store.take();
        let stage_sst_dir = self.cfg.data_dir.join("sync_stage_sst");
        if !staged_sst_paths.is_empty()
            && let Some(store) = staging_store.as_ref()
        {
            if store.ingest_staging_ssts(&staged_sst_paths).is_err() {
                drop(staging_store);
                let _ = fs::remove_dir_all(&stage_sst_dir);
                return Err(SyncRefused::Invalid(
                    "could not ingest verified staging state SSTables",
                ));
            }
            let rehydrate_res = store.for_each_range(None, None, |k, v| {
                if let Some(addr_bytes) = k.strip_prefix(xcr_wal_store::COLD_ACCOUNT_PREFIX)
                    && addr_bytes.len() == 32
                    && let Some(WalRecord::UpsertAccount {
                        address,
                        public_key,
                        state,
                    }) = WalRecord::decode(xcr_wal_store::TAG_UPSERT_ACCOUNT, v)
                {
                    finished
                        .accounts
                        .entry(address)
                        .or_insert(StoredAccount { public_key, state });
                } else if let Some(addr_bytes) = k.strip_prefix(STAGING_UTXO_PREFIX)
                    && addr_bytes.len() == 32
                    && v.len() == 16
                {
                    let addr = Address::from_bytes(addr_bytes.try_into().unwrap());
                    let bits = u128::from_le_bytes(v.try_into().unwrap());
                    finished
                        .stealth_utxos
                        .entry(addr)
                        .or_insert(Amount::from_bits(bits));
                } else if let Some(nf_bytes) = k.strip_prefix(STAGING_NULLIFIER_PREFIX)
                    && nf_bytes.len() == 32
                {
                    finished
                        .spent_nullifiers
                        .insert(Hash32::from_bytes(nf_bytes.try_into().unwrap()));
                } else if let Some(tx_bytes) = k.strip_prefix(STAGING_TX_PREFIX)
                    && tx_bytes.len() == 32
                {
                    finished
                        .finalized_txs
                        .insert(Hash32::from_bytes(tx_bytes.try_into().unwrap()));
                }
                Ok(true)
            });
            drop(staging_store);
            let _ = fs::remove_dir_all(&stage_sst_dir);
            if rehydrate_res.is_err() {
                return Err(SyncRefused::Invalid(
                    "could not stream verified staging state SSTables",
                ));
            }
        } else {
            drop(staging_store);
            let _ = fs::remove_dir_all(&stage_sst_dir);
        }
        let Some(contract_records) = parse_synced_contracts(&finished.contract_records) else {
            eprintln!(
                "[upgrade] UPGRADE REQUIRED: a peer sent contract state this release can't read, so none of its catch-up state was imported. Update this node (docs/UPGRADES.md)."
            );
            return Err(SyncRefused::Invalid(
                "contract state this release can't read",
            ));
        };
        // Every synced Account's key must be the one that may act for its address (and meet
        // quantum-safe rules): the key that hashes to it, or, for an account that changed its
        // key, the active key of the key record synced with it. Its reserved slot must hold
        // that record's commitment (zero without one), so the root the certificate attests
        // commits to who may spend (`docs/KEY_ROTATION_PLAN.md` §4, problem 2).
        let target_rules = self.rules.rules_at(finished.active_epoch);
        xcr_epoch_kernel::snapshot_commitment::validate_synced_accounts_with_records(
            &finished.accounts,
            &contract_records,
            target_rules,
        )
        .map_err(|_| SyncRefused::Invalid("a Pocket whose key is not its own"))?;
        let Some((body_epoch, ops, reserves, settled_fees, body_shares)) =
            finished.seal_body.clone()
        else {
            return Err(SyncRefused::Invalid("no seal contents"));
        };
        let attesting_epoch = finished
            .links
            .last()
            .map_or(finished.active_epoch, |l| l.header.epoch);
        let expected_width = self.rules.rules_at(attesting_epoch).state_commitment_width;
        let items_digest = finished.items_digest_for_width(expected_width);

        // Stage the peer's state into a temporary WAL and compute its root BEFORE touching
        // `self.ledger` (`credit.wal`).
        let stage_wal = self.cfg.data_dir.join("credit.sync_stage.wal");
        let _ = fs::remove_file(&stage_wal);
        let stage_result = (|| -> io::Result<PersistentLedger> {
            let mut staged = PersistentLedger::open(&stage_wal)?;
            for (&addr, bundle) in &self.ledger.key_bundles {
                staged.key_bundles.insert(addr, bundle.clone());
            }
            // Open HTLC snapshot records re-insert their `htlc_opened_marker` when replayed by
            // `import_synced_contracts`, and `apply_upsert_htlc` refuses an open HTLC whose
            // marker is already in `spent_nullifiers`. Defer those markers until the HTLCs apply.
            let mut synced_nullifiers = finished.spent_nullifiers;
            for rec in &contract_records {
                if let WalRecord::UpsertHtlc { htlc, .. } = rec
                    && htlc.status == 0
                {
                    synced_nullifiers
                        .remove(&xcr_state::htlc_opened_marker(htlc.escrow_id.as_bytes()));
                }
            }
            staged.import_synced_state_ordered(
                finished.settled_epoch,
                finished.circulating_supply,
                finished.total_burned,
                finished.accounts,
                &finished.account_order,
                finished.stealth_utxos,
                synced_nullifiers,
                finished.finalized_txs,
                None,
            )?;
            for (address, bundle) in finished.key_bundles {
                if staged.key_bundle_fits(&address, &bundle) {
                    staged.append_nosync(WalRecord::PublishKeyBundle { address, bundle })?;
                }
            }
            import_synced_contracts(&mut staged, contract_records)?;
            let deltas = tally_deltas(&staged.miner_balances, &finished.miner_balances);
            // H-4: Chunk miner balance payouts into slices of <= 65_536 so sync adoption never
            // overflows `MAX_WAL_PAYLOAD_LEN` past ~419k lifetime miners.
            const MAX_PAYOUTS_PER_SETTLEMENT_FRAME: usize = 65_536;
            for chunk in deltas.chunks(MAX_PAYOUTS_PER_SETTLEMENT_FRAME) {
                staged.append_nosync(WalRecord::RecordEpochSettlement {
                    epoch: staged.latest_epoch,
                    minted_emission: Amount::ZERO,
                    worker_fees: Amount::ZERO,
                    burned_fees: Amount::ZERO,
                    payouts: chunk.to_vec(),
                })?;
            }
            staged.flush_wal()?;
            xcr_epoch_kernel::validate_synced_account_keys(&staged, target_rules)
                .map_err(|reason| io::Error::new(io::ErrorKind::InvalidData, reason))?;
            Ok(staged)
        })();
        let (staged_commitment, staged_fee_year_bits) = match stage_result {
            Ok(staged) => (
                attested_snapshot_commitment(
                    &staged.state_commitment(expected_width),
                    &items_digest,
                ),
                staged.trailing_fee_ems_bits,
            ),
            Err(e) => {
                eprintln!("[sync] invalid synced state ({e})");
                let _ = fs::remove_file(&stage_wal);
                return Err(SyncRefused::Invalid("state that does not import"));
            }
        };
        let checked = check_certified_snapshot_commitment(
            &self.chain,
            &self.rules,
            self.cfg.min_quorum_peers,
            &trusted,
            &finished.links,
            &finished.validator_bundles,
            &staged_commitment,
        )
        .and_then(|(at, _)| {
            let link = finished
                .links
                .iter()
                .find(|link| link.header.epoch.0 + 1 == at.next_epoch.0)
                .ok_or(ChainRejected("the snapshot's seal is not in its chain"))?;
            let expected_body = seal_body_digest_v3(
                &ops,
                &reserves,
                settled_fees,
                &body_shares,
                self.rules
                    .rules_at(body_epoch)
                    .supply_line
                    .then_some(staged_fee_year_bits),
                link.header.relay_context_digest,
                link.header.payout_root,
                link.header.cumulative_ponc_work,
                link.header.shard_id,
                link.header.chain_domain_hash,
                link.header.state_root,
            );
            if body_epoch.0 + 1 != at.next_epoch.0 || expected_body != link.header.body_digest {
                return Err(ChainRejected(
                    "the seal the snapshot follows is not the one its header names",
                ));
            }
            if at.next_epoch != finished.active_epoch {
                return Err(ChainRejected(
                    "the snapshot is not of the epoch its chain leads to",
                ));
            }
            Ok(at)
        });
        let at = match checked {
            Ok(at) => at,
            Err(rejected) => {
                let _ = fs::remove_file(&stage_wal);
                return Err(SyncRefused::Invalid(rejected.0));
            }
        };

        // Proven: record the chain first (a crash before the ledger is adopted drops the
        // links past the ledger again), then adopt the state.
        let mut links = finished.links;
        links.retain(|link| link.header.epoch < at.next_epoch);
        if let Err(e) = self.seal_chain.adopt(
            &self.cfg.data_dir,
            links,
            staged_commitment,
            &finished.validator_bundles,
        ) {
            eprintln!("[sync] could not record the chain of seals ({e})");
            let _ = fs::remove_file(&stage_wal);
            return Err(SyncRefused::NotNewer);
        }
        self.ledger
            .adopt_staged_wal(&stage_wal)
            .map_err(|_| SyncRefused::Invalid("the staged state could not be adopted"))?;
        install_persisted_signal_tally(&mut self.rules, &self.ledger);
        // A snapshot taken after the handover says so: the release keys retire here too.
        self.swarm_updater
            .adopt_ledger_handover(self.ledger.release_keys_retired_at_epoch());
        // Repopulate stealth announcements for any finalized Legacy Splits so recipients on
        // catching-up nodes can scan and claim their stealth UTXOs too.
        for st in self.ledger.finalized_legacies() {
            if let Some(pol) = &st.policy {
                for alloc in &pol.allocations {
                    if alloc.kem_ciphertext.len() == STEALTH_KEM_CT_BYTES
                        && self
                            .ledger
                            .stealth_utxos
                            .get(&alloc.destination)
                            .is_some_and(|a| !a.is_zero())
                    {
                        self.stealth_announcements
                            .entry(alloc.destination)
                            .or_insert((
                                alloc.ephemeral_pub,
                                alloc.view_tag,
                                alloc.kem_ciphertext.clone(),
                            ));
                    }
                }
            }
        }
        save_last_seal_shares(&self.cfg.data_dir, body_epoch, at.time_unix, &body_shares);
        self.seal.reset_after_sync(at.time_unix);
        let (reconstructed_clock, reconstructed_prev_mtp) = self
            .seal_chain
            .reconstruct_consensus_clock(at.time_unix, at.next_epoch, self.cfg.epoch_interval);
        self.consensus_clock = reconstructed_clock;
        self.seal.prev_cert_mtp_unix = reconstructed_prev_mtp;
        self.seal_snapshots.clear();
        self.seal_snapshot_writer.clear();
        seal_snapshot_store::clear_disk_snapshots(&self.cfg.data_dir);
        self.prune_payment_guards();
        // Payments certified in the epoch the snapshot's seal closed are dated by the seal
        // before it.
        if let Some(before) = body_epoch
            .0
            .checked_sub(1)
            .and_then(|e| self.seal_chain.get(EpochId(e)))
        {
            self.commit_tracker
                .note_epoch_opened(body_epoch, before.header.time_unix);
        }
        self.commit_tracker
            .note_epoch_opened(at.next_epoch, at.time_unix);
        self.last_seal_shares = body_shares;
        for (address, bundle) in &finished.validator_bundles {
            self.validator_bundles
                .entry(*address)
                .or_insert_with(|| bundle.clone());
        }
        self.active_epoch = at.next_epoch;
        if let Some(e0_seed) = transitive_e0_seed {
            self.epoch0_seed = e0_seed;
            self.standby_locked = false;
            self.btc_poll_stop.store(true, Ordering::Relaxed);
            println!(
                "[GENESIS] Transitively unlocked standby via certified SealChain at epoch {} (seed {})",
                self.active_epoch.0, e0_seed
            );
        }
        seal_agreement::clear_proposed_seal(&self.cfg.data_dir);
        let r_next = self.rules.rules_at(self.active_epoch);
        self.fee_rooms.reconfigure_for_rules(
            r_next.min_base_fee_bits,
            r_next.elastic_fee_rooms,
            r_next.fast_path_lane_capacity as usize,
            r_next.seal_lane_capacity as usize,
            r_next.shielded_lane_capacity as usize,
        );
        self.epoch_start_tx_count = self.ledger.finalized_txs.len();
        self.active_epoch_seed = at.next_epoch_seed;
        self.endurance_pool.balance = at.endurance;
        // The fees paid since the last seal that the next one may settle: part of the attested
        // root like everything else the snapshot carries.
        self.unsettled_fee_bits = finished.unsettled_fee_bits;
        let mut committee = at.committee.clone();
        if let Some(committee) = committee.as_mut() {
            for member in committee.members_missing_key_bundles() {
                if let Some(bundle) = self.validator_bundles.get(&member) {
                    committee.attach_key_bundle(bundle);
                }
            }
        }
        self.committee = committee;
        self.stealth_announcements.retain(|addr, _| {
            self.ledger
                .stealth_utxos
                .get(addr)
                .is_some_and(|a| !a.is_zero())
        });
        self.stealth_memos.retain(|addr, _| {
            self.ledger
                .stealth_utxos
                .get(addr)
                .is_some_and(|a| !a.is_zero())
        });
        self.stealth_v3_meta.retain(|(addr, _), _| {
            self.ledger
                .stealth_utxos
                .get(addr)
                .is_some_and(|a| !a.is_zero())
        });
        self.share_dag = new_share_dag_with_history(
            &self.rules,
            self.active_epoch,
            self.active_epoch_seed,
            &self.last_seal_shares,
        );
        self.share_meta.clear();
        self.clear_epoch_verify_caches();
        self.sync_committee_transport_priority();
        self.prune_validator_bundles();
        self.has_mined_current_epoch = false;
        self.refresh_reward_pubkey();
        self.relay_book.reset_for_epoch(self.active_epoch);
        self.relay_book
            .seed_peer_reward_addrs(&self.last_seal_shares);
        self.bft_dag.reset_for_epoch(self.active_epoch);
        self.reconcile_held_contract_ops_after_sync();
        self.epoch_started_at = Instant::now();
        Ok(())
    }
}

/// A page that carries ledger state, as opposed to seal links, key bundles, or
/// an item this release does not recognise.
fn sync_page_carries_state(items: &[SyncItem]) -> bool {
    items.iter().any(sync_item_is_state_progress)
}

fn sync_item_is_state_progress(item: &SyncItem) -> bool {
    match item {
        SyncItem::Header { .. }
        | SyncItem::CommitteeMember { .. }
        | SyncItem::ActiveShare { .. }
        | SyncItem::Account { .. }
        | SyncItem::StealthUtxo { .. }
        | SyncItem::SpentNullifier(_)
        | SyncItem::FinalizedTx(_)
        | SyncItem::ContractRecord(_)
        | SyncItem::MinerBalance { .. }
        | SyncItem::SealBody { .. } => true,
        SyncItem::KeyBundle { .. }
        | SyncItem::ValidatorKeyBundle(_)
        | SyncItem::GenesisSealLink { .. }
        | SyncItem::SealLink { .. }
        | SyncItem::HandoverSealLink { .. }
        | SyncItem::Unrecognized { .. } => false,
    }
}

/// The stall timer moves only for a state page whose seal-link chain is already verified.
fn sync_page_advances_stall(state_page: bool, chain_verified: bool) -> bool {
    state_page && chain_verified
}

/// Why a complete snapshot was not adopted.
#[derive(Debug)]
pub(super) enum SyncRefused {
    /// It is not newer than the state this node holds.
    NotNewer,
    /// It is not proven by certified seals, or does not import.
    Invalid(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_bundle_and_unrecognized_pages_do_not_advance_the_stall_timer() {
        let state = SyncItem::FinalizedTx(Hash32::from_bytes([1; 32]));
        let unknown = SyncItem::Unrecognized {
            critical: true,
            body: vec![9],
        };
        assert!(!sync_page_carries_state(&[]));
        assert!(!sync_page_carries_state(std::slice::from_ref(&unknown)));
        assert!(sync_page_carries_state(std::slice::from_ref(&state)));
        assert!(sync_page_carries_state(&[unknown.clone(), state.clone()]));
        assert!(!sync_page_advances_stall(true, false));
        assert!(!sync_page_advances_stall(false, true));
        assert!(sync_page_advances_stall(true, true));

        let id = PeerIdentity::from_seed([9; 32]);
        let bundle = id.validator_key_bundle().clone();
        assert!(!sync_page_carries_state(&[SyncItem::ValidatorKeyBundle(
            bundle.clone()
        )]));
        assert!(!sync_page_carries_state(&[SyncItem::KeyBundle {
            address: id.address(),
            bundle,
        }]));
    }
}
