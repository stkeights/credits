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
        let Some((at, commitment, items)) = self.attested_seal_snapshot() else {
            let not_ready = P2pMessage::SyncChunkResponse {
                snapshot_id: 0,
                page: 0,
                total_pages: 0,
                items: Vec::new(),
            };
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &not_ready);
            return Ok(Flow::Continue);
        };
        // The chain through the seal after the snapshot's, whose certificate attests it: from
        // Epoch 0 one checkpoint at a time as far as handovers reach, then seal by seal.
        let Some(links) = self.seal_chain.chain_for(at) else {
            return Ok(Flow::Continue);
        };
        let chain_key = links.len();
        let served = self.sync_snapshots.serve(
            snapshot_id,
            Instant::now(),
            || (at, commitment, chain_key),
            || {
                let mut all = Vec::with_capacity(links.len() + items.len() + 32);
                let mut emitted = BTreeSet::new();
                for link in &links {
                    // C-1: Emit each validator's key bundle just ahead of the SealLink that
                    // elects it so joiners can cryptographically verify links incrementally as
                    // pages stream in (deducting verified links from MAX_PRE_CERT_SYNC_BYTES).
                    for (address, _, _) in &link.next_committee {
                        if emitted.insert(*address)
                            && let Some(bundle) = self.seal_chain.bundles.get(address)
                        {
                            all.push(SyncItem::ValidatorKeyBundle(bundle.clone()));
                        }
                    }
                    all.push(seal_chain_store::link_item(link));
                }
                all.extend(items.iter().cloned());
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
            items: items.to_vec(),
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

    /// The newest snapshot this node keeps whose commitment the certificate of the next seal
    /// attests: the epoch of the seal it was taken after, its commitment and its items.
    pub(super) fn attested_seal_snapshot(
        &self,
    ) -> Option<(EpochId, StateCommitment, Arc<Vec<SyncItem>>)> {
        self.seal_snapshots.iter().rev().find_map(|snapshot| {
            let next = self.seal_chain.get(EpochId(snapshot.epoch.0 + 1))?;
            let at = self.seal_chain.get(snapshot.epoch)?;
            let SealProof::Certified(certificate) = &next.proof else {
                return None;
            };
            certificate
                .attests_state_commitment(&at.elected_committee(), &snapshot.commitment)
                .then(|| (snapshot.epoch, snapshot.commitment, snapshot.items()))
        })
    }

    /// Keeps the ledger as it stands right after the seal of `epoch` (just applied, with these
    /// contents), to serve joiners once the next seal's certificate attests it, and returns the
    /// commitment this node's precommits attest: `ledger_commitment` together with every other
    /// value the snapshot carries ([`attested_snapshot_commitment`]).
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
        self.seal_snapshots.push_back(build_seal_snapshot(
            epoch,
            commitment,
            self.active_epoch,
            self.active_epoch_seed,
            &self.endurance_pool,
            self.unsettled_fee_bits,
            time_unix,
            &self.ledger,
            body,
        ));
        while self.seal_snapshots.len() > SEAL_SNAPSHOTS_KEPT {
            self.seal_snapshots.pop_front();
        }
        // Certified payments this sealed state has passed are dropped once every snapshot
        // served holds them.
        let ledger = &self.ledger;
        self.commit_tracker
            .note_sealed_state(|sender| ledger.accounts.get(sender).map(|p| p.state.nonce));
        if let Some(pinned) = self.seal_snapshots.back() {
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
            if self.standby_locked || !self.wan_sync.accepts_peer(src) {
                return Ok(Flow::Continue);
            }
            // C-3: Handle mirror-peer probe response (page 0) separately without disturbing primary.
            if self.wan_sync.peer != Some(src) {
                if self.wan_sync.mirror_probes.remove(&src) {
                    if snapshot_id != 0
                        && page == 0
                        && u64::from(total_pages) == self.wan_sync.total_pages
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
                MAX_UNCERTIFIED_SYNC_BYTES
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
                let trusted = self.seal_chain.trusted_tips(&self.chain, self.epoch0_seed);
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
                    eprintln!(
                        "[sync] refusing uncertified sync stream from {src} during link verification: {reason}"
                    );
                    self.record_failed_sync_peer(src, Instant::now());
                    self.wan_sync = InFlightWanSync::default();
                    return Ok(Flow::Continue);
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

    /// Verifies the peer's `SealLink` quorum certificate chain BEFORE staging multi-megabyte
    /// ledger chunks to RAM or disk (`NODE-06`).
    pub(super) fn verify_sync_seal_chain_pre_stage(
        &self,
        sync: &InFlightWanSync,
    ) -> Result<(), SyncRefused> {
        let from = self.seal_chain.tip(&self.chain, self.epoch0_seed);
        let mut trusted = self.seal_chain.trusted_tips(&self.chain, self.epoch0_seed);
        if let Some(own) = self.provisional_committee(&sync.validator_bundles)
            && sync.links.first().is_some_and(|first| {
                first.header.epoch == EpochId(0)
                    && Some(first.seal_id(&self.chain))
                        != self
                            .seal_chain
                            .get(EpochId(0))
                            .map(|l| l.seal_id(&self.chain))
            })
            && backs_rival_genesis(&self.chain, &own, &sync.links)
        {
            trusted = vec![ChainTip::genesis(self.epoch0_seed)];
        }
        if sync.links.is_empty() {
            return Err(SyncRefused::Invalid("missing certified seal chain"));
        }
        let chain_end = if sync.verified_links == sync.links.len()
            && sync.verified_matches_trusted
            && let Some(tip) = sync.verified_tip.clone()
        {
            tip
        } else {
            let tips = xcr_epoch_kernel::seal_chain::check_seal_chain(
                &self.chain,
                &self.rules,
                self.cfg.min_quorum_peers,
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
        if chain_end.next_epoch <= from.next_epoch {
            return Err(SyncRefused::NotNewer);
        }
        if sync.saw_state_item && sync.active_epoch > EpochId(0) {
            let newer = sync.active_epoch > self.active_epoch
                || (self.committee.is_none() && sync.active_epoch >= self.active_epoch);
            if !newer || sync.active_epoch <= from.next_epoch {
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
    /// (`xcr_epoch_kernel::seal_chain::check_certified_snapshot`): the chain of seals it comes with
    /// must lead, certificate by certificate, from the last seal this node trusts (its own
    /// latest, or Epoch 0) to the seal after the snapshot's; the snapshot's state must have the
    /// root that seal's certificate attests; and the seal the snapshot was taken after must
    /// have the contents its header names. The peer's word decides nothing: not the epoch, nor
    /// its seed, nor its committee, nor how much work lies behind it.
    pub(super) fn adopt_certified_snapshot(
        &mut self,
        finished: InFlightWanSync,
    ) -> Result<(), SyncRefused> {
        if let Some(tag) = finished.unrecognized_critical_tag {
            eprintln!(
                "[upgrade] UPGRADE REQUIRED: a peer sent catch-up state (sync item tag {tag}) that this release can't read, so none of it was imported. Update this node (docs/UPGRADES.md)."
            );
            return Err(SyncRefused::Invalid("state this release can't read"));
        }
        // `NODE-06`: Verify quorum certificates on `finished.links` FIRST, before parsing contract
        // state, touching `credit.sync_stage.wal` on disk, or rebuilding Merkle roots!
        self.verify_sync_seal_chain_pre_stage(&finished)?;
        // Nothing newer than what this node holds: no need to look further.
        let from = self.seal_chain.tip(&self.chain, self.epoch0_seed);
        let mut trusted = self.seal_chain.trusted_tips(&self.chain, self.epoch0_seed);
        // A node whose only seal is an Epoch 0 that no certificate has followed may take a chain
        // from another Epoch 0, checked from Epoch 0 on, but only one that members of its own
        // committee holding more than a third of its weight have signed.
        if let Some(own) = self.provisional_committee(&finished.validator_bundles)
            && finished.links.first().is_some_and(|first| {
                first.header.epoch == EpochId(0)
                    && Some(first.seal_id(&self.chain))
                        != self
                            .seal_chain
                            .get(EpochId(0))
                            .map(|l| l.seal_id(&self.chain))
            })
            && backs_rival_genesis(&self.chain, &own, &finished.links)
        {
            trusted = vec![ChainTip::genesis(self.epoch0_seed)];
        }
        let newer = finished.active_epoch > self.active_epoch
            || (self.committee.is_none() && finished.active_epoch >= self.active_epoch);
        if !newer || finished.active_epoch <= from.next_epoch {
            return Err(SyncRefused::NotNewer);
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
            staged.import_synced_state(
                finished.settled_epoch,
                finished.circulating_supply,
                finished.total_burned,
                finished.accounts,
                finished.stealth_utxos,
                synced_nullifiers,
                finished.finalized_txs,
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
