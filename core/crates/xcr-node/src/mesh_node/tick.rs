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

//! One turn of the node's main loop and its housekeeping: verified work, log flushes, self-update, due contracts, dialing and sync.

use super::*;

impl NodeState {
    /// One pass of the event loop: finish verified work, flush the log, run the periodic
    /// maintenance, sign queued votes, then handle at most one incoming packet.
    pub(super) fn step(&mut self) -> io::Result<Flow> {
        self.drain_verified_work()?;

        let now_step = Instant::now();
        self.flush_private_relay(now_step);
        self.flush_gossip_sketches(now_step);
        for evt in self.alt_transports.poll_inbound() {
            if let alt_transports::AltInboundEvent::PeerLocatorRecord {
                record_bytes,
                newly_updated: true,
                ..
            } = evt
                && !self.sessions.is_empty()
            {
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    None,
                    &P2pMessage::AnnounceTransportLocators { record_bytes },
                );
            }
        }

        self.flush_log()?;

        // A seal round times out only after votes that have already arrived are checked.
        // Checking them afterwards is what drops a large committee's quorum (`CLAIM-NET-07`).
        // Propagate BOTH `Flow::Stop` (e.g. `ShutdownDaemon`) and `Flow::UpgradeRestart`.
        match self.drain_waiting_datagrams()? {
            Flow::Continue => {}
            other => return Ok(other),
        }

        if let Some(new_exe) = self.maintenance()? {
            return Ok(Flow::UpgradeRestart(new_exe));
        }

        self.sign_votes()?;

        match self.recv_one()? {
            Some((src, frame)) => self.dispatch_frame(src, frame),
            None => Ok(Flow::Continue),
        }
    }

    /// Reads and applies waiting datagrams, bounded to `64` per tick (`H-2`) so heavy inbound
    /// bursts can never starve seal round timers or maintenance.
    fn drain_waiting_datagrams(&mut self) -> io::Result<Flow> {
        for _ in 0..64 {
            if !self.endpoint.has_pending_datagram() {
                break;
            }
            match self.recv_one()? {
                Some((src, frame)) => match self.dispatch_frame(src, frame)? {
                    Flow::Continue => {}
                    other => return Ok(other),
                },
                None => break,
            }
        }
        Ok(Flow::Continue)
    }

    fn recv_one(&mut self) -> io::Result<Option<(SocketAddr, WireFrame)>> {
        match self.endpoint.recv_packet() {
            Ok((src, pkt)) => Ok(Some((src, pkt.frame))),
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    fn dispatch_frame(&mut self, src: SocketAddr, frame: WireFrame) -> io::Result<Flow> {
        match frame.channel {
            ChannelTag::P2pHandshake => self.on_handshake(src, frame),
            ChannelTag::P2pEncryptedMesh => self.on_mesh_frame(src, frame),
            ChannelTag::ClientRpcRequest => self.on_client_rpc(src, frame),
            ChannelTag::ClientRpcResponse => self.on_peer_rpc_response(src, frame),
            _ => Ok(Flow::Continue),
        }
    }

    /// Finish payments and votes whose signature and Bulletproof checks came back from the verifier pool.
    pub(super) fn drain_verified_work(&mut self) -> io::Result<()> {
        // Drain completed parallel 64-bit Curve25519 Bulletproof verifications from worker pool:
        while let Ok((completed_task, verdict)) = self.bp_pool.done_rx.try_recv() {
            match completed_task {
                VerifyTask::ClientFastPay {
                    client_addr,
                    tx,
                    value_commitment,
                    bulletproof_672,
                    ..
                } => {
                    self.in_flight_client_txs.remove(&tx.id);
                    if let Some(slot) = fast_path_slot(&tx) {
                        self.in_flight_sender_nonces.remove(&slot);
                    }
                    if let Err(reason) = verdict {
                        let _ = self.send_rpc_reply_budgeted(
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: false,
                                tx_id: tx.id,
                                finality_latency_ms: 0,
                                fee_worker: Amount::ZERO,
                                fee_burned: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: reason.to_string(),
                            },
                        );
                        continue;
                    }
                    if self.verified_cache.len() >= 2048 {
                        self.verified_cache.clear();
                    }
                    self.verified_cache
                        .insert(tx.id, verified_key(&tx, &value_commitment));

                    if self.ledger.finalized_txs.contains(&tx.id) {
                        let fs = crate::charge_split(
                            self.rules
                                .rules_at(self.active_epoch)
                                .effective_legacy_floor_bps(),
                            tx.fee(),
                        );
                        let _ = self.send_rpc_reply_budgeted(
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: true,
                                tx_id: tx.id,
                                finality_latency_ms: 1,
                                fee_worker: fs.worker_reward,
                                fee_burned: fs.burned,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: "already finalized (idempotent receipt)".to_owned(),
                            },
                        );
                        continue;
                    }
                    let Some(comm) = &self.committee else {
                        let _ = self.send_rpc_reply_budgeted(
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: false,
                                tx_id: tx.id,
                                finality_latency_ms: 0,
                                fee_worker: Amount::ZERO,
                                fee_burned: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: "mesh quorum still bootstrapping".to_owned(),
                            },
                        );
                        continue;
                    };
                    let min_fee_bits = self.fast_pay_min_fee_bits();
                    if let Err(reason) = validate_fast_transfer_state(
                        &self.chain,
                        &tx,
                        &value_commitment,
                        &bulletproof_672,
                        &self.ledger,
                        &mut self.non_equivocation_locks,
                        true,
                        min_fee_bits,
                        self.active_epoch,
                        xcr_state_transition::day_index(self.seal.last_seal_time_unix),
                        self.payment_guards.frozen_in(self.active_epoch),
                        self.payment_guards.frozen_stealth_in(self.active_epoch),
                    ) {
                        let _ = self.send_rpc_reply_budgeted(
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: false,
                                tx_id: tx.id,
                                finality_latency_ms: 0,
                                fee_worker: Amount::ZERO,
                                fee_burned: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: reason.to_string(),
                            },
                        );
                        continue;
                    }
                    let votes_itself = comm.get_member(&self.local_address).is_some();
                    let votes_epoch = comm.epoch;
                    let has_peers = comm
                        .members()
                        .iter()
                        .any(|m| m.address != self.local_address);
                    self.remember_locked_payment(&tx, value_commitment, &bulletproof_672);
                    let req_id = self.next_vote_req_id;
                    self.next_vote_req_id += 1;
                    let now_inst = Instant::now();
                    // Our own vote is a real signature like everyone else's (§3.3): queue it
                    // for the next batch instead of counting our weight unsigned.
                    if votes_itself {
                        let _ = self.push_vote_queue(
                            QueuedVote {
                                reply_to: None,
                                request_id: req_id,
                                tx_id: tx.id,
                            },
                            now_inst,
                        );
                    }
                    if has_peers {
                        self.broadcast_to_committee(
                            None,
                            &P2pMessage::QuorumVoteRequest {
                                request_id: req_id,
                                tx: tx.clone(),
                                value_commitment,
                                bulletproof_672: bulletproof_672.clone(),
                            },
                        );
                    }
                    const MAX_PENDING_VOTES: usize = 4_096;
                    if self.pending_votes.len() >= MAX_PENDING_VOTES
                        && let Some(oldest_id) = self
                            .pending_votes
                            .iter()
                            .min_by_key(|(_, p)| p.started_at)
                            .map(|(&id, _)| id)
                    {
                        self.pending_votes.remove(&oldest_id);
                    }
                    self.pending_votes.insert(
                        req_id,
                        PendingQuorumRequest {
                            client_addr,
                            tx,
                            value_commitment,
                            bulletproof_672,
                            votes: Vec::new(),
                            signed_weight: 0,
                            votes_epoch,
                            started_at: now_inst,
                            last_retry: now_inst,
                        },
                    );
                }
                VerifyTask::PeerVote {
                    peer_addr,
                    request_id,
                    tx,
                    value_commitment,
                    bulletproof_672,
                    ..
                } => {
                    let mut waiters = self.in_flight_peer_votes.remove(&tx.id).unwrap_or_default();
                    if let Some(slot) = fast_path_slot(&tx) {
                        self.in_flight_sender_nonces.remove(&slot);
                    }
                    if !waiters.contains(&(peer_addr, request_id)) {
                        waiters.push((peer_addr, request_id));
                    }
                    if verdict.is_err() {
                        continue;
                    }
                    if self.verified_cache.len() >= 2048 {
                        self.verified_cache.clear();
                    }
                    self.verified_cache
                        .insert(tx.id, verified_key(&tx, &value_commitment));
                    if self.committee.is_none() {
                        continue;
                    }
                    let applied = self.ledger.finalized_txs.contains(&tx.id);
                    let min_fee_bits = self.fast_pay_min_fee_bits();
                    let votable = !applied
                        && validate_fast_transfer_state(
                            &self.chain,
                            &tx,
                            &value_commitment,
                            &bulletproof_672,
                            &self.ledger,
                            &mut self.non_equivocation_locks,
                            true,
                            min_fee_bits,
                            self.active_epoch,
                            xcr_state_transition::day_index(self.seal.last_seal_time_unix),
                            self.payment_guards.frozen_in(self.active_epoch),
                            self.payment_guards.frozen_stealth_in(self.active_epoch),
                        )
                        .is_ok();
                    if votable {
                        self.remember_locked_payment(&tx, value_commitment, &bulletproof_672);
                    }
                    if applied || votable {
                        let now_q = Instant::now();
                        for (wait_peer, wait_req_id) in waiters {
                            if self.push_vote_queue(
                                QueuedVote {
                                    reply_to: Some(wait_peer),
                                    request_id: wait_req_id,
                                    tx_id: tx.id,
                                },
                                now_q,
                            ) {
                                self.maybe_issue_relay_ack(
                                    wait_peer,
                                    xcr_ponc::RelayTrafficKind::FastPayment,
                                    1,
                                    &tx.id,
                                );
                            }
                        }
                    }
                }
            }
        }

        self.drain_verified_pool_spends()?;
        self.promote_pending_stealth_gossip();

        Ok(())
    }

    /// Flush the write-ahead log every 25 ms, and save the epoch state with it.
    pub(super) fn flush_log(&mut self) -> io::Result<()> {
        if self.stealth_disk_dirty
            && self.last_stealth_flush.elapsed() >= Duration::from_millis(500)
        {
            self.stealth_disk_dirty = false;
            self.last_stealth_flush = Instant::now();
            sync_stealth_files(&self.cfg.data_dir);
        }
        // Group-commit WAL durability flush every 25ms (eliminates per-tx fsync bottlenecks):
        if self.last_wal_flush.elapsed() >= Duration::from_millis(25) {
            self.last_wal_flush = Instant::now();
            self.ledger.flush_wal()?;
            let now_state = EpochStateSnapshot::capture(
                self.active_epoch,
                self.active_epoch_seed,
                &self.endurance_pool,
                self.unsettled_fee_bits,
                &self.committee,
                &self.validator_bundles,
            );
            if self.saved_epoch_state.as_ref() != Some(&now_state) {
                self.epoch_state_writer.save(now_state.clone());
                self.saved_epoch_state = Some(now_state);
            }
        }

        Ok(())
    }

    /// The periodic work, every 75 ms: retries, dialling, sync, mining, sealing, anti-entropy, gossip, and P2P self-update.
    pub(super) fn maintenance(&mut self) -> io::Result<Option<PathBuf>> {
        if self.last_maintenance.elapsed() >= Duration::from_millis(75) {
            self.last_maintenance = Instant::now();
            self.flush_private_relay(self.last_maintenance);
            self.flush_gossip_sketches(self.last_maintenance);
            if !self.rules.rules_at(self.active_epoch).median_seal_clock
                && self.seal.last_seal_time_unix > self.consensus_clock.current_mtp_unix
            {
                self.consensus_clock.current_mtp_unix = self.seal.last_seal_time_unix;
                self.consensus_clock.last_epoch = EpochId(self.active_epoch.0.saturating_sub(1));
                self.last_epoch_difficulty_q8 = None;
            }
            if self.last_reward_policy_check.elapsed() >= Duration::from_millis(500) {
                self.last_reward_policy_check = Instant::now();
                self.refresh_reward_pubkey();
            }
            self.check_peer_versions();
            self.dial_peers()?;
            self.drive_sync()?;
            self.tend_relay_rewards();
            self.drive_bft_dag();
            self.mine_and_seal()?;
            self.tend_handovers()?;
            self.gossip_peers()?;
            self.reconcile_and_retry()?;
            self.tend_contract_ops();
            if let Some(new_exe) = self.drive_self_update()? {
                return Ok(Some(new_exe));
            }
        }

        Ok(None)
    }

    /// Streams missing `32 KiB` binary chunks from peers and triggers atomic binary swap when ready.
    pub(super) fn drive_self_update(&mut self) -> io::Result<Option<PathBuf>> {
        let connected: Vec<(SocketAddr, u64)> = self
            .sessions
            .iter()
            .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
            .collect();
        for (peer_addr, req_msg) in self.swarm_updater.poll_swarm_requests(&connected) {
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer_addr, &req_msg);
        }

        if self.awaiting_initial_sync || self.wan_sync.peer.is_some() {
            return Ok(None);
        }
        // A release this node switched to that made seals or confirmations clearly slower is
        // put back by the node itself, before any new rule of its activates (§12).
        if let Some(why) = self
            .swarm_updater
            .health_rollback_due_with_peers(self.active_epoch.0, connected.len())
        {
            self.ledger.flush_wal()?;
            let previous = self.swarm_updater.roll_back_to_previous(&why)?;
            return Ok(Some(previous));
        }
        let wal_path = self.cfg.data_dir.join("credit.wal");
        self.swarm_updater
            .drive_safeguards(self.active_epoch.0, &wal_path);
        let peer_hellos: Vec<(u16, u16, u64)> =
            self.sessions.values().filter_map(|p| p.hello).collect();
        if let Some((staged_path, manifest)) =
            self.swarm_updater
                .ready_to_apply(self.active_epoch.0, &self.rules, &peer_hellos)
        {
            // A second swap of the same build would copy the new image over `<exe>.prev`.
            if crate::self_update::mainnet_build_already_staged(
                self.cfg.network,
                &self.cfg.data_dir,
                manifest.build_number,
            ) {
                return Ok(None);
            }
            eprintln!(
                "[self-update] Applying verified release {} (build {}) via P2P swarm...",
                manifest.version, manifest.build_number
            );
            self.ledger.flush_wal()?;
            let snap = EpochStateSnapshot::capture(
                self.active_epoch,
                self.active_epoch_seed,
                &self.endurance_pool,
                self.unsettled_fee_bits,
                &self.committee,
                &self.validator_bundles,
            );
            let _ = save_epoch_state(&self.cfg.data_dir, &snap);
            let first_new_rule = self
                .swarm_updater
                .first_new_rule_epoch(manifest.build_number);
            if let Err(e) = self.swarm_updater.arm_health_watch(
                manifest.build_number,
                self.active_epoch.0,
                first_new_rule,
            ) {
                eprintln!("[upgrade] could not write the health watch for the switch: {e}");
                return Err(e);
            }
            let new_exe = crate::self_update::stage_atomic_binary_swap(
                self.cfg.network,
                &self.cfg.data_dir,
                &staged_path,
                &manifest,
            )?;
            // Signature checks stay inside `stage_atomic_binary_swap`. Mainnet then waits.
            if !crate::self_update::exec_replaces_after_staged_release(self.cfg.network) {
                eprintln!(
                    "[self-update] Verified release {} (build {}) is staged at {}.",
                    manifest.version,
                    manifest.build_number,
                    new_exe.display()
                );
                eprintln!("[self-update] The operator must restart the node to run it.");
                return Ok(None);
            }
            return Ok(Some(new_exe));
        }
        Ok(None)
    }

    pub(super) fn on_post_epoch_sealed(&mut self, sealed_epoch: EpochId) {
        xcr_epoch_kernel::seal::record_seal_signals(
            &mut self.rules,
            sealed_epoch,
            &self.last_seal_shares,
        );
        let authors = super::seal_apply::seal_compute_by_author(&self.last_seal_shares);
        self.swarm_updater.on_epoch_sealed(
            sealed_epoch.0,
            &authors,
            self.ledger.release_keys_retired_at_epoch(),
        );
    }

    /// Pays out what has fallen due by `time_unix` in canonical [`xcr_epoch_kernel::DUE_CONTRACT_SWEEP_ORDER`]:
    /// cancellable sends whose window has passed, held payments that expired unclaimed (back to
    /// their senders), Safety Vault withdrawals that have matured, and milestone pledges' due
    /// tranches and refunds. `time_unix` is a seal's time, so every node pays out the same things
    /// at the same point in the order (`Boundary Audit P0.3`).
    pub(super) fn settle_due_contracts(&mut self, time_unix: u64) -> io::Result<()> {
        xcr_epoch_kernel::run_due_contract_sweep_order(time_unix, |step, t| match step {
            xcr_epoch_kernel::DueContractSweepStep::SettleDueCancellableSends => {
                if !self.ledger.cancellable_sends.is_empty() {
                    crate::cancellable_sends::settle_due_cancellable_sends(
                        &mut self.ledger,
                        self.rules.rules_at(self.active_epoch),
                        t,
                    )?;
                }
                Ok(())
            }
            xcr_epoch_kernel::DueContractSweepStep::RefundExpiredHeldPayments => {
                if !self.ledger.held_payments.is_empty() {
                    crate::held_payments::refund_expired_held_payments(
                        &self.chain,
                        &mut self.ledger,
                        t,
                    )?;
                }
                Ok(())
            }
            xcr_epoch_kernel::DueContractSweepStep::SettleMaturedVaultWithdrawals => {
                if !self.ledger.vaults.is_empty() {
                    crate::vault::settle_matured_vault_withdrawals(
                        &mut self.ledger,
                        t.saturating_mul(1_000),
                    )?;
                }
                Ok(())
            }
            xcr_epoch_kernel::DueContractSweepStep::SettleMilestonePledges => {
                if !self.ledger.milestone_pledges.is_empty() {
                    crate::contracts::settle_milestone_pledges(&mut self.ledger, t)?;
                }
                Ok(())
            }
        })
    }

    /// Re-send unacknowledged state gossip, and dial discovered peers.
    pub(super) fn dial_peers(&mut self) -> io::Result<()> {
        // 0. Send again any state gossip a peer hasn't acknowledged.
        for (peer, msg) in self.gossip_outbox.due(self.last_maintenance) {
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer, &msg);
        }

        // 1. Dial discovered DHT peers not yet connected (expiring unanswered handshakes and
        // unanswered cookie requests after 1.5s), applying exponential failure backoff and
        // evicting dead non-seed/non-anchor targets (`NODE-07`, `H-4`):
        let now_dial = Instant::now();
        let max_dial_failures = MAX_KNOWN_TARGETS.saturating_mul(2);
        let record_dial_failure = |dial_failures: &mut BTreeMap<SocketAddr, (u32, Instant)>,
                                   addr: SocketAddr| {
            if !dial_failures.contains_key(&addr)
                && dial_failures.len() >= max_dial_failures
                && let Some(oldest) = dial_failures
                    .iter()
                    .min_by_key(|(_, (_, t))| *t)
                    .map(|(&k, _)| k)
            {
                dial_failures.remove(&oldest);
            }
            let entry = dial_failures.entry(addr).or_insert((0, now_dial));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = now_dial;
        };
        self.pending_handshakes.retain(|addr, (_, t)| {
            if t.elapsed() < Duration::from_millis(1_500) {
                true
            } else {
                record_dial_failure(&mut self.dial_failures, *addr);
                false
            }
        });
        // H-4: Cookie requests only count as a dial failure once they actually time out without a
        // cookie reply (never double-counted on the initial send).
        let sessions = &self.sessions;
        let pending_handshakes = &self.pending_handshakes;
        let endpoint = &self.endpoint;
        let dial_failures = &mut self.dial_failures;
        self.cookie_requested_at.retain(|addr, t| {
            if sessions.contains_key(addr)
                || pending_handshakes.contains_key(addr)
                || endpoint.peer_cookie(addr).is_some()
            {
                return false;
            }
            if t.elapsed() < Duration::from_millis(1_500) {
                true
            } else {
                record_dial_failure(dial_failures, *addr);
                false
            }
        });
        self.poll_peer_discovery_refresh();
        let targets: Vec<SocketAddr> = self.known_targets.iter().copied().collect();
        // H-4: Pace outbound dialing to at most `MAX_DIALS_PER_TICK` peers per maintenance tick,
        // rotating fairly via `self.dial_cursor` so large target sets never burst-flood UDP.
        const MAX_DIALS_PER_TICK: usize = 8;
        if !targets.is_empty() {
            let total = targets.len();
            let start = self.dial_cursor % total;
            let mut dialed = 0usize;
            let mut examined = 0usize;
            for offset in 0..total {
                if dialed >= MAX_DIALS_PER_TICK {
                    break;
                }
                examined = offset + 1;
                let target_addr = targets[(start + offset) % total];
                if self.sessions.contains_key(&target_addr) {
                    self.dial_failures.remove(&target_addr);
                    self.cookie_requested_at.remove(&target_addr);
                    continue;
                }
                if self.cookie_requested_at.contains_key(&target_addr) {
                    continue;
                }
                if let Some(&(fails, last_try)) = self.dial_failures.get(&target_addr) {
                    let is_pinned = self.anchors.contains(&target_addr)
                        || self
                            .cfg
                            .seed_peers
                            .iter()
                            .any(|&s| xcr_p2p::canonical_peer_addr(s) == target_addr);
                    if !is_pinned && fails >= MAX_TARGET_DIAL_FAILURES {
                        self.known_targets.remove(&target_addr);
                        self.dial_failures.remove(&target_addr);
                        continue;
                    }
                    let backoff = Duration::from_secs(1u64 << fails.min(5));
                    if now_dial.saturating_duration_since(last_try) < backoff {
                        continue;
                    }
                }
                if target_addr != self.actual_bind
                    && self.endpoint.can_dial(&target_addr)
                    && peer_subnet_admission_allowed(
                        target_addr,
                        self.sessions.keys(),
                        &self.cfg.seed_peers,
                    )
                    && !self.pending_handshakes.contains_key(&target_addr)
                    && !self.inbound_handshakes.contains(&target_addr, now_dial)
                    && !self.hello_backoff.contains_key(&target_addr)
                {
                    let had_cookie = self.endpoint.peer_cookie(&target_addr).is_some();
                    let _ = initiate_handshake(
                        &mut self.endpoint,
                        &self.identity,
                        self.inbound_handshakes.network_id(),
                        target_addr,
                        &mut self.pending_handshakes,
                        &mut self.handshake_counter,
                    );
                    dialed += 1;
                    if !had_cookie {
                        if !self.cookie_requested_at.contains_key(&target_addr)
                            && self.cookie_requested_at.len() >= MAX_KNOWN_TARGETS
                            && let Some(oldest) = self
                                .cookie_requested_at
                                .iter()
                                .min_by_key(|(_, t)| **t)
                                .map(|(&k, _)| k)
                        {
                            self.cookie_requested_at.remove(&oldest);
                        }
                        self.cookie_requested_at.insert(target_addr, now_dial);
                    }
                }
            }
            self.dial_cursor = (start + examined) % total;
        }

        Ok(())
    }

    /// Keep catch-up sync moving: re-ask for late pages, and give up on stalled peers.
    pub(super) fn drive_sync(&mut self) -> io::Result<()> {
        // 2. Retry in-flight `<1,200B` WAN sync cursor, and quarantine stalled/outdated sync peers:
        if let (Some(stalled_peer), Some(last_prog)) =
            (self.wan_sync.peer, self.wan_sync.last_progress_at)
            && last_prog.elapsed() >= Duration::from_millis(2_000)
        {
            // Try the next peer; initial sync only gives up (below) once no untried peer is left.
            // During live catch-up under transient jitter, rotate away briefly instead of locking
            // out all peers for 120s (invalid/uncertified sync streams still get the full 120s ban).
            if self.awaiting_initial_sync {
                self.record_failed_sync_peer(stalled_peer, Instant::now());
            } else {
                self.back_off_sync_peer(stalled_peer, Duration::from_secs(5));
            }
            self.wan_sync = InFlightWanSync::default();
        }
        if self.awaiting_initial_sync {
            if self.wan_sync.peer.is_none()
                && let Some(&first_peer) = self.sessions.iter().find_map(|(addr, p)| {
                    (p.hello.is_some()
                        && !self
                            .failed_sync_peers
                            .get(addr)
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(120)))
                    .then_some(addr)
                })
            {
                self.wan_sync.begin(first_peer);
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    first_peer,
                    &P2pMessage::SyncChunkRequest {
                        snapshot_id: 0,
                        page: 0,
                    },
                );
            } else if self.boot_instant.elapsed() >= Duration::from_millis(1_500)
                && self.wan_sync.peer.is_none()
            {
                // Every peer was tried, and none answered with a snapshot (at start-up, before
                // Epoch 0 is sealed, none has one). Those peers are no worse for it: left set
                // aside, none of them could bring this node back for two minutes if it then
                // found itself behind them, or on another Epoch 0 seal than theirs.
                self.awaiting_initial_sync = false;
                self.failed_sync_peers.clear();
            }
        }
        if self.wan_sync.peer.is_some() {
            let eligible = self.eligible_sync_peers();
            for (target_peer, request) in self
                .wan_sync
                .requests_due_multi_peer(Instant::now(), &eligible)
            {
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    target_peer,
                    &request,
                );
            }
        }

        Ok(())
    }
}
