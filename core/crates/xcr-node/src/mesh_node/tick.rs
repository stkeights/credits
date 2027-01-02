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

//! One turn of the node's main loop and its housekeeping: verified work, log flushes, self-update, due contracts, dialing and sync.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Fast-pay vote admission routes through
//!   `xcr_state_transition::tx_driver::admit_and_persist_fast_pay_vote` and due-contract sweep
//!   order delegates to `xcr_epoch_kernel::run_due_contract_sweep_order`; this module retains the
//!   live async/socket/timer event-loop orchestration.

use super::*;

impl NodeState {
    /// One pass of the event loop: finish verified work, flush the log, run the periodic
    /// maintenance, sign queued votes, then handle at most one incoming packet.
    pub(super) fn step(&mut self) -> io::Result<Flow> {
        self.drain_verified_work()?;

        let now_step = Instant::now();
        self.flush_private_relay(now_step);
        self.flush_gossip_sketches(now_step);
        for evt in self.peers.alt_transports.poll_inbound() {
            if let alt_transports::AltInboundEvent::PeerLocatorRecord {
                record_bytes,
                newly_updated: true,
                ..
            } = evt
                && !self.peers.sessions.is_empty()
            {
                broadcast_reliable(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    &mut self.peers.gossip_outbox,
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

        if self.check_mainnet_cutover_at(current_unix_secs())? {
            return Ok(Flow::MainnetCutover);
        }

        if let Some(new_exe) = self.maintenance()? {
            return Ok(Flow::UpgradeRestart(new_exe));
        }

        self.sign_votes()?;
        self.flush_log()?;

        match self.recv_one()? {
            Some((src, frame)) => self.dispatch_frame(src, frame),
            None => Ok(Flow::Continue),
        }
    }

    /// Checks whether `TestnetBeta` has crossed `MAINNET_GENESIS_UNIX` (`2027-01-01T00:00:00Z`)
    /// with automatic cutover enabled (`[CRIT-1]`). When triggered, flushes WAL, stealth files,
    /// and `epoch_state.bin` synchronously and stops background pollers before returning `Ok(true)`.
    pub(super) fn check_mainnet_cutover_at(&mut self, now_unix: u64) -> io::Result<bool> {
        if !should_cutover_to_mainnet(
            self.config.cfg.network,
            self.config.auto_cutover_to_mainnet,
            now_unix,
        ) {
            return Ok(false);
        }
        crate::logging::log_event(
            crate::logging::LogLevel::Info,
            "CUTOVER",
            &format!(
                "Mainnet genesis reached ({MAINNET_GENESIS_ISO8601}); cleanly flushing TestnetBeta state for Mainnet cutover."
            ),
        );
        self.consensus.btc_poll_stop.store(true, Ordering::Relaxed);
        let _ = self.durability.ledger.flush_pending_group_commit()?;
        self.durability.ledger.flush_wal()?;
        sync_stealth_files(&self.config.cfg.data_dir)?;
        let snap = EpochStateSnapshot::capture(
            self.consensus.active_epoch,
            self.consensus.active_epoch_seed,
            &self.consensus.endurance_pool,
            self.settlement.unsettled_fee_bits,
            &self.consensus.committee,
            &self.consensus.validator_bundles,
        );
        self.durability.save_epoch_state_sync(snap)?;
        Ok(true)
    }

    /// Reads and applies waiting datagrams on the dedicated loopback admin socket (`NODE-H1`) and
    /// drains EVERY waiting priority committee packet first (`endpoint.drain_pending_packets(64)`,
    /// `[S3-02]`, `[S3-14]`) so volumetric floods can never starve consensus BFT traffic.
    fn drain_waiting_datagrams(&mut self) -> io::Result<Flow> {
        match self.drain_admin_datagrams()? {
            Flow::Continue => {}
            other => return Ok(other),
        }
        let prioritized = self.peers.endpoint.drain_pending_packets(64);
        if !prioritized.is_empty() {
            for (src, pkt) in prioritized {
                match self.dispatch_frame(src, pkt.frame)? {
                    Flow::Continue => {}
                    other => return Ok(other),
                }
            }
            return Ok(Flow::Continue);
        }
        for _ in 0..64 {
            if !self.peers.endpoint.has_pending_datagram() {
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

    /// Drains up to 32 waiting datagrams from the dedicated loopback-only admin UDP socket
    /// (`NODE-H1`). Only `ChannelTag::ClientRpcRequest` frames from loopback peers are accepted.
    fn drain_admin_datagrams(&mut self) -> io::Result<Flow> {
        if self.peers.admin_endpoint.is_none() {
            return Ok(Flow::Continue);
        }
        let now = Instant::now();
        self.peers
            .admin_rpc_clients
            .retain(|_, seen| now.saturating_duration_since(*seen) < Duration::from_secs(120));
        let mut packets = Vec::new();
        if let Some(ep) = self.peers.admin_endpoint.as_mut() {
            for (src, pkt) in ep.drain_pending_packets(32) {
                packets.push((src, pkt.frame));
            }
            while packets.len() < 32 && ep.has_pending_datagram() {
                match ep.recv_packet() {
                    Ok((src, pkt)) => packets.push((src, pkt.frame)),
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut =>
                    {
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        for (src, frame) in packets {
            if frame.channel != ChannelTag::ClientRpcRequest {
                continue;
            }
            if !self.peers.admin_rpc_clients.contains_key(&src)
                && self.peers.admin_rpc_clients.len() >= 256
                && let Some(oldest) = self
                    .peers
                    .admin_rpc_clients
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(&k, _)| k)
            {
                self.peers.admin_rpc_clients.remove(&oldest);
            }
            self.peers.admin_rpc_clients.insert(src, now);
            self.peers.active_rpc_target = RpcReplyTarget::AdminSocket;
            let res = self.on_client_rpc(src, frame);
            self.peers.active_rpc_target = RpcReplyTarget::UnauthenticatedUdp;
            match res? {
                Flow::Continue => {}
                other => return Ok(other),
            }
        }
        Ok(Flow::Continue)
    }

    fn recv_one(&mut self) -> io::Result<Option<(SocketAddr, WireFrame)>> {
        match self.peers.endpoint.recv_packet() {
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
        if frame.channel == ChannelTag::ClientRpcRequest {
            self.peers.admin_rpc_clients.remove(&src);
        }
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
        while let Ok((completed_task, verdict)) = self.settlement.bp_pool.done_rx.try_recv() {
            match completed_task {
                VerifyTask::ClientFastPay {
                    client_addr,
                    tx,
                    value_commitment,
                    bulletproof_672,
                    ..
                } => {
                    self.settlement.in_flight_client_txs.remove(&tx.id);
                    if let Some(slot) = fast_path_slot(&tx) {
                        self.settlement.in_flight_sender_nonces.remove(&slot);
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
                                new_state_root: self.durability.ledger.state_merkle_root(),
                                message: reason.to_string(),
                            },
                        );
                        continue;
                    }
                    if self.settlement.verified_cache.len() >= 2048 {
                        self.settlement.verified_cache.clear();
                    }
                    self.settlement.verified_cache.insert(
                        tx.id,
                        verified_key(&tx, &value_commitment, &bulletproof_672),
                    );

                    if self.durability.ledger.finalized_txs.contains(&tx.id) {
                        let fs = crate::charge_split(
                            self.config
                                .rules
                                .rules_at(self.consensus.active_epoch)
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
                                new_state_root: self.durability.ledger.state_merkle_root(),
                                message: "already finalized (idempotent receipt)".to_owned(),
                            },
                        );
                        continue;
                    }
                    let Some(comm) = &self.consensus.committee else {
                        let _ = self.send_rpc_reply_budgeted(
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: false,
                                tx_id: tx.id,
                                finality_latency_ms: 0,
                                fee_worker: Amount::ZERO,
                                fee_burned: Amount::ZERO,
                                new_state_root: self.durability.ledger.state_merkle_root(),
                                message: "mesh quorum still bootstrapping".to_owned(),
                            },
                        );
                        continue;
                    };
                    let votes_itself = comm.get_member(&self.identity.local_address).is_some();
                    let votes_epoch = comm.epoch;
                    let has_peers = comm
                        .members()
                        .iter()
                        .any(|m| m.address != self.identity.local_address);
                    let persisted = match self.admit_and_persist_fast_pay_vote(
                        &tx,
                        &value_commitment,
                        &bulletproof_672,
                        true,
                        |tx_id| *tx_id,
                    ) {
                        Ok(v) => v,
                        Err(reason) => {
                            let _ = self.send_rpc_reply_budgeted(
                                client_addr,
                                &NodeRpcResponse::FastPayReceipt {
                                    accepted: false,
                                    tx_id: tx.id,
                                    finality_latency_ms: 0,
                                    fee_worker: Amount::ZERO,
                                    fee_burned: Amount::ZERO,
                                    new_state_root: self.durability.ledger.state_merkle_root(),
                                    message: reason.to_string(),
                                },
                            );
                            continue;
                        }
                    };
                    let req_id = self.settlement.next_vote_req_id;
                    self.settlement.next_vote_req_id += 1;
                    let now_inst = Instant::now();
                    // Our own vote is a real signature like everyone else's (§3.3): queue it
                    // for the next batch instead of counting our weight unsigned.
                    if votes_itself {
                        let _ = self.push_vote_queue(
                            QueuedVote {
                                reply_to: None,
                                request_id: req_id,
                                tx_id: persisted.into_signed_vote(),
                            },
                            now_inst,
                        );
                    }
                    if has_peers {
                        // NODE-H5: Route local fast-pay vote requests through Dandelion++
                        // single-hop private relay before fluffing to the full committee.
                        self.relay_local_gossip(
                            tx.id,
                            P2pMessage::QuorumVoteRequest {
                                request_id: req_id,
                                tx: tx.clone(),
                                value_commitment,
                                bulletproof_672: bulletproof_672.clone(),
                            },
                        );
                    }
                    const MAX_PENDING_VOTES: usize = 4_096;
                    if self.settlement.pending_votes.len() >= MAX_PENDING_VOTES
                        && let Some(oldest_id) = self
                            .settlement
                            .pending_votes
                            .iter()
                            .min_by_key(|(_, p)| p.started_at)
                            .map(|(&id, _)| id)
                    {
                        self.settlement.pending_votes.remove(&oldest_id);
                    }
                    self.settlement.pending_votes.insert(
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
                    let mut waiters = self
                        .settlement
                        .in_flight_peer_votes
                        .remove(&tx.id)
                        .unwrap_or_default();
                    if let Some(slot) = fast_path_slot(&tx) {
                        self.settlement.in_flight_sender_nonces.remove(&slot);
                    }
                    if !waiters.contains(&(peer_addr, request_id)) {
                        waiters.push((peer_addr, request_id));
                    }
                    if verdict.is_err() {
                        self.record_peer_misbehavior(peer_addr, 2);
                        continue;
                    }
                    if self.settlement.verified_cache.len() >= 2048 {
                        self.settlement.verified_cache.clear();
                    }
                    self.settlement.verified_cache.insert(
                        tx.id,
                        verified_key(&tx, &value_commitment, &bulletproof_672),
                    );
                    let votes_itself = self
                        .consensus
                        .committee
                        .as_ref()
                        .is_some_and(|c| c.get_member(&self.identity.local_address).is_some());
                    if !votes_itself {
                        continue;
                    }
                    let applied = self.durability.ledger.finalized_txs.contains(&tx.id);
                    let admitted_tx_id = if applied {
                        // [11 HIGH-07]: Verify canonical tx digest & expiry before re-issuing a
                        // quorum vote for an already-finalized transaction, and NEVER issue new
                        // EdgeRelay receipts for already-finalized txs.
                        (tx.id == xcr_consensus::tx_signing_digest_for_tx(&self.config.chain, &tx)
                            && tx.check_expiry_at(self.consensus.active_epoch).is_ok())
                        .then_some(tx.id)
                    } else {
                        self.admit_and_persist_fast_pay_vote(
                            &tx,
                            &value_commitment,
                            &bulletproof_672,
                            true,
                            |tx_id| *tx_id,
                        )
                        .ok()
                        .map(|persisted| persisted.into_signed_vote())
                    };
                    if let Some(vote_tx_id) = admitted_tx_id {
                        let now_q = Instant::now();
                        for (wait_peer, wait_req_id) in waiters {
                            if self.push_vote_queue(
                                QueuedVote {
                                    reply_to: Some(wait_peer),
                                    request_id: wait_req_id,
                                    tx_id: vote_tx_id,
                                },
                                now_q,
                            ) && !applied
                            {
                                self.maybe_issue_relay_ack(
                                    wait_peer,
                                    xcr_ponc::RelayTrafficKind::FastPayment,
                                    1,
                                    &vote_tx_id,
                                );
                            }
                        }
                    }
                }
            }
        }

        while let Ok(ponc_res) = self.settlement.bp_pool.ponc_done_rx.try_recv() {
            self.on_verified_ponc_share(ponc_res);
        }
        // [HI-25]: Drain off-loop `GossipZkFoldBatchProof` Suite-0x02 STARK verifications.
        const MAX_ZK_BATCH_PROOFS: usize = 64;
        while let Ok(zk_res) = self.settlement.bp_pool.zk_fold_done_rx.try_recv() {
            self.consensus
                .in_flight_zk_fold_proofs
                .remove(&zk_res.digest);
            if !zk_res.valid {
                self.record_peer_misbehavior(zk_res.src, 2);
                continue;
            }
            if zk_res.proof.epoch != self.consensus.active_epoch
                || zk_res.proof.epoch_seed != self.consensus.active_epoch_seed
                || self.consensus.zk_batch_proofs.contains_key(&zk_res.digest)
            {
                continue;
            }
            if self.consensus.zk_batch_proofs.len() >= MAX_ZK_BATCH_PROOFS
                && let Some(oldest) = self.consensus.zk_batch_proofs.keys().next().copied()
            {
                self.consensus.zk_batch_proofs.remove(&oldest);
            }
            self.consensus
                .zk_batch_proofs
                .insert(zk_res.digest, zk_res.proof.clone());
            broadcast_reliable(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                &mut self.peers.gossip_outbox,
                Some(zk_res.src),
                &P2pMessage::GossipZkFoldBatchProof {
                    proof: zk_res.proof,
                },
            );
        }
        for (client_addr, omr_resp) in self.settlement.drain_ready_omr_digests() {
            let _ = self.send_rpc_reply_budgeted(client_addr, &omr_resp);
        }
        self.drain_verified_pool_spends()?;
        self.promote_pending_stealth_gossip();

        Ok(())
    }

    /// Flushes the batched WAL group-commit buffer every 25 ms (or 256 records / 2 MiB /
    /// immediately when idle with waiting client receipts, `[S3-05]`), flushes WAL STRICTLY BEFORE
    /// syncing dirty stealth files (`Item 11`), releases waiting `FastPayReceipt`s ONLY after
    /// `sync_data()` confirms durability (failing closed on WAL error), and snapshots epoch state.
    pub(super) fn flush_log(&mut self) -> io::Result<()> {
        let (due, periodic_due) = self
            .durability
            .is_flush_due(self.peers.endpoint.has_pending_datagram());
        if due {
            let replies = self
                .durability
                .flush_wal_before_stealth(&self.config.cfg.data_dir, true)?;
            for (client_addr, reply) in replies {
                let _ = self.send_rpc_reply_budgeted(client_addr, &reply);
            }
            if periodic_due {
                let now_state = EpochStateSnapshot::capture(
                    self.consensus.active_epoch,
                    self.consensus.active_epoch_seed,
                    &self.consensus.endurance_pool,
                    self.settlement.unsettled_fee_bits,
                    &self.consensus.committee,
                    &self.consensus.validator_bundles,
                );
                self.durability.save_epoch_state_if_changed(now_state);
            }
        }

        Ok(())
    }

    /// The periodic work, every 75 ms: retries, dialling, sync, mining, sealing, anti-entropy, gossip, and P2P self-update.
    pub(super) fn maintenance(&mut self) -> io::Result<Option<PathBuf>> {
        if self.peers.last_maintenance.elapsed() >= Duration::from_millis(75) {
            self.peers.last_maintenance = Instant::now();
            self.durability.drain_ready_recursive_checkpoints();
            let _ = self.drain_stealth_sidecar_compaction();
            self.flush_private_relay(self.peers.last_maintenance);
            self.flush_gossip_sketches(self.peers.last_maintenance);
            if !self
                .config
                .rules
                .rules_at(self.consensus.active_epoch)
                .median_seal_clock
                && self.consensus.seal.last_seal_time_unix
                    > self.consensus.consensus_clock.current_mtp_unix
            {
                self.consensus.consensus_clock.current_mtp_unix =
                    self.consensus.seal.last_seal_time_unix;
                self.consensus.consensus_clock.last_epoch =
                    EpochId(self.consensus.active_epoch.0.saturating_sub(1));
            }
            if self.identity.last_reward_policy_check.elapsed() >= Duration::from_millis(500) {
                self.identity.last_reward_policy_check = Instant::now();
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
            self.maybe_publish_local_telemetry(self.peers.last_maintenance);
            if let Some(new_exe) = self.drive_self_update()? {
                return Ok(Some(new_exe));
            }
        }

        Ok(None)
    }

    /// Streams missing `32 KiB` binary chunks from peers and triggers sealed 5-gate
    /// [`crate::self_update::MaySwapBinary`] atomic binary swap when ready (`C-27`, `BI-H01`,
    /// `NODE-H4`).
    pub(super) fn drive_self_update(&mut self) -> io::Result<Option<PathBuf>> {
        let estimated_nodes = self.estimate_network_nodes();
        self.updater
            .swarm_updater
            .set_estimated_network_nodes(estimated_nodes);
        let connected: Vec<(SocketAddr, u64)> = if self.peers.sessions.is_empty() {
            Vec::new()
        } else {
            self.peers
                .sessions
                .iter()
                .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
                .collect()
        };
        // Always poll `poll_swarm_requests` even when `connected.is_empty()` so an in-flight
        // HTTPS fallback download keeps progressing if P2P peers drop temporarily.
        let swarm_requests = self.updater.swarm_updater.poll_swarm_requests(&connected);
        if !connected.is_empty() {
            for (peer_addr, req_msg) in swarm_requests {
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    peer_addr,
                    &req_msg,
                );
            }
        }

        // Always drive background preflight/shadow safeguards even during `awaiting_initial_sync`
        // so nodes wedged on a sync bug can still verify updates; only defer active binary swap
        // while a `wan_sync` SST import stream is actively mid-flight.
        let wal_path = self.config.cfg.data_dir.join("credit.wal");
        self.updater
            .swarm_updater
            .drive_safeguards(self.consensus.active_epoch.0, &wal_path);
        if self.peers.wan_sync.peer.is_some() {
            return Ok(None);
        }
        // [NODE-H4]: Back off 30s after a transient self-update I/O error rather than crashing
        // `NodeState::step()` and halting consensus!
        if self
            .updater
            .last_self_update_error
            .is_some_and(|t| t.elapsed() < Duration::from_secs(30))
        {
            return Ok(None);
        }
        // A release this node switched to that made seals or confirmations clearly slower is
        // put back by the node itself, before any new rule of its activates (§12).
        if let Some(why) = self
            .updater
            .swarm_updater
            .health_rollback_due_with_peers(self.consensus.active_epoch.0, connected.len())
        {
            let _ = self.durability.ledger.flush_pending_group_commit()?;
            self.durability.ledger.flush_wal()?;
            match self.updater.swarm_updater.roll_back_to_previous(&why) {
                Ok(previous) => return Ok(Some(previous)),
                Err(e) => {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Error,
                        "self-update",
                        &format!("health rollback failed (will retry in 30s): {e}"),
                    );
                    self.updater.last_self_update_error = Some(Instant::now());
                    return Ok(None);
                }
            }
        }
        if self.durability.pending_wal_compaction && !self.updater.swarm_updater.shadow_running() {
            if let Err(e) = self.durability.ledger.compact_checkpoint_streaming() {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "seal",
                    &format!(
                        "deferred streaming WAL compaction failed at epoch {}: {e}",
                        self.consensus.active_epoch.0
                    ),
                );
                return Err(e);
            }
            self.durability.pending_wal_compaction = false;
        }
        let peer_hellos: Vec<(u16, u16, u64)> = self
            .peers
            .sessions
            .values()
            .filter_map(|p| p.hello)
            .collect();
        if let Some((_staged_path, manifest, token)) =
            self.updater.swarm_updater.ready_to_apply_authorized(
                self.consensus.active_epoch.0,
                &self.config.rules,
                &peer_hellos,
            )
        {
            // A second swap of the same build would copy the new image over `<exe>.prev`.
            if crate::self_update::mainnet_build_already_staged(
                self.config.cfg.network,
                &self.config.cfg.data_dir,
                manifest.build_number,
            ) {
                return Ok(None);
            }
            crate::logging::log_event(
                crate::logging::LogLevel::Info,
                "self-update",
                &format!(
                    "Applying verified release {} (build {}) via sealed 5-gate P2P swarm...",
                    manifest.version, manifest.build_number
                ),
            );
            let _ = self.durability.ledger.flush_pending_group_commit()?;
            self.durability.ledger.flush_wal()?;
            let snap = EpochStateSnapshot::capture(
                self.consensus.active_epoch,
                self.consensus.active_epoch_seed,
                &self.consensus.endurance_pool,
                self.settlement.unsettled_fee_bits,
                &self.consensus.committee,
                &self.consensus.validator_bundles,
            );
            if let Err(e) = self.durability.save_epoch_state_sync(snap) {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "upgrade",
                    &format!(
                        "could not flush epoch_state.bin before swap (will retry in 30s): {e}"
                    ),
                );
                self.updater.last_self_update_error = Some(Instant::now());
                return Ok(None);
            }
            let first_new_rule = self
                .updater
                .swarm_updater
                .first_new_rule_epoch(manifest.build_number);
            if let Err(e) = self.updater.swarm_updater.arm_health_watch(
                manifest.build_number,
                self.consensus.active_epoch.0,
                first_new_rule,
            ) {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "upgrade",
                    &format!(
                        "could not write the health watch for the switch (will retry in 30s): {e}"
                    ),
                );
                self.updater.last_self_update_error = Some(Instant::now());
                return Ok(None);
            }
            let new_exe = match crate::self_update::swap_authorized_binary(
                &token,
                self.config.cfg.network,
                &self.config.cfg.data_dir,
                &manifest,
            ) {
                Ok(path) => path,
                Err(e) => {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Error,
                        "self-update",
                        &format!(
                            "authorized binary swap failed for build {} (will retry in 30s): {e}",
                            manifest.build_number
                        ),
                    );
                    self.updater.last_self_update_error = Some(Instant::now());
                    return Ok(None);
                }
            };
            self.updater.last_self_update_error = None;
            // All 5 `xcr-protocol` pre-swap gates are verified by `MaySwapBinary`. Mainnet waits
            // for operator restart after staging.
            if !crate::self_update::exec_replaces_after_staged_release(self.config.cfg.network) {
                crate::logging::log_event(
                    crate::logging::LogLevel::Info,
                    "self-update",
                    &format!(
                        "Verified release {} (build {}) is staged at {}.",
                        manifest.version,
                        manifest.build_number,
                        new_exe.display()
                    ),
                );
                crate::logging::log_event(
                    crate::logging::LogLevel::Info,
                    "self-update",
                    "The operator must restart the node to run it.",
                );
                return Ok(None);
            }
            return Ok(Some(new_exe));
        }
        Ok(None)
    }

    pub(super) fn on_post_epoch_sealed(&mut self, sealed_epoch: EpochId) {
        self.peers.sync_kademlia_epoch(self.consensus.active_epoch);
        xcr_epoch_kernel::seal::record_seal_signals(
            &mut self.config.rules,
            sealed_epoch,
            &self.consensus.last_seal_shares,
        );
        // [C-C04] / [S2-4.1]: Feed real verified sealed compute shares (including
        // `share.release_digest`) into `on_epoch_sealed_from_shares` so `NodeSwarmUpdater` records
        // active compute authors and release digest work (eliminates the Phase-2 `NotAComputeNode`
        // self-update deadlock!).
        let sealed_share_works: Vec<crate::self_update::SealedShareWork> = self
            .consensus
            .last_seal_shares
            .iter()
            .map(|(share, _, _)| {
                crate::self_update::SealedShareWork::from_compute_share(share, share.release_digest)
            })
            .collect();
        let _ = self.updater.swarm_updater.on_epoch_sealed_from_shares(
            sealed_epoch.0,
            sealed_share_works,
            &[],
            self.durability.ledger.release_keys_retired_at_epoch(),
        );
        // [EX-07]: Compact authority policy rotations into a full-proof seal-anchored checkpoint
        // once the active rotation tail reaches the compaction threshold (`>= 32`). Never call
        // `compact_and_anchor_authority_chain_pruned` until consensus embeds verified `XCRC`
        // commitments on-chain so Rotation #32 never wipes `proof_rotations` or bricks restarts!
        const AUTHORITY_CHAIN_COMPACTION_THRESHOLD: u64 = 32;
        let uncompacted_rotations = self
            .updater
            .swarm_updater
            .authority_chain_total_rotations()
            .saturating_sub(
                self.updater
                    .swarm_updater
                    .authority_chain_checkpoint()
                    .compacted_rotations,
            );
        if uncompacted_rotations >= AUTHORITY_CHAIN_COMPACTION_THRESHOLD
            && let Some(last_link) = self.durability.seal_chain.last()
        {
            let seal_hash = self.durability.seal_chain.last_seal_id_raw(last_link);
            if let Err(err) = self
                .updater
                .swarm_updater
                .compact_and_anchor_authority_chain(seal_hash)
            {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "self-update",
                    &format!(
                        "failed to compact release authority chain at epoch {}: {err}",
                        sealed_epoch.0
                    ),
                );
            }
        }
        // [S4-06] / [DA-C3 F-05] / [RC-CORE-2-01]: Persist ready Suite-0x04 recursive checkpoint
        // anchors and compact historical seal links strictly behind verified anchors. If historical
        // links remain compactable behind a consensus-committed `trusted_rpo_committee_roots` entry
        // that is not yet anchored locally, rotate across established authenticated (`Hello`-
        // completed) peers and track the bounded in-flight request so unsolicited replies are
        // rejected in `O(1)`.
        self.durability.drain_ready_recursive_checkpoints();
        const MAX_PENDING_RECURSIVE_CP_REQS: usize = 64;
        const RECURSIVE_CP_REQ_TTL: Duration = Duration::from_secs(30);
        let now_rc = Instant::now();
        self.peers
            .pending_recursive_checkpoint_reqs
            .retain(|_, sent_at| now_rc.saturating_duration_since(*sent_at) < RECURSIVE_CP_REQ_TTL);
        if let Some((&rpo_ep, _)) = self
            .durability
            .trusted_rpo_committee_roots
            .iter()
            .next_back()
            && self
                .durability
                .seal_chain
                .find_recursive_checkpoint_anchor(rpo_ep.0, None)
                .is_none()
            && self
                .durability
                .seal_chain
                .has_compactable_links_before(rpo_ep.0.saturating_add(1), true)
        {
            let greeted: Vec<SocketAddr> = self
                .peers
                .sessions
                .iter()
                .filter_map(|(&addr, p)| p.hello.is_some().then_some(addr))
                .collect();
            if !greeted.is_empty() {
                let idx = self.peers.recursive_checkpoint_peer_cursor % greeted.len();
                self.peers.recursive_checkpoint_peer_cursor =
                    self.peers.recursive_checkpoint_peer_cursor.wrapping_add(1);
                let peer = greeted[idx];
                if !self
                    .peers
                    .pending_recursive_checkpoint_reqs
                    .contains_key(&(peer, rpo_ep.0))
                    && self.peers.pending_recursive_checkpoint_reqs.len()
                        < MAX_PENDING_RECURSIVE_CP_REQS
                    && let Ok(payload) = (NodeRpcRequest::GetRecursiveCheckpoint {
                        from_epoch: rpo_ep.0,
                        to_epoch: None,
                    })
                    .try_encode()
                {
                    self.peers
                        .pending_recursive_checkpoint_reqs
                        .insert((peer, rpo_ep.0), now_rc);
                    let _ = self.peers.endpoint.send_1rtt_raw(
                        peer,
                        ChannelTag::ClientRpcRequest,
                        &payload,
                    );
                }
            }
        }
        // [S4-08]: Refresh estimated live network scale for swarm HTTPS wave staggering.
        let estimated_nodes = self.estimate_network_nodes();
        self.updater
            .swarm_updater
            .set_estimated_network_nodes(estimated_nodes);
        // [S1-04] / [S4-10] / [DA-C3 F-06]: Prune spent stealth memos & V3 metadata from RAM
        // and stream-compact bloated stealth sidecar/directory files online.
        self.prune_spent_stealth_sidecars();
        self.maybe_compact_stealth_sidecars_online();
    }

    /// Pays out what has fallen due by `time_unix` in canonical [`xcr_epoch_kernel::DUE_CONTRACT_SWEEP_ORDER`]:
    /// cancellable sends whose window has passed, held payments that expired unclaimed (back to
    /// their senders), Safety Vault withdrawals that have matured, and milestone pledges' due
    /// tranches and refunds. `time_unix` is a seal's time, so every node pays out the same things
    /// at the same point in the order (`Boundary Audit P0.3`).
    pub(super) fn settle_due_contracts(&mut self, time_unix: u64) -> io::Result<()> {
        xcr_epoch_kernel::run_due_contract_sweep_order(time_unix, |step, t| -> io::Result<()> {
            match step {
                xcr_epoch_kernel::DueContractSweepStep::SettleDueCancellableSends => {
                    if !self.durability.ledger.cancellable_sends.is_empty() {
                        crate::cancellable_sends::settle_due_cancellable_sends(
                            &mut self.durability.ledger,
                            self.config.rules.rules_at(self.consensus.active_epoch),
                            t,
                        )?;
                    }
                    Ok(())
                }
                xcr_epoch_kernel::DueContractSweepStep::RefundExpiredHeldPayments => {
                    if !self.durability.ledger.held_payments.is_empty() {
                        crate::held_payments::refund_expired_held_payments(
                            &self.config.chain,
                            &mut self.durability.ledger,
                            t,
                        )?;
                    }
                    Ok(())
                }
                xcr_epoch_kernel::DueContractSweepStep::SettleMaturedVaultWithdrawals => {
                    if !self.durability.ledger.vaults.is_empty() {
                        crate::vault::settle_matured_vault_withdrawals(
                            &mut self.durability.ledger,
                            t.saturating_mul(1_000),
                        )?;
                    }
                    Ok(())
                }
                xcr_epoch_kernel::DueContractSweepStep::SettleMilestonePledges => {
                    if !self.durability.ledger.milestone_pledges.is_empty() {
                        crate::contracts::settle_milestone_pledges(&mut self.durability.ledger, t)?;
                    }
                    Ok(())
                }
            }
        })?;
        // [C-18]: Deterministically sweep expired escrowed swap offers back to their makers on
        // every epoch seal at canonical `time_unix` so funds can never be permanently locked.
        if !self.durability.ledger.swap_offers.is_empty() {
            let _ = crate::contracts::swaps::sweep_expired_swap_offers(
                &mut self.durability.ledger,
                &mut self.settlement.unsettled_fee_bits,
                time_unix,
            )?;
        }
        Ok(())
    }

    /// Re-send unacknowledged state gossip, and dial discovered peers.
    pub(super) fn dial_peers(&mut self) -> io::Result<()> {
        // 0. Send again any state gossip a peer hasn't acknowledged.
        for (peer, msg) in self.peers.gossip_outbox.due(self.peers.last_maintenance) {
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                peer,
                &msg,
            );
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
        self.peers.pending_handshakes.retain(|addr, (_, t)| {
            if t.elapsed() < Duration::from_millis(1_500) {
                true
            } else {
                record_dial_failure(&mut self.peers.dial_failures, *addr);
                false
            }
        });
        let default_v4_ttl = if self.identity.agile_identity.scheme() == SignatureScheme::SlhDsa256s
        {
            xcr_p2p::INBOUND_HANDSHAKE_TTL_SLH_DSA
        } else {
            Duration::from_millis(3_000)
        };
        self.peers.pending_handshakes_v4.retain(|addr, pending| {
            let ttl = pending
                .chosen_suite
                .map_or(default_v4_ttl, xcr_p2p::inbound_handshake_ttl_for_v4_suite);
            if pending.started.elapsed() < ttl {
                true
            } else {
                record_dial_failure(&mut self.peers.dial_failures, *addr);
                false
            }
        });
        self.peers.v4_responder_auth_cache.retain(|_, cached| {
            now_dial.saturating_duration_since(cached.created_at)
                < xcr_p2p::INBOUND_HANDSHAKE_TTL_SLH_DSA
        });
        // Retransmit unanswered V4 flights (`Init` or fragmented ~30 KiB `SLH-DSA-256s`
        // `InitiatorAuth`) at bounded intervals under UDP packet loss (`C3`) so a single dropped
        // fragment never stalls for the full 15s handshake TTL.
        let mut v4_resends: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        for (&addr, pending) in &mut self.peers.pending_handshakes_v4 {
            if !pending.last_flight_payload.is_empty()
                && pending.resends < peers::MAX_V4_FLIGHT_RESENDS
                && now_dial.saturating_duration_since(pending.last_sent)
                    >= peers::V4_FLIGHT_RESEND_INTERVAL
            {
                pending.last_sent = now_dial;
                pending.resends = pending.resends.saturating_add(1);
                v4_resends.push((addr, pending.last_flight_payload.clone()));
            }
        }
        for (addr, payload) in v4_resends {
            let _ = self
                .peers
                .endpoint
                .send_1rtt_raw(addr, ChannelTag::P2pHandshake, &payload);
        }
        // H-4: Cookie requests only count as a dial failure once they actually time out without a
        // cookie reply (never double-counted on the initial send).
        let sessions = &self.peers.sessions;
        let pending_handshakes = &self.peers.pending_handshakes;
        let pending_handshakes_v4 = &self.peers.pending_handshakes_v4;
        let endpoint = &self.peers.endpoint;
        let dial_failures = &mut self.peers.dial_failures;
        self.peers.cookie_requested_at.retain(|addr, t| {
            if sessions.contains_key(addr)
                || pending_handshakes.contains_key(addr)
                || pending_handshakes_v4.contains_key(addr)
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
        self.tend_committee_kademlia_mesh();
        let targets: Vec<SocketAddr> = self.peers.known_targets.iter().copied().collect();
        // H-4: Pace outbound dialing to at most `MAX_DIALS_PER_TICK` peers per maintenance tick,
        // rotating fairly via `self.dial_cursor` so large target sets never burst-flood UDP.
        const MAX_DIALS_PER_TICK: usize = 8;
        if !targets.is_empty() {
            let total = targets.len();
            let start = self.peers.dial_cursor % total;
            let mut dialed = 0usize;
            let mut examined = 0usize;
            for offset in 0..total {
                if dialed >= MAX_DIALS_PER_TICK {
                    break;
                }
                examined = offset + 1;
                let target_addr = targets[(start + offset) % total];
                if self.is_suppressed_alt_socket(&target_addr, now_dial) {
                    continue;
                }
                if self.peers.sessions.contains_key(&target_addr) {
                    self.peers.dial_failures.remove(&target_addr);
                    self.peers.cookie_requested_at.remove(&target_addr);
                    continue;
                }
                if self.peers.cookie_requested_at.contains_key(&target_addr) {
                    continue;
                }
                if let Some(&(fails, last_try)) = self.peers.dial_failures.get(&target_addr) {
                    let is_pinned = self.peers.anchors.contains(&target_addr)
                        || self
                            .config
                            .cfg
                            .seed_peers
                            .iter()
                            .any(|&s| xcr_p2p::canonical_peer_addr(s) == target_addr);
                    if !is_pinned && fails >= MAX_TARGET_DIAL_FAILURES {
                        self.peers.known_targets.remove(&target_addr);
                        self.peers.dial_failures.remove(&target_addr);
                        continue;
                    }
                    let backoff = Duration::from_secs(1u64 << fails.min(5));
                    if now_dial.saturating_duration_since(last_try) < backoff {
                        continue;
                    }
                    // When direct handshakes repeatedly fail toward a peer whose identity is
                    // known in Kademlia, attempt NAT hole-punch coordination through an active
                    // connected relay (`RequestHolePunch` + `HolePunchRelay`).
                    if fails >= 2
                        && let Some(target_peer) = self
                            .peers
                            .dht
                            .all_peers()
                            .into_iter()
                            .find(|d| xcr_p2p::canonical_peer_addr(d.socket_addr) == target_addr)
                            .map(|d| d.address)
                    {
                        let _ = self.request_nat_hole_punch(target_peer, &[]);
                    }
                }
                if target_addr != self.peers.actual_bind
                    && self.peers.endpoint.can_dial(&target_addr)
                    && peer_subnet_admission_allowed(
                        target_addr,
                        self.peers.sessions.keys(),
                        &self.config.cfg.seed_peers,
                    )
                    && !self.peers.pending_handshakes.contains_key(&target_addr)
                    && !self.peers.pending_handshakes_v4.contains_key(&target_addr)
                    && !self
                        .peers
                        .inbound_handshakes
                        .contains(&target_addr, now_dial)
                    && !self.peers.hello_backoff.contains_key(&target_addr)
                {
                    let had_cookie = self.peers.endpoint.peer_cookie(&target_addr).is_some();
                    if self.identity.prefer_handshake_v4 {
                        let _ = initiate_handshake_v4(
                            &mut self.peers.endpoint,
                            &self.identity.agile_identity,
                            self.peers.inbound_handshakes.network_id(),
                            target_addr,
                            &mut self.peers.pending_handshakes_v4,
                            &mut self.peers.handshake_counter,
                        );
                    } else {
                        let _ = initiate_handshake(
                            &mut self.peers.endpoint,
                            &self.identity.identity,
                            self.peers.inbound_handshakes.network_id(),
                            target_addr,
                            &mut self.peers.pending_handshakes,
                            &mut self.peers.handshake_counter,
                        );
                    }
                    dialed += 1;
                    if !had_cookie {
                        if !self.peers.cookie_requested_at.contains_key(&target_addr)
                            && self.peers.cookie_requested_at.len() >= MAX_KNOWN_TARGETS
                            && let Some(oldest) = self
                                .peers
                                .cookie_requested_at
                                .iter()
                                .min_by_key(|(_, t)| **t)
                                .map(|(&k, _)| k)
                        {
                            self.peers.cookie_requested_at.remove(&oldest);
                        }
                        self.peers.cookie_requested_at.insert(target_addr, now_dial);
                    }
                }
            }
            self.peers.dial_cursor = (start + examined) % total;
        }

        Ok(())
    }

    /// Keep catch-up sync moving: drive live `WanSyncMachine::on_tick`, re-ask for late pages,
    /// and give up on stalled peers (`BI-H07`, `C-25`).
    pub(super) fn drive_sync(&mut self) -> io::Result<()> {
        let now_sync = Instant::now();
        // 2. Drive the live Sans-I/O `WanSyncMachine` tick and quarantine stalled/aborted peers:
        let mut machine_aborted = false;
        let mut machine_retry_cursor: Option<u64> = None;
        if self.peers.wan_sync.peer.is_some() {
            match self.peers.wan_sync.poll_sync_machine_tick(now_sync) {
                Some(xcr_wire_protocol::sync_machine::SyncAction::Abort { .. }) => {
                    machine_aborted = true;
                }
                Some(xcr_wire_protocol::sync_machine::SyncAction::RequestChunk { cursor }) => {
                    machine_retry_cursor = Some(cursor);
                }
                Some(xcr_wire_protocol::sync_machine::SyncAction::Complete { .. }) | None => {}
            }
        }
        let stall_timed_out = self.peers.wan_sync.last_progress_at.is_some_and(|last_prog| {
            last_prog.elapsed() >= self.peers.wan_sync.effective_stall_timeout()
        });
        if let Some(stalled_peer) = self.peers.wan_sync.peer
            && (machine_aborted || stall_timed_out)
        {
            // Try the next peer; initial sync only gives up (below) once no untried peer is left.
            // During live catch-up under transient jitter, rotate away briefly instead of locking
            // out all peers for 120s (invalid/uncertified sync streams still get the full 120s ban).
            if self.peers.awaiting_initial_sync {
                self.record_failed_sync_peer(stalled_peer, now_sync);
            } else {
                self.back_off_sync_peer(stalled_peer, Duration::from_secs(5));
            }
            self.peers.wan_sync.cleanup_staged_ssts();
            let _ = fs::remove_dir_all(self.config.cfg.data_dir.join("sync_stage_sst"));
            self.peers.wan_sync = InFlightWanSync::default();
        } else if let (Some(sync_peer), Some(cursor)) =
            (self.peers.wan_sync.peer, machine_retry_cursor)
        {
            let can_request = (self.peers.wan_sync.snapshot_id == 0 && cursor == 0)
                || (self.peers.wan_sync.snapshot_id != 0
                    && cursor < self.peers.wan_sync.total_pages);
            if can_request
                && !self.peers.wan_sync.received.contains_key(&cursor)
                && self
                    .peers
                    .wan_sync
                    .requested
                    .get(&cursor)
                    .is_none_or(|asked| {
                        now_sync.saturating_duration_since(*asked) >= SYNC_PAGE_RETRY
                    })
            {
                self.peers.wan_sync.requested.insert(cursor, now_sync);
                self.peers.wan_sync.page_assignee.insert(cursor, sync_peer);
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    sync_peer,
                    &P2pMessage::SyncChunkRequest {
                        snapshot_id: self.peers.wan_sync.snapshot_id,
                        page: cursor,
                    },
                );
            }
        }
        if self.peers.awaiting_initial_sync
            && (!self.consensus.standby_locked || self.can_transitively_unlock_now())
        {
            if self.peers.wan_sync.peer.is_none()
                && let Some(&first_peer) = self.peers.sessions.iter().find_map(|(addr, p)| {
                    (p.hello.is_some()
                        && !self
                            .peers
                            .failed_sync_peers
                            .get(addr)
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(120)))
                    .then_some(addr)
                })
            {
                self.begin_wan_sync(first_peer, false);
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    first_peer,
                    &P2pMessage::SyncChunkRequest {
                        snapshot_id: 0,
                        page: 0,
                    },
                );
            } else {
                let initial_sync_grace = if self.identity.agile_identity.scheme()
                    == SignatureScheme::SlhDsa256s
                    && !self.config.cfg.seed_peers.is_empty()
                    && !self.peers.sessions.values().any(|p| p.hello.is_some())
                {
                    xcr_p2p::INBOUND_HANDSHAKE_TTL_SLH_DSA
                } else if self.config.cfg.epoch_interval >= Duration::from_secs(5)
                    && !self.config.cfg.seed_peers.is_empty()
                    && !self.peers.sessions.values().any(|p| p.hello.is_some())
                {
                    Duration::from_secs(5)
                } else {
                    Duration::from_millis(1_500)
                };
                if self.config.boot_instant.elapsed() >= initial_sync_grace
                    && self.peers.wan_sync.peer.is_none()
                {
                    // Every peer was tried, and none answered with a snapshot (at start-up, before
                    // Epoch 0 is sealed, none has one). Those peers are no worse for it: left set
                    // aside, none of them could bring this node back for two minutes if it then
                    // found itself behind them, or on another Epoch 0 seal than theirs.
                    self.peers.awaiting_initial_sync = false;
                    self.peers.initial_sync_not_newer_peers.clear();
                    self.peers.failed_sync_peers.clear();
                }
            }
        }
        if self.peers.wan_sync.peer.is_some() {
            let eligible = self.eligible_sync_peers();
            for (target_peer, request) in self
                .peers
                .wan_sync
                .requests_due_multi_peer(Instant::now(), &eligible)
            {
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    target_peer,
                    &request,
                );
            }
        }

        Ok(())
    }
}
