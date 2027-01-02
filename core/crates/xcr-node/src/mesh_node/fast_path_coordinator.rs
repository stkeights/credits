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

//! Reconciling commits, retrying votes that are overdue, and signing queued votes.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Idle/silent peer session eviction and ban-table expiry synchronize with
//!   `xcr_wire_protocol::session_machine::{PeerAdmissionTable, GossipRetryQueue}`; this module
//!   retains live commit anti-entropy and vote-batch signing orchestration.

use super::*;

impl NodeState {
    /// Reconcile finalised commits with peers, and retry votes that are overdue.
    pub(super) fn reconcile_and_retry(&mut self) -> io::Result<()> {
        // 5. Anti-entropy commit reconciliation every 350ms + WAN-safe 450ms vote retries:
        if self.peers.last_anti_entropy.elapsed() >= Duration::from_millis(350) {
            self.peers.last_anti_entropy = Instant::now();
            let summary = self.settlement.commit_tracker.recent_summary(24);
            if !summary.is_empty() {
                broadcast_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    None,
                    &P2pMessage::CommitSummary {
                        recent_tx_ids: summary,
                    },
                );
            }
            let deferred_senders: Vec<Address> = self
                .settlement
                .commit_tracker
                .deferred
                .keys()
                .map(|&(s, _)| s)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(16)
                .collect();
            for sender in deferred_senders {
                let from_nonce = self
                    .durability
                    .ledger
                    .accounts
                    .get(&sender)
                    .map_or(0, |sp| sp.state.nonce);
                broadcast_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    None,
                    &P2pMessage::RequestSenderCommits { sender, from_nonce },
                );
            }
            let missing_stealth: Vec<Address> = self
                .settlement
                .commit_tracker
                .deferred_stealth
                .keys()
                .filter(|addr| !self.durability.ledger.stealth_utxos.contains_key(*addr))
                .take(xcr_p2p::p2p::MAX_REQUESTED_STEALTH_FUNDING)
                .copied()
                .collect();
            if !missing_stealth.is_empty() {
                broadcast_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    None,
                    &P2pMessage::RequestStealthFunding {
                        one_time_addresses: missing_stealth,
                    },
                );
            }
        }

        // Drop pending requests whose `expires_epoch` has passed (`self.active_epoch > exp`,
        // `IFR-12`) and notify the waiting client immediately so expired transfers never retry.
        self.drop_epoch_expired_pending_votes();

        // This node's own vote on requests whose epoch closed before they gathered a quorum.
        // Strictly bounded by `MAX_RECONCILE_SENDS_PER_TICK` (`256`) and targeted ONLY to missing
        // committee / bounded mesh peers (`<= MAX_RECONCILE_TARGETS_PER_TX = 8`) using a
        // round-robin cursor, permanently eliminating the `4,096 × 2,048 = 8.39M`-send bomb (`[S3-06]`).
        let mut vote_again = Vec::new();
        let mut sends_this_tick = 0usize;
        let pending_keys: Vec<u64> = self.settlement.pending_votes.keys().copied().collect();
        let total_pending = pending_keys.len();
        if total_pending > 0 {
            let start = self.settlement.reconcile_retry_cursor % total_pending;
            let mut examined = 0usize;
            let direct_supermajority = self.has_direct_committee_supermajority();
            for offset in 0..total_pending {
                if sends_this_tick >= MAX_RECONCILE_SENDS_PER_TICK {
                    break;
                }
                examined = offset + 1;
                let req_id = pending_keys[(start + offset) % total_pending];
                let due = self
                    .settlement
                    .pending_votes
                    .get(&req_id)
                    .is_some_and(|p| p.last_retry.elapsed() >= Duration::from_millis(450));
                if !due {
                    continue;
                }
                let (tx_clone, vc, bp, already_voted, prev_commit_msg) = {
                    let Some(pending) = self.settlement.pending_votes.get_mut(&req_id) else {
                        continue;
                    };
                    pending.last_retry = Instant::now();
                    if let Some(comm) = &self.consensus.committee
                        && pending.votes_epoch != comm.epoch
                    {
                        pending.keep_votes_of(comm.epoch);
                        if comm.get_member(&self.identity.local_address).is_some() {
                            vote_again.push((
                                req_id,
                                pending.tx.clone(),
                                pending.value_commitment,
                                pending.bulletproof_672.clone(),
                            ));
                        }
                    }
                    let voted: BTreeSet<Address> =
                        pending.votes.iter().map(|(v, _)| v.validator).collect();
                    let prev_msg = if let TransactionKind::FastTransfer { from, nonce, .. }
                    | TransactionKind::BatchFastTransfer { from, nonce, .. } =
                        &pending.tx.kind
                        && let Some(prev_nonce) = nonce.checked_sub(1)
                        && let Some(&prev_id) = self
                            .settlement
                            .commit_tracker
                            .by_sender_nonce
                            .get(&(*from, prev_nonce))
                        && let Some(prev) = self.settlement.commit_tracker.by_id.get(&prev_id)
                    {
                        Some(prev.to_message())
                    } else {
                        None
                    };
                    (
                        pending.tx.clone(),
                        pending.value_commitment,
                        pending.bulletproof_672.clone(),
                        voted,
                        prev_msg,
                    )
                };

                // Target ONLY missing active committee peers first (<= 8), preferring responsive
                // peers heard within 10s and rotating via `reconcile_peer_cursor` so dead peers
                // never pin retries (`Item 12`). Fall back to a bounded epidemic slice ONLY when
                // direct committee connectivity is < 2/3.
                let mut targets: Vec<SocketAddr> = Vec::with_capacity(MAX_RECONCILE_TARGETS_PER_TX);
                if let Some(comm) = &self.consensus.committee {
                    const LIVE_PEER_WINDOW: Duration = Duration::from_secs(10);
                    let mut fresh: Vec<SocketAddr> = Vec::new();
                    let mut stale: Vec<SocketAddr> = Vec::new();
                    for (&addr, peer) in &self.peers.sessions {
                        let effective_addr = self
                            .peers
                            .v4_validator_addrs
                            .get(&xcr_p2p::canonical_peer_addr(addr))
                            .copied()
                            .unwrap_or(peer.address);
                        if peer.hello.is_some()
                            && comm.get_member(&effective_addr).is_some()
                            && !already_voted.contains(&effective_addr)
                        {
                            if peer.last_heard.elapsed() < LIVE_PEER_WINDOW {
                                fresh.push(addr);
                            } else {
                                stale.push(addr);
                            }
                        }
                    }
                    let cursor = self.peers.reconcile_peer_cursor;
                    self.peers.reconcile_peer_cursor = cursor.wrapping_add(1);
                    for pool in [&fresh, &stale] {
                        let n = pool.len();
                        if n == 0 || targets.len() >= MAX_RECONCILE_TARGETS_PER_TX {
                            continue;
                        }
                        let start = cursor % n;
                        for offset in 0..n {
                            if targets.len() >= MAX_RECONCILE_TARGETS_PER_TX {
                                break;
                            }
                            targets.push(pool[(start + offset) % n]);
                        }
                    }
                }
                if !direct_supermajority && targets.len() < MAX_RECONCILE_TARGETS_PER_TX {
                    let want = MAX_RECONCILE_TARGETS_PER_TX - targets.len();
                    let fallback = select_epidemic_targets(
                        &self.peers.sessions,
                        None,
                        want,
                        &mut self.peers.gossip_outbox.broadcast_cursor,
                    );
                    for sock in fallback {
                        if targets.len() >= MAX_RECONCILE_TARGETS_PER_TX {
                            break;
                        }
                        if !targets.contains(&sock)
                            && self.peers.sessions.get(&sock).is_some_and(|p| {
                                let eff = self
                                    .peers
                                    .v4_validator_addrs
                                    .get(&xcr_p2p::canonical_peer_addr(sock))
                                    .copied()
                                    .unwrap_or(p.address);
                                !already_voted.contains(&eff)
                            })
                        {
                            targets.push(sock);
                        }
                    }
                }

                if let Some(prev_msg) = &prev_commit_msg {
                    for &peer_addr in &targets {
                        if sends_this_tick >= MAX_RECONCILE_SENDS_PER_TICK {
                            break;
                        }
                        let _ = send_encrypted(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            peer_addr,
                            prev_msg,
                        );
                        sends_this_tick += 1;
                    }
                }
                let vote_req = P2pMessage::QuorumVoteRequest {
                    request_id: req_id,
                    tx: tx_clone,
                    value_commitment: vc,
                    bulletproof_672: bp,
                };
                for peer_addr in targets {
                    if sends_this_tick >= MAX_RECONCILE_SENDS_PER_TICK {
                        break;
                    }
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        peer_addr,
                        &vote_req,
                    );
                    sends_this_tick += 1;
                }
            }
            self.settlement.reconcile_retry_cursor = (start + examined) % total_pending;
        }
        self.settlement.reconcile_sends_last_tick = sends_this_tick;

        // [C-23]: Re-voting across an epoch rotation MUST pass through the full non-bypassable
        // `admit_and_persist_fast_pay_vote` pipeline (re-verifying the sender's CURRENT active
        // key against rotated `key_records`, Bulletproof, locks, and durable `XCRPGRD1`/`2`
        // flush — NEVER bypassing with `validate_fast_transfer_state(..., record_lock: false)`!).
        for (request_id, tx, value_commitment, bulletproof_672) in vote_again {
            match self.admit_and_persist_fast_pay_vote(
                &tx,
                &value_commitment,
                &bulletproof_672,
                false,
                |tx_id| *tx_id,
            ) {
                Ok(persisted) => {
                    let _ = self.push_vote_queue(
                        QueuedVote {
                            reply_to: None,
                            request_id,
                            tx_id: persisted.into_signed_vote(),
                        },
                        Instant::now(),
                    );
                }
                Err(reason) => {
                    if let Some(dropped) = self.settlement.pending_votes.remove(&request_id)
                        && Self::is_real_client(dropped.client_addr)
                    {
                        let _ = self.send_rpc_reply_budgeted(
                            dropped.client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: false,
                                tx_id: dropped.tx.id,
                                finality_latency_ms: 0,
                                fee_worker: Amount::ZERO,
                                fee_burned: Amount::ZERO,
                                new_state_root: self.durability.ledger.state_merkle_root(),
                                message: reason.to_string(),
                            },
                        );
                    }
                }
            }
        }

        // Proactively trigger background Noise re-handshakes (`S4-03`, `10 F-04`) every 5s when
        // sessions reach their jittered `75%..=90%` soft rekey window (BEFORE hard `needs_rekey`
        // blocks traffic), processing up to `128` sessions per sweep so a full 2,048-peer node
        // rotates smoothly without any 1-hour rekey blackout or 2.13-hour queue cliff.
        if self.peers.last_rekey_sweep.elapsed() >= Duration::from_secs(5) {
            let now_rekey = Instant::now();
            self.peers.last_rekey_sweep = now_rekey;
            let rekey_addrs: Vec<SocketAddr> = self
                .peers
                .sessions
                .iter()
                .filter(|(_, p)| {
                    p.session.soft_rekey_due_at(now_rekey)
                        || p.session.needs_rekey(now_rekey).is_some()
                })
                .map(|(&a, _)| a)
                .take(128)
                .collect();
            for addr in rekey_addrs {
                let canon = xcr_p2p::canonical_peer_addr(addr);
                if !self.peers.pending_handshakes.contains_key(&addr)
                    && !self.peers.pending_handshakes_v4.contains_key(&canon)
                {
                    // [RB3-MED-02]: Honor `prefer_handshake_v4` during proactive Noise rekey
                    // rather than silently downgrading V4 sessions to V3.
                    if self.identity.prefer_handshake_v4 {
                        let _ = initiate_handshake_v4(
                            &mut self.peers.endpoint,
                            &self.identity.agile_identity,
                            self.peers.inbound_handshakes.network_id(),
                            canon,
                            &mut self.peers.pending_handshakes_v4,
                            &mut self.peers.handshake_counter,
                        );
                    } else {
                        let _ = initiate_handshake(
                            &mut self.peers.endpoint,
                            &self.identity.identity,
                            self.peers.inbound_handshakes.network_id(),
                            addr,
                            &mut self.peers.pending_handshakes,
                            &mut self.peers.handshake_counter,
                        );
                    }
                }
            }
        }

        // Forget peers that went away and clean up every peer table (`NODE-M2`).
        if self.peers.last_peer_sweep.elapsed() > Duration::from_secs(30) {
            let now_sweep = Instant::now();
            self.peers.last_peer_sweep = now_sweep;
            let idle_addrs: Vec<SocketAddr> = self
                .peers
                .sessions
                .iter()
                .filter(|(_, p)| {
                    p.last_heard.elapsed() >= PEER_SESSION_IDLE_DROP || p.session.is_idle(now_sweep)
                })
                .map(|(&a, _)| a)
                .collect();
            for addr in idle_addrs {
                if let Some(dropped) = self.peers.sessions.get(&addr) {
                    let dropped_id = dropped.address;
                    self.peers.dht.record_peer_failure_and_prune(&dropped_id);
                    self.peers.hole_punch_relay.unregister_peer(&dropped_id);
                }
                self.remove_peer_session(addr);
            }
            self.peers
                .peer_admission
                .prune_expired_bans(self.elapsed_boot_ms());
            self.peers
                .hello_backoff
                .retain(|_, t| t.elapsed() < HELLO_BACKOFF);
            self.peers.peer_alt_sockets.retain(|_, (_, suppressed_at)| {
                now_sweep.saturating_duration_since(*suppressed_at) < ALT_SOCKET_SUPPRESS_TTL
            });
            self.refresh_anchors();
            let worth_saving = self.peers_worth_saving();
            if !worth_saving.is_empty() && worth_saving != self.peers.saved_peers {
                save_peers(&self.config.cfg.data_dir, &worth_saving);
                self.peers.saved_peers = worth_saving;
            }
            self.peers
                .peers_seen
                .retain(|_, t| t.elapsed() < PEER_SEEN_WINDOW);
        }
        // A peer that hasn't said `Hello` in time is on another release or run: drop it, and
        // don't dial it again for a while.
        // Still waiting for a peer's `Hello`: send ours again, in case it was lost.
        let waiting: Vec<SocketAddr> = self
            .peers
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_none() && p.hello_sent_at.elapsed() > HELLO_RESEND)
            .map(|(a, _)| *a)
            .collect();
        for addr in waiting {
            if let Some(p) = self.peers.sessions.get_mut(&addr) {
                p.hello_sent = false;
            }
            self.send_hello(addr);
        }
        let effective_hello_deadline = if self.identity.prefer_handshake_v4 {
            HELLO_DEADLINE
                .max(xcr_p2p::INBOUND_HANDSHAKE_TTL_SLH_DSA.saturating_add(Duration::from_secs(5)))
        } else {
            HELLO_DEADLINE
        };
        let silent: Vec<SocketAddr> = self
            .peers
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_none() && p.since.elapsed() > effective_hello_deadline)
            .map(|(a, _)| *a)
            .collect();
        for addr in silent {
            // [RC-CORE-2-05]: Check `peer.v4_inbound_flight4_pending` directly on the session so
            // Flight-4 loss under packet drop NEVER poisons `hello_backoff` for 10 minutes even
            // after `tick.rs` expires the 15 s `v4_responder_auth_cache` resend entry.
            let peer_v4_flight4_pending = self
                .peers
                .sessions
                .get(&addr)
                .is_some_and(|p| p.v4_inbound_flight4_pending);
            let cache_v4_flight4_pending = self
                .peers
                .v4_responder_auth_cache
                .remove(&xcr_p2p::canonical_peer_addr(addr))
                .is_some();
            let was_v4_flight4_pending = peer_v4_flight4_pending || cache_v4_flight4_pending;
            self.remove_peer_session(addr);
            if was_v4_flight4_pending {
                // Inbound V4 session whose fragmented ~30 KiB `ResponderAuth` (Flight 4) never
                // completed under packet loss: drop the half-open session without poisoning
                // `hello_backoff` for 10 minutes (`C3`, `RC-CORE-2-05`).
                continue;
            }
            const MAX_HELLO_BACKOFF: usize = 4_096;
            if !self.peers.hello_backoff.contains_key(&addr)
                && self.peers.hello_backoff.len() >= MAX_HELLO_BACKOFF
                && let Some(oldest) = self
                    .peers
                    .hello_backoff
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(&k, _)| k)
            {
                self.peers.hello_backoff.remove(&oldest);
            }
            self.peers.hello_backoff.insert(addr, Instant::now());
        }

        let expired: Vec<u64> = self
            .settlement
            .pending_votes
            .iter()
            .filter(|(_, p)| p.started_at.elapsed() > Duration::from_millis(6_000))
            .map(|(&id, _)| id)
            .collect();
        for id in expired {
            if let Some(p) = self.settlement.pending_votes.remove(&id) {
                // A validator's vote for a payment binds it until the payment is applied
                // (`payment_guards`), so a request that ran out of time releases nothing.
                if !Self::is_real_client(p.client_addr) {
                    continue;
                }
                let resp = NodeRpcResponse::FastPayReceipt {
                    accepted: false,
                    tx_id: p.tx.id,
                    finality_latency_ms: 0,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    new_state_root: self.durability.ledger.state_merkle_root(),
                    message: "timed out awaiting distributed P2P quorum".to_owned(),
                };
                let _ = self.send_rpc_reply_budgeted(p.client_addr, &resp);
            }
        }
        Ok(())
    }

    /// Drops pending fast-path quorum requests whose `expires_epoch` has passed
    /// (`self.active_epoch > exp`, `IFR-12`), answering any real waiting client with
    /// `"rejected: transaction expired"`.
    pub(super) fn drop_epoch_expired_pending_votes(&mut self) {
        let active_epoch = self.consensus.active_epoch;
        let epoch_expired: Vec<u64> = self
            .settlement
            .pending_votes
            .iter()
            .filter(|(_, p)| p.tx.expires_epoch().is_some_and(|exp| active_epoch > exp))
            .map(|(&id, _)| id)
            .collect();
        for id in epoch_expired {
            if let Some(p) = self.settlement.pending_votes.remove(&id) {
                if !Self::is_real_client(p.client_addr) {
                    continue;
                }
                let resp = NodeRpcResponse::FastPayReceipt {
                    accepted: false,
                    tx_id: p.tx.id,
                    finality_latency_ms: 0,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    new_state_root: self.durability.ledger.state_merkle_root(),
                    message: PaymentRejection::Expired("transaction expired").to_string(),
                };
                let _ = self.send_rpc_reply_budgeted(p.client_addr, &resp);
            }
        }
    }

    /// Attach known key bundles to the committee, keep recent committees, and sign queued votes.
    pub(super) fn sign_votes(&mut self) -> io::Result<()> {
        // Give the committee every member key bundle we know, so their votes can be checked.
        if let Some(c) = &mut self.consensus.committee {
            for addr in c.members_missing_key_bundles() {
                if let Some(bundle) = self.consensus.validator_bundles.get(&addr) {
                    c.attach_key_bundle(bundle);
                }
            }
        }
        // Keep recent committees so certificates from just before an epoch rotation still verify.
        if let Some(c) = &self.consensus.committee
            && self.consensus.committee_history.back().map(|h| h.epoch) != Some(c.epoch)
        {
            self.consensus.committee_history.push_back(c.clone());
            while self.consensus.committee_history.len() > COMMITTEE_HISTORY {
                self.consensus.committee_history.pop_front();
            }
        }

        // Adaptive batched voting (D6): sign queued votes as soon as nothing else is waiting, so
        // an idle validator signs a batch of one at once. While requests keep arriving, let them
        // join the batch for up to VOTE_BATCH_WINDOW, so one signature covers many transactions.
        if !self.settlement.vote_queue.is_empty()
            && (self.settlement.vote_queue.len() >= MAX_VOTE_BATCH
                || self
                    .settlement
                    .vote_queue_since
                    .is_some_and(|t| t.elapsed() >= VOTE_BATCH_WINDOW)
                || !self.peers.endpoint.has_pending_datagram())
        {
            self.settlement.vote_queue_since = None;
            // A vote binds this validator's later seal votes, so the record of it is on disk
            // before the vote is signed (`payment_guards`).
            if let Err(e) = self.save_payment_guards() {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "guards",
                    &format!("not voting: the payment votes could not be saved ({e})"),
                );
                self.settlement.vote_queue.clear();
            }
            if let Some(comm) = &self.consensus.committee {
                let signed = sign_vote_queue(
                    &mut self.settlement.vote_queue,
                    comm,
                    self.identity.identity.validator_keypair_mut(),
                    &self.config.chain,
                );
                for sv in signed {
                    match sv.reply_to {
                        Some(peer) => {
                            let reply = P2pMessage::QuorumVoteReply {
                                request_id: sv.request_id,
                                tx_id: sv.tx_id,
                                validator: self.identity.local_address,
                                epoch: sv.epoch,
                                proof: sv.proof,
                                vote_signature: sv.signature,
                            };
                            let _ = send_encrypted(
                                &mut self.peers.endpoint,
                                &mut self.peers.sessions,
                                peer,
                                &reply,
                            );
                        }
                        None => {
                            if let Some(rtt_ms) = record_vote(
                                sv.request_id,
                                sv.tx_id,
                                BatchVote {
                                    validator: self.identity.local_address,
                                    proof: sv.proof,
                                    signature: sv.signature,
                                },
                                sv.epoch,
                                &self.config.chain,
                                &self.consensus.committee,
                                &mut self.settlement.pending_votes,
                                &mut self.settlement.vote_cache,
                                &mut self.settlement.commit_tracker,
                                &mut self.durability.ledger,
                                &mut self.settlement.non_equivocation_locks,
                                &mut self.settlement.unsettled_fee_bits,
                                &mut self.peers.endpoint,
                                &mut self.peers.sessions,
                                &mut self.durability.pending_durable_receipts,
                                &self.config.rules,
                            )? {
                                self.consensus
                                    .relay_book
                                    .record_confirm_ms(u64::from(rtt_ms));
                            }
                        }
                    }
                }
            } else {
                self.settlement.vote_queue.clear();
            }
        }

        Ok(())
    }
}
