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
        if self.last_anti_entropy.elapsed() >= Duration::from_millis(350) {
            self.last_anti_entropy = Instant::now();
            let summary = self.commit_tracker.recent_summary(24);
            if !summary.is_empty() {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::CommitSummary {
                        recent_tx_ids: summary,
                    },
                );
            }
            let deferred_senders: Vec<Address> = self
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
                    .ledger
                    .accounts
                    .get(&sender)
                    .map_or(0, |sp| sp.state.nonce);
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::RequestSenderCommits { sender, from_nonce },
                );
            }
            let missing_stealth: Vec<Address> = self
                .commit_tracker
                .deferred_stealth
                .keys()
                .filter(|addr| !self.ledger.stealth_utxos.contains_key(*addr))
                .take(xcr_p2p::p2p::MAX_REQUESTED_STEALTH_FUNDING)
                .copied()
                .collect();
            if !missing_stealth.is_empty() {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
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
        let pending_keys: Vec<u64> = self.pending_votes.keys().copied().collect();
        let total_pending = pending_keys.len();
        if total_pending > 0 {
            let start = self.reconcile_retry_cursor % total_pending;
            let mut examined = 0usize;
            let direct_supermajority = self.has_direct_committee_supermajority();
            for offset in 0..total_pending {
                if sends_this_tick >= MAX_RECONCILE_SENDS_PER_TICK {
                    break;
                }
                examined = offset + 1;
                let req_id = pending_keys[(start + offset) % total_pending];
                let due = self
                    .pending_votes
                    .get(&req_id)
                    .is_some_and(|p| p.last_retry.elapsed() >= Duration::from_millis(450));
                if !due {
                    continue;
                }
                let (tx_clone, vc, bp, already_voted, prev_commit_msg) = {
                    let Some(pending) = self.pending_votes.get_mut(&req_id) else {
                        continue;
                    };
                    pending.last_retry = Instant::now();
                    if let Some(comm) = &self.committee
                        && pending.votes_epoch != comm.epoch
                    {
                        pending.keep_votes_of(comm.epoch);
                        if comm.get_member(&self.local_address).is_some() {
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
                            .commit_tracker
                            .by_sender_nonce
                            .get(&(*from, prev_nonce))
                        && let Some(prev) = self.commit_tracker.by_id.get(&prev_id)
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

                // Target ONLY missing active committee peers first (<= 8), falling back to a
                // bounded epidemic slice ONLY when direct committee connectivity is < 2/3.
                let mut targets: Vec<SocketAddr> = Vec::with_capacity(MAX_RECONCILE_TARGETS_PER_TX);
                if let Some(comm) = &self.committee {
                    for (&addr, peer) in &self.sessions {
                        if targets.len() >= MAX_RECONCILE_TARGETS_PER_TX {
                            break;
                        }
                        if peer.hello.is_some()
                            && comm.get_member(&peer.address).is_some()
                            && !already_voted.contains(&peer.address)
                        {
                            targets.push(addr);
                        }
                    }
                }
                if !direct_supermajority && targets.len() < MAX_RECONCILE_TARGETS_PER_TX {
                    let want = MAX_RECONCILE_TARGETS_PER_TX - targets.len();
                    let fallback = select_epidemic_targets(
                        &self.sessions,
                        None,
                        want,
                        &mut self.gossip_outbox.broadcast_cursor,
                    );
                    for sock in fallback {
                        if targets.len() >= MAX_RECONCILE_TARGETS_PER_TX {
                            break;
                        }
                        if !targets.contains(&sock)
                            && self
                                .sessions
                                .get(&sock)
                                .is_some_and(|p| !already_voted.contains(&p.address))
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
                            &mut self.endpoint,
                            &mut self.sessions,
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
                        &mut self.endpoint,
                        &mut self.sessions,
                        peer_addr,
                        &vote_req,
                    );
                    sends_this_tick += 1;
                }
            }
            self.reconcile_retry_cursor = (start + examined) % total_pending;
        }
        self.reconcile_sends_last_tick = sends_this_tick;

        let min_fee_bits = self.fast_pay_min_fee_bits();
        for (request_id, tx, value_commitment, bulletproof_672) in vote_again {
            // The same checks as for any vote: the payment must still be good as the ledger
            // stands in the new epoch.
            if validate_fast_transfer_state(
                &self.chain,
                &tx,
                &value_commitment,
                &bulletproof_672,
                &self.ledger,
                &mut self.non_equivocation_locks,
                false,
                min_fee_bits,
                self.active_epoch,
                xcr_state_transition::day_index(self.seal.last_seal_time_unix),
                self.payment_guards.frozen_in(self.active_epoch),
                self.payment_guards.frozen_stealth_in(self.active_epoch),
            )
            .is_ok()
            {
                let _ = self.push_vote_queue(
                    QueuedVote {
                        reply_to: None,
                        request_id,
                        tx_id: tx.id,
                    },
                    Instant::now(),
                );
            }
        }

        // Forget peers that went away, so the peer counts mean "online now" and "seen today".
        if self.last_peer_sweep.elapsed() > Duration::from_secs(30) {
            self.last_peer_sweep = Instant::now();
            let idle_addrs: Vec<SocketAddr> = self
                .sessions
                .iter()
                .filter(|(_, p)| p.last_heard.elapsed() >= PEER_SESSION_IDLE_DROP)
                .map(|(&a, _)| a)
                .collect();
            for addr in idle_addrs {
                if let Some(dropped) = self.sessions.remove(&addr) {
                    self.dht.record_peer_failure_and_prune(&dropped.address);
                    self.hole_punch_relay.unregister_peer(&dropped.address);
                }
                self.peer_admission.remove_peer(addr);
                self.gossip_outbox.remove_peer(addr);
                self.endpoint.clear_peer_session(&addr);
            }
            self.peer_admission
                .prune_expired_bans(self.elapsed_boot_ms());
            self.hello_backoff
                .retain(|_, t| t.elapsed() < HELLO_BACKOFF);
            self.refresh_anchors();
            let worth_saving = self.peers_worth_saving();
            if !worth_saving.is_empty() && worth_saving != self.saved_peers {
                save_peers(&self.cfg.data_dir, &worth_saving);
                self.saved_peers = worth_saving;
            }
            self.peers_seen
                .retain(|_, t| t.elapsed() < PEER_SEEN_WINDOW);
        }
        // A peer that hasn't said `Hello` in time is on another release or run: drop it, and
        // don't dial it again for a while.
        // Still waiting for a peer's `Hello`: send ours again, in case it was lost.
        let waiting: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_none() && p.hello_sent_at.elapsed() > HELLO_RESEND)
            .map(|(a, _)| *a)
            .collect();
        for addr in waiting {
            if let Some(p) = self.sessions.get_mut(&addr) {
                p.hello_sent = false;
            }
            self.send_hello(addr);
        }
        let silent: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_none() && p.since.elapsed() > HELLO_DEADLINE)
            .map(|(a, _)| *a)
            .collect();
        for addr in silent {
            self.sessions.remove(&addr);
            self.peer_admission.remove_peer(addr);
            self.gossip_outbox.remove_peer(addr);
            self.endpoint.clear_peer_session(&addr);
            const MAX_HELLO_BACKOFF: usize = 4_096;
            if !self.hello_backoff.contains_key(&addr)
                && self.hello_backoff.len() >= MAX_HELLO_BACKOFF
                && let Some(oldest) = self
                    .hello_backoff
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(&k, _)| k)
            {
                self.hello_backoff.remove(&oldest);
            }
            self.hello_backoff.insert(addr, Instant::now());
        }

        let expired: Vec<u64> = self
            .pending_votes
            .iter()
            .filter(|(_, p)| p.started_at.elapsed() > Duration::from_millis(6_000))
            .map(|(&id, _)| id)
            .collect();
        for id in expired {
            if let Some(p) = self.pending_votes.remove(&id) {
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
                    new_state_root: self.ledger.state_merkle_root(),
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
        let active_epoch = self.active_epoch;
        let epoch_expired: Vec<u64> = self
            .pending_votes
            .iter()
            .filter(|(_, p)| p.tx.expires_epoch().is_some_and(|exp| active_epoch > exp))
            .map(|(&id, _)| id)
            .collect();
        for id in epoch_expired {
            if let Some(p) = self.pending_votes.remove(&id) {
                if !Self::is_real_client(p.client_addr) {
                    continue;
                }
                let resp = NodeRpcResponse::FastPayReceipt {
                    accepted: false,
                    tx_id: p.tx.id,
                    finality_latency_ms: 0,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    new_state_root: self.ledger.state_merkle_root(),
                    message: PaymentRejection::Expired("transaction expired").to_string(),
                };
                let _ = self.send_rpc_reply_budgeted(p.client_addr, &resp);
            }
        }
    }

    /// Attach known key bundles to the committee, keep recent committees, and sign queued votes.
    pub(super) fn sign_votes(&mut self) -> io::Result<()> {
        // Give the committee every member key bundle we know, so their votes can be checked.
        if let Some(c) = &mut self.committee {
            for addr in c.members_missing_key_bundles() {
                if let Some(bundle) = self.validator_bundles.get(&addr) {
                    c.attach_key_bundle(bundle);
                }
            }
        }
        // Keep recent committees so certificates from just before an epoch rotation still verify.
        if let Some(c) = &self.committee
            && self.committee_history.back().map(|h| h.epoch) != Some(c.epoch)
        {
            self.committee_history.push_back(c.clone());
            while self.committee_history.len() > COMMITTEE_HISTORY {
                self.committee_history.pop_front();
            }
        }

        // Adaptive batched voting (D6): sign queued votes as soon as nothing else is waiting, so
        // an idle validator signs a batch of one at once. While requests keep arriving, let them
        // join the batch for up to VOTE_BATCH_WINDOW, so one signature covers many transactions.
        if !self.vote_queue.is_empty()
            && (self.vote_queue.len() >= MAX_VOTE_BATCH
                || self
                    .vote_queue_since
                    .is_some_and(|t| t.elapsed() >= VOTE_BATCH_WINDOW)
                || !self.endpoint.has_pending_datagram())
        {
            self.vote_queue_since = None;
            // A vote binds this validator's later seal votes, so the record of it is on disk
            // before the vote is signed (`payment_guards`).
            if let Err(e) = self.save_payment_guards() {
                eprintln!("[guards] not voting: the payment votes could not be saved ({e})");
                self.vote_queue.clear();
            }
            if let Some(comm) = &self.committee {
                let signed = sign_vote_queue(
                    &mut self.vote_queue,
                    comm,
                    self.identity.validator_keypair_mut(),
                    &self.chain,
                );
                for sv in signed {
                    match sv.reply_to {
                        Some(peer) => {
                            let reply = P2pMessage::QuorumVoteReply {
                                request_id: sv.request_id,
                                tx_id: sv.tx_id,
                                validator: self.local_address,
                                epoch: sv.epoch,
                                proof: sv.proof,
                                vote_signature: sv.signature,
                            };
                            let _ = send_encrypted(
                                &mut self.endpoint,
                                &mut self.sessions,
                                peer,
                                &reply,
                            );
                        }
                        None => {
                            if let Some(rtt_ms) = record_vote(
                                sv.request_id,
                                sv.tx_id,
                                BatchVote {
                                    validator: self.local_address,
                                    proof: sv.proof,
                                    signature: sv.signature,
                                },
                                sv.epoch,
                                &self.chain,
                                &self.committee,
                                &mut self.pending_votes,
                                &mut self.vote_cache,
                                &mut self.commit_tracker,
                                &mut self.ledger,
                                &mut self.non_equivocation_locks,
                                &mut self.unsettled_fee_bits,
                                &mut self.endpoint,
                                &mut self.sessions,
                                &mut self.pending_durable_receipts,
                                &self.rules,
                            )? {
                                self.relay_book.record_confirm_ms(u64::from(rtt_ms));
                            }
                        }
                    }
                }
            } else {
                self.vote_queue.clear();
            }
        }

        Ok(())
    }
}
