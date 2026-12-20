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

//! Handlers for fast-path quorum votes, finality commits, and commit anti-entropy from peers.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Fast-pay vote admission routes through
//!   `xcr_state_transition::tx_driver::admit_and_persist_fast_pay_vote` so `XCRPGRD1` is `fsync`ed
//!   before queuing any validator vote; this module retains live P2P ingress and anti-entropy I/O.

use super::*;

impl NodeState {
    pub(super) fn on_quorum_vote_request(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::QuorumVoteRequest {
            request_id,
            tx,
            value_commitment,
            bulletproof_672,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.committee.is_some() {
                let am_committee = self
                    .committee
                    .as_ref()
                    .is_some_and(|c| c.get_member(&self.local_address).is_some());
                // Multi-hop FastPay relay (`[S3-02]`): when a `QuorumVoteRequest` arrives at a
                // non-committee relay node OR a node lacking direct supermajority committee
                // sessions, forward it toward committee/Kademlia-routed peers (bounded TTL = 4,
                // deduplicated by `tx.id`) and route `QuorumVoteReply` back to `src`!
                if !am_committee || !self.has_direct_committee_supermajority() {
                    self.maybe_forward_quorum_vote_request(
                        src,
                        request_id,
                        &tx,
                        value_commitment,
                        &bulletproof_672,
                    );
                }
                if !am_committee {
                    return Ok(Flow::Continue);
                }
                if self.ledger.finalized_txs.contains(&tx.id) {
                    // M-4: Only re-sign quorum votes for active, non-expired transactions, and
                    // rate-limit per `(src, tx.id)` so a peer cannot force unbounded ML-DSA-65
                    // signing on ancient/repeated finalized txs.
                    const VOTE_REISSUE_COOLDOWN: Duration = Duration::from_millis(500);
                    const MAX_VOTE_REISSUE_ENTRIES: usize = 4_096;
                    if tx.check_expiry_at(self.active_epoch).is_ok() {
                        let now = Instant::now();
                        let key = (src, tx.id);
                        let throttled = self.vote_reissue_guard.get(&key).is_some_and(|last| {
                            now.saturating_duration_since(*last) < VOTE_REISSUE_COOLDOWN
                        });
                        if !throttled
                            && !self
                                .vote_queue
                                .iter()
                                .any(|q| q.reply_to == Some(src) && q.tx_id == tx.id)
                        {
                            if !self.vote_reissue_guard.contains_key(&key)
                                && self.vote_reissue_guard.len() >= MAX_VOTE_REISSUE_ENTRIES
                            {
                                self.vote_reissue_guard.retain(|_, t| {
                                    now.saturating_duration_since(*t) < VOTE_REISSUE_COOLDOWN
                                });
                                if self.vote_reissue_guard.len() >= MAX_VOTE_REISSUE_ENTRIES
                                    && let Some(oldest) = self
                                        .vote_reissue_guard
                                        .iter()
                                        .min_by_key(|(_, t)| **t)
                                        .map(|(k, _)| *k)
                                {
                                    self.vote_reissue_guard.remove(&oldest);
                                }
                            }
                            self.vote_reissue_guard.insert(key, now);
                            if self.push_vote_queue(
                                QueuedVote {
                                    reply_to: Some(src),
                                    request_id,
                                    tx_id: tx.id,
                                },
                                now,
                            ) {
                                self.maybe_issue_relay_ack(
                                    src,
                                    xcr_ponc::RelayTrafficKind::FastPayment,
                                    1,
                                    &tx.id,
                                );
                            }
                        }
                    }
                } else if let Some(slot) = fast_path_slot(&tx) {
                    let missing_prior = match &tx.kind {
                        TransactionKind::FastTransfer { from, nonce, .. }
                        | TransactionKind::BatchFastTransfer { from, nonce, .. } => {
                            let local_nonce =
                                self.ledger.accounts.get(from).map(|sp| sp.state.nonce);
                            if local_nonce.is_none_or(|cur| cur < *nonce) {
                                let _ = send_encrypted(
                                    &mut self.endpoint,
                                    &mut self.sessions,
                                    src,
                                    &P2pMessage::RequestSenderCommits {
                                        sender: *from,
                                        from_nonce: local_nonce.unwrap_or(0),
                                    },
                                );
                                true
                            } else {
                                false
                            }
                        }
                        TransactionKind::DirectStealthTransfer {
                            input_one_time_address,
                            input_amount,
                            ..
                        } => {
                            let local_amt = self
                                .ledger
                                .stealth_utxos
                                .get(input_one_time_address)
                                .copied()
                                .unwrap_or(Amount::ZERO);
                            let already_spent = local_amt.is_zero()
                                && self.ledger.spent_nullifiers.contains(
                                    &xcr_state_transition::fast_pay::stealth_claim_nullifier_v1(
                                        input_one_time_address,
                                    ),
                                );
                            if local_amt < *input_amount && !already_spent {
                                let _ = send_encrypted(
                                    &mut self.endpoint,
                                    &mut self.sessions,
                                    src,
                                    &P2pMessage::RequestStealthFunding {
                                        one_time_addresses: vec![*input_one_time_address],
                                    },
                                );
                                true
                            } else {
                                false
                            }
                        }
                        _ => true,
                    };
                    let min_fee_bits = self.fast_pay_min_fee_bits();
                    if !missing_prior
                        && validate_fast_transfer_state(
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
                        if self.verified_cache.get(&tx.id)
                            == Some(&verified_key(&tx, &value_commitment))
                        {
                            if let Ok(persisted) = self.admit_and_persist_fast_pay_vote(
                                &tx,
                                &value_commitment,
                                &bulletproof_672,
                                true,
                                |tx_id| *tx_id,
                            ) && self.push_vote_queue(
                                QueuedVote {
                                    reply_to: Some(src),
                                    request_id,
                                    tx_id: persisted.into_signed_vote(),
                                },
                                Instant::now(),
                            ) {
                                self.maybe_issue_relay_ack(
                                    src,
                                    xcr_ponc::RelayTrafficKind::FastPayment,
                                    1,
                                    &tx.id,
                                );
                            }
                        } else if let Some(waiters) = self.in_flight_peer_votes.get_mut(&tx.id) {
                            if waiters.len() < 64 && !waiters.contains(&(src, request_id)) {
                                waiters.push((src, request_id));
                            }
                        } else if self.in_flight_peer_votes.len() < MAX_PENDING_BP_VERIFY_JOBS
                            && !self.in_flight_sender_nonces.contains(&slot)
                            && let Some(sender) = SenderKey::of(&tx, &self.ledger)
                        {
                            // Offload heavy PQ signature (ML-DSA-65/SLH-DSA-256s) + Bulletproof
                            // verification onto `CryptoVerifyPool` (`[S3-05]`).
                            let tx_id = tx.id;
                            if self
                                .bp_pool
                                .job_tx
                                .try_send(VerifyTask::PeerVote {
                                    peer_addr: src,
                                    request_id,
                                    tx,
                                    sender,
                                    value_commitment,
                                    bulletproof_672,
                                    signature_preverified: false,
                                })
                                .is_ok()
                            {
                                self.in_flight_peer_votes
                                    .insert(tx_id, vec![(src, request_id)]);
                                self.in_flight_sender_nonces.insert(slot);
                            }
                        }
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// Forwards an inbound `QuorumVoteRequest` across up to [`FAST_PAY_MAX_RELAY_HOPS`] (`4`)
    /// hops toward active committee / Kademlia-routed peers so FastPay submitted to non-committee
    /// nodes reliably gathers `>= 2/3` committee votes in 1B-node meshes (`[S3-02]`).
    fn maybe_forward_quorum_vote_request(
        &mut self,
        src: SocketAddr,
        request_id: u64,
        tx: &Transaction,
        value_commitment: [u8; 32],
        bulletproof_672: &[u8],
    ) {
        const RELAY_DEDUP_TTL: Duration = Duration::from_secs(10);
        const MAX_RELAY_TRACKED: usize = 4_096;
        if request_id & POOL_REQUEST_BIT != 0 || self.ledger.finalized_txs.contains(&tx.id) {
            return;
        }
        let remaining_ttl = if request_id & RELAY_VOTE_REQUEST_BIT != 0 {
            ((request_id & RELAY_TTL_MASK) >> RELAY_TTL_SHIFT) as u8
        } else {
            FAST_PAY_MAX_RELAY_HOPS
        };
        if remaining_ttl == 0 {
            return;
        }
        let now = Instant::now();
        self.forwarded_vote_requests
            .retain(|_, (t, _)| now.saturating_duration_since(*t) < RELAY_DEDUP_TTL);
        if self
            .forwarded_vote_requests
            .get(&tx.id)
            .is_some_and(|(_, prev_ttl)| *prev_ttl >= remaining_ttl)
        {
            return;
        }
        let targets: Vec<SocketAddr> = self
            .committee_or_mesh_targets(Some(src))
            .into_iter()
            .take(MAX_RECONCILE_TARGETS_PER_TX)
            .collect();
        if targets.is_empty() {
            return;
        }
        if !self.forwarded_vote_requests.contains_key(&tx.id)
            && self.forwarded_vote_requests.len() >= MAX_RELAY_TRACKED
            && let Some(oldest) = self
                .forwarded_vote_requests
                .iter()
                .min_by_key(|(_, (t, _))| *t)
                .map(|(&k, _)| k)
        {
            self.forwarded_vote_requests.remove(&oldest);
        }
        self.forwarded_vote_requests
            .insert(tx.id, (now, remaining_ttl));

        self.relayed_vote_origins
            .retain(|_, (_, _, t)| now.saturating_duration_since(*t) < RELAY_DEDUP_TTL);
        if self.relayed_vote_origins.len() >= MAX_RELAY_TRACKED
            && let Some(oldest) = self
                .relayed_vote_origins
                .iter()
                .min_by_key(|(_, (_, _, t))| *t)
                .map(|(&k, _)| k)
        {
            self.relayed_vote_origins.remove(&oldest);
        }

        let next_ttl = u64::from(remaining_ttl.saturating_sub(1).min(7));
        let seq =
            self.next_vote_req_id & !(POOL_REQUEST_BIT | RELAY_VOTE_REQUEST_BIT | RELAY_TTL_MASK);
        self.next_vote_req_id = self.next_vote_req_id.wrapping_add(1).max(1);
        let relay_req_id = RELAY_VOTE_REQUEST_BIT | (next_ttl << RELAY_TTL_SHIFT) | seq;
        self.relayed_vote_origins
            .insert(relay_req_id, (src, request_id, now));
        let fwd = P2pMessage::QuorumVoteRequest {
            request_id: relay_req_id,
            tx: tx.clone(),
            value_commitment,
            bulletproof_672: bulletproof_672.to_vec(),
        };
        broadcast_encrypted_to_targets(&mut self.endpoint, &mut self.sessions, &targets, &fwd);
    }

    pub(super) fn on_quorum_vote_reply(
        &mut self,
        _src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::QuorumVoteReply {
            request_id,
            tx_id,
            validator,
            epoch,
            proof,
            vote_signature,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            // Multi-hop FastPay return path (`[S3-02]`): forward replies for relayed vote
            // requests straight back to the upstream requester with its original `request_id`.
            if request_id & RELAY_VOTE_REQUEST_BIT != 0 {
                if let Some(&(origin_peer, origin_req_id, _)) =
                    self.relayed_vote_origins.get(&request_id)
                {
                    let back = P2pMessage::QuorumVoteReply {
                        request_id: origin_req_id,
                        tx_id,
                        validator,
                        epoch,
                        proof,
                        vote_signature,
                    };
                    let _ =
                        send_encrypted(&mut self.endpoint, &mut self.sessions, origin_peer, &back);
                }
                return Ok(Flow::Continue);
            }
            let vote = BatchVote {
                validator,
                proof,
                signature: vote_signature,
            };
            // A vote for a pool spend this node collects (`pool_spend_handlers.rs`).
            if request_id & POOL_REQUEST_BIT != 0 {
                self.record_pool_vote(request_id, tx_id, vote, epoch);
                return Ok(Flow::Continue);
            }
            if let Some(rtt_ms) = record_vote(
                request_id,
                tx_id,
                vote,
                epoch,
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
        Ok(Flow::Continue)
    }

    pub(super) fn on_finality_commit(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::FinalityCommit {
            tx,
            fee_worker,
            fee_burned,
            certificate,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                return Ok(Flow::Continue);
            }
            let commit = CertifiedCommit {
                tx,
                fee_worker,
                fee_burned,
                certificate,
            };
            // Commits are relayed, so most nodes hear each one more than once.
            // A copy already applied, or already waiting for an earlier nonce,
            // needs no second certificate check.
            if self.ledger.finalized_txs.contains(&commit.tx.id)
                || self.commit_tracker.is_deferred(&commit.tx)
            {
                return Ok(Flow::Continue);
            }
            // Only a quorum certificate makes a transaction final: never apply a
            // commit on a peer's word alone.
            if verify_certified_commit(
                &commit,
                &self.chain,
                &self.committee,
                &self.committee_history,
                &mut self.vote_cache,
                &self.rules,
            ) {
                self.maybe_issue_relay_ack(
                    src,
                    xcr_ponc::RelayTrafficKind::FastPayment,
                    2,
                    &commit.tx.id,
                );
                if self.commit_tracker.apply_or_defer(
                    &commit,
                    &mut self.ledger,
                    &mut self.non_equivocation_locks,
                    &mut self.unsettled_fee_bits,
                    &self.rules,
                )? {
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        Some(src),
                        &commit.to_message(),
                    );
                }
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_commit_summary(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::CommitSummary { recent_tx_ids } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            let missing: Vec<Hash32> = recent_tx_ids
                .into_iter()
                .filter(|id| !self.ledger.finalized_txs.contains(id))
                .take(24)
                .collect();
            if !missing.is_empty() {
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::RequestCommits {
                        missing_tx_ids: missing,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_request_commits(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestCommits { missing_tx_ids } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            let now = Instant::now();
            if !self.p2p_request_budget.allow_request(src, now) {
                return Ok(Flow::Continue);
            }
            for id in missing_tx_ids.into_iter().take(24) {
                if let Some(stored) = self.commit_tracker.by_id.get(&id).cloned() {
                    let reply = stored.to_message();
                    if !self.p2p_request_budget.allow_response_bytes(
                        src,
                        reply.encoded_size_hint(),
                        false,
                        now,
                    ) {
                        break;
                    }
                    let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
                }
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_request_sender_commits(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestSenderCommits { sender, from_nonce } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            let now = Instant::now();
            if !self.p2p_request_budget.allow_request(src, now) {
                return Ok(Flow::Continue);
            }
            for n in from_nonce..from_nonce.saturating_add(16) {
                if let Some(&id) = self.commit_tracker.by_sender_nonce.get(&(sender, n))
                    && let Some(stored) = self.commit_tracker.by_id.get(&id)
                {
                    let reply = stored.to_message();
                    if !self.p2p_request_budget.allow_response_bytes(
                        src,
                        reply.encoded_size_hint(),
                        false,
                        now,
                    ) {
                        break;
                    }
                    let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
                } else {
                    break;
                }
            }
        }
        Ok(Flow::Continue)
    }
}
