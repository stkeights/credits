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
            // NODE-H5: Peer echo cancels any pending local Dandelion++ fallback broadcast.
            self.peers.private_relay.cancel(&tx.id);
            if self.consensus.committee.is_some() {
                let am_committee = self
                    .consensus
                    .committee
                    .as_ref()
                    .is_some_and(|c| c.get_member(&self.identity.local_address).is_some());
                // Multi-hop FastPay relay (`[S3-02]`) + Dandelion++ stem fluffing (`[HI-25]`):
                // forward when non-committee, lacking direct supermajority committee sessions, OR
                // receiving a fresh single-hop Dandelion++ stem (`request_id & RELAY_VOTE_REQUEST_BIT
                // == 0`) so stem requests immediately fan out to the committee instead of stalling
                // 350 ms waiting on the originator's fallback timer!
                let is_dandelion_stem = (request_id & RELAY_VOTE_REQUEST_BIT) == 0
                    && (request_id & POOL_REQUEST_BIT) == 0;
                if !am_committee || !self.has_direct_committee_supermajority() || is_dandelion_stem
                {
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
                if self.durability.ledger.finalized_txs.contains(&tx.id) {
                    // M-4 + [11 HIGH-07]: Verify canonical tx digest BEFORE re-signing quorum
                    // votes for active, non-expired finalized transactions, rate-limit per
                    // `(src, tx.id)`, and NEVER issue EdgeRelay receipts for already-finalized txs.
                    const VOTE_REISSUE_COOLDOWN: Duration = Duration::from_millis(500);
                    const MAX_VOTE_REISSUE_ENTRIES: usize = 4_096;
                    if tx.id == xcr_consensus::tx_signing_digest_for_tx(&self.config.chain, &tx)
                        && tx.check_expiry_at(self.consensus.active_epoch).is_ok()
                    {
                        let now = Instant::now();
                        let key = (src, tx.id);
                        let throttled =
                            self.settlement
                                .vote_reissue_guard
                                .get(&key)
                                .is_some_and(|last| {
                                    now.saturating_duration_since(*last) < VOTE_REISSUE_COOLDOWN
                                });
                        if !throttled
                            && !self
                                .settlement
                                .vote_queue
                                .iter()
                                .any(|q| q.reply_to == Some(src) && q.tx_id == tx.id)
                        {
                            if !self.settlement.vote_reissue_guard.contains_key(&key)
                                && self.settlement.vote_reissue_guard.len()
                                    >= MAX_VOTE_REISSUE_ENTRIES
                            {
                                self.settlement.vote_reissue_guard.retain(|_, t| {
                                    now.saturating_duration_since(*t) < VOTE_REISSUE_COOLDOWN
                                });
                                if self.settlement.vote_reissue_guard.len()
                                    >= MAX_VOTE_REISSUE_ENTRIES
                                    && let Some(oldest) = self
                                        .settlement
                                        .vote_reissue_guard
                                        .iter()
                                        .min_by_key(|(_, t)| **t)
                                        .map(|(k, _)| *k)
                                {
                                    self.settlement.vote_reissue_guard.remove(&oldest);
                                }
                            }
                            self.settlement.vote_reissue_guard.insert(key, now);
                            let _ = self.push_vote_queue(
                                QueuedVote {
                                    reply_to: Some(src),
                                    request_id,
                                    tx_id: tx.id,
                                },
                                now,
                            );
                        }
                    }
                } else if let Some(slot) = fast_path_slot(&tx) {
                    let missing_prior = match &tx.kind {
                        TransactionKind::FastTransfer { from, nonce, .. }
                        | TransactionKind::BatchFastTransfer { from, nonce, .. } => {
                            // [DA-C3 F-01B]: Promote cold-evicted sender before inspecting local nonce.
                            let _ = self
                                .durability
                                .ledger
                                .promote_cold_account_if_needed(from)?;
                            let local_nonce = self
                                .durability
                                .ledger
                                .accounts
                                .get(from)
                                .map(|sp| sp.state.nonce);
                            if local_nonce.is_none_or(|cur| cur < *nonce) {
                                let _ = send_encrypted(
                                    &mut self.peers.endpoint,
                                    &mut self.peers.sessions,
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
                                .durability
                                .ledger
                                .stealth_utxos
                                .get(input_one_time_address)
                                .copied()
                                .unwrap_or(Amount::ZERO);
                            // [C-22]: Only skip funding requests once ALL stealth claim waves
                            // (`0..=MAX_STEALTH_CLAIM_WAVES`) are exhausted, not merely Wave 0!
                            let waves_exhausted = local_amt.is_zero()
                                && xcr_state_transition::fast_pay::next_stealth_claim_nullifier(
                                    &self.durability.ledger,
                                    input_one_time_address,
                                )
                                .is_none();
                            if local_amt < *input_amount && !waves_exhausted {
                                let _ = send_encrypted(
                                    &mut self.peers.endpoint,
                                    &mut self.peers.sessions,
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
                        && validate_fast_transfer_state_cheap(
                            &self.config.chain,
                            &tx,
                            &value_commitment,
                            &bulletproof_672,
                            &self.durability.ledger,
                            &mut self.settlement.non_equivocation_locks,
                            min_fee_bits,
                            self.consensus.active_epoch,
                            xcr_state_transition::day_index(
                                self.consensus.seal.last_seal_time_unix,
                            ),
                            self.settlement
                                .payment_guards
                                .frozen_in(self.consensus.active_epoch),
                            self.settlement
                                .payment_guards
                                .frozen_stealth_in(self.consensus.active_epoch),
                        )
                        .is_ok()
                    {
                        if self.settlement.verified_cache.get(&tx.id)
                            == Some(&verified_key(&tx, &value_commitment, &bulletproof_672))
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
                        } else if let Some(waiters) =
                            self.settlement.in_flight_peer_votes.get_mut(&tx.id)
                        {
                            if waiters.len() < 64 && !waiters.contains(&(src, request_id)) {
                                waiters.push((src, request_id));
                            }
                        } else if self.settlement.in_flight_peer_votes.len()
                            < MAX_PENDING_BP_VERIFY_JOBS
                            && !self.settlement.in_flight_sender_nonces.contains(&slot)
                            && let Some(sender) = SenderKey::of(&tx, &self.durability.ledger)
                        {
                            // Offload heavy PQ signature (ML-DSA-65/SLH-DSA-256s) + Bulletproof
                            // verification onto `CryptoVerifyPool` (`[S3-05]`).
                            let tx_id = tx.id;
                            if self
                                .settlement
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
                                self.settlement
                                    .in_flight_peer_votes
                                    .insert(tx_id, vec![(src, request_id)]);
                                self.settlement.in_flight_sender_nonces.insert(slot);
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
    ///
    /// Hardened against multi-hop amplification (`Item 12`):
    /// - Strictly pre-validates `tx.id`, expiry, fast-path slot, Bulletproof size (`672` B), and
    ///   minimum fast-pay fee BEFORE forwarding.
    /// - Clamps inbound `remaining_ttl` to `<= FAST_PAY_MAX_RELAY_HOPS` (`4`).
    /// - Deduplicates strictly by `tx.id` (never re-forwarding on bumped TTL).
    pub(super) fn maybe_forward_quorum_vote_request(
        &mut self,
        src: SocketAddr,
        request_id: u64,
        tx: &Transaction,
        value_commitment: [u8; 32],
        bulletproof_672: &[u8],
    ) {
        const RELAY_DEDUP_TTL: Duration = Duration::from_secs(10);
        const MAX_RELAY_TRACKED: usize = 4_096;
        let now = Instant::now();
        if request_id & POOL_REQUEST_BIT != 0
            || self.durability.ledger.finalized_txs.contains(&tx.id)
            || !self.peers.p2p_request_budget.allow_request(src, now)
        {
            return;
        }
        // Pre-validate canonical transaction structure, state eligibility (non-locking), and
        // cryptographic sender signature BEFORE consuming relay slots or amplifying (`Item 12`,
        // `RB3-MED-01`, `HI-24`, `DA-C3 F-01B`).
        if let TransactionKind::FastTransfer { from, .. }
        | TransactionKind::BatchFastTransfer { from, .. } = &tx.kind
        {
            let _ = self.durability.ledger.promote_cold_account_if_needed(from);
        }
        let Some(sender) = SenderKey::of(tx, &self.durability.ledger) else {
            return;
        };
        let max_sig_bytes = xcr_crypto::max_signature_bytes_for_scheme(sender.public_key.scheme);
        if tx.signature_bytes.is_empty()
            || tx.signature_bytes.len() > max_sig_bytes
            || bulletproof_672.len() != 672
            || tx.id != xcr_consensus::tx_signing_digest_for_tx(&self.config.chain, tx)
            || tx.check_expiry_at(self.consensus.active_epoch).is_err()
            || fast_path_slot(tx).is_none()
            || tx.fee().bits() < self.fast_pay_min_fee_bits()
        {
            return;
        }
        let min_fee_bits = self.fast_pay_min_fee_bits();
        if validate_fast_transfer_state_cheap(
            &self.config.chain,
            tx,
            &value_commitment,
            bulletproof_672,
            &self.durability.ledger,
            &mut self.settlement.non_equivocation_locks,
            min_fee_bits,
            self.consensus.active_epoch,
            xcr_state_transition::day_index(self.consensus.seal.last_seal_time_unix),
            self.settlement
                .payment_guards
                .frozen_in(self.consensus.active_epoch),
            self.settlement
                .payment_guards
                .frozen_stealth_in(self.consensus.active_epoch),
        )
        .is_err()
        {
            return;
        }
        let cache_hit = self.settlement.verified_cache.get(&tx.id)
            == Some(&verified_key(tx, &value_commitment, bulletproof_672));
        if !cache_hit && check_fast_transfer_signature(&self.config.chain, tx, &sender).is_err() {
            self.record_peer_misbehavior(src, 2);
            return;
        }
        let raw_ttl = if request_id & RELAY_VOTE_REQUEST_BIT != 0 {
            ((request_id & RELAY_TTL_MASK) >> RELAY_TTL_SHIFT) as u8
        } else {
            FAST_PAY_MAX_RELAY_HOPS
        };
        let remaining_ttl = raw_ttl.min(FAST_PAY_MAX_RELAY_HOPS);
        if remaining_ttl == 0 {
            return;
        }
        self.peers
            .forwarded_vote_requests
            .retain(|_, t| now.saturating_duration_since(*t) < RELAY_DEDUP_TTL);
        if self.peers.forwarded_vote_requests.contains_key(&tx.id) {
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
        if self.peers.forwarded_vote_requests.len() >= MAX_RELAY_TRACKED
            && let Some(oldest) = self
                .peers
                .forwarded_vote_requests
                .iter()
                .min_by_key(|(_, t)| **t)
                .map(|(&k, _)| k)
        {
            self.peers.forwarded_vote_requests.remove(&oldest);
        }
        self.peers.forwarded_vote_requests.insert(tx.id, now);

        self.peers
            .relayed_vote_origins
            .retain(|_, (_, _, t)| now.saturating_duration_since(*t) < RELAY_DEDUP_TTL);
        if self.peers.relayed_vote_origins.len() >= MAX_RELAY_TRACKED
            && let Some(oldest) = self
                .peers
                .relayed_vote_origins
                .iter()
                .min_by_key(|(_, (_, _, t))| *t)
                .map(|(&k, _)| k)
        {
            self.peers.relayed_vote_origins.remove(&oldest);
        }

        let next_ttl = u64::from(remaining_ttl.saturating_sub(1).min(FAST_PAY_MAX_RELAY_HOPS));
        let seq = self.settlement.next_vote_req_id
            & !(POOL_REQUEST_BIT | RELAY_VOTE_REQUEST_BIT | RELAY_TTL_MASK);
        self.settlement.next_vote_req_id = self.settlement.next_vote_req_id.wrapping_add(1).max(1);
        let relay_req_id = RELAY_VOTE_REQUEST_BIT | (next_ttl << RELAY_TTL_SHIFT) | seq;
        self.peers
            .relayed_vote_origins
            .insert(relay_req_id, (src, request_id, now));
        let fwd = P2pMessage::QuorumVoteRequest {
            request_id: relay_req_id,
            tx: tx.clone(),
            value_commitment,
            bulletproof_672: bulletproof_672.to_vec(),
        };
        broadcast_encrypted_to_targets(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            &targets,
            &fwd,
        );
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
                    self.peers.relayed_vote_origins.get(&request_id)
                {
                    let back = P2pMessage::QuorumVoteReply {
                        request_id: origin_req_id,
                        tx_id,
                        validator,
                        epoch,
                        proof,
                        vote_signature,
                    };
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        origin_peer,
                        &back,
                    );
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
            let now = Instant::now();
            if self.consensus.standby_locked
                || !self.peers.p2p_request_budget.allow_request(src, now)
            {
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
            if self.durability.ledger.finalized_txs.contains(&commit.tx.id)
                || self.settlement.commit_tracker.is_deferred(&commit.tx)
            {
                return Ok(Flow::Continue);
            }
            // Only a quorum certificate makes a transaction final: never apply a
            // commit on a peer's word alone. Resolve via `committee_for_epoch` first and
            // fall back to bounded `seal_chain` history (`<= MAX_SEAL_CHAIN_COMMITTEE_LOOKBACK`,
            // `C1`) so delayed commits across short partitions still verify.
            let verified = resolve_committee_from_state(
                &self.consensus,
                &self.durability.seal_chain,
                commit.certificate.epoch,
            )
            .is_some_and(|c| {
                verify_certified_commit_with_committee(
                    &commit,
                    &self.config.chain,
                    c.as_ref(),
                    &mut self.settlement.vote_cache,
                    &self.config.rules,
                )
            });
            if verified {
                self.maybe_issue_relay_ack(
                    src,
                    xcr_ponc::RelayTrafficKind::FastPayment,
                    2,
                    &commit.tx.id,
                );
                if self.settlement.commit_tracker.apply_or_defer(
                    &commit,
                    &mut self.durability.ledger,
                    &mut self.settlement.non_equivocation_locks,
                    &mut self.settlement.unsettled_fee_bits,
                    &self.config.rules,
                )? {
                    broadcast_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        Some(src),
                        &commit.to_message(),
                    );
                }
            } else {
                self.record_peer_misbehavior(src, 2);
            }
        }
        Ok(Flow::Continue)
    }

    /// Resolves the [`QuorumCommittee`] for `epoch`, checking the hot in-RAM `committee` +
    /// `committee_history` ring first and falling back to bounded `seal_chain` reconstruction
    /// (`<= MAX_SEAL_CHAIN_COMMITTEE_LOOKBACK` epochs behind `active_epoch`, `C1`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn resolve_committee_for_epoch(
        &self,
        epoch: EpochId,
    ) -> Option<std::borrow::Cow<'_, QuorumCommittee>> {
        resolve_committee_from_state(&self.consensus, &self.durability.seal_chain, epoch)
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
                .filter(|id| !self.durability.ledger.finalized_txs.contains(id))
                .take(24)
                .collect();
            if !missing.is_empty() {
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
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
            if !self.peers.p2p_request_budget.allow_request(src, now) {
                return Ok(Flow::Continue);
            }
            for id in missing_tx_ids.into_iter().take(24) {
                if let Some(stored) = self.settlement.commit_tracker.by_id.get(&id).cloned() {
                    let reply = stored.to_message();
                    if !self.peers.p2p_request_budget.allow_response_bytes(
                        src,
                        reply.encoded_size_hint(),
                        false,
                        now,
                    ) {
                        break;
                    }
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        src,
                        &reply,
                    );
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
            if !self.peers.p2p_request_budget.allow_request(src, now) {
                return Ok(Flow::Continue);
            }
            for n in from_nonce..from_nonce.saturating_add(16) {
                if let Some(&id) = self
                    .settlement
                    .commit_tracker
                    .by_sender_nonce
                    .get(&(sender, n))
                    && let Some(stored) = self.settlement.commit_tracker.by_id.get(&id)
                {
                    let reply = stored.to_message();
                    if !self.peers.p2p_request_budget.allow_response_bytes(
                        src,
                        reply.encoded_size_hint(),
                        false,
                        now,
                    ) {
                        break;
                    }
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        src,
                        &reply,
                    );
                } else {
                    break;
                }
            }
        }
        Ok(Flow::Continue)
    }
}
