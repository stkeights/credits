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

//! Seal proposals, votes and decisions arriving from peers.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Inbound seal-proposal pre-vote judgment delegates directly to
//!   `xcr_epoch_kernel::consensus_driver::judge_proposed_seal_step`; this module retains live P2P
//!   missing-op/missing-relay/missing-DAG fetch hooks and round-gating orchestration.

use super::*;

impl NodeState {
    /// Gives the engine a proposal whose contents this node holds, with its verdict on them.
    pub(in crate::mesh_node) fn feed_seal_proposal(
        &mut self,
        proposal: SealProposal,
        from: Option<SocketAddr>,
    ) -> io::Result<()> {
        let now_unix = current_unix_secs();
        type RelayCommitment = (Address, u32, Hash32);
        type CandidateSealBody = (
            Vec<Hash32>,
            SealReserves,
            u64,
            Vec<RelayCommitment>,
            SealJudgeOutcome,
        );
        let mut reserve_check = None;
        let mut candidate_body: Option<CandidateSealBody> = None;
        let (pre_verdict, pre_judge_args) = {
            let Some(state) = self.consensus.seal.round.as_ref() else {
                return Ok(());
            };
            // `NODE-02`: Never evaluate or bind reserves/pool_book for an unstarted epoch seal window
            // or a future round ahead of `state.engine.round()`.
            if !state.started || proposal.round > state.engine.round() {
                return Ok(());
            }
            if state.rejected.contains(&proposal.seal_id) {
                (Some(Verdict::Invalid), None)
            } else if let Some(body) = state.bodies.get(&proposal.seal_id) {
                if !state.engine.is_validator() {
                    (Some(Verdict::Valid), None)
                } else if !self.settlement.contract_ops.missing(&body.ops).is_empty() {
                    (Some(Verdict::AwaitingOps), None)
                } else {
                    // [RC-CORE-2-08]: Promote cold-evicted reserved accounts before `check_reserves`
                    // so cold-evicted nodes agree bit-for-bit with full-RAM nodes.
                    if self.durability.ledger.has_cold_evicted_accounts()
                        && !body.reserves.account_nonce_pins.is_empty()
                    {
                        let pin_addrs: Vec<Address> = body
                            .reserves
                            .account_nonce_pins
                            .iter()
                            .map(|&(a, _)| a)
                            .collect();
                        let _ = self
                            .durability
                            .ledger
                            .promote_cold_accounts_if_needed(&pin_addrs)?;
                    }
                    let check = check_reserves(&body.reserves, &self.durability.ledger);
                    if check.account_ahead.is_some() {
                        // A payment from a reserved Account became final after the seal was built.
                        (Some(Verdict::Invalid), None)
                    } else if !check.ready() {
                        reserve_check = Some(check);
                        (Some(Verdict::AwaitingReserves), None)
                    } else {
                        (None, Some((body.reserves.clone(), body.time_unix)))
                    }
                }
            } else {
                return Ok(());
            }
        };
        let base_verdict = if let Some(v) = pre_verdict {
            v
        } else {
            let Some((body_reserves, body_time_unix)) = pre_judge_args else {
                return Ok(());
            };
            let runnable_certified = self.runnable_certified_ops_for_seal(
                self.consensus.active_epoch,
                &body_reserves,
                body_time_unix,
                proposal.round >= 2,
            );
            let Some(state) = self.consensus.seal.round.as_ref() else {
                return Ok(());
            };
            let Some(body) = state.bodies.get(&proposal.seal_id) else {
                return Ok(());
            };
            let prev_cert_mtp = self
                .config
                .rules
                .rules_at(self.consensus.active_epoch)
                .median_seal_clock
                .then_some(self.consensus.seal.prev_cert_mtp_unix)
                .flatten();
            let max_silence = consensus_silence_intervals(
                self.consensus.seal.last_seal_time_unix,
                body.time_unix,
                self.config.cfg.epoch_interval.as_secs().max(1),
                proposal.round,
            );
            let locked_payment_accounts: BTreeSet<Address> = body
                .reserves
                .account_nonce_pins
                .iter()
                .filter(|&&(acct, pin_nonce)| {
                    self.unapplied_payment_vote(acct, pin_nonce).is_some()
                })
                .map(|&(acct, _)| acct)
                .collect();
            let locked_payment_stealth: BTreeSet<Address> = body
                .reserves
                .stealth
                .iter()
                .filter(|&&(s, _)| self.unapplied_stealth_payment_vote(s).is_some())
                .map(|&(s, _)| s)
                .collect();
            let prev_q8 = self.canonical_prev_difficulty_q8();
            let expected_prev_root = self.expected_zk_prev_state_root();
            let zk_proofs = self.epoch_zk_batch_proofs(
                self.consensus.active_epoch,
                &self.consensus.active_epoch_seed,
            );
            let current_committee = self
                .consensus
                .committee
                .as_ref()
                .filter(|c| c.epoch == self.consensus.active_epoch);
            let eligible_relays = self.eligible_edge_relays_for_epoch(self.consensus.active_epoch);
            // `C-04`: never prevote a seal that omits a BFT DAG wave this validator signed
            // during initial rounds (`proposal.round < 2`, giving restarted validators time to
            // sync certified waves from peers). If a wave in `dag_votes.bin` still has no
            // `DagOrderCertificate` by round 2+ (e.g. an empty wave or a wave that never reached
            // 2/3 before `seal_voting_started` froze voting), fall back to enforcing
            // `certified_waves` so an uncertifiable wave cannot permanently deadlock finality.
            let voted_waves = (proposal.round < 2)
                .then(|| {
                    self.consensus
                        .bft_dag
                        .voted_wave_ids(self.consensus.active_epoch)
                })
                .flatten();
            let outcome = judge_proposed_seal(
                &self.config.rules,
                self.consensus.active_epoch,
                &self.consensus.active_epoch_seed,
                prev_q8,
                &self.consensus.last_seal_shares,
                max_silence,
                body,
                proposal.valid_round.is_none(),
                now_unix,
                self.consensus.seal.last_seal_time_unix,
                self.seal_time_cap_epoch(),
                prev_cert_mtp,
                &self.consensus.seal.known_work,
                &self.consensus.share_dag,
                &self.consensus.share_meta,
                self.settlement.unsettled_fee_bits,
                &self.consensus.bft_dag.certified_waves,
                runnable_certified.as_ref(),
                self.consensus.relay_book.bundles_by_root(),
                &locked_payment_accounts,
                &locked_payment_stealth,
                &zk_proofs,
                expected_prev_root,
                self.expected_zk_tx_batch_root(),
                None,
                current_committee,
                eligible_relays.as_ref(),
                voted_waves.as_ref(),
                Some(self.consensus.relay_book.epoch_confirm_ms()).filter(|&ms| ms > 0),
            );
            let judged = outcome.verdict;
            let relay_commitments = body.verified.dag.edge_relay_commitments();
            if judged == Verdict::Valid && !relay_commitments.is_empty() {
                self.consensus
                    .relay_book
                    .mark_seal_referenced(&relay_commitments);
            }
            candidate_body = Some((
                body.ops.clone(),
                body.reserves.clone(),
                body.time_unix,
                relay_commitments,
                outcome,
            ));
            judged
        };

        // `NODE-02` + `MED-06`: Execute `judge_proposed_seal_step` AND canonical `SealReserves`
        // verification BEFORE touching `pool_book.begin_seal` or freezing reserved inputs, and
        // skip freezing if this validator is already locked on a different `seal_id` that will not
        // unlock for this proposal.
        let locked_elsewhere = self.consensus.seal.round.as_ref().is_some_and(|state| {
            state.engine.locked().is_some_and(|(lr, locked_id)| {
                locked_id != proposal.seal_id && !proposal.valid_round.is_some_and(|vr| vr > lr)
            })
        });
        let verdict = match (base_verdict, candidate_body) {
            (Verdict::Valid, Some((ops, reserves, seal_time_unix, _, outcome))) => {
                if !self.verify_canonical_seal_reserves(&ops, &reserves, seal_time_unix) {
                    Verdict::Invalid
                } else if let Some(pool_verdict) = self.judge_seal_pool_spends(&reserves, from) {
                    pool_verdict
                } else if self
                    .config
                    .rules
                    .rules_at(self.consensus.active_epoch)
                    .fast_pool_spends
                    && let Err(e) = self
                        .settlement
                        .pool_book
                        .begin_seal(self.consensus.active_epoch)
                {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Error,
                        "pool",
                        &format!("not accepting seal: could not save seal_began ({e})"),
                    );
                    Verdict::Invalid
                } else if !locked_elsewhere
                    && let Err(e) = self.freeze_reserved_inputs(
                        outcome.required_frozen_accounts,
                        outcome.required_frozen_stealth,
                    )
                {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Warn,
                        "seal",
                        &format!(
                            "not accepting a seal in epoch {}: the Pockets it reserves could \
                         not be saved ({e})",
                            self.consensus.active_epoch.0
                        ),
                    );
                    Verdict::Invalid
                } else {
                    Verdict::Valid
                }
            }
            (Verdict::AwaitingOps, Some((ops, reserves, seal_time_unix, relay_commitments, _))) => {
                // Live P2P fetch hooks for missing EdgeRelay bundles or missing BFT DAG waves/ops.
                let _ = self.judge_seal_relay_commitments(
                    self.consensus.active_epoch,
                    &relay_commitments,
                    &reserves,
                    from,
                );
                let _ = self.judge_seal_dag_order(
                    self.consensus.active_epoch,
                    &ops,
                    &reserves,
                    seal_time_unix,
                    from,
                );
                Verdict::AwaitingOps
            }
            (Verdict::AwaitingReserves, Some((_, reserves, _, _, _))) => {
                if let Some((account, number)) = self.reserve_blocked_by_payment(&reserves) {
                    self.adopt_unfinished_payment(account, number);
                }
                Verdict::AwaitingReserves
            }
            (Verdict::Invalid, Some((ops, reserves, seal_time_unix, _, _))) => {
                // On BFT DAG mismatch/omission, share our certified waves so the next round converges.
                let _ = self.judge_seal_dag_order(
                    self.consensus.active_epoch,
                    &ops,
                    &reserves,
                    seal_time_unix,
                    from,
                );
                // On `covers_known_work` mismatch/omission, push our higher-weight shares for any
                // under-credited settled author to the committee so the next round converges in
                // 1 RTT instead of deadlocking on diverged in-memory `share_dag`s.
                self.reconcile_missing_known_work(proposal.seal_id);
                Verdict::Invalid
            }
            (other, _) => other,
        };
        if matches!(
            verdict,
            Verdict::AwaitingFees | Verdict::AwaitingOps | Verdict::AwaitingReserves
        ) {
            let Some(state) = self.consensus.seal.round.as_mut() else {
                return Ok(());
            };
            let ops = match verdict {
                Verdict::AwaitingOps => state
                    .bodies
                    .get(&proposal.seal_id)
                    .map(|body| body.ops.clone()),
                _ => None,
            };
            let held = state
                .awaiting_fees
                .iter()
                .any(|p| p.round == proposal.round && p.seal_id == proposal.seal_id);
            if !held && state.awaiting_fees.len() < MAX_AWAITING_FEES {
                state.awaiting_fees.push(proposal);
            }
            if let Some(ops) = ops {
                self.request_missing_ops(&ops, from);
            }
            if let Some(check) = reserve_check {
                self.request_reserved_inputs(&check, from);
            }
            return Ok(());
        }
        let Some(state) = self.consensus.seal.round.as_mut() else {
            return Ok(());
        };
        let actions = state
            .engine
            .on_proposal(proposal, verdict == Verdict::Valid);
        self.run_seal_actions(actions, from)
    }

    /// A member's proposal for the active epoch's seal, with the seal's contents.
    pub(in crate::mesh_node) fn on_seal_proposal(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealProposal {
            proposal,
            time_unix,
            settled_fees,
            shares,
            ops,
            reserves,
            next_epoch_seed,
            next_committee_root,
            endurance_after,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if self.consensus.standby_locked || self.peers.wan_sync.peer.is_some() {
            return Ok(Flow::Continue);
        }
        if proposal.epoch > self.consensus.active_epoch {
            self.catch_up_with(src, proposal.epoch);
            return Ok(Flow::Continue);
        }
        if proposal.epoch < self.consensus.active_epoch {
            return Ok(Flow::Continue);
        }
        self.ensure_seal_round();
        let chain = self.config.chain;
        let prev_seal_id = self.durability.seal_chain.last_seal_id(&chain);
        let Some(state) = self.consensus.seal.round.as_mut() else {
            return Ok(Flow::Continue);
        };
        let decided_on_it = state
            .certificate
            .as_ref()
            .is_some_and(|certificate| certificate.seal_id == proposal.seal_id);
        // Peers send a round's proposal again at intervals; one this node has already checked
        // needs nothing more — unless the committee decided on this seal and we still need its
        // body to apply it.
        if !decided_on_it && state.relayed.contains(&(proposal.round, proposal.seal_id)) {
            return Ok(Flow::Continue);
        }
        // A proposal for a round far ahead of this node's waits until the node gets there
        // (peers send it again), unless the committee has already decided on that very seal.
        let near = proposal.round
            <= state
                .engine
                .round()
                .saturating_add(xcr_consensus::MAX_PROPOSAL_ROUNDS_AHEAD);
        if !near && !decided_on_it {
            return Ok(Flow::Continue);
        }
        // Cheap checks first: the proposer's turn, signature, and structural wire bounds.
        if proposal.proposer != state.engine.proposer(proposal.round)
            || !proposal.verify_signature(&chain, state.engine.committee())
            || shares.is_empty()
            || shares.len() > xcr_p2p::MAX_EPOCH_SEAL_SHARES
            || ops.len() > xcr_p2p::p2p::MAX_SEAL_OPS
            || reserves.account_nonce_pins.len() > xcr_p2p::p2p::MAX_SEAL_RESERVED_ACCOUNTS
            || reserves.stealth.len() > xcr_p2p::p2p::MAX_SEAL_RESERVED_STEALTH
            || time_unix > current_unix_secs().saturating_add(SEAL_TIME_MAX_AHEAD_SECS)
        {
            return Ok(Flow::Continue);
        }
        let defer_for_round =
            (!state.started || proposal.round > state.engine.round()) && !decided_on_it;
        let id = proposal.seal_id;
        // [DA-C3 F-09]: Ignore `state.rejected` when determining `needs_body` — ONLY an already-
        // verified body in `state.bodies` satisfies `!needs_body`. If a proposal's `seal_id` was
        // previously rejected, never defer or relay unverified incoming wire fields!
        if state.rejected.contains(&id) {
            return Ok(Flow::Continue);
        }
        let needs_body = !state.bodies.contains_key(&id);
        if needs_body && !defer_for_round {
            // One seal per round is examined, plus whichever seal the committee has decided
            // on. A second, different seal from a round's proposer is only evidence against it.
            if state.engine.proposal(proposal.round).is_some() && !decided_on_it {
                state.relayed.insert((proposal.round, id));
                let actions = state.engine.on_proposal(proposal, false);
                self.run_seal_actions(actions, Some(src))?;
                return Ok(Flow::Continue);
            }
            // Keep a bounded number of seals: the one from the oldest round goes first, never
            // the one this validator is locked on.
            if state.bodies.len() >= MAX_SEAL_BODIES {
                let locked = state.engine.locked().map(|(_, locked_id)| locked_id);
                let oldest = state
                    .bodies
                    .iter()
                    .filter(|(held, _)| Some(**held) != locked)
                    .min_by_key(|(_, body)| body.proposal.round)
                    .map(|(held, _)| *held);
                if let Some(oldest) = oldest {
                    state.bodies.remove(&oldest);
                    state.relayed.retain(|(_, seen)| *seen != oldest);
                }
            }
        }
        // [11 HIGH-04]: Verify share work AND `seal_header_id == proposal.seal_id` BEFORE ever
        // inserting into `deferred_proposals` (or requesting EdgeRelay bundles) so a malicious
        // peer cannot pin the per-round deferred slot with an unverified or tampered body!
        if needs_body {
            let max_silence = consensus_silence_intervals(
                self.consensus.seal.last_seal_time_unix,
                time_unix,
                self.config.cfg.epoch_interval.as_secs().max(1),
                proposal.round,
            );
            let Ok(verified) =
                self.verify_seal_shares_cached(proposal.epoch, id, &shares, max_silence)
            else {
                return Ok(Flow::Continue);
            };
            // Boundary Audit P0.3: When `edge_relay_rewards` is active and this proposal carries
            // verified `EdgeRelay` shares, wait for all referenced `RelayReceiptBundle`s before
            // computing `header_of` so both header construction and `seal_apply` hash the exact
            // same `RelaySealContext`.
            if self
                .config
                .rules
                .rules_at(proposal.epoch)
                .edge_relay_rewards
                && let Some(relay_ref) = reserves.relay
            {
                let commitments = verified.dag.edge_relay_commitments();
                if !commitments.is_empty() {
                    // Mark commitments referenced by this verified committee proposer's seal BEFORE
                    // checking/requesting missing bundles so incoming `RelayReceiptBundle` replies
                    // are admitted and protected from `MAX_BUNDLES_PER_RELAY` eviction.
                    self.consensus.relay_book.mark_seal_referenced(&commitments);
                    self.retry_pending_relay_bundles();
                    if self
                        .consensus
                        .relay_book
                        .collect_receipts_for_commitments(&commitments)
                        .is_none()
                    {
                        // Broadcast to peers (cooldown-gated) rather than asking only `src`, which
                        // may be a relayer that does not hold the proposer's `seal_bundles` cache.
                        self.request_missing_relay_receipts(
                            proposal.epoch,
                            relay_ref.receipt_bundle_digest,
                            None,
                        );
                        if let Some(state) = self.consensus.seal.round.as_mut()
                            && state.deferred_proposals.len()
                                <= xcr_consensus::MAX_PROPOSAL_ROUNDS_AHEAD as usize + 1
                        {
                            state.deferred_proposals.entry(proposal.round).or_insert((
                                src,
                                P2pMessage::SealProposal {
                                    proposal,
                                    time_unix,
                                    settled_fees,
                                    shares,
                                    ops,
                                    reserves,
                                    next_epoch_seed,
                                    next_committee_root,
                                    endurance_after,
                                },
                            ));
                        }
                        return Ok(Flow::Continue);
                    }
                }
            }
            let relay_ctx = self.build_relay_seal_context(proposal.epoch, &verified, &reserves);
            let place = SealPlace {
                chain: self.config.chain,
                shard_id: self.consensus.active_shard_id,
                rules: &self.config.rules,
                epoch: proposal.epoch,
                epoch_seed: self.consensus.active_epoch_seed,
                prev_seal_id,
                prev_cumulative_ponc_work: self
                    .durability
                    .seal_chain
                    .last()
                    .map_or(0, |link| link.header.cumulative_ponc_work),
                endurance: self.consensus.endurance_pool,
                supply: supply_before_seal(&self.durability.ledger),
                current_committee: self.consensus.committee.as_ref(),
                proven_miners: proven_miners_for_seal(&self.durability.ledger, &verified),
            };
            let (header, next_committee) = header_of(
                &place,
                time_unix,
                &ops,
                &reserves,
                settled_fees,
                &shares,
                &verified,
                relay_ctx.as_ref(),
            );
            if seal_header_id(&chain, &header) != id
                || header.next_epoch_seed != next_epoch_seed
                || header.next_committee_root != next_committee_root
                || header.endurance_after != endurance_after
            {
                // Body does not match `proposal.seal_id` (or claimed outcome). Drop without
                // poisoning `state.rejected` or pinning `deferred_proposals`.
                return Ok(Flow::Continue);
            }
            // `NODE-02` + `11 HIGH-04`: Now that `seal_header_id == proposal.seal_id` is
            // cryptographically verified, defer pre-window / future-round proposals cleanly
            // without running `pool_book.begin_seal` or `bind_to_seal`!
            if defer_for_round {
                if let Some(state) = self.consensus.seal.round.as_mut()
                    && (state.deferred_proposals.contains_key(&proposal.round)
                        || state.deferred_proposals.len()
                            <= xcr_consensus::MAX_PROPOSAL_ROUNDS_AHEAD as usize + 1)
                {
                    state.deferred_proposals.insert(
                        proposal.round,
                        (
                            src,
                            P2pMessage::SealProposal {
                                proposal,
                                time_unix,
                                settled_fees,
                                shares,
                                ops,
                                reserves,
                                next_epoch_seed,
                                next_committee_root,
                                endurance_after,
                            },
                        ),
                    );
                }
                return Ok(Flow::Continue);
            }
            let authors = author_shares(&shares, |author| verified.author_weight(author));
            if let Some(state) = self.consensus.seal.round.as_mut() {
                state.bodies.insert(
                    id,
                    SealBody {
                        proposal: proposal.clone(),
                        time_unix,
                        ops: ops.clone(),
                        reserves: reserves.clone(),
                        settled_fees,
                        shares: shares.clone(),
                        verified,
                        authors,
                        header,
                        next_committee,
                    },
                );
            }
        } else if defer_for_round {
            // [DA-C3 F-09]: Reconstruct the deferred proposal strictly from the locally verified
            // `state.bodies[&id].message()`, NEVER trusting unverified incoming wire fields!
            if let Some(state) = self.consensus.seal.round.as_mut()
                && state.deferred_proposals.len()
                    <= xcr_consensus::MAX_PROPOSAL_ROUNDS_AHEAD as usize + 1
                && let Some(body) = state.bodies.get(&id)
            {
                let mut verified_msg = body.message();
                if let P2pMessage::SealProposal {
                    proposal: ref mut p,
                    ..
                } = verified_msg
                {
                    *p = proposal.clone();
                }
                state
                    .deferred_proposals
                    .entry(proposal.round)
                    .or_insert((src, verified_msg));
            }
            return Ok(Flow::Continue);
        }
        // [DA-C3 F-09]: Relay strictly from verified `state.bodies[&id].message()` (with this
        // round's verified `proposal` header), NEVER relaying raw unverified incoming fields!
        let verified_relay_msg = self.consensus.seal.round.as_mut().and_then(|state| {
            let body = state.bodies.get(&id)?;
            if decided_on_it || !state.relayed.insert((proposal.round, id)) {
                return None;
            }
            let mut msg = body.message();
            if let P2pMessage::SealProposal {
                proposal: ref mut p,
                ..
            } = msg
            {
                *p = proposal.clone();
            }
            Some(msg)
        });
        if let Some(relay_msg) = verified_relay_msg {
            self.relay_seal(Some(src), &relay_msg);
        }
        if decided_on_it {
            if let Some(certificate) = self
                .consensus
                .seal
                .round
                .as_mut()
                .and_then(|state| state.certificate.take())
            {
                self.on_seal_decided(certificate, Some(src))?;
            }
            return Ok(Flow::Continue);
        }
        self.feed_seal_proposal(proposal, Some(src))?;
        Ok(Flow::Continue)
    }

    /// A member's prevote or precommit.
    pub(in crate::mesh_node) fn on_seal_vote(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let (P2pMessage::SealVote { vote } | P2pMessage::SealVoteV2 { vote }) = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked || self.peers.wan_sync.peer.is_some() {
            return Ok(Flow::Continue);
        }
        if vote.epoch > self.consensus.active_epoch {
            self.catch_up_with(src, vote.epoch);
            return Ok(Flow::Continue);
        }
        if vote.epoch < self.consensus.active_epoch {
            return Ok(Flow::Continue);
        }
        self.ensure_seal_round();
        // A vote this node already holds was checked once. Gossip sends it again; checking the
        // post-quantum signature again is what stops a large committee finishing the round.
        if self
            .consensus
            .seal
            .round
            .as_ref()
            .is_some_and(|state| state.engine.holds_vote(&vote))
        {
            return Ok(Flow::Continue);
        }
        if !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        let (actions, stored, invalid_sig) = {
            let Some(state) = self.consensus.seal.round.as_mut() else {
                return Ok(Flow::Continue);
            };
            let known_member = state
                .engine
                .committee()
                .get_member(&vote.validator)
                .is_some();
            let actions = state.engine.on_vote(vote.clone());
            let stored = state.engine.holds_vote(&vote);
            let has_equivocation = actions
                .iter()
                .any(|a| matches!(a, SealAction::Equivocation(_)));
            (
                actions,
                stored,
                !stored && !has_equivocation && !known_member,
            )
        };
        if invalid_sig {
            self.record_peer_misbehavior(src, 1);
        }
        if stored {
            let vote_digest = xcr_epoch_kernel::relay_bundle::seal_vote_relay_digest(&vote);
            self.maybe_issue_relay_ack(
                src,
                xcr_ponc::RelayTrafficKind::SealConsensus,
                6,
                &vote_digest,
            );
            // New here, so pass it on: votes must reach every member.
            self.relay_seal(Some(src), &P2pMessage::seal_vote(vote));
        }
        self.run_seal_actions(actions, Some(src))?;
        Ok(Flow::Continue)
    }

    /// The committee's decision, as a certificate of its members' precommits.
    pub(in crate::mesh_node) fn on_seal_commit(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealCommit { certificate } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked
            || self.peers.wan_sync.peer.is_some()
            || !self.peers.p2p_request_budget.allow_request(src, now)
        {
            return Ok(Flow::Continue);
        }
        if certificate.epoch > self.consensus.active_epoch {
            self.catch_up_with(src, certificate.epoch);
            return Ok(Flow::Continue);
        }
        if certificate.epoch < self.consensus.active_epoch {
            return Ok(Flow::Continue);
        }
        self.ensure_seal_round();
        if self.consensus.seal.round.as_ref().is_some_and(|round| {
            certificate.verify_with_policy(
                &self.config.chain,
                round.engine.committee(),
                round.engine.require_clock_samples(),
                round.engine.commitment_width(),
            )
        }) {
            self.note_proven_behind(certificate.epoch, src);
            self.maybe_issue_relay_ack(
                src,
                xcr_ponc::RelayTrafficKind::SealConsensus,
                7,
                &certificate.seal_id,
            );
            let diverged = self.consensus.seal.round.as_ref().and_then(|round| {
                detect_seal_state_divergence(
                    &certificate,
                    round.engine.committee(),
                    self.durability.seal_chain.last_commitment(),
                )
            });
            if let Some(canonical) = diverged {
                self.note_state_divergence(certificate.epoch, canonical, Some(src));
                return Ok(Flow::Continue);
            }
        } else if self.holds_provisional_genesis() {
            // A decision this node's committee did not make: the seal may follow another
            // Epoch 0 than this node's.
            self.on_rival_genesis_seal(src, &SealProof::Certified(certificate));
            return Ok(Flow::Continue);
        } else {
            // [HI-25]: Short-circuit immediately on failed first verification instead of falling
            // through to `state.engine.on_certificate(certificate)` and verifying 21 hybrid
            // signatures a second time!
            self.record_peer_misbehavior(src, 2);
            return Ok(Flow::Continue);
        }
        let Some(state) = self.consensus.seal.round.as_mut() else {
            return Ok(Flow::Continue);
        };
        let actions = state.engine.on_certificate(certificate);
        self.run_seal_actions(actions, Some(src))?;
        Ok(Flow::Continue)
    }

    /// Pushes this validator's higher-weight `ComputeShare`s for any settled author that a
    /// rejected `SealProposal` under-credited (`credited < settled`), breaking `covers_known_work`
    /// mutual-rejection livelocks across rounds in a single committee broadcast.
    pub(in crate::mesh_node) fn reconcile_missing_known_work(&mut self, seal_id: Hash32) -> usize {
        const MAX_RECONCILE_SHARES_PER_PROPOSAL: usize = 16;
        let settled = self.consensus.seal.known_work.settled();
        if settled.is_empty() {
            return 0;
        }
        let missing: Vec<(ComputeShare, PublicKey, PublicKey)> = {
            let Some(state) = self.consensus.seal.round.as_ref() else {
                return 0;
            };
            let Some(body) = state.bodies.get(&seal_id) else {
                return 0;
            };
            let under_credited: BTreeSet<Address> = settled
                .into_iter()
                .filter(|&(author, req)| req > 0 && body.verified.author_weight(&author) < req)
                .map(|(author, _)| author)
                .collect();
            if under_credited.is_empty() {
                return 0;
            }
            let proposed_ids: BTreeSet<Hash32> =
                body.shares.iter().map(|(sh, _, _)| sh.id).collect();
            let mut out = Vec::new();
            for sh in self.consensus.share_dag.shares() {
                if out.len() >= MAX_RECONCILE_SHARES_PER_PROPOSAL {
                    break;
                }
                if sh.epoch != self.consensus.active_epoch
                    || !under_credited.contains(&sh.author)
                    || proposed_ids.contains(&sh.id)
                {
                    continue;
                }
                let Some(&(author_pubkey, reward_pubkey)) =
                    self.consensus.share_meta.get(&sh.author)
                else {
                    continue;
                };
                out.push((sh.clone(), author_pubkey, reward_pubkey));
            }
            out
        };
        if missing.is_empty() {
            return 0;
        }
        self.peers.sketch_tracker.mark_shares_dirty();
        let count = missing.len();
        for (share, author_pubkey, reward_pubkey) in missing {
            self.broadcast_to_committee(
                None,
                &P2pMessage::GossipShare {
                    share,
                    author_pubkey,
                    reward_pubkey,
                },
            );
        }
        count
    }
}
