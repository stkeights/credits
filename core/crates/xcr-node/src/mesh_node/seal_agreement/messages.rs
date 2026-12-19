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
    pub(super) fn feed_seal_proposal(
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
            let Some(state) = self.seal.round.as_ref() else {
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
                } else if !self.contract_ops.missing(&body.ops).is_empty() {
                    (Some(Verdict::AwaitingOps), None)
                } else {
                    let check = check_reserves(&body.reserves, &self.ledger);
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
            let (body_reserves, body_time_unix) = pre_judge_args.expect("body checked above");
            let runnable_certified = self.runnable_certified_ops_for_seal(
                self.active_epoch,
                &body_reserves,
                body_time_unix,
            );
            let Some(state) = self.seal.round.as_ref() else {
                return Ok(());
            };
            let Some(body) = state.bodies.get(&proposal.seal_id) else {
                return Ok(());
            };
            let prev_cert_mtp = self
                .rules
                .rules_at(self.active_epoch)
                .median_seal_clock
                .then_some(self.seal.prev_cert_mtp_unix)
                .flatten();
            let max_silence = consensus_silence_intervals(
                self.seal.last_seal_time_unix,
                body.time_unix,
                self.cfg.epoch_interval.as_secs().max(1),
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
            let outcome = judge_proposed_seal(
                &self.rules,
                self.active_epoch,
                &self.active_epoch_seed,
                &self.last_seal_shares,
                max_silence,
                body,
                proposal.valid_round.is_none(),
                now_unix,
                self.seal.last_seal_time_unix,
                self.seal_time_cap_epoch(),
                prev_cert_mtp,
                &self.seal.known_work,
                &self.share_dag,
                &self.share_meta,
                self.unsettled_fee_bits,
                &self.bft_dag.certified_waves,
                runnable_certified.as_ref(),
                self.relay_book.bundles_by_root(),
                &locked_payment_accounts,
                &locked_payment_stealth,
            );
            let judged = outcome.verdict;
            candidate_body = Some((
                body.ops.clone(),
                body.reserves.clone(),
                body.time_unix,
                body.verified.dag.edge_relay_commitments(),
                outcome,
            ));
            judged
        };

        // `NODE-02`: Execute `judge_proposed_seal_step` AND canonical `SealReserves` verification
        // BEFORE touching `pool_book.begin_seal` or freezing reserved inputs!
        let verdict = match (base_verdict, candidate_body) {
            (Verdict::Valid, Some((ops, reserves, seal_time_unix, _, outcome))) => {
                if !self.verify_canonical_seal_reserves(&ops, &reserves, seal_time_unix) {
                    Verdict::Invalid
                } else if let Some(pool_verdict) = self.judge_seal_pool_spends(&reserves, from) {
                    pool_verdict
                } else if self.rules.rules_at(self.active_epoch).fast_pool_spends
                    && let Err(e) = self.pool_book.begin_seal(self.active_epoch)
                {
                    eprintln!("[pool] not accepting seal: could not save seal_began ({e})");
                    Verdict::Invalid
                } else if let Err(e) = self.freeze_reserved_inputs(
                    outcome.required_frozen_accounts,
                    outcome.required_frozen_stealth,
                ) {
                    eprintln!(
                        "[seal] not accepting a seal in epoch {}: the Pockets it reserves could \
                         not be saved ({e})",
                        self.active_epoch.0
                    );
                    Verdict::Invalid
                } else {
                    Verdict::Valid
                }
            }
            (Verdict::AwaitingOps, Some((ops, reserves, seal_time_unix, relay_commitments, _))) => {
                // Live P2P fetch hooks for missing EdgeRelay bundles or missing BFT DAG waves/ops.
                let _ = self.judge_seal_relay_commitments(
                    self.active_epoch,
                    &relay_commitments,
                    &reserves,
                    from,
                );
                let _ = self.judge_seal_dag_order(
                    self.active_epoch,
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
                    self.active_epoch,
                    &ops,
                    &reserves,
                    seal_time_unix,
                    from,
                );
                Verdict::Invalid
            }
            (other, _) => other,
        };
        if matches!(
            verdict,
            Verdict::AwaitingFees | Verdict::AwaitingOps | Verdict::AwaitingReserves
        ) {
            let Some(state) = self.seal.round.as_mut() else {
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
        let Some(state) = self.seal.round.as_mut() else {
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
        if self.standby_locked || self.wan_sync.peer.is_some() {
            return Ok(Flow::Continue);
        }
        if proposal.epoch > self.active_epoch {
            self.request_missed_seal(src);
            return Ok(Flow::Continue);
        }
        if proposal.epoch < self.active_epoch {
            return Ok(Flow::Continue);
        }
        self.ensure_seal_round();
        let chain = self.chain;
        let prev_seal_id = self.seal_chain.last_seal_id(&chain);
        let Some(state) = self.seal.round.as_mut() else {
            return Ok(Flow::Continue);
        };
        // Peers send a round's proposal again at intervals; one this node has already checked
        // needs nothing more.
        if state.relayed.contains(&(proposal.round, proposal.seal_id)) {
            return Ok(Flow::Continue);
        }
        let decided_on_it = state
            .certificate
            .as_ref()
            .is_some_and(|certificate| certificate.seal_id == proposal.seal_id);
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
        // Cheap checks first: the proposer's turn and signature, then that the contents and the
        // outcome the proposer claims are the ones the proposal names. Only then is the work in
        // the shares verified, and the outcome computed again here.
        if proposal.proposer != state.engine.proposer(proposal.round)
            || !proposal.verify_signature(&chain, state.engine.committee())
        {
            return Ok(Flow::Continue);
        }
        // `NODE-02`: Reject/defer `SealProposal` before the epoch's seal window has opened
        // (`!state.started`) or for a future round (`proposal.round > state.engine.round()`)
        // without running share checks, `pool_book.begin_seal`, or `bind_to_seal`!
        if (!state.started || proposal.round > state.engine.round()) && !decided_on_it {
            if state.deferred_proposals.len()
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
        // `P2pMessage::SealProposal` does not carry the V2 header's `cumulative_ponc_work`,
        // `payout_root`, or `relay_context_digest`, so the V6 `seal_header_id` can only be
        // checked against `proposal.seal_id` after `header_of` computes those fields below.
        let id = proposal.seal_id;
        let needs_body = !state.bodies.contains_key(&id) && !state.rejected.contains(&id);
        if needs_body {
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
        if needs_body {
            // Boundary Audit P0.3: When `edge_relay_rewards` is active and this proposal carries
            // `EdgeRelay` shares, wait for all referenced `RelayReceiptBundle`s before calling
            // `header_of` so both header construction and `seal_apply` hash the exact same
            // `RelaySealContext` (instead of silently hashing an empty relay context).
            if self.rules.rules_at(proposal.epoch).edge_relay_rewards
                && let Some(relay_ref) = reserves.relay
            {
                let commitments: Vec<(Address, u32, Hash32)> = shares
                    .iter()
                    .filter_map(|(sh, _, _)| match sh.work {
                        WorkProof::EdgeRelay {
                            relayed_packets,
                            receipt_root,
                        } => Some((sh.author, relayed_packets, receipt_root)),
                        _ => None,
                    })
                    .collect();
                if !commitments.is_empty() {
                    self.retry_pending_relay_bundles();
                    if self
                        .relay_book
                        .collect_receipts_for_commitments(&commitments)
                        .is_none()
                    {
                        self.request_missing_relay_receipts(
                            proposal.epoch,
                            relay_ref.receipt_bundle_digest,
                            Some(src),
                        );
                        if let Some(state) = self.seal.round.as_mut()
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
            let max_silence = consensus_silence_intervals(
                self.seal.last_seal_time_unix,
                time_unix,
                self.cfg.epoch_interval.as_secs().max(1),
                proposal.round,
            );
            match verify_seal_shares_with_decay(
                &self.rules,
                proposal.epoch,
                &self.active_epoch_seed,
                &self.last_seal_shares,
                &shares,
                max_silence,
            ) {
                Ok(verified) => {
                    let relay_ctx =
                        self.build_relay_seal_context(proposal.epoch, &verified, &reserves);
                    let place = SealPlace {
                        chain: self.chain,
                        rules: &self.rules,
                        epoch: proposal.epoch,
                        epoch_seed: self.active_epoch_seed,
                        prev_seal_id,
                        prev_cumulative_ponc_work: self
                            .seal_chain
                            .last()
                            .map_or(0, |link| link.header.cumulative_ponc_work),
                        endurance: self.endurance_pool,
                        supply: supply_before_seal(&self.ledger),
                        current_committee: self.committee.as_ref(),
                        proven_miners: proven_miners_of(&self.ledger),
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
                    if seal_header_id(&chain, &header) == id
                        && header.next_epoch_seed == next_epoch_seed
                        && header.next_committee_root == next_committee_root
                        && header.endurance_after == endurance_after
                    {
                        let authors =
                            author_shares(&shares, |author| verified.author_weight(author));
                        if let Some(state) = self.seal.round.as_mut() {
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
                    } else {
                        // Body does not match `proposal.seal_id` (or claimed outcome). Drop without
                        // poisoning `state.rejected` because an intermediate peer could have
                        // altered the unauthenticated body fields around a valid `proposal`.
                        return Ok(Flow::Continue);
                    }
                }
                Err(_) => {
                    return Ok(Flow::Continue);
                }
            }
        }
        let relay = self
            .seal
            .round
            .as_mut()
            .is_some_and(|state| state.relayed.insert((proposal.round, id)))
            && !decided_on_it;
        if relay {
            self.relay_seal(
                Some(src),
                &P2pMessage::SealProposal {
                    proposal: proposal.clone(),
                    time_unix,
                    settled_fees,
                    shares,
                    ops,
                    reserves,
                    next_epoch_seed,
                    next_committee_root,
                    endurance_after,
                },
            );
        }
        if decided_on_it {
            if let Some(certificate) = self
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
        if self.standby_locked || self.wan_sync.peer.is_some() {
            return Ok(Flow::Continue);
        }
        if vote.epoch > self.active_epoch {
            self.request_missed_seal(src);
            return Ok(Flow::Continue);
        }
        if vote.epoch < self.active_epoch {
            return Ok(Flow::Continue);
        }
        self.ensure_seal_round();
        // A vote this node already holds was checked once. Gossip sends it again; checking the
        // post-quantum signature again is what stops a large committee finishing the round.
        let (actions, stored) = {
            let Some(state) = self.seal.round.as_mut() else {
                return Ok(Flow::Continue);
            };
            if state.engine.holds_vote(&vote) {
                return Ok(Flow::Continue);
            }
            let actions = state.engine.on_vote(vote.clone());
            let stored = state.engine.holds_vote(&vote);
            (actions, stored)
        };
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
        if self.standby_locked || self.wan_sync.peer.is_some() {
            return Ok(Flow::Continue);
        }
        if certificate.epoch > self.active_epoch {
            self.request_missed_seal(src);
            return Ok(Flow::Continue);
        }
        if certificate.epoch < self.active_epoch {
            return Ok(Flow::Continue);
        }
        self.ensure_seal_round();
        if self.seal.round.as_ref().is_some_and(|round| {
            certificate.verify_with_policy(
                &self.chain,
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
        } else if self.holds_provisional_genesis() {
            // A decision this node's committee did not make: the seal may follow another
            // Epoch 0 than this node's.
            self.on_rival_genesis_seal(src, &SealProof::Certified(certificate));
            return Ok(Flow::Continue);
        }
        let Some(state) = self.seal.round.as_mut() else {
            return Ok(Flow::Continue);
        };
        let actions = state.engine.on_certificate(certificate);
        self.run_seal_actions(actions, Some(src))?;
        Ok(Flow::Continue)
    }
}
