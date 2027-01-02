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

//! This node's own part in the vote: proposing a seal, binding its ledger to one, voting, and
//! acting on the decision.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Seal proposal construction, reserve binding, and write-before-send
//!   vote signing via `xcr_epoch_kernel::vote_safety::SealVoteSafetyGuard` (`PersistedSealVote`)
//!   enforce validator safety; unilateral changes risk invalid proposals or consensus splits.

use super::*;

impl NodeState {
    /// This node's turn to propose: builds a seal from the work it holds (or takes up again the
    /// seal the engine names), signs the proposal and sends it.
    pub(super) fn propose_seal(
        &mut self,
        round: u32,
        valid_round: Option<u32>,
        reuse: Option<Hash32>,
    ) -> Vec<SealAction> {
        let epoch = self.consensus.active_epoch;
        // A new seal is built from the work this node holds; a seal the committee came close
        // to deciding in an earlier round is proposed again as it was.
        let fresh = match reuse {
            Some(_) => None,
            None => {
                if self.config.rules.rules_at(epoch).edge_relay_rewards {
                    self.maybe_publish_local_relay_bundle(true);
                    self.consensus.relay_book.restore_relay_share_meta(
                        &self.consensus.share_dag,
                        &mut self.consensus.share_meta,
                    );
                }
                let mut shares =
                    select_seal_shares(&self.consensus.share_dag, &self.consensus.share_meta);
                let relay_ref = self
                    .config
                    .rules
                    .rules_at(epoch)
                    .edge_relay_rewards
                    .then(|| self.prepare_seal_relay_ref(epoch, &mut shares));
                // The clock, kept strictly monotonic above `consensus_clock.current_mtp_unix`
                // (`SR-21`) and within the floor and cap from the last seal (§4.2.4): after a halt
                // the seal is dated at the cap and consensus time catches up seal by seal.
                let time_unix = self.next_proposed_seal_time();
                let max_silence = consensus_silence_intervals(
                    self.consensus.seal.last_seal_time_unix,
                    time_unix,
                    self.config.cfg.epoch_interval.as_secs().max(1),
                    round,
                );
                let prev_q8 = self.canonical_prev_difficulty_q8();
                let expected_prev_root = self.expected_zk_prev_state_root();
                let expected_tx_batch_root = self.expected_zk_tx_batch_root();
                let zk_proofs =
                    self.epoch_zk_batch_proofs(epoch, &self.consensus.active_epoch_seed);
                let eligible_relays = self.eligible_edge_relays_for_epoch(epoch);
                let Ok(verified) =
                    xcr_epoch_kernel::verify_seal_shares_with_zk_proofs_pinned_and_eligible_relays(
                        &self.config.rules,
                        epoch,
                        &self.consensus.active_epoch_seed,
                        prev_q8,
                        expected_prev_root,
                        expected_tx_batch_root.as_ref(),
                        &self.consensus.last_seal_shares,
                        &shares,
                        max_silence,
                        &zk_proofs,
                        eligible_relays.as_ref(),
                    )
                else {
                    return Vec::new();
                };
                if verified.voting_author_count() == 0 {
                    return Vec::new();
                }
                let settled_fees =
                    Amount::from_bits(self.settlement.unsettled_fee_bits.max(0) as u128);
                self.consensus.bft_dag.begin_seal(epoch);
                let (ops, mut reserves) = self.choose_seal_ops_at(time_unix);
                reserves.relay = relay_ref;
                reserves.dag_batches = self.prepare_seal_dag_order_ref(epoch);
                // Every pool spend this node holds for the epoch, its own votes first
                // (`docs/CONSENSUS_PONC.md` §4.3.1). Proposing is voting: from now on it votes
                // for no more pool spends of this epoch.
                if self.config.rules.rules_at(epoch).fast_pool_spends {
                    if self.settlement.pool_book.begin_seal(epoch).is_err() {
                        return Vec::new();
                    }
                    let min_pool_fee = self
                        .config
                        .rules
                        .rules_at(epoch)
                        .effective_sealed_min_fee_bits();
                    // [RC-CORE-2-08]: Promote cold-evicted withdrawal/legacy-sweep recipients
                    // referenced by held pool spends BEFORE `pool_book.build_list` calls
                    // `check_spend` on them.
                    if self.durability.ledger.has_cold_evicted_accounts() {
                        for (spend, _) in self.settlement.pool_book.held.values() {
                            let _ = pool_spends::promote_pool_spend_cold_accounts(
                                &mut self.durability.ledger,
                                spend,
                            );
                        }
                    }
                    let list = self.settlement.pool_book.build_list(
                        &self.config.chain,
                        epoch,
                        &self.durability.ledger,
                        min_pool_fee,
                    );
                    reserves.pool = list.reference();
                    if !list.is_empty() {
                        let pool_msg = P2pMessage::SealPoolSpends {
                            spends: list.spends.clone(),
                            releases: list.releases.clone(),
                        };
                        self.broadcast_to_committee(None, &pool_msg);
                        let protected = self.active_seal_pool_list_digests();
                        self.settlement
                            .pool_book
                            .keep_list_protecting(list, &protected);
                    }
                }
                let relay_ctx = self.build_relay_seal_context(epoch, &verified, &reserves);
                let (header, next_committee) = header_of(
                    &self.seal_place_for_verified(&verified),
                    time_unix,
                    &ops,
                    &reserves,
                    settled_fees,
                    &shares,
                    &verified,
                    relay_ctx.as_ref(),
                );
                Some((
                    time_unix,
                    ops,
                    reserves,
                    settled_fees,
                    shares,
                    verified,
                    header,
                    next_committee,
                ))
            }
        };
        let id = match (&fresh, reuse) {
            (Some((.., header, _)), _) => seal_header_id(&self.config.chain, header),
            (None, Some(id)) => id,
            (None, None) => return Vec::new(),
        };
        // [11 HIGH-03]: Bind reserved accounts/stealth inputs BEFORE signing or persisting the
        // proposal so a failed payment-guard freeze never writes a proposal record or mints a
        // signature.
        let reserves = match &fresh {
            Some((_, _, reserves, ..)) => Some(reserves.clone()),
            None => self
                .consensus
                .seal
                .round
                .as_ref()
                .and_then(|state| state.bodies.get(&id))
                .map(|body| body.reserves.clone()),
        };
        if !reserves.is_some_and(|reserves| self.bind_to_seal(&reserves)) {
            return Vec::new();
        }
        // [11 HIGH-03] / [06 HIGH-01]: Sign and durably `fsync` `SealSafetyState::proposed[round]`
        // through `SealVoteSafetyGuard::sign_and_persist_seal_proposal` BEFORE inserting into
        // `bodies` or broadcasting so a crash/restart can never equivocate on `SealProposal`!
        let prop_req = SealProposalRequest {
            epoch,
            round,
            valid_round,
            seal_id: id,
            proposer: self.identity.local_address,
        };
        let (proposal, polka_prevotes) = {
            let Some(state) = self.consensus.seal.round.as_mut() else {
                return Vec::new();
            };
            let mut journal = SealVoteFileJournal(&self.config.cfg.data_dir);
            if let Some(vr) = valid_round
                && vr < round
                && (state.engine.valid() == Some((vr, id))
                    || state.engine.polka_certificate(vr, &id).is_some())
                && state.vote_guard.safety_state().valid != Some((vr, id))
                && state
                    .vote_guard
                    .safety_state()
                    .valid
                    .is_none_or(|(prev_r, prev_id)| vr > prev_r || (vr == prev_r && prev_id == id))
                && let Err(e) = state.vote_guard.record_valid_polka(vr, id, &mut journal)
            {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "seal",
                    &format!(
                        "not proposing in epoch {} round {}: could not save valid polka ({e})",
                        epoch.0, round
                    ),
                );
                return Vec::new();
            }
            let validator_kp = self.identity.identity.validator_keypair_mut();
            let persisted = match state.vote_guard.sign_and_persist_seal_proposal(
                &self.config.chain,
                &prop_req,
                &mut journal,
                |msg_bytes| validator_kp.sign(msg_bytes).to_bytes(),
            ) {
                Ok(p) => p,
                Err(e) => {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Error,
                        "seal",
                        &format!(
                            "not proposing in epoch {} round {}: could not persist proposal ({e})",
                            epoch.0, round
                        ),
                    );
                    return Vec::new();
                }
            };
            // [C-03]: When re-proposing a seal locked/valid at an earlier `valid_round`, extract
            // its compact verified `PolkaCertificate` prevotes to re-gossip alongside the proposal
            // so unlocked peers immediately see the polka justification even across > 2 rounds!
            let polka_prevotes: Vec<xcr_consensus::SealVote> = valid_round
                .and_then(|vr| state.engine.polka_certificate(vr, &id))
                .map(|cert| {
                    cert.prevotes
                        .into_iter()
                        .map(|pv| xcr_consensus::SealVote {
                            epoch: cert.epoch,
                            round: cert.round,
                            kind: SealVoteKind::Prevote,
                            seal_id: Some(cert.seal_id),
                            state_root: pv.state_root,
                            validator: pv.validator,
                            signature: pv.signature,
                            reported_unix: pv.reported_unix,
                            wide_state_commitment: pv.wide_state_commitment,
                        })
                        .collect()
                })
                .unwrap_or_default();
            (persisted.into_proposal(), polka_prevotes)
        };
        let Some(state) = self.consensus.seal.round.as_mut() else {
            return Vec::new();
        };
        if let Some((
            time_unix,
            ops,
            reserves,
            settled_fees,
            shares,
            verified,
            header,
            next_committee,
        )) = fresh
        {
            let authors = author_shares(&shares, |author| verified.author_weight(author));
            state.bodies.entry(id).or_insert(SealBody {
                proposal: proposal.clone(),
                time_unix,
                ops,
                reserves,
                settled_fees,
                shares,
                verified,
                authors,
                header,
                next_committee,
            });
        }
        let Some(body) = state.bodies.get(&id) else {
            return Vec::new();
        };
        // The body keeps the proposal first seen for it; this round's is the one sent.
        let mut message = body.message();
        if let P2pMessage::SealProposal { proposal: sent, .. } = &mut message {
            *sent = proposal.clone();
        }
        // Keep legacy `proposed_seal.bin` in sync beside `seal_votes.bin` V5 (`XCRSVS05`).
        if let Err(e) = persist_proposed_seal(&self.config.cfg.data_dir, epoch, round, id) {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "seal",
                &format!(
                    "warning: could not write auxiliary proposed_seal.bin in epoch {} round {} ({e})",
                    epoch.0, round
                ),
            );
        }
        state.relayed.insert((round, id));
        let actions = state.engine.on_proposal(proposal, true);
        // Send the proposal FIRST, then at most 3 polka prevotes immediately so multi-fragment
        // bursts stay strictly <= 4 fragmented messages (well under `xcr-p2p`'s
        // `MAX_PENDING_PER_PEER = 8` reassembler cap; periodic gossip cycles any remaining votes).
        self.broadcast_to_committee(None, &message);
        for pv in polka_prevotes.into_iter().take(3) {
            self.broadcast_to_committee(None, &P2pMessage::seal_vote(pv));
        }
        actions
    }

    /// Binds this validator to a seal it is about to accept as valid, and so may vote for
    /// (`payment_guards`). Refuses if it has voted for a payment from an Account the seal
    /// reserves and has not seen that payment applied: the payment may already be final, and
    /// the seal's operations would run ahead of it. Otherwise records, on disk, that it will
    /// vote for no payment from those Accounts until the epoch is sealed. Returns whether the
    /// validator may accept the seal.
    pub(super) fn bind_to_seal(&mut self, reserves: &SealReserves) -> bool {
        if let Some((account, number)) = self.reserve_blocked_by_payment(reserves) {
            self.adopt_unfinished_payment(account, number);
            return false;
        }
        match self.freeze_reserved_inputs(
            reserves
                .account_nonce_pins
                .iter()
                .map(|(account, _)| *account),
            reserves
                .stealth
                .iter()
                .map(|(stealth_addr, _)| *stealth_addr),
        ) {
            Ok(()) => true,
            Err(e) => {
                crate::logging::log_event(
                    crate::logging::LogLevel::Warn,
                    "seal",
                    &format!(
                        "not accepting a seal in epoch {}: the Pockets it reserves could \
                     not be saved ({e})",
                        self.consensus.active_epoch.0
                    ),
                );
                false
            }
        }
    }

    /// Signs and sends a vote the engine decided on, after putting it on disk: a validator that
    /// restarts must never sign a second, different vote for the same round.
    pub(in crate::mesh_node) fn cast_seal_vote(
        &mut self,
        round: u32,
        kind: SealVoteKind,
        seal_id: Option<Hash32>,
    ) -> Vec<SealAction> {
        if self.consensus.seal.state_diverged.is_some() {
            return Vec::new();
        }
        let epoch = self.consensus.active_epoch;
        let rules_now = *self.config.rules.rules_at(epoch);
        self.consensus.bft_dag.begin_seal(epoch);
        // A member that votes on the seal votes for no more pool spends of the epoch, and that
        // is on disk first (`docs/CONSENSUS_PONC.md` §4.3.1).
        if rules_now.fast_pool_spends
            && let Err(e) = self.settlement.pool_book.begin_seal(epoch)
        {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "seal",
                &format!(
                    "not voting in epoch {}: could not save that its vote began ({e})",
                    epoch.0
                ),
            );
            return Vec::new();
        }
        // This validator attests the state it held right after the seal that opened the epoch.
        let state_root = self.durability.seal_chain.last_root();
        let last_commitment = self.durability.seal_chain.last_commitment();
        let vote = {
            let Some(state) = self.consensus.seal.round.as_mut() else {
                return Vec::new();
            };
            let persisted = state
                .vote_guard
                .safety_state()
                .signed_vote_metadata(round, kind)
                .or_else(|| state.engine.signed_vote_metadata(round, kind))
                .unwrap_or((None, None));
            let reported_unix = if kind == SealVoteKind::Precommit && rules_now.median_seal_clock {
                persisted.0.or_else(|| Some(current_unix_secs()))
            } else {
                None
            };
            let wide_state_commitment = if kind == SealVoteKind::Precommit
                && rules_now.state_commitment_width != xcr_primitives::DigestWidth::Bits256
            {
                persisted.1.or_else(|| {
                    if last_commitment.digest_width() == rules_now.state_commitment_width {
                        Some(last_commitment)
                    } else {
                        Some(match rules_now.state_commitment_width {
                            xcr_primitives::DigestWidth::Bits384 => {
                                xcr_primitives::StateCommitment::V2_384([0u8; 48])
                            }
                            xcr_primitives::DigestWidth::Bits512 => {
                                xcr_primitives::StateCommitment::V3_512([0u8; 64])
                            }
                            xcr_primitives::DigestWidth::Bits256 => unreachable!(),
                        })
                    }
                })
            } else {
                None
            };
            let valid_round = if kind == SealVoteKind::Prevote && seal_id.is_some() {
                state
                    .engine
                    .proposal(round)
                    .filter(|p| Some(p.seal_id) == seal_id)
                    .and_then(|p| p.valid_round)
                    .filter(|&vr| vr < round)
                    .or_else(|| {
                        state
                            .engine
                            .valid()
                            .filter(|&(vr, vid)| vr < round && Some(vid) == seal_id)
                            .map(|(vr, _)| vr)
                    })
                    .or_else(|| {
                        state
                            .vote_guard
                            .safety_state()
                            .valid
                            .filter(|&(vr, vid)| vr < round && Some(vid) == seal_id)
                            .map(|(vr, _)| vr)
                    })
            } else {
                None
            };
            let mut journal = SealVoteFileJournal(&self.config.cfg.data_dir);
            // Determine the exact engine-verified polka required by `SealVoteSafetyGuard` before
            // signing:
            // - Non-nil `Precommit(Some(id))`: requires `vote_guard.valid == Some((round, id))` to
            //   unlock any earlier lock (`vote_safety.rs:827`).
            // - Non-nil `Prevote(Some(id))` with `valid_round == Some(vr)`: requires
            //   `vote_guard.valid == Some((vr, id))` when locked on a different seal.
            // Intentionally do NOT bump `vote_guard.valid` on nil votes so an earlier polka `vr`
            // remains recordable if the next proposer re-proposes with `valid_round = Some(vr)`.
            let polka_to_record: Option<(u32, Hash32)> = match (kind, seal_id) {
                (SealVoteKind::Precommit, Some(target_id))
                    if state.engine.valid() == Some((round, target_id))
                        || state.engine.polka_certificate(round, &target_id).is_some() =>
                {
                    Some((round, target_id))
                }
                (SealVoteKind::Prevote, Some(target_id)) => valid_round
                    .filter(|&vr| {
                        state.engine.valid() == Some((vr, target_id))
                            || state.engine.polka_certificate(vr, &target_id).is_some()
                    })
                    .map(|vr| (vr, target_id)),
                _ => None,
            };
            if let Some((vr, vid)) = polka_to_record
                && state.vote_guard.safety_state().valid != Some((vr, vid))
                && state
                    .vote_guard
                    .safety_state()
                    .valid
                    .is_none_or(|(prev_r, prev_id)| vr > prev_r || (vr == prev_r && prev_id == vid))
                && let Err(e) = state.vote_guard.record_valid_polka(vr, vid, &mut journal)
            {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "seal",
                    &format!(
                        "not voting in epoch {}: could not save valid polka ({e})",
                        epoch.0
                    ),
                );
                return Vec::new();
            }
            let request = SealVoteRequest {
                epoch,
                round,
                kind,
                seal_id,
                valid_round,
                state_root,
                validator: self.identity.local_address,
                reported_unix,
                wide_state_commitment,
            };
            let validator_kp = self.identity.identity.validator_keypair_mut();
            let persisted_vote = match state.vote_guard.sign_and_persist_seal_vote(
                &self.config.chain,
                &request,
                &mut journal,
                |signing_bytes| validator_kp.sign(signing_bytes).to_bytes(),
            ) {
                Ok(v) => v,
                Err(e) => {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Error,
                        "seal",
                        &format!(
                            "not voting in epoch {}: the vote could not be saved ({e})",
                            epoch.0
                        ),
                    );
                    return Vec::new();
                }
            };
            state.engine.record_signed_vote_metadata(
                round,
                kind,
                reported_unix,
                wide_state_commitment,
            );
            persisted_vote.into_vote()
        };
        self.broadcast_to_committee(None, &P2pMessage::seal_vote(vote.clone()));
        self.consensus
            .seal
            .round
            .as_mut()
            .map(|state| state.engine.on_vote(vote))
            .unwrap_or_default()
    }

    /// The committee decided. Applies the seal if this node holds it and every contract
    /// operation it lists, and otherwise asks for what is missing.
    pub(in crate::mesh_node) fn on_seal_decided(
        &mut self,
        certificate: SealCertificate,
        from: Option<SocketAddr>,
    ) -> io::Result<()> {
        let Some(mut state) = self.consensus.seal.round.take() else {
            return Ok(());
        };
        if let Some(canonical) = detect_seal_state_divergence(
            &certificate,
            state.engine.committee(),
            self.durability.seal_chain.last_commitment(),
        ) {
            let epoch = certificate.epoch;
            state.certificate = Some(certificate);
            self.consensus.seal.round = Some(state);
            self.note_state_divergence(epoch, canonical, from);
            return Ok(());
        }
        let Some(body) = state.bodies.remove(&certificate.seal_id) else {
            let request = P2pMessage::RequestSeal {
                epoch: certificate.epoch,
                seal_id: certificate.seal_id,
            };
            state.certificate = Some(certificate);
            self.consensus.seal.round = Some(state);
            match from {
                Some(peer) => {
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        peer,
                        &request,
                    );
                }
                None => broadcast_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    None,
                    &request,
                ),
            }
            return Ok(());
        };
        // The seal's operations run only on the Accounts and stealth outputs it reserves, as
        // they stood when the committee voted: wait for payments this node has yet to apply.
        let mut held_back = self.request_missing_ops(&body.ops, from);
        // And every pool spend it lists, and the list itself.
        if self
            .config
            .rules
            .rules_at(certificate.epoch)
            .fast_pool_spends
        {
            match self.seal_pool_list(&body.reserves) {
                None => {
                    if let Some(named) = body.reserves.pool {
                        self.request_seal_pool_list(named.digest, from);
                    }
                    held_back = true;
                }
                Some(list) => {
                    let missing = self.settlement.pool_book.missing(&list);
                    if !missing.is_empty() {
                        self.request_pool_spends(&missing, from);
                        held_back = true;
                    }
                }
            }
        }
        if self.need_relay_bundles_for_decided_seal(
            certificate.epoch,
            &body.verified,
            &body.reserves,
            from,
        ) {
            held_back = true;
        }
        if !held_back {
            // [RC-CORE-2-08]: Promote cold-evicted reserved accounts before `check_reserves` so
            // decided seals touching cold accounts never stall as `accounts_behind`.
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
            if let Some(account) = check.account_ahead {
                // More than two thirds of the committee would have had to break their word for
                // this. The node cannot run the seal on its ledger; it stays here until it
                // syncs the state the rest of the network holds.
                if state.complained.insert(certificate.seal_id) {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Warn,
                        "seal",
                        &format!(
                            "the seal decided for epoch {} reserves Pocket {} at an earlier \
                         payment than this node has applied; waiting to sync",
                            certificate.epoch.0,
                            account.short_hex()
                        ),
                    );
                }
                held_back = true;
            } else if !check.ready() {
                self.request_reserved_inputs(&check, from);
                held_back = true;
            }
        }
        if held_back {
            // `drive_seal` comes back to this once what is missing is here.
            state.bodies.insert(certificate.seal_id, body);
            state.certificate = Some(certificate);
            self.consensus.seal.round = Some(state);
            return Ok(());
        }
        let epoch = certificate.epoch;
        let commit = P2pMessage::SealCommit {
            certificate: certificate.clone(),
        };
        let proposal = body.message();
        let link = body.link(certificate.clone());
        self.apply_seal(
            epoch,
            body.settled_fees,
            body.time_unix,
            &body.ops,
            &body.reserves,
            &body.shares,
            &body.verified,
            link,
        )?;
        self.consensus.seal.remember(DecidedSeal {
            epoch,
            seal_id: certificate.seal_id,
            body: proposal,
            commit: Some(commit.clone()),
        });
        // Tell everyone: a member that missed the last votes learns the decision from this.
        broadcast_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            None,
            &commit,
        );
        Ok(())
    }
}
