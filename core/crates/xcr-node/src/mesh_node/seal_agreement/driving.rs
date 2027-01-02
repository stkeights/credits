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

//! Moving the vote along: starting a round, running what the engine asks for, and applying the
//! seal the committee decided.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pure canonical seal-apply order and committee-weighted median-time-past
//!   updates delegate to `xcr_epoch_kernel::seal_apply_plan`; this module retains live seal-round
//!   timers, gossip orchestration, and local WAL/storage lifecycle.

use super::*;

impl NodeState {
    /// Moves sealing along: seals Epoch 0 when this node's turn comes, and otherwise takes this
    /// node's part in the committee's vote on the active epoch's seal.
    pub(in crate::mesh_node) fn drive_seal(&mut self) -> io::Result<()> {
        let now = Instant::now();
        let voting_started = self
            .consensus
            .seal
            .round
            .as_ref()
            .is_some_and(|r| r.started);
        if voting_started {
            self.consensus.seal.known_work.clamp_to_dag(
                self.consensus.active_epoch,
                &self.consensus.share_dag,
                &self.consensus.share_meta,
            );
        } else {
            self.consensus.seal.known_work.refresh(
                self.consensus.active_epoch,
                &self.consensus.share_dag,
                &self.consensus.share_meta,
                now,
                known_work_grace(self.config.cfg.epoch_interval),
            );
        }
        if self.consensus.active_epoch == EpochId(0) && self.consensus.committee.is_none() {
            return self.try_genesis_seal();
        }
        self.ensure_seal_round();

        // Begin voting once this node's own epoch timer has run out.
        let epoch_over =
            self.consensus.epoch_started_at.elapsed() >= self.config.cfg.epoch_interval;
        if let Some(round) = self.consensus.seal.round.as_ref()
            && !round.started
            && epoch_over
        {
            // [MED-06]: Durably persist that the seal vote began BEFORE marking `round.started`
            // or casting any seal vote so a pool-spend vote can never race a seal across a crash.
            if self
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
                    &format!("could not save that the seal vote began ({e})"),
                );
                return Err(e);
            }
            // H-5: Fail closed if `seal_votes.bin` exists but is corrupt/unreadable so this
            // validator refuses to vote rather than risking equivocation.
            let guard = load_seal_safety_guard(&self.config.cfg.data_dir)?;
            self.consensus
                .bft_dag
                .begin_seal(self.consensus.active_epoch);
            let Some(round) = self.consensus.seal.round.as_mut() else {
                return Ok(());
            };
            round.started = true;
            let actions = match guard {
                Some(saved) if saved.epoch() == round.engine.epoch() => {
                    let actions = round.engine.resume(saved.safety_state());
                    round.vote_guard = saved;
                    actions
                }
                _ => {
                    round.vote_guard = SealVoteSafetyGuard::new(round.engine.epoch());
                    round.engine.start()
                }
            };
            self.run_seal_actions(actions, None)?;
            self.prune_stale_seal_referenced_relay_roots();
            self.broadcast_settled_shares();
        }

        // Replay any signed leader proposal that arrived before this validator's seal window
        // opened, for a round this validator just entered, or while awaiting missing `EdgeRelay`
        // receipt bundles (`NODE-02`, `Boundary Audit P0.3`):
        if let Some((src, deferred_msg)) = self.consensus.seal.round.as_mut().and_then(|round| {
            let target_round = round
                .certificate
                .as_ref()
                .map(|c| c.round)
                .filter(|r| round.deferred_proposals.contains_key(r))
                .or_else(|| round.started.then(|| round.engine.round()));
            target_round.and_then(|r| round.deferred_proposals.remove(&r))
        }) {
            self.on_seal_proposal(src, deferred_msg)?;
            if self.consensus.seal.round.is_none() {
                return Ok(());
            }
        }

        // Timeouts the engine asked for.
        let mut due = Vec::new();
        if let Some(round) = self.consensus.seal.round.as_mut() {
            round.timers.retain(|&(at, timer_round, step)| {
                if at <= now {
                    due.push((at, timer_round, step));
                    false
                } else {
                    true
                }
            });
        }
        // H-2: Round timeouts must NEVER be starved for 45 seconds by continuous inbound UDP spam!
        // `NodeState::step` already drains up to a bounded batch of pending datagrams before
        // calling `maintenance()` -> `drive_seal()`; cap any single backlog hold to 150 ms.
        const MAX_ROUND_TIMEOUT_BACKLOG_HOLD: Duration = Duration::from_millis(150);
        let pending = !due.is_empty() && self.peers.endpoint.has_pending_datagram();
        let within_cap = self.consensus.seal.round.as_ref().is_some_and(|round| {
            round.timeout_hold_until.is_none_or(|started| {
                now.saturating_duration_since(started) < MAX_ROUND_TIMEOUT_BACKLOG_HOLD
            })
        });
        if pending && within_cap {
            if let Some(round) = self.consensus.seal.round.as_mut() {
                round.timeout_hold_until.get_or_insert(now);
                round.timers.extend(due);
            }
        } else {
            if let Some(round) = self.consensus.seal.round.as_mut() {
                round.timeout_hold_until = None;
            }
            for (_, timer_round, step) in due {
                let Some(round) = self.consensus.seal.round.as_mut() else {
                    break;
                };
                let actions = round.engine.on_timeout(timer_round, step);
                self.run_seal_actions(actions, None)?;
                self.prune_stale_seal_referenced_relay_roots();
            }
        }

        // Proposals held until the fees they settle were seen here.
        let waiting = self
            .consensus
            .seal
            .round
            .as_mut()
            .map(|round| std::mem::take(&mut round.awaiting_fees))
            .unwrap_or_default();
        for proposal in waiting {
            let current = self
                .consensus
                .seal
                .round
                .as_ref()
                .is_some_and(|round| proposal.round >= round.engine.round());
            if current {
                self.feed_seal_proposal(proposal, None)?;
            }
        }

        if self.consensus.seal.state_diverged.is_some() {
            self.drive_divergence_sync();
        } else {
            // A decided seal held back for the contract operations it lists, or for payments of
            // the Accounts it reserves.
            let decided_held = self.consensus.seal.round.as_ref().is_some_and(|round| {
                round
                    .certificate
                    .as_ref()
                    .is_some_and(|certificate| round.bodies.contains_key(&certificate.seal_id))
            });
            if decided_held
                && let Some(certificate) = self
                    .consensus
                    .seal
                    .round
                    .as_mut()
                    .and_then(|round| round.certificate.take())
            {
                self.on_seal_decided(certificate, None)?;
                if self.consensus.seal.round.is_none() {
                    return Ok(());
                }
            }
            self.drive_proven_behind_catch_up();
        }

        // Send this round's messages again at intervals: the vote only stays live if what one
        // honest member has seen reaches them all, including a member that was briefly cut off.
        // A large committee waits out one vote step between repeats, and skips a repeat while
        // datagrams are still unread, unless the repair is overdue.
        let members = self.seal_committee_len();
        let vote_ms = seal_timeouts(self.config.cfg.epoch_interval, members).prevote_ms;
        let mut gossip_every = (self.config.cfg.epoch_interval / 4)
            .clamp(Duration::from_millis(100), Duration::from_secs(1));
        if members > SEAL_DIRECT_MESH {
            // Several relay hops have to finish inside one vote step. Waiting the whole step
            // between repeats means a vote never reaches the second hop before the round ends.
            let hops = super::relay_hops(members);
            gossip_every = Duration::from_millis((vote_ms / (hops + 1)).max(50));
        }
        let socket_busy = self.peers.endpoint.has_pending_datagram();
        let gossip_due = self.consensus.seal.round.as_ref().is_some_and(|round| {
            let elapsed = now.saturating_duration_since(round.last_gossip);
            elapsed >= gossip_every && (!socket_busy || elapsed >= gossip_every.saturating_mul(2))
        });
        if gossip_due {
            let targets = self
                .seal_mesh_is_wide()
                .then(|| self.seal_relay_targets(None));
            let messages = if let Some(round) = self.consensus.seal.round.as_mut() {
                round.last_gossip = now;
                let (proposal, votes) = round.engine.gossip_messages();
                // Strictly bound TOTAL fragmented messages per repair pass to <= 4 so concurrent
                // `SealProposal`, `SealPoolSpends`, `SealVote`, `GossipShare`, and
                // `RelayReceiptBundle` frames stay safely under `MAX_PENDING_PER_PEER = 8`.
                const MAX_FRAGMENTED_REPAIR_MSGS_PER_PASS: usize = 4;
                let mut messages = Vec::with_capacity(MAX_FRAGMENTED_REPAIR_MSGS_PER_PASS + 1);
                let mut fragmented_sent = 0usize;
                if let Some(p) = proposal
                    && let Some(body) = round.bodies.get(&p.seal_id)
                {
                    if let Some(list) = body
                        .reserves
                        .pool
                        .and_then(|named| self.settlement.pool_book.lists.get(&named.digest))
                    {
                        messages.push(P2pMessage::SealPoolSpends {
                            spends: list.spends.clone(),
                            releases: list.releases.clone(),
                        });
                        fragmented_sent += 1;
                    }
                    // Overwrite cached `body.proposal` (which stores the first round that built
                    // `seal_id`) with THIS round's signed `SealProposal` `p` so re-proposals
                    // carry the live `round`, `valid_round`, `proposer`, and `signature`.
                    let mut prop_msg = body.message();
                    if let P2pMessage::SealProposal {
                        proposal: ref mut sent,
                        ..
                    } = prop_msg
                    {
                        *sent = p;
                    }
                    messages.push(prop_msg);
                    fragmented_sent += 1;
                }
                let vote_budget = MAX_FRAGMENTED_REPAIR_MSGS_PER_PASS
                    .saturating_sub(fragmented_sent)
                    .min(members.max(1));
                if votes.len() <= vote_budget {
                    messages.extend(votes.into_iter().map(P2pMessage::seal_vote));
                } else if vote_budget > 0 {
                    let n = votes.len();
                    let start = round.vote_gossip_cursor % n;
                    round.vote_gossip_cursor = start.wrapping_add(vote_budget);
                    for i in 0..vote_budget {
                        messages.push(P2pMessage::seal_vote(votes[(start + i) % n].clone()));
                    }
                }
                if let Some(certificate) = &round.certificate {
                    messages.push(P2pMessage::RequestSeal {
                        epoch: certificate.epoch,
                        seal_id: certificate.seal_id,
                    });
                }
                Some(messages)
            } else {
                None
            };
            if let Some(messages) = messages {
                match targets {
                    Some(targets) => {
                        for message in &messages {
                            for &addr in &targets {
                                let _ = send_encrypted(
                                    &mut self.peers.endpoint,
                                    &mut self.peers.sessions,
                                    addr,
                                    message,
                                );
                            }
                        }
                    }
                    None => {
                        for message in &messages {
                            self.broadcast_to_committee(None, message);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// How many members are voting on the active epoch's seal.
    fn seal_committee_len(&self) -> usize {
        self.consensus
            .seal
            .round
            .as_ref()
            .map(|round| round.engine.committee().members().len())
            .unwrap_or(0)
    }

    /// A mesh that is too wide, and a committee that is too large, to hand every seal vote to
    /// every peer on receipt. The voter still sends its own vote to every peer it is connected
    /// to; everyone else forwards a window of peers and the window rotates.
    fn seal_mesh_is_wide(&self) -> bool {
        self.seal_committee_len() > SEAL_DIRECT_MESH && self.peers.sessions.len() > SEAL_DIRECT_MESH
    }

    /// Peers that should hear `msg` from this node now, excluding `exclude`. Prefers active
    /// committee sessions (`C-2`), falling back to bounded eager mesh only when no committee
    /// session is mapped.
    fn seal_relay_targets(&mut self, exclude: Option<SocketAddr>) -> Vec<SocketAddr> {
        let mut peers = self.committee_or_mesh_targets(exclude);
        if peers.len() <= SEAL_DIRECT_MESH {
            return peers;
        }
        peers.sort_unstable();
        let n = peers.len();
        let start = self
            .consensus
            .seal
            .round
            .as_ref()
            .map(|round| round.relay_cursor % n)
            .unwrap_or(0);
        if let Some(round) = self.consensus.seal.round.as_mut() {
            round.relay_cursor = start.wrapping_add(SEAL_RELAY_FANOUT);
        }
        (0..SEAL_RELAY_FANOUT.min(n))
            .map(|i| peers[(start + i) % n])
            .collect()
    }

    /// Passes a seal proposal or vote on strictly to active committee sessions (`C-2`),
    /// windowing relays on wide committees so copies never flood non-committee peers.
    pub(super) fn relay_seal(&mut self, exclude: Option<SocketAddr>, msg: &P2pMessage) {
        if !self.seal_mesh_is_wide() {
            self.broadcast_to_committee(exclude, msg);
            return;
        }
        for addr in self.seal_relay_targets(exclude) {
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                addr,
                msg,
            );
        }
    }
}

/// RAII transactional guard (`DM-B2`, `EX-05`, `HI-23`, `HI-29`) wrapping `apply_seal`'s
/// `flush_pending_group_commit() -> promote_cold_accounts_for_seal_sweeps() -> begin_group() ->
/// run_seal_apply_order() -> seal_chain.append() -> commit_group() -> flush PendingSealSidecars`
/// sequence.
///
/// Any early `?` return or unwind before [`Self::commit`] completes automatically rolls back the
/// open WAL group, truncates any appended seal link, restores the `O(touched)` [`StealthSealUndoLog`]
/// and [`ConsensusSealRollback`], and clears `pending_seal_sidecars` so sidecars NEVER leak and
/// RAM stays 100% consistent with `credit.wal`.
struct SealCommitTx<'a> {
    node: &'a mut NodeState,
    seal_epoch: EpochId,
    rollback: Option<consensus_coordinator::ConsensusSealRollback>,
    wal_group_open: bool,
    seal_appended: bool,
}

impl<'a> SealCommitTx<'a> {
    fn begin(
        node: &'a mut NodeState,
        seal_epoch: EpochId,
        reserves: &SealReserves,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
        relay_ctx: Option<&xcr_epoch_kernel::seal::RelaySealContext>,
    ) -> io::Result<Self> {
        // Flush any buffered fast-pay group-commit WAL records before opening the seal group so
        // pre-seal fast-pay finality and seal settlement stay strictly ordered (`[S3-05]`).
        let _ = node.durability.ledger.flush_pending_group_commit()?;
        // [EX-05] / [RB2-E1] / [DA-C3 F-01A]: Promote cold-evicted accounts touched by seal
        // reserves, contract sweeps, and miner/relay rewards BEFORE opening the WAL group so
        // `ApplyPoolSpends` and `RunContractOps` observe hot state; dormancy archival cold-account
        // promotion runs AFTER `RunContractOps` and `extra_wal_records` inside
        // `consensus_coordinator::apply_verified_seal` right before `EpochSealCommitPlan::commit_into`!
        let reserved = xcr_epoch_kernel::seal_apply_plan::reserved_accounts_from_reserves(reserves);
        let reward_and_relay_addrs = consensus_coordinator::collect_seal_reward_and_relay_addrs(
            &node.durability.ledger,
            shares,
            relay_ctx,
        );
        if node.durability.ledger.has_cold_evicted_accounts() {
            let _ = xcr_ledger_executor::hygiene::promote_cold_accounts_for_seal_sweeps(
                &mut node.durability.ledger,
                &reserved,
            )?;
            let _ = node
                .durability
                .ledger
                .promote_cold_accounts_if_needed(&reward_and_relay_addrs)?;
        }
        node.settlement.pending_seal_sidecars.clear();
        let rollback = node.consensus.snapshot_seal_rollback(
            &node.config.rules,
            node.settlement.unsettled_fee_bits,
            &node.settlement.commit_reveal_pool,
        );
        node.durability.ledger.begin_group();
        Ok(Self {
            node,
            seal_epoch,
            rollback: Some(rollback),
            wal_group_open: true,
            seal_appended: false,
        })
    }

    #[inline]
    fn node_mut(&mut self) -> &mut NodeState {
        self.node
    }

    fn append_seal_link(&mut self, link: SealLink) -> io::Result<()> {
        // [CRIT-3]: Persist the certified seal link BEFORE committing the ledger WAL group so a
        // crash between the two NEVER leaves `credit.wal` ahead of `seal_chain` with `committee =
        // None`. If `seal_chain.append` or `commit_group()` fails, `Drop` rolls back cleanly.
        self.node
            .durability
            .seal_chain
            .append(link, &self.node.consensus.validator_bundles)?;
        self.seal_appended = true;
        Ok(())
    }

    fn commit(
        mut self,
        time_unix: u64,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
        applied_delta: Option<&seal_apply::AppliedSealRuntimeDelta>,
    ) -> io::Result<()> {
        self.node.durability.ledger.commit_group()?;
        // Disarm rollback immediately once both `seal_chain.append` and `ledger.commit_group`
        // are durable.
        self.wal_group_open = false;
        self.seal_appended = false;
        self.rollback = None;

        // [RB3-MED-03]: Flush deferred disk & RAM sidecar mutations ONLY AFTER `seal_chain.append`
        // AND `ledger.commit_group()` have both succeeded!
        save_last_seal_shares(
            &self.node.config.cfg.data_dir,
            self.seal_epoch,
            time_unix,
            shares,
        );
        let sidecars = std::mem::take(&mut self.node.settlement.pending_seal_sidecars);
        for (rec_epoch, id, encoded, is_ctx, receipt) in sidecars.contract_receipts {
            self.node.settlement.contract_ops.forget_with_kind(&id);
            self.node.peers.private_relay.cancel(&id);
            self.node
                .settlement
                .contract_ops
                .record_with_kind(rec_epoch, id, encoded, is_ctx, receipt);
        }
        for (id, state, outcome_epoch) in sidecars.pool_outcomes {
            self.node
                .settlement
                .pool_book
                .note_status_now(id, state, outcome_epoch);
        }
        let mut appended_contract_stealth = false;
        for (addr, (eph, vt, kem_ct)) in sidecars.stealth_announcements {
            if let Err(err) = xcr_ledger_executor::append_stealth_announcement_nosync(
                &self.node.config.cfg.data_dir,
                &addr,
                &eph,
                vt,
                &kem_ct,
            ) {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "stealth",
                    &format!("failed to append sealed stealth announcement: {err}"),
                );
            } else {
                self.node.durability.stealth_disk_dirty = true;
                appended_contract_stealth = true;
            }
            broadcast_reliable(
                &mut self.node.peers.endpoint,
                &mut self.node.peers.sessions,
                &mut self.node.peers.gossip_outbox,
                None,
                &P2pMessage::GossipStealthOutput {
                    one_time_address: addr,
                    ephemeral_pub: eph,
                    view_tag: vt,
                    kem_ciphertext: kem_ct,
                },
            );
        }
        if let Some(delta) = applied_delta
            && !delta.added_stealth_announcements.is_empty()
        {
            xcr_ledger_executor::append_stealth_announcements_batch_nosync(
                &self.node.config.cfg.data_dir,
                &delta.added_stealth_announcements,
            )?;
            xcr_ledger_executor::sync_stealth_announcements_file(&self.node.config.cfg.data_dir)?;
            appended_contract_stealth = true;
        }
        if appended_contract_stealth {
            // [HI-29]: Propagate `sync_out_of_band_appends` errors cleanly instead of discarding!
            self.node
                .durability
                .stealth_log
                .sync_out_of_band_appends(self.seal_epoch)?;
        }
        Ok(())
    }
}

impl Drop for SealCommitTx<'_> {
    fn drop(&mut self) {
        let Some(rollback) = self.rollback.take() else {
            return;
        };
        if self.wal_group_open {
            self.node.durability.ledger.rollback_group();
        }
        if self.seal_appended {
            let _ = self
                .node
                .durability
                .seal_chain
                .truncate_from_epoch(self.seal_epoch);
        }
        let mut sidecars = std::mem::take(&mut self.node.settlement.pending_seal_sidecars);
        self.node.consensus.restore_seal_rollback(
            rollback,
            &mut self.node.config.rules,
            &mut self.node.settlement.unsettled_fee_bits,
            &mut sidecars.stealth_undo,
            &mut self.node.durability.stealth_announcements,
            &mut self.node.durability.stealth_extra_candidates,
            &mut self.node.durability.stealth_memos,
            &mut self.node.durability.stealth_v3_meta,
            &mut self.node.settlement.commit_reveal_pool,
        );
    }
}

impl NodeState {
    /// Applies a seal and moves this node to the next epoch: runs the contract operations it
    /// lists, in order and at its time, pays out what has fallen due by then, then pays the
    /// epoch's rewards. All of it is written to the WAL together. `link` is the seal with what
    /// proves it; it is recorded in the chain of applied seals only after that ledger group
    /// commits, so a later failure does not leave a seal for a group that did not commit.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::mesh_node) fn apply_seal(
        &mut self,
        epoch: EpochId,
        settled_fees: Amount,
        time_unix: u64,
        ops: &[Hash32],
        reserves: &SealReserves,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
        verified: &VerifiedSeal,
        link: SealLink,
    ) -> io::Result<()> {
        let epoch_fast_pay_count = self
            .durability
            .ledger
            .finalized_txs
            .len()
            .saturating_sub(self.consensus.epoch_start_tx_count);
        let pool_spend_count = if self.config.rules.rules_at(epoch).fast_pool_spends {
            self.seal_pool_list(reserves).map_or(0, |l| l.spends.len())
        } else {
            0
        };
        let elects = link.header.next_committee_root;
        let seal_id = link.seal_id(&self.config.chain);
        let prev_state_root = self.durability.ledger.state_merkle_root();
        let quorum_weight: u128 = shares
            .iter()
            .map(|(sh, _, _)| u128::from(sh.verified_weight))
            .sum::<u128>()
            .max(1);
        // Capture the proof, interval, and pre-seal witness inputs BEFORE `apply_verified_seal`
        // replaces `self.consensus.committee` / `last_seal_shares` and `seal_chain.append` moves
        // `link` (`CLAIM-SAFE-10b`, `RB3-CRIT-05`, `CR-13`, `RB1-E1`).
        let link_proof = link.proof.clone();
        let interval_ms = seal_agreement::epoch_interval_ms(self.config.cfg.epoch_interval);
        let relay_ctx = self.build_relay_seal_context(epoch, verified, reserves);
        let in_convergence =
            epoch > EpochId(0) && epoch.0 <= self.config.cfg.network.genesis_convergence_epochs();
        let witness_prev_q8 = in_convergence
            .then(|| self.canonical_prev_difficulty_q8())
            .flatten();
        let witness_prev_shares = if in_convergence {
            self.consensus.last_seal_shares.clone()
        } else {
            Vec::new()
        };
        let witness_prev_time = self.consensus.seal.last_seal_time_unix;
        let witness_cert_round = match &link_proof {
            SealProof::Certified(cert) => cert.round,
            _ => 0,
        };

        let mut applied_delta: Option<seal_apply::AppliedSealRuntimeDelta> = None;
        {
            let mut tx = SealCommitTx::begin(self, epoch, reserves, shares, relay_ctx.as_ref())?;
            // Consensus-critical order lives in xcr-epoch-kernel (`docs/UPGRADES.md` §10).
            let seal_ctx = xcr_epoch_kernel::SealApplyContext {
                sealing_epoch: epoch,
                seal_time_unix: time_unix,
            };
            xcr_epoch_kernel::run_seal_apply_order(seal_ctx, |step, _ctx| {
                let node = tx.node_mut();
                match step {
                    xcr_epoch_kernel::SealApplyStep::ApplyPoolSpends => {
                        node.apply_sealed_pool_spends(epoch, reserves)
                    }
                    xcr_epoch_kernel::SealApplyStep::RunContractOps => {
                        node.run_sealed_contract_ops(epoch, time_unix, ops, reserves)
                    }
                    xcr_epoch_kernel::SealApplyStep::ApplyVerifiedSeal => {
                        let delta = node.consensus.apply_verified_seal(
                            &mut node.config.rules,
                            &mut node.durability.ledger,
                            &mut node.durability.stealth_announcements,
                            Some(&mut node.settlement.pending_seal_sidecars.stealth_undo),
                            &mut node.settlement.unsettled_fee_bits,
                            VerifiedSealExecution {
                                sealing_epoch: epoch,
                                settled_fees,
                                seal_time_unix: time_unix,
                                sealed_shares: shares,
                                verified,
                                reserves,
                                relay_context: relay_ctx.as_ref(),
                                proof: &link_proof,
                                epoch_interval_ms: interval_ms,
                                // [RB3-CRIT-01]: NEVER feed node-local `epoch_fast_pay_count`
                                // (`finalized_txs.len() - epoch_start_tx_count`) into consensus
                                // `WalRecord::SetLaneFeeMarket` (`state_merkle_root()`!). Keep `0` for
                                // fast-pay lane count and `ops.len()` (consensus-committed in seal body).
                                fast_pay_count: 0,
                                sealed_ops_count: ops.len(),
                                data_dir: Some(&node.config.cfg.data_dir),
                            },
                        )?;
                        applied_delta = Some(delta);
                        Ok(())
                    }
                }
            })?;
            // [DA-P4-HIGH-02] / [RC-CORE-1-02]: Atomically refund owner-bound state bonds for
            // closed contracts eligible at deterministic consensus `time_unix` INSIDE
            // `SealCommitTx`'s open WAL group BEFORE `seal_chain.append` and `commit_group()`.
            // Runs after `ApplyVerifiedSeal` so miner rewards are preserved, reverts atomically
            // via `LedgerUndoLog` on any abort/rollback, and keeps post-commit
            // `tidy_ledger_after_seal_consensus` 100% `state_merkle_root()`-preserving (`EX-05`).
            let _ = xcr_ledger_executor::hygiene::append_pre_commit_contract_bond_refunds_into_wal(
                &mut tx.node_mut().durability.ledger,
                time_unix,
                xcr_wal_store::HTLC_PREIMAGE_GRACE_SECS,
            )?;
            tx.append_seal_link(link)?;
            tx.commit(time_unix, shares, applied_delta.as_ref())?;
        }
        // [RB3-CRIT-05]: Record the verified `EpochWorkWitness` for convergence-window certified
        // seals so `replace_chain_if_better_with_witnesses_at` scores true cumulative PoNC work.
        if in_convergence {
            let silent_intervals = consensus_silence_intervals(
                witness_prev_time,
                time_unix,
                self.config.cfg.epoch_interval.as_secs().max(1),
                witness_cert_round,
            );
            let trailing_fee_ems_after_bits = self
                .config
                .rules
                .rules_at(epoch)
                .supply_line
                .then_some(self.durability.ledger.trailing_fee_ems_bits);
            self.durability.seal_chain.record_convergence_witness(
                epoch,
                xcr_epoch_kernel::seal_chain::EpochWorkWitness {
                    ops: ops.to_vec(),
                    reserves: reserves.clone(),
                    settled_fees,
                    shares: shares.to_vec(),
                    trailing_fee_ems_after_bits,
                    prev_difficulty_q8: witness_prev_q8,
                    prev_seal_shares: witness_prev_shares,
                    silent_intervals,
                },
            );
        }
        self.refresh_reward_pubkey();
        // [C-02]: Read canonical persisted difficulty straight from `self.ledger` (written by
        // `apply_verified_seal_step` via `WalRecord::SetEpochDifficulty`).
        self.consensus.last_epoch_difficulty_q8 =
            self.durability.ledger.last_epoch_difficulty_q8_opt();
        let next_bounded_q8 = xcr_epoch_kernel::derive_epoch_difficulty_bounded_q8(
            self.config.rules.rules_at(self.consensus.active_epoch),
            self.consensus.last_epoch_difficulty_q8,
            &self.consensus.last_seal_shares,
        );
        self.consensus
            .share_dag
            .set_baseline_difficulty_q8(next_bounded_q8);
        // [C-C02]: Consensus `RootOnly` archival exclusions MUST depend strictly on shared
        // consensus inputs (active committee + seal reserve pins) — NEVER `self.identity.local_address`
        // or `self.identity.local_reward_pk`!
        let committee_members = self
            .consensus
            .committee
            .as_ref()
            .into_iter()
            .flat_map(|c| c.members().iter().map(|m| m.address));
        let pinned_accounts = reserves.account_nonce_pins.iter().map(|&(addr, _)| addr);
        let consensus_excluded =
            xcr_ledger_executor::hygiene::ConsensusExcludedAccounts::from_consensus_inputs(
                committee_members,
                pinned_accounts,
            );
        // [S2-CRIT-1] / [S2-HIGH-1] / [C-C02] / [RB3-HIGH-02] / [RB4-MED-01]: Run deterministic
        // consensus-only post-seal hygiene BEFORE computing `ledger_commitment`, failing closed
        // on any WAL error. On all ordinary epochs (no retired shielded-pool era crossing its
        // grace boundary), defer WAL checkpoint compaction (`persist_wal_compaction = false`)
        // until AFTER `seal_chain_root.bin` and `epoch_state.bin` are durably persisted
        // (`[CRIT-4]`). On the once-per-~100-year era-retirement epoch, pass
        // `persist_wal_compaction = true` so `compact_eligible_retired_eras` +
        // `compact_checkpoint_streaming` execute with `RetiredEraCompactionRollback` BEFORE
        // `ledger_commitment` / `next_state_root` is computed!
        let has_eligible_retired_era =
            has_eligible_retired_pool_era(&self.durability.ledger, epoch);
        let mut needs_wal_compaction = false;
        if !has_eligible_retired_era {
            needs_wal_compaction = tidy_ledger_after_seal_consensus(
                &mut self.durability.ledger,
                epoch,
                time_unix,
                &consensus_excluded,
                false,
            )?;
        } else {
            let _ = tidy_ledger_after_seal_consensus(
                &mut self.durability.ledger,
                epoch,
                time_unix,
                &consensus_excluded,
                true,
            )?;
        }
        self.tidy_pool_spends(epoch);
        let r_sealing = *self.config.rules.rules_at(epoch);
        // [C-24]: Derive `self.fee_rooms` strictly from canonical persisted
        // `self.ledger.lane_fee_market` (updated deterministically inside `apply_verified_seal_step`),
        // NEVER from local unpersisted `finalized_txs.len()` deltas!
        self.sync_fee_rooms_from_ledger();
        self.consensus.epoch_start_tx_count = self.durability.ledger.finalized_txs.len();
        self.on_post_epoch_sealed(epoch);
        self.consensus
            .relay_book
            .reset_for_epoch(self.consensus.active_epoch);
        self.consensus
            .relay_book
            .seed_peer_reward_addrs(&self.consensus.last_seal_shares);
        self.consensus
            .bft_dag
            .reset_for_epoch(self.consensus.active_epoch);
        self.settlement
            .contract_ops
            .clear_certified_dag_op_log(self.consensus.active_epoch);
        debug_assert!(
            self.consensus
                .committee
                .as_ref()
                .is_some_and(|c| xcr_epoch_kernel::seal::committee_root(c) == elects),
            "a seal elected another committee than its id commits to"
        );
        let _ = elects;
        // [CRIT-4]: Compute state commitment, write zero-clone disk snapshot (`[MED-2]`), and
        // durably persist `seal_chain_root.bin` BEFORE any multi-second WAL compaction runs so a
        // mid-compaction power cut can NEVER reset `last_commitment` to `Hash32::ZERO`!
        let next_width = self
            .config
            .rules
            .rules_at(self.consensus.active_epoch)
            .state_commitment_width;
        let ledger_commitment = self.durability.ledger.state_commitment(next_width);
        let next_state_root = self.durability.ledger.state_merkle_root();
        let commitment = self.pin_seal_snapshot(
            epoch,
            ledger_commitment,
            time_unix,
            ops,
            reserves,
            settled_fees,
            shares,
        )?;
        self.durability
            .seal_chain
            .note_commitment(&self.config.cfg.data_dir, commitment);
        // [CR-13]: Persist the real `state_merkle_root()` distinctly from `SealSnapshot.root`
        // (`attested_snapshot_commitment`) so restart fallback never confuses commitment domains!
        self.durability
            .seal_chain
            .note_sealed_state_root(epoch, next_state_root);
        // [DA-C3 F-05]: Register any consensus-committed `XCRR` RPO-256 committee root carried in
        // this certified seal's header extensions so verified Suite-0x04 checkpoints and
        // `compact_behind_recursive_anchor` are live in production!
        if let Some(sealed_link) = self.durability.seal_chain.get(epoch) {
            self.durability
                .register_trusted_rpo_root_from_seal_link(&sealed_link);
        }
        // [Item 9] / [CR-13] / [RB1-E1] / [DA-C3 F-05]: Record sealed transition descriptor with
        // `committee_quorum: None` until genuine `>= 2/3` multi-validator RPO-XMSS quorum votes
        // matching `trusted_rpo_committee_roots[epoch]` are attached via
        // `attach_committee_rpo_quorum_for_transition`.
        self.durability
            .recursive_checkpoint_prover
            .record_sealed_transition(
                RecursiveCheckpointJob {
                    prev_epoch: epoch,
                    next_epoch: self.consensus.active_epoch,
                    prev_state_root,
                    next_state_root,
                    next_committee_root: elects,
                    seal_id,
                    quorum_weight,
                    committee_quorum: None,
                },
                false,
            );
        self.durability.drain_ready_recursive_checkpoints();
        // [HIGH-2] / [Item 11]: Persist `epoch_state.bin` synchronously through the serialized
        // `EpochStateWriter::flush_sync` channel so async flushes never race with seal commits.
        let epoch_snap = EpochStateSnapshot::capture(
            self.consensus.active_epoch,
            self.consensus.active_epoch_seed,
            &self.consensus.endurance_pool,
            self.settlement.unsettled_fee_bits,
            &self.consensus.committee,
            &self.consensus.validator_bundles,
        );
        if let Err(e) = self.durability.save_epoch_state_sync(epoch_snap) {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "seal",
                &format!("could not durably flush epoch_state.bin: {e}"),
            );
        }
        // Now safely run zero-reload streaming WAL compaction if due (`[CRIT-4]`, `[S2-CRIT-1]`,
        // `[C-26b]`): NEVER silently drop compaction errors! Defer while a `--shadow-replay`
        // trial is actively tailing `credit.wal` so compaction cannot erase this epoch's
        // `OpenSeal` frame before the shadow child polls it (which otherwise rejects valid builds
        // at every 50th epoch with "skipped the seal of epoch 50") or race Windows atomic swap.
        if needs_wal_compaction {
            self.durability.pending_wal_compaction = true;
        }
        if self.durability.pending_wal_compaction && !self.updater.swarm_updater.shadow_running() {
            if let Err(e) = self.durability.ledger.compact_checkpoint_streaming() {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "seal",
                    &format!(
                        "streaming WAL compaction failed after epoch {}: {e}",
                        epoch.0
                    ),
                );
                return Err(e);
            }
            self.durability.pending_wal_compaction = false;
        }
        // [C-C01]: Unpromoted cold-account eviction is intentionally disabled (`cold_eviction_enabled
        // == false` on `PersistentLedger`), guaranteeing zero consensus state-root fork at 250,001+
        // accounts.
        // Observe utilization in `ShardSplitController` for telemetry while keeping consensus
        // `active_shard_id` deterministically pinned at `ShardId(0)` (`C-C03`: prevents BFT halt at
        // `>= 128` validators without persisted consensus shard topology).
        let used_txs = (epoch_fast_pay_count + ops.len() + pool_spend_count) as u64;
        let total_cap = r_sealing
            .fast_path_lane_capacity
            .saturating_add(r_sealing.seal_lane_capacity)
            .saturating_add(r_sealing.shielded_lane_capacity)
            .max(1);
        let active_validators = self
            .consensus
            .committee
            .as_ref()
            .map_or(0, |c| c.members().len());
        let _observed_shard_cfg = self.consensus.shard_controller.observe_epoch(
            used_txs,
            u64::from(total_cap),
            active_validators,
        );
        self.consensus.active_shard_id = 0;
        // Clear per-epoch PoNC/proposal verify caches, refresh committee transport priority, and
        // bound `validator_bundles` memory (`[S3-02]`, `[S2-HIGH-2]`).
        self.clear_epoch_verify_caches();
        self.sync_committee_transport_priority();
        self.proactively_dial_missing_committee_members(Instant::now(), usize::MAX);
        self.prune_validator_bundles();
        clear_proposed_seal(&self.config.cfg.data_dir);
        self.consensus.seal.round = None;
        self.consensus.seal.last_seal_time_unix = time_unix;
        // CLAIM-SAFE-10b: Adopt committee-weighted median-time-past computed inside
        // `apply_verified_seal_step`.
        if let Some(delta) = applied_delta {
            self.consensus.consensus_clock = delta.new_clock;
            self.consensus.seal.prev_cert_mtp_unix = delta.prev_cert_mtp_unix;
        }
        // The seal opened an epoch and may have created or funded Accounts: certified payments
        // that waited for either can be applied now.
        self.settlement
            .commit_tracker
            .note_epoch_opened(self.consensus.active_epoch, time_unix);
        self.settlement.commit_tracker.retry_deferred(
            &mut self.durability.ledger,
            &mut self.settlement.non_equivocation_locks,
            &mut self.settlement.unsettled_fee_bits,
            &self.config.rules,
        )?;
        // The epoch this validator's seal votes froze Accounts in is over, and payments it voted
        // for may have been applied.
        self.prune_payment_guards();
        self.consensus.seal.behind_since = None;
        self.consensus.seal.proven_behind = None;
        self.consensus.seal.state_diverged = None;
        self.consensus.seal.last_divergence_sync_try = None;
        self.consensus.seal.last_catch_up_sync_try = None;
        self.peers.awaiting_initial_sync = false;
        self.peers.initial_sync_not_newer_peers.clear();
        Ok(())
    }

    /// Makes sure the vote for the active epoch exists, once the epoch's committee is known.
    pub(in crate::mesh_node) fn ensure_seal_round(&mut self) {
        let Some(committee) = self
            .consensus
            .committee
            .as_ref()
            .filter(|committee| committee.epoch == self.consensus.active_epoch)
        else {
            self.consensus.seal.round = None;
            return;
        };
        if self
            .consensus
            .seal
            .round
            .as_ref()
            .is_none_or(|round| round.engine.epoch() != self.consensus.active_epoch)
        {
            let members = committee.members().len();
            let rules_now = self.config.rules.rules_at(self.consensus.active_epoch);
            self.consensus.seal.round = SealEngine::new(
                self.config.chain,
                committee.clone(),
                &self.consensus.active_epoch_seed,
                Some(self.identity.local_address),
                seal_timeouts(self.config.cfg.epoch_interval, members),
            )
            .map(|engine| {
                let engine = engine
                    .with_clock_policy(rules_now.median_seal_clock)
                    .with_commitment_width(rules_now.state_commitment_width);
                let epoch = engine.epoch();
                SealRound {
                    engine,
                    vote_guard: SealVoteSafetyGuard::new(epoch),
                    started: false,
                    bodies: BTreeMap::new(),
                    rejected: BTreeSet::new(),
                    awaiting_fees: Vec::new(),
                    relayed: BTreeSet::new(),
                    timers: Vec::new(),
                    timeout_hold_until: None,
                    last_gossip: Instant::now(),
                    relay_cursor: 0,
                    vote_gossip_cursor: 0,
                    certificate: None,
                    complained: BTreeSet::new(),
                    deferred_proposals: BTreeMap::new(),
                }
            });
        }
        // Members' quantum-safe keys may arrive after the committee is known.
        if let Some(round) = self.consensus.seal.round.as_mut() {
            for member in round.engine.committee().members_missing_key_bundles() {
                if let Some(bundle) = self.consensus.validator_bundles.get(&member) {
                    round.engine.attach_key_bundle(bundle);
                }
            }
        }
    }

    pub(in crate::mesh_node) fn sign_seal_message(&mut self, message: &Hash32) -> Vec<u8> {
        self.sign_seal_bytes(message.as_bytes())
    }

    pub(in crate::mesh_node) fn sign_seal_bytes(&mut self, message: &[u8]) -> Vec<u8> {
        self.identity
            .identity
            .validator_keypair_mut()
            .sign(message)
            .to_bytes()
    }

    /// Carries out what the engine asks for. `from` is the peer whose message led to it.
    pub(super) fn run_seal_actions(
        &mut self,
        actions: Vec<SealAction>,
        from: Option<SocketAddr>,
    ) -> io::Result<()> {
        let mut queue: VecDeque<SealAction> = actions.into();
        while let Some(action) = queue.pop_front() {
            match action {
                SealAction::Propose {
                    round,
                    valid_round,
                    seal_id,
                } => queue.extend(self.propose_seal(round, valid_round, seal_id)),
                SealAction::Vote {
                    round,
                    kind,
                    seal_id,
                } => queue.extend(self.cast_seal_vote(round, kind, seal_id)),
                SealAction::ScheduleTimeout {
                    round,
                    step,
                    after_ms,
                } => {
                    if let Some(state) = self.consensus.seal.round.as_mut() {
                        state.timers.push((
                            Instant::now() + Duration::from_millis(after_ms),
                            round,
                            step,
                        ));
                    }
                }
                SealAction::Decided(certificate) => {
                    // Whatever else was queued belongs to the vote this decision ends.
                    return self.on_seal_decided(certificate, from);
                }
                SealAction::Equivocation(evidence) => {
                    if let Some(state) = self.consensus.seal.round.as_ref()
                        && let Some(member) =
                            evidence.verify(&self.config.chain, state.engine.committee())
                    {
                        crate::logging::log_event(
                            crate::logging::LogLevel::Error,
                            "seal",
                            &format!(
                                "committee member {member:?} signed two conflicting messages in epoch {}",
                                self.consensus.active_epoch.0
                            ),
                        );
                    }
                }
            }
        }
        Ok(())
    }
}
