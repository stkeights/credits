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
        self.seal.known_work.refresh(
            self.active_epoch,
            &self.share_dag,
            &self.share_meta,
            now,
            known_work_grace(self.cfg.epoch_interval),
        );
        if self.active_epoch == EpochId(0) && self.committee.is_none() {
            return self.try_genesis_seal();
        }
        self.ensure_seal_round();

        // Begin voting once this node's own epoch timer has run out.
        let epoch_over = self.epoch_started_at.elapsed() >= self.cfg.epoch_interval;
        if let Some(round) = self.seal.round.as_mut()
            && !round.started
            && epoch_over
        {
            round.started = true;
            self.bft_dag.begin_seal(self.active_epoch);
            // From here on this member votes for no more pool spends of the epoch.
            if self.rules.rules_at(self.active_epoch).fast_pool_spends
                && let Err(e) = self.pool_book.begin_seal(self.active_epoch)
            {
                eprintln!("[pool] could not save that the seal vote began ({e})");
            }
            let Some(round) = self.seal.round.as_mut() else {
                return Ok(());
            };
            // H-5: Fail closed if `seal_votes.bin` exists but is corrupt/unreadable so this
            // validator refuses to vote rather than risking equivocation.
            let guard = load_seal_safety_guard(&self.cfg.data_dir)?;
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
        }

        // Replay any signed leader proposal that arrived before this validator's seal window
        // opened, for a round this validator just entered, or while awaiting missing `EdgeRelay`
        // receipt bundles (`NODE-02`, `Boundary Audit P0.3`):
        if let Some((src, deferred_msg)) = self.seal.round.as_mut().and_then(|round| {
            let target_round = round
                .certificate
                .as_ref()
                .map(|c| c.round)
                .filter(|r| round.deferred_proposals.contains_key(r))
                .or_else(|| round.started.then(|| round.engine.round()));
            target_round.and_then(|r| round.deferred_proposals.remove(&r))
        }) {
            self.on_seal_proposal(src, deferred_msg)?;
            if self.seal.round.is_none() {
                return Ok(());
            }
        }

        // Timeouts the engine asked for.
        let mut due = Vec::new();
        if let Some(round) = self.seal.round.as_mut() {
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
        let pending = !due.is_empty() && self.endpoint.has_pending_datagram();
        let within_cap = self.seal.round.as_ref().is_some_and(|round| {
            round.timeout_hold_until.is_none_or(|started| {
                now.saturating_duration_since(started) < MAX_ROUND_TIMEOUT_BACKLOG_HOLD
            })
        });
        if pending && within_cap {
            if let Some(round) = self.seal.round.as_mut() {
                round.timeout_hold_until.get_or_insert(now);
                round.timers.extend(due);
            }
        } else {
            if let Some(round) = self.seal.round.as_mut() {
                round.timeout_hold_until = None;
            }
            for (_, timer_round, step) in due {
                let Some(round) = self.seal.round.as_mut() else {
                    break;
                };
                let actions = round.engine.on_timeout(timer_round, step);
                self.run_seal_actions(actions, None)?;
            }
        }

        // Proposals held until the fees they settle were seen here.
        let waiting = self
            .seal
            .round
            .as_mut()
            .map(|round| std::mem::take(&mut round.awaiting_fees))
            .unwrap_or_default();
        for proposal in waiting {
            let current = self
                .seal
                .round
                .as_ref()
                .is_some_and(|round| proposal.round >= round.engine.round());
            if current {
                self.feed_seal_proposal(proposal, None)?;
            }
        }

        // A decided seal held back for the contract operations it lists, or for payments of
        // the Accounts it reserves.
        let decided_held = self.seal.round.as_ref().is_some_and(|round| {
            round
                .certificate
                .as_ref()
                .is_some_and(|certificate| round.bodies.contains_key(&certificate.seal_id))
        });
        if decided_held
            && let Some(certificate) = self
                .seal
                .round
                .as_mut()
                .and_then(|round| round.certificate.take())
        {
            self.on_seal_decided(certificate, None)?;
            if self.seal.round.is_none() {
                return Ok(());
            }
        }

        // Send this round's messages again at intervals: the vote only stays live if what one
        // honest member has seen reaches them all, including a member that was briefly cut off.
        // A large committee waits out one vote step between repeats, and skips a repeat while
        // datagrams are still unread, unless the repair is overdue.
        let members = self.seal_committee_len();
        let vote_ms = seal_timeouts(self.cfg.epoch_interval, members).prevote_ms;
        let mut gossip_every =
            (self.cfg.epoch_interval / 4).clamp(Duration::from_millis(100), Duration::from_secs(1));
        if members > SEAL_DIRECT_MESH {
            // Several relay hops have to finish inside one vote step. Waiting the whole step
            // between repeats means a vote never reaches the second hop before the round ends.
            let hops = super::relay_hops(members);
            gossip_every = Duration::from_millis((vote_ms / (hops + 1)).max(50));
        }
        let socket_busy = self.endpoint.has_pending_datagram();
        let gossip_due = self.seal.round.as_ref().is_some_and(|round| {
            let elapsed = now.saturating_duration_since(round.last_gossip);
            elapsed >= gossip_every && (!socket_busy || elapsed >= gossip_every.saturating_mul(2))
        });
        if gossip_due {
            let targets = self
                .seal_mesh_is_wide()
                .then(|| self.seal_relay_targets(None));
            let messages = if let Some(round) = self.seal.round.as_mut() {
                round.last_gossip = now;
                let (proposal, votes) = round.engine.gossip_messages();
                let max_gossip_votes_per_pass = members.clamp(8, 64);
                let mut messages = Vec::with_capacity(max_gossip_votes_per_pass + 3);
                if let Some(body) = proposal.and_then(|p| round.bodies.get(&p.seal_id)) {
                    if let Some(list) = body
                        .reserves
                        .pool
                        .and_then(|named| self.pool_book.lists.get(&named.digest))
                    {
                        messages.push(P2pMessage::SealPoolSpends {
                            spends: list.spends.clone(),
                            releases: list.releases.clone(),
                        });
                    }
                    messages.push(body.message());
                }
                if votes.len() <= max_gossip_votes_per_pass {
                    messages.extend(votes.into_iter().map(P2pMessage::seal_vote));
                } else {
                    let n = votes.len();
                    let start = round.vote_gossip_cursor % n;
                    round.vote_gossip_cursor = start.wrapping_add(max_gossip_votes_per_pass);
                    for i in 0..max_gossip_votes_per_pass {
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
                                    &mut self.endpoint,
                                    &mut self.sessions,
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
        self.seal
            .round
            .as_ref()
            .map(|round| round.engine.committee().members().len())
            .unwrap_or(0)
    }

    /// A mesh that is too wide, and a committee that is too large, to hand every seal vote to
    /// every peer on receipt. The voter still sends its own vote to every peer it is connected
    /// to; everyone else forwards a window of peers and the window rotates.
    fn seal_mesh_is_wide(&self) -> bool {
        self.seal_committee_len() > SEAL_DIRECT_MESH && self.sessions.len() > SEAL_DIRECT_MESH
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
            .seal
            .round
            .as_ref()
            .map(|round| round.relay_cursor % n)
            .unwrap_or(0);
        if let Some(round) = self.seal.round.as_mut() {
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
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, addr, msg);
        }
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
            .ledger
            .finalized_txs
            .len()
            .saturating_sub(self.epoch_start_tx_count);
        let pool_spend_count = if self.rules.rules_at(epoch).fast_pool_spends {
            self.seal_pool_list(reserves).map_or(0, |l| l.spends.len())
        } else {
            0
        };
        let sealed_epoch_q8 = xcr_epoch_kernel::derive_epoch_difficulty_bounded_q8(
            self.rules.rules_at(epoch),
            self.last_epoch_difficulty_q8,
            &self.last_seal_shares,
        );
        let elects = link.header.next_committee_root;
        // Capture the sealing committee and proof BEFORE `apply_verified_seal` replaces
        // `self.committee` and `seal_chain.append` moves `link` (`CLAIM-SAFE-10b`).
        let sealing_committee = self.committee.clone();
        let link_proof = link.proof.clone();
        let relay_ctx = self.build_relay_seal_context(epoch, verified, reserves);
        // Flush any buffered fast-pay group-commit WAL records before opening the seal group so
        // pre-seal fast-pay finality and seal settlement stay strictly ordered (`[S3-05]`).
        let _ = self.ledger.flush_pending_group_commit()?;
        // The supply the seal's outcome was computed with: before its own operations.
        let supply = supply_before_seal(&self.ledger);
        self.ledger.begin_group();
        // Consensus-critical order lives in xcr-epoch-kernel (`docs/UPGRADES.md` §10).
        let seal_ctx = xcr_epoch_kernel::SealApplyContext {
            sealing_epoch: epoch,
            seal_time_unix: time_unix,
        };
        xcr_epoch_kernel::run_seal_apply_order(seal_ctx, |step, _ctx| match step {
            xcr_epoch_kernel::SealApplyStep::ApplyPoolSpends => {
                self.apply_sealed_pool_spends(epoch, reserves)
            }
            xcr_epoch_kernel::SealApplyStep::RunContractOps => {
                self.run_sealed_contract_ops(epoch, time_unix, ops, reserves)
            }
            xcr_epoch_kernel::SealApplyStep::ApplyVerifiedSeal => {
                apply_verified_seal_with_relay_on_shard(
                    self.active_shard_id,
                    &mut self.rules,
                    epoch,
                    settled_fees,
                    supply,
                    time_unix,
                    shares,
                    verified,
                    reserves,
                    relay_ctx.as_ref(),
                    &mut self.active_epoch,
                    &mut self.active_epoch_seed,
                    &mut self.share_dag,
                    &mut self.share_meta,
                    &mut self.unsettled_fee_bits,
                    &mut self.endurance_pool,
                    &mut self.ledger,
                    &mut self.stealth_announcements,
                    Some(&self.cfg.data_dir),
                    &mut self.committee,
                    &mut self.last_seal_shares,
                    &mut self.epoch_started_at,
                    &mut self.has_mined_current_epoch,
                )
            }
        })?;
        self.refresh_reward_pubkey();
        self.last_epoch_difficulty_q8 = Some(sealed_epoch_q8);
        let next_bounded_q8 = xcr_epoch_kernel::derive_epoch_difficulty_bounded_q8(
            self.rules.rules_at(self.active_epoch),
            self.last_epoch_difficulty_q8,
            &self.last_seal_shares,
        );
        self.share_dag.set_baseline_difficulty_q8(next_bounded_q8);
        // [CRIT-3]: Persist the certified seal link BEFORE committing the ledger WAL group so a
        // crash between the two NEVER leaves `credit.wal` ahead of `seal_chain` with `committee =
        // None`. If `commit_group()` fails, roll back the uncommitted tail link cleanly.
        self.seal_chain.append(link, &self.validator_bundles)?;
        if let Err(e) = self.ledger.commit_group() {
            let _ = self.seal_chain.truncate_from_epoch(epoch);
            return Err(e);
        }
        // Build protected account set for post-seal hygiene and cold-state eviction.
        let mut protected_accounts = BTreeSet::new();
        protected_accounts.insert(self.local_address);
        protected_accounts.insert(reward_account_address_for_pubkey(
            &self.ledger,
            &self.local_reward_pk,
        ));
        if let Some(comm) = &self.committee {
            for m in comm.members() {
                protected_accounts.insert(m.address);
            }
        }
        for &(addr, _) in &reserves.account_nonce_pins {
            protected_accounts.insert(addr);
        }
        // [S2-CRIT-1] / [S2-HIGH-1]: Run deterministic post-seal hygiene (RootOnly dormant sweep,
        // retired-era nullifier compaction, `epoch_mutated_keys` drain, zero-miner eviction)
        // BEFORE computing `ledger_commitment`, deferring WAL checkpoint compaction until AFTER
        // `seal_chain_root.bin` and `epoch_state.bin` are durably persisted (`[CRIT-4]`).
        let needs_wal_compaction = tidy_ledger_after_seal_with_hygiene(
            &mut self.ledger,
            epoch,
            time_unix,
            protected_accounts.clone(),
            false,
        );
        self.tidy_pool_spends(epoch);
        let r_sealing = *self.rules.rules_at(epoch);
        let r_next = self.rules.rules_at(self.active_epoch);
        self.fee_rooms.reconfigure_for_rules(
            r_next.min_base_fee_bits,
            r_next.elastic_fee_rooms,
            r_next.fast_path_lane_capacity as usize,
            r_next.seal_lane_capacity as usize,
            r_next.shielded_lane_capacity as usize,
        );
        self.fee_rooms
            .on_epoch_sealed(epoch_fast_pay_count, ops.len(), pool_spend_count);
        self.epoch_start_tx_count = self.ledger.finalized_txs.len();
        self.on_post_epoch_sealed(epoch);
        self.relay_book.reset_for_epoch(self.active_epoch);
        self.relay_book
            .seed_peer_reward_addrs(&self.last_seal_shares);
        self.bft_dag.reset_for_epoch(self.active_epoch);
        debug_assert!(
            self.committee
                .as_ref()
                .is_some_and(|c| xcr_epoch_kernel::seal::committee_root(c) == elects),
            "a seal elected another committee than its id commits to"
        );
        let _ = elects;
        // [CRIT-4]: Compute state commitment, write zero-clone disk snapshot (`[MED-2]`), and
        // durably persist `seal_chain_root.bin` BEFORE any multi-second WAL compaction runs so a
        // mid-compaction power cut can NEVER reset `last_commitment` to `Hash32::ZERO`!
        let next_width = self
            .rules
            .rules_at(self.active_epoch)
            .state_commitment_width;
        let ledger_commitment = self.ledger.state_commitment(next_width);
        let commitment = self.pin_seal_snapshot(
            epoch,
            ledger_commitment,
            time_unix,
            ops,
            reserves,
            settled_fees,
            shares,
        );
        self.seal_chain
            .note_commitment(&self.cfg.data_dir, commitment);
        // [HIGH-2]: Persist `epoch_state.bin` (with exact `i128` `unsettled_fee_bits`) synchronously
        // at the seal boundary so a restart never sees a stale `EpochStateWriter` queue.
        let epoch_snap = EpochStateSnapshot::capture(
            self.active_epoch,
            self.active_epoch_seed,
            &self.endurance_pool,
            self.unsettled_fee_bits,
            &self.committee,
            &self.validator_bundles,
        );
        if let Err(e) = save_epoch_state(&self.cfg.data_dir, &epoch_snap) {
            eprintln!("[seal] could not durably flush epoch_state.bin: {e}");
        } else {
            self.saved_epoch_state = Some(epoch_snap);
        }
        // Now safely run zero-reload streaming WAL compaction if due (`[CRIT-4]`, `[S2-CRIT-1]`).
        if needs_wal_compaction {
            let _ = self.ledger.compact_checkpoint_streaming();
        }
        // [S2-EXIST-2]: Evict cold accounts to `DiskStateStore` when hot RAM exceeds limit.
        if self.ledger.accounts.len() > self.max_hot_accounts {
            let _ = self
                .ledger
                .evict_cold_accounts_keeping_hot(self.max_hot_accounts, &protected_accounts);
        }
        // Advance autonomous horizontal sharding controller (`ShardSplitController`).
        let used_txs = (epoch_fast_pay_count + ops.len() + pool_spend_count) as u64;
        let total_cap = r_sealing
            .fast_path_lane_capacity
            .saturating_add(r_sealing.seal_lane_capacity)
            .saturating_add(r_sealing.shielded_lane_capacity)
            .max(1);
        let active_validators = self.committee.as_ref().map_or(0, |c| c.members().len());
        let next_shard_cfg =
            self.shard_controller
                .observe_epoch(used_txs, u64::from(total_cap), active_validators);
        self.active_shard_id = next_shard_cfg.shard_for_address(&self.local_address);
        // Clear per-epoch PoNC/proposal verify caches, refresh committee transport priority, and
        // bound `validator_bundles` memory (`[S3-02]`, `[S2-HIGH-2]`).
        self.clear_epoch_verify_caches();
        self.sync_committee_transport_priority();
        self.prune_validator_bundles();
        clear_proposed_seal(&self.cfg.data_dir);
        self.seal.round = None;
        self.seal.last_seal_time_unix = time_unix;
        // CLAIM-SAFE-10b: Derive committee-weighted median-time-past directly from all signed
        // validator clock samples in the certified seal's precommits.
        let interval_ms = seal_agreement::epoch_interval_ms(self.cfg.epoch_interval);
        self.seal.prev_cert_mtp_unix = xcr_epoch_kernel::seal_apply_plan::advance_consensus_clock(
            &mut self.consensus_clock,
            epoch,
            time_unix,
            &link_proof,
            sealing_committee.as_ref(),
            interval_ms,
        );
        // The seal opened an epoch and may have created or funded Accounts: certified payments
        // that waited for either can be applied now.
        self.commit_tracker
            .note_epoch_opened(self.active_epoch, time_unix);
        self.commit_tracker.retry_deferred(
            &mut self.ledger,
            &mut self.non_equivocation_locks,
            &mut self.unsettled_fee_bits,
            &self.rules,
        )?;
        // The epoch this validator's seal votes froze Accounts in is over, and payments it voted
        // for may have been applied.
        self.prune_payment_guards();
        self.seal.behind_since = None;
        self.seal.proven_behind = None;
        self.awaiting_initial_sync = false;
        Ok(())
    }

    /// Makes sure the vote for the active epoch exists, once the epoch's committee is known.
    pub(super) fn ensure_seal_round(&mut self) {
        let Some(committee) = self
            .committee
            .as_ref()
            .filter(|committee| committee.epoch == self.active_epoch)
        else {
            self.seal.round = None;
            return;
        };
        if self
            .seal
            .round
            .as_ref()
            .is_none_or(|round| round.engine.epoch() != self.active_epoch)
        {
            let members = committee.members().len();
            let rules_now = self.rules.rules_at(self.active_epoch);
            self.seal.round = SealEngine::new(
                self.chain,
                committee.clone(),
                &self.active_epoch_seed,
                Some(self.local_address),
                seal_timeouts(self.cfg.epoch_interval, members),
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
        if let Some(round) = self.seal.round.as_mut() {
            for member in round.engine.committee().members_missing_key_bundles() {
                if let Some(bundle) = self.validator_bundles.get(&member) {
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
                    if let Some(state) = self.seal.round.as_mut() {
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
                    if let Some(state) = self.seal.round.as_ref()
                        && let Some(member) = evidence.verify(&self.chain, state.engine.committee())
                    {
                        eprintln!(
                            "[seal] committee member {member:?} signed two conflicting messages in epoch {}",
                            self.active_epoch.0
                        );
                    }
                }
            }
        }
        Ok(())
    }
}
