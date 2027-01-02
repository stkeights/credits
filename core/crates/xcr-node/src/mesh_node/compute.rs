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

//! Share computation for an epoch, and sealing the epoch when it is due.

use super::*;

/// Reads `epoch_admission.bin` when it belongs to `epoch`.
pub(super) fn load_epoch_admission_floor_from(
    data_dir: &std::path::Path,
    epoch: EpochId,
) -> Option<(u32, u32)> {
    let bytes = std::fs::read(data_dir.join(EPOCH_ADMISSION_FILE)).ok()?;
    if bytes.len() != 24 || &bytes[..8] != EPOCH_ADMISSION_MAGIC {
        return None;
    }
    let saved_epoch = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    if saved_epoch != epoch.0 {
        return None;
    }
    let min_q8 = u32::from_le_bytes(bytes[16..20].try_into().ok()?);
    let base_q8 = u32::from_le_bytes(bytes[20..24].try_into().ok()?);
    Some((min_q8, base_q8))
}

const EPOCH_ADMISSION_FILE: &str = "epoch_admission.bin";
const EPOCH_ADMISSION_MAGIC: &[u8; 8] = b"XCRADM01";

impl NodeState {
    /// Saves the admission floor once this epoch has admitted a share (and only when the epoch or
    /// floor values actually changed), so a restart cannot decay difficulty again without causing
    /// per-tick `fsync` hammering on the main consensus loop.
    pub(super) fn persist_epoch_admission_floor(&mut self) {
        if self.consensus.share_dag.shares().is_empty() {
            return;
        }
        let key = (
            self.consensus.active_epoch,
            self.consensus.share_dag.min_difficulty_q8,
            self.consensus.share_dag.weight_base_q8,
        );
        if self.consensus.epoch_admission_persisted == Some(key) {
            return;
        }
        let mut bytes = Vec::with_capacity(24);
        bytes.extend_from_slice(EPOCH_ADMISSION_MAGIC);
        bytes.extend_from_slice(&key.0.0.to_le_bytes());
        bytes.extend_from_slice(&key.1.to_le_bytes());
        bytes.extend_from_slice(&key.2.to_le_bytes());
        let path = self.config.cfg.data_dir.join(EPOCH_ADMISSION_FILE);
        if xcr_durable_fs::replace_file_durably(&path, &bytes).is_ok() {
            self.consensus.epoch_admission_persisted = Some(key);
            self.consensus.epoch_admission_loaded = Some((key.0, Some((key.1, key.2))));
        }
    }

    /// `(min_difficulty_q8, weight_base_q8)` saved for `epoch`, cached in memory per epoch so the
    /// 75 ms maintenance loop avoids repeated filesystem reads.
    pub(super) fn load_epoch_admission_floor(&mut self, epoch: EpochId) -> Option<(u32, u32)> {
        if let Some((cached_epoch, cached_val)) = self.consensus.epoch_admission_loaded
            && cached_epoch == epoch
        {
            return cached_val;
        }
        let loaded = load_epoch_admission_floor_from(&self.config.cfg.data_dir, epoch);
        self.consensus.epoch_admission_loaded = Some((epoch, loaded));
        if let Some((min_q8, base_q8)) = loaded {
            self.consensus.epoch_admission_persisted = Some((epoch, min_q8, base_q8));
        }
        loaded
    }

    /// Whether active-epoch seal voting has started (or for non-committee miners, the epoch
    /// interval elapsed or valid active-epoch voting messages have been observed).
    pub(super) fn is_seal_voting_frozen(&self) -> bool {
        let epoch_expired =
            self.consensus.epoch_started_at.elapsed() >= self.config.cfg.epoch_interval;
        let observed_voting =
            self.consensus.observed_active_epoch_voting == Some(self.consensus.active_epoch);
        self.consensus
            .seal
            .round
            .as_ref()
            .is_some_and(|r| r.started)
            || (self.consensus.committee.is_some() && (epoch_expired || observed_voting))
    }

    /// Mine this epoch's shares and seal the epoch when it is due.
    pub(super) fn mine_and_seal(&mut self) -> io::Result<()> {
        // 3. Continuous multi-epoch PoNC mining and epoch sealing:
        if self.consensus.standby_locked
            && let Some(rx) = &self.consensus.btc_proof_rx
            && let Ok(proof) = rx.try_recv()
        {
            // Fetched from Bitcoin peers by the background thread; checked again here like a
            // proof from anywhere else (`11 HIGH-09`: never silently swallow rejection).
            if let Err(why) = self.apply_genesis_proof(&proof, None) {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "GENESIS",
                    &format!("rejected Bitcoin genesis proof from fetcher: {why}"),
                );
            }
        }

        let prev_tracked_epoch = lock_or_recover(&self.consensus.bg_gpu_zk_pool.state).epoch;
        if prev_tracked_epoch != self.consensus.active_epoch {
            self.consensus.epoch_start_tx_count = self.durability.ledger.finalized_txs.len();
        }
        let epoch_tx_delta =
            self.durability
                .ledger
                .finalized_txs
                .len()
                .saturating_sub(self.consensus.epoch_start_tx_count) as u32;
        let can_mine_and_seal = !self.consensus.standby_locked
            && !self.peers.awaiting_initial_sync
            && self.peers.wan_sync.peer.is_none();
        // Freeze local PoNC share upgrades once active-epoch seal voting has started, OR (for
        // non-committee miners that do not run a seal round) once the epoch interval has expired
        // or a valid active-epoch `SealProposal`/`SealVote` has been observed (provided at least
        // one share exists for this epoch). Continuing to mine stronger shares mid-vote shifts
        // `KnownWork` across validators and triggers `covers_known_work` mutual rejections.
        let seal_voting_frozen =
            self.is_seal_voting_frozen() && !self.consensus.share_dag.shares().is_empty();
        let local_mining_active =
            can_mine_and_seal && !seal_voting_frozen && is_local_mining_active_now();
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
        let active_rules = *self.config.rules.rules_at(self.consensus.active_epoch);
        let prev_q8 = xcr_epoch_kernel::epoch::effective_prev_difficulty_q8(
            &active_rules,
            self.consensus.active_epoch,
            self.canonical_prev_difficulty_q8(),
        );
        let bounded_epoch_q8 = xcr_epoch_kernel::derive_epoch_difficulty_bounded_q8(
            &active_rules,
            prev_q8,
            &self.consensus.last_seal_shares,
        );
        // When the Share-DAG has not yet admitted a share for this epoch, consensus-verifiable
        // Dead-Man silence decay (`SR-02`, `SR-16`, `C-02`) steps difficulty down by 1 bit per
        // silent interval from `bounded_epoch_q8` using the exact same formula as
        // `verify_seal_shares_with_bounded_decay`; once the epoch's first share enters
        // `share_dag`, its floor stays fixed for the rest of the epoch so every share in the seal
        // uses one uniform weight scale.
        // On post-genesis WAN epochs (`epoch_interval >= 5s`), do NOT immediately apply dead-man
        // silence decay to an empty DAG right after boot/upgrade while peers are connected or
        // active epoch voting is already observed: give connected peers 15 s to gossip/sketch
        // their full `bounded_epoch_q8` shares first so an upgraded/restarted node never poisons
        // its DAG and `epoch_admission.bin` with 3-bit shares that running peers reject!
        let decay_boot_grace = if self.config.cfg.epoch_interval >= Duration::from_secs(5) {
            Duration::from_secs(15)
        } else {
            Duration::ZERO
        };
        let defer_blackout_decay = self.consensus.committee.is_some()
            && (self.consensus.observed_active_epoch_voting == Some(self.consensus.active_epoch)
                || (self.config.boot_instant.elapsed() < decay_boot_grace
                    && self.peers.sessions.values().any(|p| p.hello.is_some())));
        let active_min_q8 = if let Some((saved_min, _)) =
            self.load_epoch_admission_floor(self.consensus.active_epoch)
        {
            // A restart must keep the floor this epoch already froze. Decaying again from an
            // empty DAG lets the restarted node mine a heavier share than its peers will credit.
            saved_min.min(bounded_epoch_q8)
        } else if self.consensus.share_dag.shares().is_empty() && !defer_blackout_decay {
            let prop_time = self.next_proposed_seal_time();
            let round = self
                .consensus
                .seal
                .round
                .as_ref()
                .map_or(0, |st| st.engine.round());
            let silence = consensus_silence_intervals(
                self.consensus.seal.last_seal_time_unix,
                prop_time,
                self.config.cfg.epoch_interval.as_secs().max(1),
                round,
            );
            xcr_epoch_kernel::epoch::derive_decayed_difficulty_bounded_q8(
                &active_rules,
                prev_q8,
                &self.consensus.last_seal_shares,
                silence,
            )
        } else if self.consensus.share_dag.shares().is_empty() {
            bounded_epoch_q8
        } else {
            self.consensus
                .share_dag
                .min_difficulty_q8
                .min(bounded_epoch_q8)
        };
        if self.consensus.share_dag.shares().is_empty()
            && self.consensus.share_dag.weight_base_q8 != bounded_epoch_q8
        {
            self.consensus
                .share_dag
                .set_baseline_difficulty_q8(bounded_epoch_q8);
        }
        if self.consensus.share_dag.min_difficulty_q8 != active_min_q8 {
            self.consensus
                .share_dag
                .set_min_difficulty_q8(active_min_q8);
        }
        if !self.consensus.share_dag.shares().is_empty() {
            self.persist_epoch_admission_floor();
        }
        let weight_base_q8 = self.consensus.share_dag.weight_base_q8;
        self.consensus.bg_ponc_pool.sync_epoch(
            self.consensus.active_epoch,
            self.consensus.active_epoch_seed,
            own_share_reward(&active_rules, &self.identity.local_reward_pk),
            self.config
                .rules
                .share_signal_bits_at(self.consensus.active_epoch),
            active_min_q8,
            weight_base_q8,
            &active_rules,
            local_mining_active,
        );
        self.consensus.bg_gpu_zk_pool.sync_state(
            self.consensus.active_epoch,
            self.consensus.active_epoch_seed,
            own_share_reward(&active_rules, &self.identity.local_reward_pk),
            self.durability.ledger.state_merkle_root(),
            epoch_tx_delta,
            local_mining_active,
        );

        if can_mine_and_seal {
            if local_mining_active {
                // Only mine synchronously on the event loop in ultra-fast Devnet tests where
                // `BackgroundPoncPool` is disabled (`epoch_interval < 5s`); production nodes mine
                // 100% asynchronously off the event loop so 2-MiB PoNC VMs never stall BFT/FastPay
                // (`[S3-05]`).
                if self.config.cfg.epoch_interval < Duration::from_secs(5)
                    && !self.consensus.has_mined_current_epoch
                    && !self
                        .consensus
                        .share_meta
                        .contains_key(&self.identity.local_address)
                {
                    if self.consensus.main_loop_mine_epoch != self.consensus.active_epoch {
                        self.consensus.main_loop_mine_epoch = self.consensus.active_epoch;
                        self.consensus.main_loop_mine_nonce = self
                            .consensus
                            .active_epoch
                            .0
                            .wrapping_mul(131)
                            .wrapping_add(1);
                    }
                    let r = self.config.rules.rules_at(self.consensus.active_epoch);
                    let sig_bits = self
                        .config
                        .rules
                        .share_signal_bits_at(self.consensus.active_epoch);
                    let (maybe_own_share, next_nonce) =
                        ComputeShare::try_mine_cpu_share_budget_with_baseline(
                            self.consensus.active_epoch,
                            &self.consensus.active_epoch_seed,
                            self.identity.local_address,
                            own_share_reward(r, &self.identity.local_reward_pk),
                            Vec::new(),
                            self.consensus.main_loop_mine_nonce,
                            32,
                            sig_bits,
                            active_min_q8,
                            weight_base_q8,
                            &r.ponc_vm,
                        );
                    self.consensus.main_loop_mine_nonce = next_nonce;
                    if let Some(own_share) = maybe_own_share
                        && self
                            .consensus
                            .share_dag
                            .upsert_best_cpu_share(own_share.clone())
                            == Ok(true)
                    {
                        self.record_verified_share(
                            self.consensus.active_epoch,
                            self.consensus.active_epoch_seed,
                            &own_share,
                            self.identity.local_val_pk,
                            self.identity.local_reward_pk,
                            self.consensus.share_dag.min_difficulty_q8,
                            self.consensus.share_dag.weight_base_q8,
                        );
                        if let Some(rew_addr) = own_share.reward {
                            self.consensus.share_dag.add_eligible_edge_relay(rew_addr);
                        }
                        self.consensus.share_meta.insert(
                            self.identity.local_address,
                            (self.identity.local_val_pk, self.identity.local_reward_pk),
                        );
                        self.consensus.has_mined_current_epoch = true;
                        PONC_LOCAL_EPOCH_WEIGHT.store(
                            self.consensus
                                .share_dag
                                .worker_weight(&self.identity.local_address),
                            Ordering::Relaxed,
                        );
                        self.broadcast_share_gossip(
                            None,
                            &P2pMessage::GossipShare {
                                share: own_share,
                                author_pubkey: self.identity.local_val_pk,
                                reward_pubkey: self.identity.local_reward_pk,
                            },
                        );
                    }
                }

                // Drain stronger PoNC shares discovered by background multi-core CPU worker threads:
                while let Ok(upgraded_share) = self.consensus.bg_ponc_pool.rx.try_recv() {
                    if upgraded_share.epoch == self.consensus.active_epoch
                        && xcr_epoch_kernel::epoch::share_reward_key_allowed(
                            &active_rules,
                            &upgraded_share,
                            &self.identity.local_val_pk,
                            &self.identity.local_reward_pk,
                        )
                        && self
                            .consensus
                            .share_dag
                            .upsert_best_cpu_share(upgraded_share.clone())
                            == Ok(true)
                    {
                        self.record_verified_share(
                            self.consensus.active_epoch,
                            self.consensus.active_epoch_seed,
                            &upgraded_share,
                            self.identity.local_val_pk,
                            self.identity.local_reward_pk,
                            self.consensus.share_dag.min_difficulty_q8,
                            self.consensus.share_dag.weight_base_q8,
                        );
                        if let Some(rew_addr) = upgraded_share.reward {
                            self.consensus.share_dag.add_eligible_edge_relay(rew_addr);
                        }
                        self.consensus.share_meta.insert(
                            self.identity.local_address,
                            (self.identity.local_val_pk, self.identity.local_reward_pk),
                        );
                        self.consensus.has_mined_current_epoch = true;
                        PONC_LOCAL_EPOCH_WEIGHT.store(
                            self.consensus
                                .share_dag
                                .worker_weight(&self.identity.local_address),
                            Ordering::Relaxed,
                        );
                        self.broadcast_share_gossip(
                            None,
                            &P2pMessage::GossipShare {
                                share: upgraded_share,
                                author_pubkey: self.identity.local_val_pk,
                                reward_pubkey: self.identity.local_reward_pk,
                            },
                        );
                    }
                }

                // Drain Tier-2 GPU `RecursiveZkState` shares produced when real epoch transactions flow:
                while let Ok(zk_share) = self.consensus.bg_gpu_zk_pool.rx.try_recv() {
                    if zk_share.epoch == self.consensus.active_epoch
                        && xcr_epoch_kernel::epoch::share_reward_key_allowed(
                            &active_rules,
                            &zk_share,
                            &self.identity.local_val_pk,
                            &self.identity.local_reward_pk,
                        )
                        && self
                            .consensus
                            .share_dag
                            .upsert_best_zk_share(zk_share.clone())
                            == Ok(true)
                    {
                        if let Some(rew_addr) = zk_share.reward {
                            self.consensus.share_dag.add_eligible_edge_relay(rew_addr);
                        }
                        self.consensus.share_meta.insert(
                            self.identity.local_address,
                            (self.identity.local_val_pk, self.identity.local_reward_pk),
                        );
                        self.consensus.has_mined_current_epoch = true;
                        PONC_LOCAL_EPOCH_WEIGHT.store(
                            self.consensus
                                .share_dag
                                .worker_weight(&self.identity.local_address),
                            Ordering::Relaxed,
                        );
                        self.broadcast_share_gossip(
                            None,
                            &P2pMessage::GossipShare {
                                share: zk_share,
                                author_pubkey: self.identity.local_val_pk,
                                reward_pubkey: self.identity.local_reward_pk,
                            },
                        );
                    }
                }
            }

            // Sealing: Epoch 0 by work alone, every later epoch by its committee's vote.
            self.drive_seal()?;
        }

        Ok(())
    }
}
