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

//! Share computation for an epoch, and sealing the epoch when it is due.

use super::*;

impl NodeState {
    /// Mine this epoch's shares and seal the epoch when it is due.
    pub(super) fn mine_and_seal(&mut self) -> io::Result<()> {
        // 3. Continuous multi-epoch PoNC mining and epoch sealing:
        if self.standby_locked
            && let Some(rx) = &self.btc_proof_rx
            && let Ok(proof) = rx.try_recv()
        {
            // Fetched from Bitcoin peers by the background thread; checked again here like a
            // proof from anywhere else.
            let _ = self.apply_genesis_proof(&proof, None);
        }

        let prev_tracked_epoch = lock_or_recover(&self.bg_gpu_zk_pool.state).epoch;
        if prev_tracked_epoch != self.active_epoch {
            self.epoch_start_tx_count = self.ledger.finalized_txs.len();
        }
        let epoch_tx_delta = self
            .ledger
            .finalized_txs
            .len()
            .saturating_sub(self.epoch_start_tx_count) as u32;
        let mining_active =
            !self.standby_locked && !self.awaiting_initial_sync && self.wan_sync.peer.is_none();
        if !self.rules.rules_at(self.active_epoch).median_seal_clock
            && self.seal.last_seal_time_unix > self.consensus_clock.current_mtp_unix
        {
            self.consensus_clock.current_mtp_unix = self.seal.last_seal_time_unix;
            self.consensus_clock.last_epoch = EpochId(self.active_epoch.0.saturating_sub(1));
            self.last_epoch_difficulty_q8 = None;
        }
        let active_rules = *self.rules.rules_at(self.active_epoch);
        let raw_epoch_q8 = derive_epoch_difficulty_q8(&active_rules, &self.last_seal_shares);
        let bounded_epoch_q8 = xcr_epoch_kernel::derive_epoch_difficulty_bounded_q8(
            &active_rules,
            self.last_epoch_difficulty_q8,
            &self.last_seal_shares,
        )
        .min(raw_epoch_q8);
        // When the Share-DAG has not yet admitted a share for this epoch, consensus-verifiable
        // Dead-Man silence decay (`SR-02`, `SR-16`) steps difficulty down by 1 bit per silent
        // interval from `bounded_epoch_q8` (using `next_proposed_seal_time` and empty BFT rounds)
        // so a >99% miner blackout recovers without halting; once the epoch's first share enters
        // `share_dag`, its floor stays fixed for the rest of the epoch so every share in the seal
        // uses one uniform weight scale.
        let active_min_q8 = if self.share_dag.shares().is_empty() {
            let prop_time = self.next_proposed_seal_time();
            let round = self.seal.round.as_ref().map_or(0, |st| st.engine.round());
            let silence = consensus_silence_intervals(
                self.seal.last_seal_time_unix,
                prop_time,
                self.cfg.epoch_interval.as_secs().max(1),
                round,
            );
            xcr_epoch_kernel::epoch::derive_decayed_difficulty_bounded_q8(
                &active_rules,
                self.last_epoch_difficulty_q8,
                &self.last_seal_shares,
                silence,
            )
            .min(derive_decayed_difficulty_q8(
                &active_rules,
                &self.last_seal_shares,
                silence,
            ))
        } else {
            self.share_dag.min_difficulty_q8.min(bounded_epoch_q8)
        };
        if self.share_dag.shares().is_empty() && self.share_dag.weight_base_q8 != bounded_epoch_q8 {
            self.share_dag.set_baseline_difficulty_q8(bounded_epoch_q8);
        }
        if self.share_dag.min_difficulty_q8 != active_min_q8 {
            self.share_dag.set_min_difficulty_q8(active_min_q8);
        }
        let weight_base_q8 = self.share_dag.weight_base_q8;
        self.bg_ponc_pool.sync_epoch(
            self.active_epoch,
            self.active_epoch_seed,
            own_share_reward(&active_rules, &self.local_reward_pk),
            self.rules.share_signal_bits_at(self.active_epoch),
            active_min_q8,
            weight_base_q8,
            &active_rules,
            mining_active,
        );
        self.bg_gpu_zk_pool.sync_state(
            self.active_epoch,
            self.active_epoch_seed,
            own_share_reward(&active_rules, &self.local_reward_pk),
            self.ledger.state_merkle_root(),
            epoch_tx_delta,
            mining_active,
        );

        if mining_active {
            // Only mine synchronously on the event loop in ultra-fast Devnet tests where
            // `BackgroundPoncPool` is disabled (`epoch_interval < 5s`); production nodes mine
            // 100% asynchronously off the event loop so 2-MiB PoNC VMs never stall BFT/FastPay
            // (`[S3-05]`).
            if self.cfg.epoch_interval < Duration::from_secs(5)
                && !self.has_mined_current_epoch
                && !self.share_meta.contains_key(&self.local_address)
            {
                if self.main_loop_mine_epoch != self.active_epoch {
                    self.main_loop_mine_epoch = self.active_epoch;
                    self.main_loop_mine_nonce =
                        self.active_epoch.0.wrapping_mul(131).wrapping_add(1);
                }
                let r = self.rules.rules_at(self.active_epoch);
                let sig_bits = self.rules.share_signal_bits_at(self.active_epoch);
                let (maybe_own_share, next_nonce) =
                    ComputeShare::try_mine_cpu_share_budget_with_baseline(
                        self.active_epoch,
                        &self.active_epoch_seed,
                        self.local_address,
                        own_share_reward(r, &self.local_reward_pk),
                        Vec::new(),
                        self.main_loop_mine_nonce,
                        32,
                        sig_bits,
                        active_min_q8,
                        weight_base_q8,
                        &r.ponc_vm,
                    );
                self.main_loop_mine_nonce = next_nonce;
                if let Some(own_share) = maybe_own_share
                    && self.share_dag.upsert_best_cpu_share(own_share.clone()) == Ok(true)
                {
                    self.record_verified_share(
                        self.active_epoch,
                        self.active_epoch_seed,
                        &own_share,
                        self.local_val_pk,
                        self.local_reward_pk,
                        self.share_dag.min_difficulty_q8,
                        self.share_dag.weight_base_q8,
                    );
                    self.share_meta.insert(
                        self.local_address,
                        (self.local_val_pk, self.local_reward_pk),
                    );
                    self.has_mined_current_epoch = true;
                    PONC_LOCAL_EPOCH_WEIGHT.store(
                        self.share_dag.worker_weight(&self.local_address),
                        Ordering::Relaxed,
                    );
                    self.broadcast_share_gossip(
                        None,
                        &P2pMessage::GossipShare {
                            share: own_share,
                            author_pubkey: self.local_val_pk,
                            reward_pubkey: self.local_reward_pk,
                        },
                    );
                }
            }

            // Drain stronger PoNC shares discovered by background multi-core CPU worker threads:
            while let Ok(upgraded_share) = self.bg_ponc_pool.rx.try_recv() {
                if upgraded_share.epoch == self.active_epoch
                    && xcr_epoch_kernel::epoch::share_reward_key_allowed(
                        &active_rules,
                        &upgraded_share,
                        &self.local_val_pk,
                        &self.local_reward_pk,
                    )
                    && self.share_dag.upsert_best_cpu_share(upgraded_share.clone()) == Ok(true)
                {
                    self.record_verified_share(
                        self.active_epoch,
                        self.active_epoch_seed,
                        &upgraded_share,
                        self.local_val_pk,
                        self.local_reward_pk,
                        self.share_dag.min_difficulty_q8,
                        self.share_dag.weight_base_q8,
                    );
                    self.share_meta.insert(
                        self.local_address,
                        (self.local_val_pk, self.local_reward_pk),
                    );
                    self.has_mined_current_epoch = true;
                    PONC_LOCAL_EPOCH_WEIGHT.store(
                        self.share_dag.worker_weight(&self.local_address),
                        Ordering::Relaxed,
                    );
                    self.broadcast_share_gossip(
                        None,
                        &P2pMessage::GossipShare {
                            share: upgraded_share,
                            author_pubkey: self.local_val_pk,
                            reward_pubkey: self.local_reward_pk,
                        },
                    );
                }
            }

            // Drain Tier-2 GPU `RecursiveZkState` shares produced when real epoch transactions flow:
            while let Ok(zk_share) = self.bg_gpu_zk_pool.rx.try_recv() {
                if zk_share.epoch == self.active_epoch
                    && xcr_epoch_kernel::epoch::share_reward_key_allowed(
                        &active_rules,
                        &zk_share,
                        &self.local_val_pk,
                        &self.local_reward_pk,
                    )
                    && self.share_dag.upsert_best_zk_share(zk_share.clone()) == Ok(true)
                {
                    self.share_meta.insert(
                        self.local_address,
                        (self.local_val_pk, self.local_reward_pk),
                    );
                    self.has_mined_current_epoch = true;
                    PONC_LOCAL_EPOCH_WEIGHT.store(
                        self.share_dag.worker_weight(&self.local_address),
                        Ordering::Relaxed,
                    );
                    self.broadcast_share_gossip(
                        None,
                        &P2pMessage::GossipShare {
                            share: zk_share,
                            author_pubkey: self.local_val_pk,
                            reward_pubkey: self.local_reward_pk,
                        },
                    );
                }
            }

            // Sealing: Epoch 0 by work alone, every later epoch by its committee's vote.
            self.drive_seal()?;
        }

        Ok(())
    }
}
