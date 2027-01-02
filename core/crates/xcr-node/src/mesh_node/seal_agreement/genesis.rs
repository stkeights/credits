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

//! Sealing Epoch 0, which has no committee: authors that run a node take turns, and the seal is
//! valid by the work it carries.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Epoch 0 sealing windows, author turn ordering, and rival-genesis
//!   abandonment rules fix the genesis seal; unilateral edits split initial chain agreement.
//!
//! Nodes that start a network together must end on one Epoch 0 (`docs/CONSENSUS_PONC.md` §4.2,
//! "Epoch 0"). Three rules see to it:
//!
//! - **Epoch 0 runs its full time.** No node seals it before its own Epoch 0 interval is up, so
//!   by then every miner that started with it has been heard, and every node knows the same
//!   authors; and not while a miner it has only just heard of is still new to it. The author
//!   first in address order seals; the next only after a pause, and only if no seal has
//!   reached it.
//! - **Epoch 0 is judged like any seal.** A node still in Epoch 0 follows a peer's seal only if
//!   it credits every author the node has known of for a while and is dated close to its clock
//!   ([`judge_genesis_seal`]), including a seal dated before this node's Epoch 0 opened, and
//!   only once its own Epoch 0 interval has elapsed.
//! - **An Epoch 0 is provisional until a certificate follows it.** A node that sealed or
//!   followed an Epoch 0 that the rest of the network did not leaves it for the other chain
//!   once members of its own committee holding more than a third of its weight have signed
//!   that chain's seals (`xcr_epoch_kernel::seal_chain::backs_rival_genesis`), and syncs to it through
//!   certified seals as any node that falls behind does.

use super::*;

/// `author`'s place in the order in which authors take their turn to seal Epoch 0: address
/// order among the share authors, delegated to `xcr_epoch_kernel::node_consensus_rules`
/// (`11 HIGH-08`).
pub(in crate::mesh_node) fn genesis_seal_rank(
    author: &Address,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> Option<usize> {
    xcr_epoch_kernel::node_consensus_rules::genesis_seal_rank_from_meta(author, share_meta)
}

impl NodeState {
    /// Whether it is this node's turn to seal Epoch 0 (`11 HIGH-08` delegated to
    /// `xcr_epoch_kernel::node_consensus_rules::is_genesis_seal_turn`).
    pub(super) fn genesis_seal_turn(&self) -> bool {
        let Some(rank) =
            genesis_seal_rank(&self.identity.local_address, &self.consensus.share_meta)
        else {
            return false;
        };
        let open_for_ms = u64::try_from(self.consensus.epoch_started_at.elapsed().as_millis())
            .unwrap_or(u64::MAX);
        xcr_epoch_kernel::node_consensus_rules::is_genesis_seal_turn(
            rank,
            self.runs_alone(),
            self.config.cfg.network,
            current_unix_secs(),
            self.consensus.btc_genesis_unlock_unix,
            open_for_ms,
            epoch_interval_ms(self.config.cfg.epoch_interval),
        )
    }

    /// Seals Epoch 0 once this node holds work from enough distinct authors and its turn has
    /// come, unless a peer has already proven that the network sealed it. Epoch 0 settles no
    /// fees.
    pub(super) fn try_genesis_seal(&mut self) -> io::Result<()> {
        let needed = self.config.cfg.min_quorum_peers.max(1);
        let max_settle_wait = known_work_grace(self.config.cfg.epoch_interval)
            .saturating_mul(4)
            .max(Duration::from_secs(2));
        let now = Instant::now();
        if self.consensus.share_meta.len() < needed
            || !(self.runs_alone()
                || self.consensus.seal.known_work.all_settled_or_expired(
                    needed,
                    now,
                    max_settle_wait,
                ))
            || self.consensus.seal.proven_behind.is_some()
            || self.peers.wan_sync.peer.is_some()
        {
            return Ok(());
        }
        // Record when Epoch 0 first reached `needed` settled authors so `rank > 0` founders
        // always observe the full `genesis_turn_delay_secs(rank)` turn spacing AFTER quorum
        // settles, preventing simultaneous dual Epoch 0 seals when startup handshakes (such as
        // `SLH-DSA-256s` V4) take longer than `genesis_turn_delay_secs(1)` (`C3`).
        let quorum_ready_at = *self
            .consensus
            .seal
            .genesis_quorum_ready_at
            .get_or_insert(now);
        if !self.genesis_seal_turn() {
            return Ok(());
        }
        if !self.runs_alone()
            && let Some(rank) =
                genesis_seal_rank(&self.identity.local_address, &self.consensus.share_meta)
            && rank > 0
        {
            let turn_wait =
                Duration::from_secs(xcr_epoch_kernel::seal::genesis_turn_delay_secs(rank));
            if now.saturating_duration_since(quorum_ready_at) < turn_wait {
                return Ok(());
            }
        }
        let shares = select_seal_shares(&self.consensus.share_dag, &self.consensus.share_meta);
        let expected_prev_root = self.expected_zk_prev_state_root();
        let zk_proofs = self.epoch_zk_batch_proofs(EpochId(0), &self.consensus.active_epoch_seed);
        let verified = match verify_seal_shares_with_zk_proofs_bound(
            &self.config.rules,
            EpochId(0),
            &self.consensus.active_epoch_seed,
            None,
            expected_prev_root,
            &self.consensus.last_seal_shares,
            &shares,
            0,
            &zk_proofs,
        ) {
            Ok(verified) if verified.voting_author_count() >= needed => verified,
            _ => return Ok(()),
        };
        let time_unix = current_unix_secs();
        if xcr_epoch_kernel::seal_chain::validate_genesis_open_window(
            self.config.cfg.network,
            time_unix,
            self.consensus.btc_genesis_unlock_unix,
        )
        .is_err()
        {
            return Ok(());
        }
        let message = P2pMessage::GenesisSeal {
            time_unix,
            shares: shares.clone(),
        };
        self.apply_genesis_seal(time_unix, &shares, &verified, message.clone())?;
        broadcast_reliable(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            &mut self.peers.gossip_outbox,
            None,
            &message,
        );
        Ok(())
    }

    pub(super) fn apply_genesis_seal(
        &mut self,
        time_unix: u64,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
        verified: &VerifiedSeal,
        message: P2pMessage,
    ) -> io::Result<()> {
        let (header, next_committee) = header_of(
            &self.seal_place_for_verified(verified),
            time_unix,
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            shares,
            verified,
            None,
        );
        let id = seal_header_id(&self.config.chain, &header);
        let link = SealLink {
            header,
            proof: SealProof::Genesis(shares.to_vec()),
            next_committee: SealLink::seats_of(&next_committee),
        };
        // Epoch 0 runs no contract operations: no committee exists yet to order them.
        self.apply_seal(
            EpochId(0),
            Amount::ZERO,
            time_unix,
            &[],
            &SealReserves::default(),
            shares,
            verified,
            link,
        )?;
        self.consensus.seal.remember(DecidedSeal {
            epoch: EpochId(0),
            seal_id: id,
            body: message,
            commit: None,
        });
        Ok(())
    }

    /// Epoch 0's seal from a peer. Taken only by a node that is itself still at Epoch 0 with no
    /// committee, only with work from the configured number of distinct authors (there is no
    /// smaller number it steps down to), and only if it passes [`judge_genesis_seal`].
    pub(in crate::mesh_node) fn on_genesis_seal(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GenesisSeal { time_unix, shares } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked
            || self.peers.wan_sync.peer.is_some()
            || self.consensus.active_epoch != EpochId(0)
            || self.consensus.committee.is_some()
            || time_unix > current_unix_secs().saturating_add(SEAL_TIME_MAX_AHEAD_SECS)
            || xcr_epoch_kernel::seal_chain::validate_genesis_open_window(
                self.config.cfg.network,
                time_unix,
                self.consensus.btc_genesis_unlock_unix,
            )
            .is_err()
            || !self
                .peers
                .p2p_request_budget
                .allow_consensus_request(src, now)
        {
            return Ok(Flow::Continue);
        }
        let needed = self.config.cfg.min_quorum_peers.max(1);
        let expected_prev_root = self.expected_zk_prev_state_root();
        let zk_proofs = self.epoch_zk_batch_proofs(EpochId(0), &self.consensus.active_epoch_seed);
        let Ok(verified) = verify_seal_shares_with_zk_proofs_bound(
            &self.config.rules,
            EpochId(0),
            &self.consensus.active_epoch_seed,
            None,
            expected_prev_root,
            &self.consensus.last_seal_shares,
            &shares,
            0,
            &zk_proofs,
        ) else {
            self.record_peer_misbehavior(src, 2);
            return Ok(Flow::Continue);
        };
        if verified.voting_author_count() < needed {
            return Ok(Flow::Continue);
        }
        let now_unix = current_unix_secs();
        let open_for = self.consensus.epoch_started_at.elapsed();
        let authors = author_shares(&shares, |author| verified.author_weight(author));
        if judge_genesis_seal(
            self.config.cfg.network,
            self.consensus.btc_genesis_unlock_unix,
            time_unix,
            &verified,
            &authors,
            now_unix,
            open_for,
            self.config.cfg.epoch_interval,
            &self.consensus.seal.known_work,
            &self.consensus.share_dag,
            &self.consensus.share_meta,
        ) != Verdict::Valid
        {
            return Ok(Flow::Continue);
        }
        let message = P2pMessage::GenesisSeal {
            time_unix,
            shares: shares.clone(),
        };
        self.apply_genesis_seal(time_unix, &shares, &verified, message.clone())?;
        broadcast_reliable(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            &mut self.peers.gossip_outbox,
            Some(src),
            &message,
        );
        Ok(Flow::Continue)
    }
}

impl NodeState {
    /// Whether this node runs a network by itself: Epoch 0 needs work from one author only,
    /// and it has no seed peers and no peer sessions.
    pub(in crate::mesh_node) fn runs_alone(&self) -> bool {
        self.config.cfg.min_quorum_peers <= 1
            && self.config.cfg.seed_peers.is_empty()
            && self.peers.sessions.is_empty()
    }

    /// Whether this node holds an Epoch 0 seal that no certificate has followed yet: its only
    /// seal is Epoch 0's, and it is in Epoch 1.
    pub(in crate::mesh_node) fn holds_provisional_genesis(&self) -> bool {
        self.consensus.active_epoch == EpochId(1)
            && self
                .durability
                .seal_chain
                .last()
                .is_some_and(|link| link.header.epoch == EpochId(0))
    }

    /// The committee this node's own Epoch 0 seal elected, with every key bundle this node
    /// holds for its members and those in `extra`.
    pub(in crate::mesh_node) fn provisional_committee(
        &self,
        extra: &BTreeMap<Address, HybridKeyBundle>,
    ) -> Option<QuorumCommittee> {
        if !self.holds_provisional_genesis() {
            return None;
        }
        let mut committee = self.consensus.committee.clone()?;
        for member in committee.members_missing_key_bundles() {
            if let Some(bundle) = self
                .consensus
                .validator_bundles
                .get(&member)
                .cloned()
                .or_else(|| self.durability.seal_chain.get_bundle(&member))
                .or_else(|| extra.get(&member).cloned())
            {
                committee.attach_key_bundle(&bundle);
            }
        }
        Some(committee)
    }

    /// Whether this node is still inside the unpinned Genesis Convergence Window
    /// (`epoch <= network.genesis_convergence_epochs()`, `[LB-1]`, `11 HIGH-08`).
    pub(in crate::mesh_node) fn in_genesis_convergence_window(&self) -> bool {
        xcr_epoch_kernel::node_consensus_rules::in_genesis_convergence_window(
            self.config.cfg.network,
            self.consensus.active_epoch,
        )
    }

    /// A seal of epoch 1 or later that does not follow this node's provisional Epoch 0
    /// arrived from `src`, proven by `proof`.
    /// - Inside the Genesis Convergence Window (`[LB-1]`), disjoint zero-seed islands fetch and
    ///   compare the rival chain by cumulative physical PoNC work (`replace_chain_if_better`) even
    ///   with zero overlapping committee signers.
    /// - Post-convergence (or on `LocalDevnet` where `genesis_convergence_epochs == 0`), requires
    ///   members of this node's own Epoch 1 committee to have signed it (`backs_rival_genesis`).
    pub(in crate::mesh_node) fn on_rival_genesis_seal(
        &mut self,
        src: SocketAddr,
        proof: &SealProof,
    ) {
        if matches!(proof, SealProof::Genesis(_)) {
            return;
        }
        if self.in_genesis_convergence_window() && self.durability.seal_chain.last().is_some() {
            if self.start_catch_up_sync(src) {
                crate::logging::log_event(
                    crate::logging::LogLevel::Warn,
                    "seal",
                    &format!(
                        "rival island seal heard during genesis convergence window (epoch {}); comparing physical PoNC work",
                        self.consensus.active_epoch.0
                    ),
                );
            }
            return;
        }
        let Some(committee) = self.provisional_committee(&BTreeMap::new()) else {
            return;
        };
        let signers = match proof {
            SealProof::Genesis(_) => return,
            SealProof::Certified(certificate) => {
                certificate.signers_in(&self.config.chain, &committee)
            }
            SealProof::Handover(handover) => handover.signers_in(&self.config.chain, &committee),
        };
        if !signers.is_empty() && self.start_catch_up_sync(src) {
            crate::logging::log_event(
                crate::logging::LogLevel::Warn,
                "seal",
                "members of this node's Epoch 1 committee signed seals that follow another Epoch 0; checking that chain",
            );
        }
    }
}
