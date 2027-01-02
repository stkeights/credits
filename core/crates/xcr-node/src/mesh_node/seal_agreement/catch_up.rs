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

//! Seals for peers that missed them, and asking for the ones this node missed.

use super::*;
use xcr_epoch_kernel::seal_chain::ChainTip;

/// Checks whether a verified [`SealCertificate`] for `committee` attests a single non-zero
/// post-opening-seal [`xcr_primitives::StateCommitment`] with strictly more than one third of
/// `committee`'s weight that differs from `local_commitment` (`C1`).
///
/// Security: requires `best_weight * 3 > total_weight` on a single commitment after deduplicating
/// precommit validators, so `<= 1/3` Byzantine precommits can never falsely trigger divergence DoS.
pub(in crate::mesh_node) fn detect_seal_state_divergence(
    certificate: &SealCertificate,
    committee: &QuorumCommittee,
    local_commitment: xcr_primitives::StateCommitment,
) -> Option<xcr_primitives::StateCommitment> {
    if certificate.epoch == EpochId(0) || committee.epoch != certificate.epoch {
        return None;
    }
    if !local_commitment.is_zero()
        && certificate.attests_state_commitment(committee, &local_commitment)
    {
        return None;
    }
    let total = u128::from(committee.total_weight());
    if total == 0 {
        return None;
    }
    let mut seen: BTreeSet<Address> = BTreeSet::new();
    let mut tallies: BTreeMap<Vec<u8>, (u128, xcr_primitives::StateCommitment)> = BTreeMap::new();
    for precommit in &certificate.precommits {
        if !seen.insert(precommit.validator) {
            continue;
        }
        let Some(member) = committee.get_member(&precommit.validator) else {
            continue;
        };
        let comm = precommit
            .wide_state_commitment
            .unwrap_or_else(|| xcr_primitives::StateCommitment::v1(precommit.state_root));
        if comm.is_zero() {
            continue;
        }
        let key = comm.to_bytes();
        let entry = tallies.entry(key).or_insert((0u128, comm));
        entry.0 = entry.0.saturating_add(u128::from(member.weight));
    }
    let (best_weight, best_comm) = tallies.into_values().max_by_key(|(weight, _)| *weight)?;
    if best_weight.saturating_mul(3) > total && best_comm != local_commitment {
        Some(best_comm)
    } else {
        None
    }
}

impl NodeState {
    /// A peer asks for a seal it missed: the decision and what was decided, if this node still
    /// keeps them.
    pub(in crate::mesh_node) fn on_request_seal(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestSeal { epoch, seal_id } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        self.consensus
            .seal
            .last_reply
            .retain(|_, at| now.saturating_duration_since(*at) < SEAL_REPLY_EVERY);
        if self.consensus.standby_locked
            || self.consensus.seal.last_reply.contains_key(&src)
            || !self.peers.p2p_request_budget.allow_consensus_request(src, now)
        {
            return Ok(Flow::Continue);
        }
        let any = seal_id == Hash32::from_bytes([0u8; 32]);
        let mut replies = Vec::new();
        if let Some(seal) = self
            .consensus
            .seal
            .decided
            .iter()
            .find(|seal| seal.epoch == epoch && (any || seal.seal_id == seal_id))
        {
            if any {
                // The decision first, so the peer knows which contents to keep.
                replies.extend(seal.commit.clone());
                replies.push(seal.body.clone());
            } else {
                // The peer already verified the certificate and specifically asked for this
                // seal's body: send only the body so we don't starve it behind redundant
                // certificate/key-bundle bytes.
                replies.push(seal.body.clone());
            }
            // A node still in Epoch 0 takes a peer's Epoch 0 seal only if it was made while the
            // node itself was in Epoch 0 and credits the work it knows of. One that started
            // after the seal was made, or that the seal leaves out, syncs instead, through the
            // chain of certified seals — but ONLY once this node actually has an attested
            // snapshot (Epoch 1+ certified) to serve. Sending `SealLinkProof(Epoch 0)` while
            // still on a provisional Epoch 1 would set `proven_behind` on Epoch 0 peers and
            // permanently deadlock them against `SyncChunkResponse { total_pages: 0 }`.
            if epoch == EpochId(0)
                && epoch < self.consensus.active_epoch
                && self.attested_seal_snapshot().is_some()
                && let Some(link) = self.durability.seal_chain.proof_of(epoch)
            {
                replies.push(P2pMessage::SealLinkProof {
                    link: seal_chain_store::link_item(&link),
                });
            }
        } else if let Some(certificate) = self
            .durability
            .seal_chain
            .handover(epoch)
            .filter(|handover| handover.to_seal_id == seal_id)
        {
            // A checkpoint seal's handover, for a node that missed it.
            replies.push(P2pMessage::SealHandover {
                certificate: certificate.clone(),
            });
        } else if any
            && epoch < self.consensus.active_epoch
            && let Some(link) = self.durability.seal_chain.proof_of(epoch)
        {
            // The seal is no longer kept whole: prove instead that it was decided, so the peer
            // may sync the whole state.
            replies.push(P2pMessage::SealLinkProof {
                link: seal_chain_store::link_item(&link),
            });
        } else if epoch == self.consensus.active_epoch
            && let Some(body) = self
                .consensus
                .seal
                .round
                .as_ref()
                .and_then(|state| state.bodies.get(&seal_id))
        {
            replies.push(body.message());
        }
        if !replies.is_empty() {
            self.consensus.seal.last_reply.insert(src, now);
        }
        // Emit the requested seal replies FIRST using the priority response-byte ceiling so
        // large `SealBody` / `SealCommit` replies are never dropped by the non-priority burst cap.
        for reply in &replies {
            if !self.peers.p2p_request_budget.allow_response_bytes(
                src,
                reply.encoded_size_hint(),
                true,
                now,
            ) {
                break;
            }
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                src,
                reply,
            );
        }
        if any && !replies.is_empty() {
            // Also include up to 2 signer key bundles (rotating monotonically across replies) so a
            // lagging peer on a partial mesh that missed a committee member's `ValidatorKeyBundle`
            // can still verify the returned `SealCommit` / `SealLinkProof` without overflowing
            // per-peer fragment reassembly slots (`MAX_PENDING_PER_PEER = 8`).
            let mut signer_addrs = Vec::new();
            for reply in &replies {
                match reply {
                    P2pMessage::SealCommit { certificate } => {
                        for p in &certificate.precommits {
                            signer_addrs.push(p.validator);
                        }
                    }
                    P2pMessage::SealLinkProof {
                        link: SyncItem::SealLink { certificate, .. },
                    } => {
                        for p in &certificate.precommits {
                            signer_addrs.push(p.validator);
                        }
                    }
                    _ => {}
                }
            }
            if !signer_addrs.is_empty() {
                let start = self.consensus.seal.bundle_reply_cursor % signer_addrs.len();
                self.consensus.seal.bundle_reply_cursor =
                    self.consensus.seal.bundle_reply_cursor.wrapping_add(2);
                let mut sent_bundles = 0usize;
                for offset in 0..signer_addrs.len() {
                    if sent_bundles >= 2 {
                        break;
                    }
                    let addr = signer_addrs[(start + offset) % signer_addrs.len()];
                    if let Some(bundle) = self
                        .consensus
                        .validator_bundles
                        .get(&addr)
                        .cloned()
                        .or_else(|| self.durability.seal_chain.get_bundle(&addr))
                    {
                        let msg = P2pMessage::ValidatorKeyBundle { bundle };
                        if !self.peers.p2p_request_budget.allow_response_bytes(
                            src,
                            msg.encoded_size_hint(),
                            true,
                            now,
                        ) {
                            break;
                        }
                        let _ = send_encrypted(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            src,
                            &msg,
                        );
                        sent_bundles += 1;
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// Asks `peer` for a specific seal (`seal_id == ZERO` means any decided seal for `epoch`), at
    /// most every [`CATCH_UP_REQUEST_EVERY`] per peer.
    pub(super) fn request_missed_seal_by_id(
        &mut self,
        peer: SocketAddr,
        epoch: EpochId,
        seal_id: Hash32,
    ) {
        let now = Instant::now();
        let asked = &mut self.consensus.seal.catch_up_asked;
        asked.retain(|_, at| now.saturating_duration_since(*at) < CATCH_UP_REQUEST_EVERY);
        if asked.contains_key(&peer) || asked.len() >= CATCH_UP_ASKED_KEPT {
            return;
        }
        asked.insert(peer, now);
        let _ = send_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            peer,
            &P2pMessage::RequestSeal { epoch, seal_id },
        );
    }

    /// Asks `peer` for the seal of this node's active epoch, which the peer has moved past, at
    /// most every [`CATCH_UP_REQUEST_EVERY`] per peer.
    pub(super) fn request_missed_seal(&mut self, peer: SocketAddr) {
        self.request_missed_seal_by_id(
            peer,
            self.consensus.active_epoch,
            Hash32::from_bytes([0u8; 32]),
        );
    }

    /// `peer` claims work for `their_epoch`, later than this node's. That claim proves nothing
    /// (a share's work cannot be checked without its epoch's seed), so the node first asks the
    /// peer for the seal it is missing, which it can check for itself.
    ///
    /// Once a peer has proven that the network sealed this node's epoch, with a certificate or
    /// a link of its chain of seals that checks against this node's own
    /// ([`Self::on_seal_link_proof`]), the node syncs the whole state when the gap is too wide
    /// for the decided seals peers keep, or applying them has not worked for a while: from
    /// `peer`, or from the prover if `peer` was set aside.
    pub(in crate::mesh_node) fn catch_up_with(&mut self, peer: SocketAddr, their_epoch: EpochId) {
        let since = *self
            .consensus
            .seal
            .behind_since
            .get_or_insert_with(Instant::now);
        self.request_missed_seal(peer);
        let proven = self
            .consensus
            .seal
            .proven_behind
            .filter(|(epoch, _)| *epoch >= self.consensus.active_epoch);
        let Some((proven, prover)) = proven else {
            return;
        };
        let gap = their_epoch
            .max(proven)
            .0
            .saturating_sub(self.consensus.active_epoch.0);
        let can_check_seals = match &self.consensus.committee {
            Some(committee) => committee.epoch == self.consensus.active_epoch,
            None => self.consensus.active_epoch == EpochId(0),
        };
        if can_check_seals
            && gap <= DECIDED_SEALS_KEPT as u64
            && since.elapsed() < CATCH_UP_PATIENCE
        {
            return;
        }
        if !self.start_catch_up_sync(peer) {
            self.start_catch_up_sync(prover);
        }
    }

    /// Starts syncing the whole state from `peer`, unless a sync is under way or `peer` was
    /// recently set aside. Returns whether it started.
    pub(super) fn start_catch_up_sync(&mut self, peer: SocketAddr) -> bool {
        if self.peers.wan_sync.peer.is_some()
            || self
                .peers
                .failed_sync_peers
                .get(&peer)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(120))
        {
            return false;
        }
        self.begin_wan_sync(peer, false);
        let _ = send_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            peer,
            &P2pMessage::SyncChunkRequest {
                snapshot_id: 0,
                page: 0,
            },
        );
        true
    }

    /// Notes that `peer` sent a certificate for this node's active epoch that verifies against
    /// its committee: proof that the network has sealed it.
    pub(in crate::mesh_node) fn note_proven_behind(&mut self, epoch: EpochId, peer: SocketAddr) {
        if epoch >= self.consensus.active_epoch
            && self
                .consensus
                .seal
                .proven_behind
                .is_none_or(|(known, _)| known < self.consensus.active_epoch || epoch > known)
        {
            self.consensus.seal.proven_behind = Some((epoch, peer));
            self.consensus
                .seal
                .behind_since
                .get_or_insert_with(Instant::now);
        }
    }

    /// Periodically retries missing decided `SealBody` requests while `proven_behind` is within
    /// [`CATCH_UP_PATIENCE`], and falls back to full certified state sync once patience expires so
    /// a lagging node never stalls indefinitely on a dropped or unverified single-epoch seal.
    pub(super) fn drive_proven_behind_catch_up(&mut self) {
        if self.consensus.standby_locked || self.peers.wan_sync.peer.is_some() {
            return;
        }
        let Some((proven_epoch, prover)) = self
            .consensus
            .seal
            .proven_behind
            .filter(|(epoch, _)| *epoch >= self.consensus.active_epoch)
        else {
            return;
        };
        let elapsed = self
            .consensus
            .seal
            .behind_since
            .get_or_insert_with(Instant::now)
            .elapsed();
        if elapsed < CATCH_UP_PATIENCE {
            if let Some((cert_epoch, seal_id)) = self
                .consensus
                .seal
                .round
                .as_ref()
                .and_then(|round| round.certificate.as_ref())
                .filter(|cert| {
                    self.consensus
                        .seal
                        .round
                        .as_ref()
                        .is_none_or(|round| !round.bodies.contains_key(&cert.seal_id))
                })
                .map(|cert| (cert.epoch, cert.seal_id))
            {
                // Rotate across connected committee/ready peers on each retry tick rather than
                // pinning exclusively to `prover` (which may have disconnected or throttled).
                let mut candidates: Vec<SocketAddr> = Vec::new();
                if self
                    .peers
                    .sessions
                    .get(&prover)
                    .is_some_and(|p| p.hello.is_some())
                {
                    candidates.push(prover);
                }
                if let Some(comm) = &self.consensus.committee {
                    for (&sock, peer) in &self.peers.sessions {
                        if peer.hello.is_some()
                            && self.session_matches_committee(&sock, &peer.address, comm)
                            && !candidates.contains(&sock)
                        {
                            candidates.push(sock);
                        }
                    }
                }
                for peer in self.eligible_sync_peers() {
                    if !candidates.contains(&peer) {
                        candidates.push(peer);
                    }
                }
                if candidates.is_empty() {
                    self.request_missed_seal_by_id(prover, cert_epoch, seal_id);
                } else {
                    let now = Instant::now();
                    self.consensus
                        .seal
                        .catch_up_asked
                        .retain(|_, at| now.saturating_duration_since(*at) < CATCH_UP_REQUEST_EVERY);
                    let n = candidates.len();
                    let start = self.consensus.seal.catch_up_peer_cursor % n;
                    for offset in 0..n {
                        let idx = (start + offset) % n;
                        let target = candidates[idx];
                        if !self.consensus.seal.catch_up_asked.contains_key(&target) {
                            self.consensus.seal.catch_up_peer_cursor = (idx + 1) % n;
                            self.request_missed_seal_by_id(target, cert_epoch, seal_id);
                            break;
                        }
                    }
                }
            }
            return;
        }
        let cooldown = self
            .config
            .cfg
            .epoch_interval
            .clamp(DIVERGENCE_SYNC_COOLDOWN, Duration::from_secs(3));
        if self
            .consensus
            .seal
            .last_catch_up_sync_try
            .is_some_and(|t| t.elapsed() < cooldown)
        {
            return;
        }
        self.consensus.seal.last_catch_up_sync_try = Some(Instant::now());
        if self
            .peers
            .sessions
            .get(&prover)
            .is_some_and(|p| p.hello.is_some())
            && self.start_catch_up_sync(prover)
        {
            return;
        }
        for peer in self.eligible_sync_peers() {
            if peer == prover {
                continue;
            }
            if self.start_catch_up_sync(peer) {
                return;
            }
        }
        let _ = proven_epoch;
    }

    /// Clears a provisional Epoch 0 `proven_behind` mark from `peer` when `peer` reports it has
    /// no attested snapshot to serve yet, preventing an Epoch 0 node from deadlocking.
    pub(in crate::mesh_node) fn clear_provisional_epoch0_behind(&mut self, peer: SocketAddr) {
        if self.consensus.active_epoch == EpochId(0)
            && self.consensus.seal.proven_behind == Some((EpochId(0), peer))
        {
            self.consensus.seal.proven_behind = None;
            self.consensus.seal.behind_since = None;
            self.consensus.seal.last_catch_up_sync_try = None;
        }
    }

    /// Records proven state divergence for `epoch` (`> 1/3` committee weight in a verified
    /// `SealCertificate` attested `canonical_commitment != local_commitment`), halts local seal
    /// voting, marks `prover` as proving us behind, and starts catch-up sync (`C1`).
    pub(super) fn note_state_divergence(
        &mut self,
        epoch: EpochId,
        canonical_commitment: xcr_primitives::StateCommitment,
        prover: Option<SocketAddr>,
    ) {
        let now = Instant::now();
        let is_new = self
            .consensus
            .seal
            .state_diverged
            .as_ref()
            .is_none_or(|d| d.epoch != epoch || d.canonical_commitment != canonical_commitment);
        if is_new {
            crate::logging::log_event(
                crate::logging::LogLevel::Warn,
                "seal",
                &format!(
                    "state divergence detected at epoch {} ({}-bit canonical commitment differs from local state); halting seal votes and syncing canonical state",
                    epoch.0,
                    canonical_commitment.bit_width(),
                ),
            );
            self.consensus.seal.state_diverged = Some(StateDivergence {
                epoch,
                canonical_commitment,
                detected_at: now,
                prover,
            });
            self.consensus.seal.last_divergence_sync_try = None;
        } else if let Some(existing) = self.consensus.seal.state_diverged.as_mut()
            && prover.is_some()
        {
            existing.prover = prover;
        }
        if let Some(peer) = prover {
            self.note_proven_behind(epoch, peer);
        }
        self.drive_divergence_sync();
    }

    /// Drives catch-up sync while `state_diverged` is active, obeying a bounded cooldown and
    /// trying the proving peer first before falling back to other eligible ready peers (`C1`).
    pub(super) fn drive_divergence_sync(&mut self) {
        let Some(div) = self.consensus.seal.state_diverged.as_ref() else {
            return;
        };
        if self.peers.wan_sync.peer.is_some() {
            return;
        }
        let cooldown = self
            .config
            .cfg
            .epoch_interval
            .clamp(DIVERGENCE_SYNC_COOLDOWN, Duration::from_secs(3));
        if self
            .consensus
            .seal
            .last_divergence_sync_try
            .is_some_and(|t| t.elapsed() < cooldown)
        {
            return;
        }
        let prover = div.prover;
        let div_epoch = div.epoch;
        let div_elapsed_secs = div.detected_at.elapsed().as_secs();
        self.consensus.seal.last_divergence_sync_try = Some(Instant::now());
        if let Some(peer) = prover
            && self
                .peers
                .sessions
                .get(&peer)
                .is_some_and(|p| p.hello.is_some())
            && self.start_catch_up_sync(peer)
        {
            return;
        }
        for peer in self.eligible_sync_peers() {
            if Some(peer) == prover {
                continue;
            }
            if self.start_catch_up_sync(peer) {
                return;
            }
        }
        if div_elapsed_secs >= 10 {
            crate::logging::log_event(
                crate::logging::LogLevel::Warn,
                "seal",
                &format!(
                    "still waiting for an eligible peer to heal epoch {} state divergence ({div_elapsed_secs}s elapsed)",
                    div_epoch.0
                ),
            );
        }
    }

    /// A peer proves, with one link of its chain of seals, that a seal this node lacks was
    /// decided (its answer to [`P2pMessage::RequestSeal`] for a seal it no longer keeps whole).
    /// The link must check against this node's own chain: its last seal, or for a handover its
    /// last checkpoint. Then the gap is too wide for decided seals, and the node syncs from that
    /// peer.
    pub(in crate::mesh_node) fn on_seal_link_proof(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealLinkProof { link } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.peers.wan_sync.peer.is_some() {
            return Ok(Flow::Continue);
        }
        if self.consensus.standby_locked && !self.can_transitively_unlock_now() {
            return Ok(Flow::Continue);
        }
        let Some(link) = seal_chain_store::item_link(link) else {
            return Ok(Flow::Continue);
        };
        // [CRIT-5]: A fresh Mainnet standby node booting in Year 1..1000 without 2026 Bitcoin
        // headers starts certified chain sync as soon as a peer presents a certified `epoch > 0`
        // link under the canonical `ChainDomain`.
        if self.consensus.standby_locked {
            if link.header.epoch > EpochId(0) && !matches!(link.proof, SealProof::Genesis(_)) {
                self.start_catch_up_sync(src);
            }
            return Ok(Flow::Continue);
        }
        // [CRIT-3]: Allow self-healing a crashed directory where `credit.wal` advanced to
        // `active_epoch` without the opening `active_epoch - 1` seal link (`committee == None`).
        let healing_missing_opening_link = self.consensus.committee.is_none()
            && self.consensus.active_epoch > EpochId(0)
            && link.header.epoch.0 + 1 == self.consensus.active_epoch.0;
        if link.header.epoch < self.consensus.active_epoch && !healing_missing_opening_link {
            return Ok(Flow::Continue);
        }
        let tip = if link.header.epoch == EpochId(0) {
            Some(ChainTip::genesis(self.consensus.epoch0_seed))
        } else {
            self.durability.seal_chain.tip_before(&link)
        };
        let Some(tip) = tip else {
            if link.header.epoch > EpochId(0) && self.in_genesis_convergence_window() {
                self.on_rival_genesis_seal(src, &link.proof);
            }
            return Ok(Flow::Continue);
        };
        let mut bundles = self
            .durability
            .seal_chain
            .bundles_for_links(std::iter::once(&link));
        for (address, bundle) in &self.consensus.validator_bundles {
            bundles.entry(*address).or_insert_with(|| bundle.clone());
        }
        // Also ensure tip's committee members' bundles are included for verifying `link`.
        if let Some(committee) = tip.committee.as_ref() {
            for m in committee.members() {
                if !bundles.contains_key(&m.address)
                    && let Some(b) = self.durability.seal_chain.get_bundle(&m.address)
                {
                    bundles.insert(m.address, b);
                }
            }
        }
        let expected_pin = self
            .config
            .operational_pins
            .expected_genesis_seal_id(self.config.cfg.network);
        let now_unix = current_unix_secs();
        if xcr_epoch_kernel::seal_chain::check_seal_link_with_clock(
            &self.config.chain,
            &self.config.rules,
            self.config.cfg.min_quorum_peers,
            expected_pin,
            self.consensus.btc_genesis_unlock_unix,
            now_unix,
            &tip,
            &link,
            &bundles,
        )
        .is_ok()
        {
            self.note_proven_behind(link.header.epoch, src);
            self.start_catch_up_sync(src);
        } else if link.header.epoch > EpochId(0) {
            // It does not follow this node's own seals: if those are only an Epoch 0 that no
            // certificate has followed, or inside the Genesis Convergence Window (`[LB-1]`),
            // check whether the rival chain beats ours.
            self.on_rival_genesis_seal(src, &link.proof);
        }
        Ok(Flow::Continue)
    }
}
