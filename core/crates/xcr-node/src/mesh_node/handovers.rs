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

//! Handovers between checkpoint seals: signing this node's own, gathering the committee's into
//! a certificate, and passing both on (`xcr_epoch_kernel::seal_chain`, `docs/CONSENSUS_PONC.md`
//! §4.2.3).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Checkpoint handover vote verification, deduplication, bounded slot
//!   retention, and `HandoverCertificate` assembly delegate directly to
//!   `xcr_wire_protocol::sync_machine::HandoverAggregator`; this module retains live P2P sending
//!   and query rotation.
//!
//! When a node applies a checkpoint seal, every member of the committee that the previous
//! checkpoint seal elected signs a handover to it. Every node gathers the handovers it hears;
//! once members holding a quorum of that committee's weight have signed, it records the
//! certificate in its chain of seals and passes it on. From then on joiners skip the seals
//! between the two checkpoints, and the node no longer keeps them.

use super::*;
use xcr_consensus::{HandoverVote, seal_handover_message};
use xcr_epoch_kernel::seal_chain::{checkpoint_interval, is_checkpoint};
use xcr_wire_protocol::sync_machine::{
    DEFAULT_MAX_HANDOVER_SLOTS, HandoverAggregator, HandoverVoteOutcome,
};

/// The handovers this node has heard and not yet made into a certificate, backed by
/// [`HandoverAggregator`].
pub(super) struct HandoverGossip {
    aggregator: HandoverAggregator,
    /// When this node last sent its own handover or asked for a certificate.
    last_sent: Option<Instant>,
    /// How many times it asked a peer for a certificate (the peers are asked in turn).
    asked: usize,
}

impl Default for HandoverGossip {
    fn default() -> Self {
        Self {
            aggregator: HandoverAggregator::new(DEFAULT_MAX_HANDOVER_SLOTS, None),
            last_sent: None,
            asked: 0,
        }
    }
}

impl NodeState {
    /// The committee the seal `from` elected, with every key bundle this node knows.
    fn elected_with_bundles(&self, from: &SealLink) -> QuorumCommittee {
        let mut committee = from.elected_committee();
        for member in committee.members_missing_key_bundles() {
            if let Some(bundle) = self
                .consensus
                .validator_bundles
                .get(&member)
                .cloned()
                .or_else(|| self.durability.seal_chain.get_bundle(&member))
            {
                committee.attach_key_bundle(&bundle);
            }
        }
        committee
    }

    /// Moves the earliest checkpoint seal this node holds without a handover towards one: a
    /// member of the committee the checkpoint before it elected signs and sends its own
    /// handover, again at intervals until the certificate forms, so members that were briefly
    /// cut off still hear it; a node that missed a certificate the others formed long ago asks
    /// a peer for it.
    pub(super) fn tend_handovers(&mut self) -> io::Result<()> {
        let again_after = (self.config.cfg.epoch_interval * 2).max(Duration::from_secs(1));
        if self
            .consensus
            .handovers
            .last_sent
            .is_some_and(|at| at.elapsed() < again_after)
        {
            return Ok(());
        }
        let awaiting: Vec<(SealLink, SealLink)> =
            self.durability.seal_chain.checkpoints_awaiting_handover();
        if awaiting.is_empty() {
            return Ok(());
        }
        self.consensus.handovers.last_sent = Some(Instant::now());
        // Rotate missing-certificate queries across un-handed-over checkpoints so peers that have
        // any missing handover can supply it, while always signing our own vote on the newest
        // checkpoint we belong to (`SR-04`).
        let (_, query_to) = &awaiting[self.consensus.handovers.asked % awaiting.len()];
        let query_to_id = query_to.seal_id(&self.config.chain);
        let behind_it = self.durability.seal_chain.last().map_or(0, |last| {
            last.header.epoch.0.saturating_sub(query_to.header.epoch.0)
        });
        // LOW-01: Collect ready (`hello.is_some()`) peers before indexing modulo `ready.len()`,
        // so non-`Hello` sessions never cause `.nth(...)` to skip handover queries.
        if behind_it >= 2 {
            let ready_peers: Vec<SocketAddr> = self
                .peers
                .sessions
                .iter()
                .filter(|(_, p)| p.hello.is_some())
                .map(|(&addr, _)| addr)
                .collect();
            if !ready_peers.is_empty() {
                let peer = ready_peers[self.consensus.handovers.asked % ready_peers.len()];
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    peer,
                    &P2pMessage::RequestSeal {
                        epoch: query_to.header.epoch,
                        seal_id: query_to_id,
                    },
                );
            }
        }
        self.consensus.handovers.asked = self.consensus.handovers.asked.wrapping_add(1);
        let Some((from, to)) = awaiting.into_iter().find(|(from, _)| {
            from.next_committee
                .iter()
                .any(|(member, _, _)| *member == self.identity.local_address)
        }) else {
            return Ok(());
        };
        let (from_seal_id, to_seal_id) = (
            from.seal_id(&self.config.chain),
            to.seal_id(&self.config.chain),
        );
        let message = seal_handover_message(
            &self.config.chain,
            from.header.epoch,
            &from_seal_id,
            to.header.epoch,
            &to_seal_id,
        );
        let vote = HandoverVote {
            from_epoch: from.header.epoch,
            from_seal_id,
            to_epoch: to.header.epoch,
            to_seal_id,
            validator: self.identity.local_address,
            signature: self.sign_seal_message(&message),
        };
        broadcast_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            None,
            &P2pMessage::SealHandoverVote { vote: vote.clone() },
        );
        self.take_handover_vote(vote)?;
        Ok(())
    }

    /// Takes one member's handover: `true` if it is new, for two checkpoint seals this node
    /// holds, and signed by a member of the committee the earlier one elected. Records the
    /// certificate once the handovers reach a quorum, and passes it on.
    fn take_handover_vote(&mut self, vote: HandoverVote) -> io::Result<bool> {
        let interval = checkpoint_interval(self.config.cfg.network);
        let (Some(from), Some(to)) = (
            self.durability.seal_chain.get(vote.from_epoch),
            self.durability.seal_chain.get(vote.to_epoch),
        ) else {
            return Ok(false);
        };
        if !is_checkpoint(self.config.cfg.network, vote.to_epoch)
            || vote.from_epoch.0.checked_add(interval) != Some(vote.to_epoch.0)
            || self.durability.seal_chain.has_handover(vote.to_epoch)
            || from.seal_id(&self.config.chain) != vote.from_seal_id
            || to.seal_id(&self.config.chain) != vote.to_seal_id
        {
            return Ok(false);
        }
        let committee = self.elected_with_bundles(&from);
        match self
            .consensus
            .handovers
            .aggregator
            .add_vote(&self.config.chain, &committee, vote)
        {
            Ok(HandoverVoteOutcome::Accepted { .. }) => Ok(true),
            Ok(HandoverVoteOutcome::CertificateFormed(certificate)) => {
                if self
                    .durability
                    .seal_chain
                    .add_handover(&self.config.chain, certificate.clone())?
                {
                    broadcast_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        None,
                        &P2pMessage::SealHandover { certificate },
                    );
                }
                Ok(true)
            }
            Ok(HandoverVoteOutcome::Duplicate | HandoverVoteOutcome::AlreadyCompleted) | Err(_) => {
                Ok(false)
            }
        }
    }

    pub(super) fn on_seal_handover_vote(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealHandoverVote { vote } = msg else {
            unreachable!("dispatched by message type")
        };
        if !self.consensus.standby_locked && self.take_handover_vote(vote.clone())? {
            broadcast_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                Some(src),
                &P2pMessage::SealHandoverVote { vote },
            );
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_seal_handover(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealHandover { certificate } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.consensus.standby_locked
            || self
                .durability
                .seal_chain
                .has_handover(certificate.to_epoch)
        {
            return Ok(Flow::Continue);
        }
        let interval = checkpoint_interval(self.config.cfg.network);
        let (Some(from), Some(to)) = (
            self.durability.seal_chain.get(certificate.from_epoch),
            self.durability.seal_chain.get(certificate.to_epoch),
        ) else {
            return Ok(Flow::Continue);
        };
        // LOW-02: Validate cheap checkpoint-interval & seal-ID metadata BEFORE expensive ML-DSA-65
        // signature verification on `HandoverCertificate`.
        if !is_checkpoint(self.config.cfg.network, certificate.to_epoch)
            || certificate.from_epoch.0.checked_add(interval) != Some(certificate.to_epoch.0)
            || from.seal_id(&self.config.chain) != certificate.from_seal_id
            || to.seal_id(&self.config.chain) != certificate.to_seal_id
        {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        }
        let committee = self.elected_with_bundles(&from);
        if certificate.verify(&self.config.chain, &committee)
            && self
                .durability
                .seal_chain
                .add_handover(&self.config.chain, certificate.clone())?
        {
            broadcast_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                Some(src),
                &P2pMessage::SealHandover { certificate },
            );
        } else {
            self.record_peer_misbehavior(src, 2);
        }
        Ok(Flow::Continue)
    }
}
