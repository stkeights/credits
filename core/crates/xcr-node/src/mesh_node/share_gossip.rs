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

//! Handlers for PoNC compute shares and validator key bundles from peers.

use super::*;

impl NodeState {
    pub(super) fn on_gossip_share(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::GossipShare {
            share,
            author_pubkey,
            reward_pubkey,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                return Ok(Flow::Continue);
            }
            if share.epoch > self.active_epoch {
                // Work for a later epoch: the network may have sealed epochs this node hasn't.
                // Its work can't be checked without that epoch's seed, so it proves nothing:
                // this only asks the peer for the missed seal. A whole-state sync starts only
                // once a peer proves with certified seals that this node is behind.
                if self.wan_sync.peer.is_none() && author_pubkey.to_address() == share.author {
                    self.catch_up_with(src, share.epoch);
                }
                return Ok(Flow::Continue);
            }
            let tx_claim_plausible = match &share.work {
                WorkProof::RecursiveZkState {
                    verified_tx_count, ..
                } => (*verified_tx_count as usize) <= self.ledger.finalized_txs.len().max(1),
                _ => true,
            };
            if tx_claim_plausible
                && take_peer_share(
                    &self.rules,
                    self.active_epoch,
                    &mut self.share_dag,
                    &mut self.share_meta,
                    &share,
                    author_pubkey,
                    reward_pubkey,
                )
            {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    Some(src),
                    &P2pMessage::GossipShare {
                        share,
                        author_pubkey,
                        reward_pubkey,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_validator_key_bundle(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::ValidatorKeyBundle { bundle } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            // Answer the first bundle on a session with ours, so both sides have both.
            if self.bundle_sent_to.insert(src) {
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::ValidatorKeyBundle {
                        bundle: self.identity.validator_key_bundle().clone(),
                    },
                );
            }
            // A bundle determines its own address; keep it if that validator is known
            // (has a share or sits on a committee), or while there's room.
            let pk = PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: bundle.commitment(),
            };
            let addr = pk.to_address();
            let known = self.share_meta.get(&addr).is_some_and(|(v, _)| *v == pk)
                || self
                    .committee
                    .as_ref()
                    .is_some_and(|c| c.get_member(&addr).is_some());
            if !self.validator_bundles.contains_key(&addr)
                && (known || self.validator_bundles.len() < MAX_VALIDATOR_BUNDLES)
            {
                if let Some(c) = &mut self.committee {
                    c.attach_key_bundle(&bundle);
                }
                for h in &mut self.committee_history {
                    h.attach_key_bundle(&bundle);
                }
                self.seal_chain.learn_bundle(&bundle);
                self.validator_bundles.insert(addr, bundle.clone());
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    Some(src),
                    &P2pMessage::ValidatorKeyBundle { bundle },
                );
            }
        }
        Ok(Flow::Continue)
    }
}
