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
                if matches!(share.work, WorkProof::EdgeRelay { .. }) {
                    self.relay_book
                        .note_relay_share_key(share.author, author_pubkey);
                } else {
                    self.relay_book
                        .note_peer_reward_addr(share.author, reward_pubkey);
                }
                self.relay_book
                    .restore_relay_share_meta(&self.share_dag, &mut self.share_meta);
                self.broadcast_share_gossip(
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

    /// Relays a PoNC compute share across all peers on small meshes (`<= 4` sessions), or pushes
    /// immediately to `EAGER_GOSSIP_FANOUT` (`3`) eager peers while marking `sketch_tracker`
    /// dirty so remaining lazy peers reconcile via `64-bit` short-ID sketches (`IFR-20`).
    pub(super) fn broadcast_share_gossip(&mut self, exclude: Option<SocketAddr>, msg: &P2pMessage) {
        self.sketch_tracker.mark_shares_dirty();
        if self.sessions.len() <= xcr_p2p::EAGER_GOSSIP_FANOUT + 1 {
            broadcast_encrypted(&mut self.endpoint, &mut self.sessions, exclude, msg);
        } else {
            let ready_peers: Vec<SocketAddr> = self
                .sessions
                .iter()
                .filter(|(_, p)| p.hello.is_some())
                .map(|(&a, _)| a)
                .collect();
            let (eager_peers, _) = self.sketch_tracker.partition_peers(&ready_peers, exclude);
            for peer_addr in eager_peers {
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer_addr, msg);
            }
        }
    }

    /// Flushes due salted `64-bit` short-ID sketches (`GossipSketch`) for active-epoch PoNC shares
    /// and eligible held contract operations to lazy peers on the `250 ms` cadence (`IFR-20`).
    pub(super) fn flush_gossip_sketches(&mut self, now: Instant) {
        if self.standby_locked
            || self.sessions.len() <= xcr_p2p::EAGER_GOSSIP_FANOUT + 1
            || !self.sketch_tracker.is_due(now)
        {
            return;
        }
        let ready_peers: Vec<(SocketAddr, Address)> = self
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_some())
            .map(|(&sock, p)| (sock, p.address))
            .collect();
        if ready_peers.len() <= xcr_p2p::EAGER_GOSSIP_FANOUT {
            return;
        }
        let share_ids: Vec<Hash32> = self
            .share_dag
            .shares()
            .iter()
            .filter(|sh| self.share_meta.contains_key(&sh.author))
            .map(|sh| sh.id)
            .collect();
        let op_ids = self.contract_ops.eligible_ids();
        let due = self.sketch_tracker.collect_due_sketches(
            now,
            &self.local_address,
            self.active_epoch,
            &ready_peers,
            &share_ids,
            &op_ids,
        );
        for (peer_sock, sketch_msg) in due {
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                peer_sock,
                &sketch_msg,
            );
        }
    }

    /// Handles an incoming `GossipSketch` (`IFR-20`), requesting any missing `64-bit` short IDs
    /// via `RequestSketchMissing`.
    pub(super) fn on_gossip_sketch(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GossipSketch {
            kind,
            epoch,
            salt_nonce,
            short_ids,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked
            || short_ids.is_empty()
            || short_ids.len() > xcr_p2p::MAX_GOSSIP_SKETCH_IDS
        {
            return Ok(Flow::Continue);
        }
        let Some(remote_peer) = self.sessions.get(&src).map(|p| p.address) else {
            return Ok(Flow::Continue);
        };
        let local_ids: Vec<Hash32> = match kind {
            xcr_p2p::GOSSIP_SKETCH_KIND_SHARES => {
                if epoch != self.active_epoch {
                    return Ok(Flow::Continue);
                }
                self.share_dag
                    .shares()
                    .iter()
                    .filter(|sh| self.share_meta.contains_key(&sh.author))
                    .map(|sh| sh.id)
                    .collect()
            }
            xcr_p2p::GOSSIP_SKETCH_KIND_CONTRACT_OPS => self.contract_ops.known_ids(),
            _ => return Ok(Flow::Continue),
        };
        let missing_short_ids = xcr_p2p::diff_incoming_sketch(
            &self.local_address,
            &remote_peer,
            kind,
            epoch,
            salt_nonce,
            &short_ids,
            &local_ids,
        );
        if !missing_short_ids.is_empty() {
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::RequestSketchMissing {
                    kind,
                    epoch,
                    salt_nonce,
                    missing_short_ids,
                },
            );
        }
        Ok(Flow::Continue)
    }

    /// Handles an incoming `RequestSketchMissing` (`IFR-20`), resolving requested `64-bit` short
    /// IDs and replying only with the matching `GossipShare` or `ContractOp` frames.
    pub(super) fn on_request_sketch_missing(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestSketchMissing {
            kind,
            epoch,
            salt_nonce,
            missing_short_ids,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked
            || missing_short_ids.is_empty()
            || missing_short_ids.len() > xcr_p2p::MAX_GOSSIP_SKETCH_IDS
        {
            return Ok(Flow::Continue);
        }
        let Some(remote_peer) = self.sessions.get(&src).map(|p| p.address) else {
            return Ok(Flow::Continue);
        };
        match kind {
            xcr_p2p::GOSSIP_SKETCH_KIND_SHARES => {
                if epoch != self.active_epoch {
                    return Ok(Flow::Continue);
                }
                let local_ids: Vec<Hash32> = self
                    .share_dag
                    .shares()
                    .iter()
                    .filter(|sh| self.share_meta.contains_key(&sh.author))
                    .map(|sh| sh.id)
                    .collect();
                let matched: BTreeSet<Hash32> = xcr_p2p::resolve_requested_short_ids(
                    &self.local_address,
                    &remote_peer,
                    epoch,
                    salt_nonce,
                    &missing_short_ids,
                    &local_ids,
                )
                .into_iter()
                .collect();
                if matched.is_empty() {
                    return Ok(Flow::Continue);
                }
                let replies: Vec<P2pMessage> = self
                    .share_dag
                    .shares()
                    .iter()
                    .filter(|sh| matched.contains(&sh.id))
                    .filter_map(|sh| {
                        self.share_meta
                            .get(&sh.author)
                            .map(|&(author_pubkey, reward_pubkey)| P2pMessage::GossipShare {
                                share: sh.clone(),
                                author_pubkey,
                                reward_pubkey,
                            })
                    })
                    .collect();
                for reply in replies {
                    let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
                }
            }
            xcr_p2p::GOSSIP_SKETCH_KIND_CONTRACT_OPS => {
                let local_ids = self.contract_ops.known_ids();
                let matched = xcr_p2p::resolve_requested_short_ids(
                    &self.local_address,
                    &remote_peer,
                    epoch,
                    salt_nonce,
                    &missing_short_ids,
                    &local_ids,
                );
                for id in matched {
                    if let Some(encoded) = self.contract_ops.body(&id) {
                        let reply = P2pMessage::ContractOp {
                            encoded_rpc: encoded.to_vec(),
                        };
                        let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
                    }
                }
            }
            _ => {}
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
            // (has a share, sits on a current/recent committee, or is the direct peer), or
            // while there's room. Relay (`broadcast_encrypted`) ONLY for known validators (`M-4`)
            // so unknown random key bundles are never amplified across the mesh.
            let pk = PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: bundle.commitment(),
            };
            let addr = pk.to_address();
            let known = self.share_meta.get(&addr).is_some_and(|(v, _)| *v == pk)
                || self
                    .committee
                    .as_ref()
                    .is_some_and(|c| c.get_member(&addr).is_some())
                || self
                    .committee_history
                    .iter()
                    .any(|c| c.get_member(&addr).is_some());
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
                self.bft_dag.attach_key_bundle(&bundle);
                self.validator_bundles.insert(addr, bundle.clone());
                self.retry_pending_relay_bundles();
                if known {
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        Some(src),
                        &P2pMessage::ValidatorKeyBundle { bundle },
                    );
                }
            }
        }
        Ok(Flow::Continue)
    }
}
