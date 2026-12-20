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

//! Routing a decrypted mesh frame to its handler.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Decrypted mesh-frame routing and re-handshake framing expectations
//!   govern live peer interoperability; incompatible dispatch changes break communication with deployed nodes.

use super::*;

/// Non-`P2pMessage` envelope prefix (`0xfe` is outside `P2pMessage` tags `1..=81`) used to carry
/// encrypted `StealthAddressLookup` replies over an established Noise P2P session (`M-3`).
pub(super) const ENCRYPTED_STEALTH_LOOKUP_PREFIX: &[u8; 6] = b"\xfeXCRSL";

/// Whether a packet of `payload_len` bytes from an address that no session opens may make this
/// node handshake with that address again: only an address it already knows (`known`), whose
/// session (if any, last heard at `last_heard`) has been silent for [`REHANDSHAKE_SILENCE`],
/// and that it has not handshaken with this way within [`REHANDSHAKE_EVERY`] (`asked_at`).
pub(super) fn should_rehandshake(
    now: Instant,
    payload_len: usize,
    known: bool,
    last_heard: Option<Instant>,
    asked_at: Option<Instant>,
) -> bool {
    payload_len >= 24
        && known
        && last_heard.is_none_or(|at| now.saturating_duration_since(at) >= REHANDSHAKE_SILENCE)
        && asked_at.is_none_or(|at| now.saturating_duration_since(at) >= REHANDSHAKE_EVERY)
}

impl NodeState {
    /// An encrypted packet from `src` that no session of this node opens. Its source address
    /// proves nothing (UDP), so it must neither cost the peer behind that address its session
    /// nor make this node send anything to an address it does not already know: a cookie
    /// request is padded to 1,200 bytes, and answering a 24-byte packet with one would turn
    /// the node into an amplifier against any address an attacker writes into a packet.
    ///
    /// The packet may still be genuine: a peer that kept a session this node lost (a restart)
    /// keeps sending under it. So this node starts a new handshake (the session in place is
    /// replaced only once the new one completes), but only toward a peer it already knows,
    /// only if it has heard nothing it could open from that address for
    /// [`REHANDSHAKE_SILENCE`], and at most once per [`REHANDSHAKE_EVERY`] per address.
    pub(super) fn rehandshake_after_unreadable_frame(
        &mut self,
        src: SocketAddr,
        frame: &WireFrame,
    ) {
        let now = Instant::now();
        let last_heard = self.sessions.get(&src).map(|peer| peer.last_heard);
        let asked_at = self.rehandshake_at.get(&src).copied();
        if !should_rehandshake(
            now,
            frame.payload.len(),
            self.known_targets.contains(&src),
            last_heard,
            asked_at,
        ) || self.pending_handshakes.contains_key(&src)
            || self.pending_handshakes.len() >= 64
        {
            return;
        }
        self.rehandshake_at
            .retain(|_, at| now.saturating_duration_since(*at) < REHANDSHAKE_EVERY);
        self.rehandshake_at.insert(src, now);
        let _ = initiate_handshake(
            &mut self.endpoint,
            &self.identity,
            self.inbound_handshakes.network_id(),
            src,
            &mut self.pending_handshakes,
            &mut self.handshake_counter,
        );
    }

    /// An encrypted packet from a peer: decrypt it and handle the message inside.
    pub(super) fn on_mesh_frame(&mut self, src: SocketAddr, frame: WireFrame) -> io::Result<Flow> {
        {
            let Some((peer_addr, plaintext, heard_at)) =
                self.sessions.get_mut(&src).and_then(|peer| {
                    let plain = peer.cipher.open(&frame.payload)?;
                    let now = Instant::now();
                    peer.last_heard = now;
                    Some((peer.address, plain, now))
                })
            else {
                self.rehandshake_after_unreadable_frame(src, &frame);
                return Ok(Flow::Continue);
            };
            self.record_peer_seen(peer_addr, heard_at);
            let Some(msg) = P2pMessage::decode(&plaintext) else {
                // M-3: Encrypted `StealthAddressLookup` reply sent on the established P2P session.
                if self.sessions.get(&src).is_some_and(|p| p.hello.is_some())
                    && let Some(rest) = plaintext.strip_prefix(ENCRYPTED_STEALTH_LOOKUP_PREFIX)
                    && let Some(NodeRpcResponse::StealthAddressLookup { id, meta_bytes }) =
                        NodeRpcResponse::decode(rest)
                {
                    self.ingest_peer_stealth_address_lookup(id, meta_bytes);
                }
                return Ok(Flow::Continue);
            };
            // Nothing but `Hello` counts from a peer until it has said which network and run it's
            // on: a node still on an earlier run of the practice network shares the handshake, not
            // the chain. Its reliable gossip isn't acknowledged either, so it is sent again later.
            if !matches!(msg, P2pMessage::Hello { .. })
                && !self.sessions.get(&src).is_some_and(|p| p.hello.is_some())
            {
                return Ok(Flow::Continue);
            }
            let msg = match msg {
                P2pMessage::ReliableGossip { id, payload } => {
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        src,
                        &P2pMessage::GossipAck { id },
                    );
                    if !self.gossip_outbox.first_delivery(src, id) {
                        return Ok(Flow::Continue);
                    }
                    match P2pMessage::decode(&payload) {
                        Some(P2pMessage::ReliableGossip { .. } | P2pMessage::GossipAck { .. })
                        | None => return Ok(Flow::Continue),
                        Some(inner) => inner,
                    }
                }
                P2pMessage::GossipAck { id } => {
                    self.gossip_outbox.acked(src, id);
                    return Ok(Flow::Continue);
                }
                other => other,
            };

            match msg {
                // Unwrapped above.
                P2pMessage::ReliableGossip { .. } | P2pMessage::GossipAck { .. } => {}
                msg @ P2pMessage::Hello { .. } => return self.on_hello(src, msg),
                P2pMessage::DiscoverPing { target } => {
                    let now = Instant::now();
                    if self.p2p_request_budget.allow_request(src, now) {
                        let closest = self.dht.closest_peers(&target, 16);
                        let pong = P2pMessage::DiscoverPong {
                            observed_caller_addr: src,
                            closest_peers: closest,
                        };
                        if self.p2p_request_budget.allow_response_bytes(
                            src,
                            pong.encoded_size_hint(),
                            false,
                            now,
                        ) {
                            let _ =
                                send_encrypted(&mut self.endpoint, &mut self.sessions, src, &pong);
                        }
                    }
                }
                msg @ P2pMessage::DiscoverPong { .. } => return self.on_discover_pong(src, msg),
                msg @ P2pMessage::RequestHolePunch { .. } => {
                    return self.on_request_hole_punch(src, msg);
                }
                msg @ P2pMessage::HolePunchRendezvous { .. } => {
                    return self.on_hole_punch_rendezvous(src, msg);
                }
                msg @ P2pMessage::GossipShare { .. } => return self.on_gossip_share(src, msg),
                msg @ P2pMessage::SealProposal { .. } => return self.on_seal_proposal(src, msg),
                msg @ (P2pMessage::SealVote { .. } | P2pMessage::SealVoteV2 { .. }) => {
                    return self.on_seal_vote(src, msg);
                }
                msg @ P2pMessage::SealCommit { .. } => return self.on_seal_commit(src, msg),
                msg @ P2pMessage::RequestSeal { .. } => return self.on_request_seal(src, msg),
                msg @ P2pMessage::GenesisSeal { .. } => return self.on_genesis_seal(src, msg),
                msg @ P2pMessage::SealHandoverVote { .. } => {
                    return self.on_seal_handover_vote(src, msg);
                }
                msg @ P2pMessage::SealHandover { .. } => return self.on_seal_handover(src, msg),
                msg @ P2pMessage::SealLinkProof { .. } => {
                    return self.on_seal_link_proof(src, msg);
                }
                msg @ P2pMessage::PoolSpendVoteRequest { .. } => {
                    return self.on_pool_spend_vote_request(src, msg);
                }
                msg @ P2pMessage::PoolSpendCommit { .. } => {
                    return self.on_pool_spend_commit(src, msg);
                }
                msg @ P2pMessage::SealPoolSpends { .. } => {
                    return self.on_seal_pool_spends(src, msg);
                }
                msg @ P2pMessage::RequestSealPoolSpends { .. } => {
                    return self.on_request_seal_pool_spends(src, msg);
                }
                msg @ P2pMessage::RequestPoolSpends { .. } => {
                    return self.on_request_pool_spends(src, msg);
                }
                msg @ P2pMessage::QuorumVoteRequest { .. } => {
                    return self.on_quorum_vote_request(src, msg);
                }
                msg @ P2pMessage::QuorumVoteReply { .. } => {
                    return self.on_quorum_vote_reply(src, msg);
                }
                P2pMessage::RequestStealthAddress { id } => {
                    let now = Instant::now();
                    if self.p2p_request_budget.allow_request(src, now)
                        && let Some(meta_bytes) = self.stealth_directory.get(&id).cloned()
                    {
                        let encoded_reply =
                            NodeRpcResponse::StealthAddressLookup { id, meta_bytes }.encode();
                        let mut framed = Vec::with_capacity(
                            ENCRYPTED_STEALTH_LOOKUP_PREFIX.len() + encoded_reply.len(),
                        );
                        framed.extend_from_slice(ENCRYPTED_STEALTH_LOOKUP_PREFIX);
                        framed.extend_from_slice(&encoded_reply);
                        if self.p2p_request_budget.allow_response_bytes(
                            src,
                            framed.len(),
                            false,
                            now,
                        ) && let Some(peer) = self.sessions.get_mut(&src)
                        {
                            // M-3: Always encrypt stealth lookup replies over the established Noise session.
                            let sealed = peer.cipher.seal(&framed);
                            let _ = self.endpoint.send_1rtt_raw(
                                src,
                                ChannelTag::P2pEncryptedMesh,
                                &sealed,
                            );
                        }
                    }
                }
                msg @ P2pMessage::ValidatorKeyBundle { .. } => {
                    return self.on_validator_key_bundle(src, msg);
                }
                msg @ P2pMessage::FinalityCommit { .. } => {
                    return self.on_finality_commit(src, msg);
                }
                msg @ P2pMessage::SyncChunkRequest { .. } => {
                    return self.on_sync_chunk_request(src, msg);
                }
                msg @ P2pMessage::SyncChunkResponse { .. } => {
                    return self.on_sync_chunk_response(src, msg);
                }
                msg @ P2pMessage::CommitSummary { .. } => return self.on_commit_summary(src, msg),
                msg @ P2pMessage::RequestCommits { .. } => {
                    return self.on_request_commits(src, msg);
                }
                msg @ P2pMessage::RequestSenderCommits { .. } => {
                    return self.on_request_sender_commits(src, msg);
                }
                msg @ P2pMessage::GossipStealthOutput { .. } => {
                    return self.on_gossip_stealth_output(src, msg);
                }
                msg @ P2pMessage::GossipStealthOutputV2 { .. } => {
                    return self.on_gossip_stealth_output_v2(src, msg);
                }
                msg @ P2pMessage::RequestStealthFunding { .. } => {
                    return self.on_request_stealth_funding(src, msg);
                }
                #[allow(deprecated)]
                msg @ P2pMessage::ContractOp { .. } => {
                    return self.on_contract_op(src, msg);
                }
                msg @ P2pMessage::RequestContractOps { .. } => {
                    return self.on_request_contract_ops(src, msg);
                }
                msg @ P2pMessage::GossipSketch { .. } => {
                    return self.on_gossip_sketch(src, msg);
                }
                msg @ P2pMessage::RequestSketchMissing { .. } => {
                    return self.on_request_sketch_missing(src, msg);
                }
                msg @ P2pMessage::AnnounceGenesisProof { .. } => {
                    return self.on_announce_genesis_proof(src, msg);
                }
                P2pMessage::RequestGenesisProof => self.on_request_genesis_proof(src),
                P2pMessage::AnnounceNodeRelease { manifest_text } => {
                    // A manifest, a replacement release policy or a build signal.
                    if let Ok(true) = self
                        .swarm_updater
                        .ingest_release_document(&manifest_text, self.active_epoch.0)
                    {
                        broadcast_reliable(
                            &mut self.endpoint,
                            &mut self.sessions,
                            &mut self.gossip_outbox,
                            Some(src),
                            &P2pMessage::AnnounceNodeRelease { manifest_text },
                        );
                    }
                    let connected: Vec<(SocketAddr, u64)> = self
                        .sessions
                        .iter()
                        .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
                        .collect();
                    for (peer_addr, req_msg) in self.swarm_updater.poll_swarm_requests(&connected) {
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            peer_addr,
                            &req_msg,
                        );
                    }
                }
                P2pMessage::RequestReleaseChunk {
                    build_number,
                    target,
                    chunk_index,
                } => {
                    let now = Instant::now();
                    if self.p2p_request_budget.allow_request(src, now)
                        && let Some(reply) = self.swarm_updater.serve_chunk_or_not_held(
                            src,
                            build_number,
                            &target,
                            chunk_index,
                        )
                        && self.p2p_request_budget.allow_response_bytes(
                            src,
                            reply.encoded_size_hint(),
                            false,
                            now,
                        )
                    {
                        let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
                    }
                }
                P2pMessage::SwarmBitfield { bitfield } => {
                    let _ = self.swarm_updater.ingest_peer_bitfield(src, bitfield);
                }
                P2pMessage::ReleaseChunkNotHeld {
                    build_number,
                    target,
                    chunk_index,
                } => {
                    if self.swarm_updater.ingest_chunk_not_held(
                        src,
                        build_number,
                        &target,
                        chunk_index,
                    ) {
                        let connected: Vec<(SocketAddr, u64)> = self
                            .sessions
                            .iter()
                            .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
                            .collect();
                        for (peer_addr, req_msg) in
                            self.swarm_updater.poll_swarm_requests(&connected)
                        {
                            let _ = send_encrypted(
                                &mut self.endpoint,
                                &mut self.sessions,
                                peer_addr,
                                &req_msg,
                            );
                        }
                    }
                }
                P2pMessage::ReleaseChunkData {
                    build_number,
                    target,
                    chunk_index,
                    total_chunks,
                    chunk_bytes,
                    merkle_proof,
                } => {
                    let _ = self.swarm_updater.ingest_p2p_chunk_from(
                        Some(src),
                        build_number,
                        &target,
                        chunk_index,
                        total_chunks,
                        chunk_bytes,
                        merkle_proof,
                    );
                    let connected: Vec<(SocketAddr, u64)> = self
                        .sessions
                        .iter()
                        .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
                        .collect();
                    for (peer_addr, req_msg) in self.swarm_updater.poll_swarm_requests(&connected) {
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            peer_addr,
                            &req_msg,
                        );
                    }
                }
                P2pMessage::AnnounceTransportLocators { record_bytes } => {
                    if self.alt_transports.handle_announce_locators(&record_bytes) {
                        broadcast_reliable(
                            &mut self.endpoint,
                            &mut self.sessions,
                            &mut self.gossip_outbox,
                            Some(src),
                            &P2pMessage::AnnounceTransportLocators { record_bytes },
                        );
                    }
                }
                msg @ P2pMessage::RelayAckReceipt { .. } => {
                    return self.on_relay_ack_receipt(src, msg);
                }
                msg @ P2pMessage::RelayReceiptBundle { .. } => {
                    return self.on_relay_receipt_bundle(src, msg);
                }
                msg @ P2pMessage::RequestRelayReceipts { .. } => {
                    return self.on_request_relay_receipts(src, msg);
                }
                msg @ P2pMessage::BftDagVertex { .. } => {
                    return self.on_bft_dag_vertex(src, msg);
                }
                msg @ P2pMessage::BftDagOrderVote { .. } => {
                    return self.on_bft_dag_order_vote(src, msg);
                }
                msg @ P2pMessage::BftDagOrderCommit { .. } => {
                    return self.on_bft_dag_order_commit(src, msg);
                }
                msg @ P2pMessage::RequestBftDagBatch { .. } => {
                    return self.on_request_bft_dag_batch(src, msg);
                }
                msg @ P2pMessage::SyncRangeRequest { .. } => {
                    return self.on_sync_range_request(src, msg);
                }
                msg @ P2pMessage::KademliaFindNode { .. } => {
                    return self.on_kademlia_find_node(src, msg);
                }
                msg @ P2pMessage::KademliaFindNodeReply { .. } => {
                    return self.on_kademlia_find_node_reply(src, msg);
                }
                msg @ P2pMessage::PublishPeerEndpoint { .. } => {
                    return self.on_publish_peer_endpoint(src, msg);
                }
                msg @ P2pMessage::LookupPeerEndpoint { .. } => {
                    return self.on_lookup_peer_endpoint(src, msg);
                }
                msg @ P2pMessage::PeerEndpointRecordReply { .. } => {
                    return self.on_peer_endpoint_record_reply(src, msg);
                }
                msg @ P2pMessage::HolePunchRelay { .. } => {
                    return self.on_hole_punch_relay(src, msg);
                }
                P2pMessage::FinalityCommitCompact { .. }
                | P2pMessage::ConsensusTxOp { .. }
                | P2pMessage::EncryptedTxEnvelope { .. }
                | P2pMessage::CompactBlockAnnounce { .. }
                | P2pMessage::SyncRangeResponse { .. } => {}
            }
        }
        Ok(Flow::Continue)
    }
}
