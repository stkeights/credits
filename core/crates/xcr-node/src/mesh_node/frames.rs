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
        let last_heard = self.peers.sessions.get(&src).map(|peer| peer.last_heard);
        let asked_at = self.peers.rehandshake_at.get(&src).copied();
        let canon_src = xcr_p2p::canonical_peer_addr(src);
        let pending_total = self
            .peers
            .pending_handshakes
            .len()
            .saturating_add(self.peers.pending_handshakes_v4.len());
        if !should_rehandshake(
            now,
            frame.payload.len(),
            self.peers.known_targets.contains(&src),
            last_heard,
            asked_at,
        ) || self.peers.pending_handshakes.contains_key(&src)
            || self.peers.pending_handshakes_v4.contains_key(&canon_src)
            || pending_total >= 64
        {
            return;
        }
        self.peers
            .rehandshake_at
            .retain(|_, at| now.saturating_duration_since(*at) < REHANDSHAKE_EVERY);
        self.peers.rehandshake_at.insert(src, now);
        // [RB3-MED-02]: Honor `prefer_handshake_v4` on re-handshake rather than silently
        // downgrading V4 peers to V3.
        if self.identity.prefer_handshake_v4 {
            let _ = initiate_handshake_v4(
                &mut self.peers.endpoint,
                &self.identity.agile_identity,
                self.peers.inbound_handshakes.network_id(),
                canon_src,
                &mut self.peers.pending_handshakes_v4,
                &mut self.peers.handshake_counter,
            );
        } else {
            let _ = initiate_handshake(
                &mut self.peers.endpoint,
                &self.identity.identity,
                self.peers.inbound_handshakes.network_id(),
                src,
                &mut self.peers.pending_handshakes,
                &mut self.peers.handshake_counter,
            );
        }
    }

    /// An encrypted packet from a peer: decrypt it and handle the message inside.
    pub(super) fn on_mesh_frame(&mut self, src: SocketAddr, frame: WireFrame) -> io::Result<Flow> {
        {
            let Some((peer_addr, plaintext, heard_at)) =
                self.peers.sessions.get_mut(&src).and_then(|peer| {
                    let now = Instant::now();
                    let plain = peer.session.open(&frame.payload, now).ok()?;
                    peer.last_heard = now;
                    peer.telemetry.record_rx_frame(frame.payload.len() as u64);
                    Some((peer.address, plain, now))
                })
            else {
                self.rehandshake_after_unreadable_frame(src, &frame);
                return Ok(Flow::Continue);
            };
            self.record_peer_seen(peer_addr, heard_at);
            let Some(msg) = P2pMessage::decode(&plaintext) else {
                // M-3 / BI-H02: Encrypted `StealthAddressLookup` reply sent on the established
                // Noise session, decoded via canonical `xcr_wire_protocol::p2p`.
                if self
                    .peers
                    .sessions
                    .get(&src)
                    .is_some_and(|p| p.hello.is_some())
                    && let Some((id, meta_bytes)) =
                        xcr_p2p::p2p::decode_encrypted_stealth_lookup_reply(&plaintext)
                {
                    if let Some(peer) = self.peers.sessions.get_mut(&src) {
                        peer.telemetry
                            .record_rx_category(local_telemetry::TrafficCategory::Sync);
                    }
                    self.ingest_peer_stealth_address_lookup(id, meta_bytes);
                }
                return Ok(Flow::Continue);
            };
            // Nothing but `Hello` counts from a peer until it has said which network and run it's
            // on: a node still on an earlier run of the practice network shares the handshake, not
            // the chain. Its reliable gossip isn't acknowledged either, so it is sent again later.
            if !matches!(msg, P2pMessage::Hello { .. })
                && !self
                    .peers
                    .sessions
                    .get(&src)
                    .is_some_and(|p| p.hello.is_some())
            {
                return Ok(Flow::Continue);
            }
            let msg = match msg {
                P2pMessage::ReliableGossip { id, payload } => {
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        src,
                        &P2pMessage::GossipAck { id },
                    );
                    if !self.peers.gossip_outbox.first_delivery(src, id) {
                        if let Some(peer) = self.peers.sessions.get_mut(&src) {
                            peer.telemetry
                                .record_rx_category(local_telemetry::TrafficCategory::Gossip);
                        }
                        return Ok(Flow::Continue);
                    }
                    match P2pMessage::decode(&payload) {
                        Some(P2pMessage::ReliableGossip { .. } | P2pMessage::GossipAck { .. })
                        | None => {
                            if let Some(peer) = self.peers.sessions.get_mut(&src) {
                                peer.telemetry
                                    .record_rx_category(local_telemetry::TrafficCategory::Gossip);
                            }
                            return Ok(Flow::Continue);
                        }
                        Some(inner) => inner,
                    }
                }
                P2pMessage::GossipAck { id } => {
                    if let Some(peer) = self.peers.sessions.get_mut(&src) {
                        peer.telemetry
                            .record_rx_category(local_telemetry::TrafficCategory::Gossip);
                    }
                    self.peers.gossip_outbox.acked(src, id);
                    return Ok(Flow::Continue);
                }
                other => other,
            };
            if let Some(peer) = self.peers.sessions.get_mut(&src) {
                peer.telemetry
                    .record_rx_category(local_telemetry::classify_p2p_message(&msg));
            }

            match msg {
                // Unwrapped above.
                P2pMessage::ReliableGossip { .. } | P2pMessage::GossipAck { .. } => {}
                msg @ P2pMessage::Hello { .. } => return self.on_hello(src, msg),
                P2pMessage::DiscoverPing { target } => {
                    let now = Instant::now();
                    if self.peers.p2p_request_budget.allow_request(src, now) {
                        let closest = self.peers.dht.closest_peers(&target, 16);
                        let pong = P2pMessage::DiscoverPong {
                            observed_caller_addr: src,
                            closest_peers: closest,
                        };
                        if self.peers.p2p_request_budget.allow_response_bytes(
                            src,
                            pong.encoded_size_hint(),
                            false,
                            now,
                        ) {
                            let _ = send_encrypted(
                                &mut self.peers.endpoint,
                                &mut self.peers.sessions,
                                src,
                                &pong,
                            );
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
                    if self.peers.p2p_request_budget.allow_request(src, now)
                        && let Some(meta_bytes) =
                            self.durability.stealth_directory.get(&id).cloned()
                        && let Ok(framed) =
                            xcr_p2p::p2p::encode_encrypted_stealth_lookup_reply(id, &meta_bytes)
                        && self.peers.p2p_request_budget.allow_response_bytes(
                            src,
                            framed.len(),
                            false,
                            now,
                        )
                        && let Some(peer) = self.peers.sessions.get_mut(&src)
                        && let Ok(sealed) = peer.session.seal(&framed, now)
                    {
                        // M-3 / BI-H02: Always encrypt stealth lookup replies over the established
                        // `xcr_p2p::Session` using canonical `xcr_wire_protocol::p2p` framing.
                        if self
                            .peers
                            .endpoint
                            .send_1rtt_raw(src, ChannelTag::P2pEncryptedMesh, &sealed)
                            .is_ok()
                        {
                            peer.telemetry.record_tx(
                                sealed.len() as u64,
                                local_telemetry::TrafficCategory::Sync,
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
                msg @ P2pMessage::GossipStealthOutputV3 { .. } => {
                    return self.on_gossip_stealth_output_v3(src, msg);
                }
                msg @ P2pMessage::GossipHolderSignal { .. } => {
                    return self.on_gossip_holder_signal(src, msg);
                }
                msg @ P2pMessage::RequestStealthFunding { .. } => {
                    return self.on_request_stealth_funding(src, msg);
                }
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
                    // 15 SC-HIGH-05 / NODE-M5: Rate-limit inbound release document signature
                    // checks per peer and penalize invalid/forged release documents.
                    let now = Instant::now();
                    if !self.allow_release_announce(src, now) {
                        return Ok(Flow::Continue);
                    }
                    match self
                        .updater
                        .swarm_updater
                        .ingest_release_document(&manifest_text, self.consensus.active_epoch.0)
                    {
                        Ok(true) => {
                            let newest = self
                                .updater
                                .swarm_updater
                                .status_snapshot(
                                    self.consensus.active_epoch,
                                    &self.config.rules,
                                    &[],
                                )
                                .latest_seen_build;
                            if newest > xcr_primitives::BUILD_NUMBER {
                                crate::logging::log_event(
                                    crate::logging::LogLevel::Error,
                                    "upgrade",
                                    &format!(
                                        "OUT OF DATE: this miner is build {}; a signed release for build {newest} is on the network. Update this miner and wallet. See docs/UPGRADES.md.",
                                        xcr_primitives::BUILD_NUMBER,
                                    ),
                                );
                            }
                            broadcast_reliable(
                                &mut self.peers.endpoint,
                                &mut self.peers.sessions,
                                &mut self.peers.gossip_outbox,
                                Some(src),
                                &P2pMessage::AnnounceNodeRelease { manifest_text },
                            );
                        }
                        Ok(false) => {}
                        Err(_) => {
                            self.record_peer_misbehavior(src, 2);
                            return Ok(Flow::Continue);
                        }
                    }
                    if self.updater.swarm_updater.latest_manifest_text().is_some()
                        || self
                            .updater
                            .swarm_updater
                            .has_pending_seeder_bitfield_broadcast()
                    {
                        self.poll_swarm_update_requests();
                    }
                }
                P2pMessage::RequestReleaseChunk {
                    build_number,
                    target,
                    chunk_index,
                } => {
                    let now = Instant::now();
                    if self.peers.p2p_request_budget.allow_request(src, now)
                        && let Some(reply) = self.updater.swarm_updater.serve_chunk_or_not_held(
                            src,
                            build_number,
                            &target,
                            chunk_index,
                        )
                        && self.peers.p2p_request_budget.allow_response_bytes(
                            src,
                            reply.encoded_size_hint(),
                            false,
                            now,
                        )
                    {
                        let _ = send_encrypted(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            src,
                            &reply,
                        );
                    }
                }
                P2pMessage::SwarmBitfield { bitfield } => {
                    let _ = self
                        .updater
                        .swarm_updater
                        .ingest_peer_bitfield(src, bitfield);
                }
                P2pMessage::ReleaseChunkNotHeld {
                    build_number,
                    target,
                    chunk_index,
                } => {
                    if self.updater.swarm_updater.ingest_chunk_not_held(
                        src,
                        build_number,
                        &target,
                        chunk_index,
                    ) && self.updater.swarm_updater.latest_manifest_text().is_some()
                    {
                        self.poll_swarm_update_requests();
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
                    // 15 SC-HIGH-05 / NODE-M5: Drop unsolicited release chunks when no release
                    // manifest is tracked and rate-limit / penalize invalid Merkle proofs.
                    let now = Instant::now();
                    if self.updater.swarm_updater.latest_manifest_text().is_none()
                        || !self.peers.p2p_request_budget.allow_request(src, now)
                    {
                        return Ok(Flow::Continue);
                    }
                    if self
                        .updater
                        .swarm_updater
                        .ingest_p2p_chunk_from(
                            Some(src),
                            build_number,
                            &target,
                            chunk_index,
                            total_chunks,
                            chunk_bytes,
                            merkle_proof,
                        )
                        .is_err()
                    {
                        self.record_peer_misbehavior(src, 2);
                        return Ok(Flow::Continue);
                    }
                    self.poll_swarm_update_requests();
                }
                P2pMessage::AnnounceTransportLocators { record_bytes } => {
                    // [HI-24]: Gate with `p2p_request_budget` AND enforce that
                    // `rec.node_address == session.address` so peers cannot spoof or flood other
                    // nodes' transport locators.
                    let now = Instant::now();
                    let expected_sender = self.peers.sessions.get(&src).map(|p| p.address);
                    if !self.peers.p2p_request_budget.allow_request(src, now)
                        || expected_sender.is_none()
                    {
                        return Ok(Flow::Continue);
                    }
                    if self
                        .peers
                        .alt_transports
                        .handle_announce_locators_from(&record_bytes, expected_sender)
                    {
                        broadcast_reliable(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            &mut self.peers.gossip_outbox,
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
                msg @ P2pMessage::ConsensusTxOp { .. } => {
                    return self.on_consensus_tx_op(src, msg);
                }
                msg @ P2pMessage::EncryptedTxEnvelope { .. } => {
                    return self.on_encrypted_tx_envelope(src, msg);
                }
                msg @ P2pMessage::CompactBlockAnnounce { .. } => {
                    return self.on_compact_block_announce(src, msg);
                }
                msg @ P2pMessage::SyncRangeResponse { .. } => {
                    return self.on_sync_range_response(src, msg);
                }
                msg @ P2pMessage::FinalityCommitCompact { .. } => {
                    return self.on_finality_commit_compact(src, msg);
                }
                msg @ P2pMessage::GossipZkFoldBatchProof { .. } => {
                    return self.on_gossip_zk_fold_batch_proof(src, msg);
                }
                msg @ P2pMessage::RequestZkFoldBatchProof { .. } => {
                    return self.on_request_zk_fold_batch_proof(src, msg);
                }
                msg @ P2pMessage::GossipDa2DCellSample { .. } => {
                    return self.on_gossip_da2d_cell_sample(src, msg);
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn allow_release_announce(&mut self, src: SocketAddr, now: Instant) -> bool {
        const MAX_RELEASE_ANNOUNCES_PER_MIN: u32 = 4;
        let canon = xcr_p2p::canonical_peer_addr(src);
        self.peers.release_announce_limits.retain(|_, (since, _)| {
            now.saturating_duration_since(*since) < Duration::from_secs(60)
        });
        if !self.peers.release_announce_limits.contains_key(&canon)
            && self.peers.release_announce_limits.len() >= MAX_ESTABLISHED_SESSIONS
            && let Some(oldest) = self
                .peers
                .release_announce_limits
                .iter()
                .min_by_key(|(_, (since, _))| *since)
                .map(|(&k, _)| k)
        {
            self.peers.release_announce_limits.remove(&oldest);
        }
        let entry = self
            .peers
            .release_announce_limits
            .entry(canon)
            .or_insert((now, 0));
        if entry.1 >= MAX_RELEASE_ANNOUNCES_PER_MIN {
            return false;
        }
        entry.1 += 1;
        true
    }

    fn poll_swarm_update_requests(&mut self) {
        let estimated_nodes = self.estimate_network_nodes();
        self.updater
            .swarm_updater
            .set_estimated_network_nodes(estimated_nodes);
        let connected: Vec<(SocketAddr, u64)> = self
            .peers
            .sessions
            .iter()
            .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
            .collect();
        for (peer_addr, req_msg) in self.updater.swarm_updater.poll_swarm_requests(&connected) {
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                peer_addr,
                &req_msg,
            );
        }
    }

    /// Handles [`P2pMessage::GossipHolderSignal`] (`tag 91`): validates the canonical holder
    /// consent signal, admits it into the sealed contract-op pipeline, and relays newly admitted
    /// signals across the mesh.
    pub(super) fn on_gossip_holder_signal(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GossipHolderSignal { signal_bytes } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked
            || signal_bytes.is_empty()
            || !self.peers.p2p_request_budget.allow_request(src, now)
        {
            return Ok(Flow::Continue);
        }
        if xcr_consensus::holder_consent::decode_holder_signal_op(&signal_bytes).is_none() {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        }
        let req = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: signal_bytes.clone(),
        };
        let Ok(encoded_rpc) = req.try_encode() else {
            return Ok(Flow::Continue);
        };
        let op_id = xcr_p2p::rpc::contract_op_id(&encoded_rpc);
        let already_held = self.settlement.contract_ops.contains_held(&op_id);
        let flow = self.on_contract_op(src, P2pMessage::ContractOp { encoded_rpc })?;
        if !already_held && self.settlement.contract_ops.contains_held(&op_id) {
            broadcast_reliable(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                &mut self.peers.gossip_outbox,
                Some(src),
                &P2pMessage::GossipHolderSignal { signal_bytes },
            );
        }
        Ok(flow)
    }

    /// Per-peer rate limit for `GossipDa2DCellSample` (`HI-24`).
    fn allow_da_cell_sample(&mut self, src: SocketAddr, now: Instant) -> bool {
        const MAX_DA_SAMPLES_PER_PEER_PER_MIN: u32 = 16;
        let canon = xcr_p2p::canonical_peer_addr(src);
        self.peers.da_sample_limits.retain(|_, (since, _)| {
            now.saturating_duration_since(*since) < Duration::from_secs(60)
        });
        if !self.peers.da_sample_limits.contains_key(&canon)
            && self.peers.da_sample_limits.len() >= MAX_ESTABLISHED_SESSIONS
            && let Some(oldest) = self
                .peers
                .da_sample_limits
                .iter()
                .min_by_key(|(_, (since, _))| *since)
                .map(|(&k, _)| k)
        {
            self.peers.da_sample_limits.remove(&oldest);
        }
        let entry = self.peers.da_sample_limits.entry(canon).or_insert((now, 0));
        if entry.1 >= MAX_DA_SAMPLES_PER_PEER_PER_MIN {
            return false;
        }
        entry.1 += 1;
        true
    }

    /// Returns `true` iff `commitment` binds to an active unpaused registered extension rollup
    /// in `self.durability.ledger.extensions` (`HI-24`).
    fn is_active_extension_da_commitment(&self, commitment: &Hash32) -> bool {
        self.durability.ledger.extensions.values().any(|ext| {
            !ext.paused && (ext.extension_id == *commitment || ext.state_root == *commitment)
        })
    }

    /// Handles [`P2pMessage::GossipZkFoldBatchProof`] (`tag 92`): validates cheap epoch/seed/
    /// `prev_state_root` bounds on the main loop and offloads heavy Suite-`0x02` STARK
    /// verification onto [`CryptoVerifyPool`] (`HI-25`) so bogus proof floods never stall consensus.
    pub(super) fn on_gossip_zk_fold_batch_proof(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GossipZkFoldBatchProof { proof } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked {
            return Ok(Flow::Continue);
        }
        let digest = proof.transcript_digest();
        if self.consensus.zk_batch_proofs.contains_key(&digest)
            || self.consensus.in_flight_zk_fold_proofs.contains(&digest)
        {
            return Ok(Flow::Continue);
        }
        if !self.peers.p2p_request_budget.allow_gossip_request(src, now) {
            return Ok(Flow::Continue);
        }
        if proof.epoch != self.consensus.active_epoch
            || proof.worker == Address::ZERO
            || proof.epoch_seed != self.consensus.active_epoch_seed
            || proof.tx_batch_root == Hash32::ZERO
            || proof.prev_state_root == Hash32::ZERO
            || self
                .expected_zk_prev_state_root()
                .is_some_and(|expected| proof.prev_state_root != expected)
            || self
                .expected_zk_tx_batch_root()
                .is_some_and(|expected| proof.tx_batch_root != expected)
        {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        }
        if self
            .settlement
            .bp_pool
            .try_send_zk_fold_verify(payment_verify::ZkFoldVerifyJob { src, digest, proof })
        {
            self.consensus.in_flight_zk_fold_proofs.insert(digest);
        }
        Ok(Flow::Continue)
    }

    /// Handles [`P2pMessage::RequestZkFoldBatchProof`] (`tag 93`): serves a cached verified ZK
    /// fold batch proof matching `(epoch, proof_digest)` under the per-peer response budget.
    pub(super) fn on_request_zk_fold_batch_proof(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestZkFoldBatchProof {
            epoch,
            proof_digest,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked || !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        if let Some(proof) = self.consensus.zk_batch_proofs.get(&proof_digest).cloned()
            && proof.epoch == epoch
        {
            let reply = P2pMessage::GossipZkFoldBatchProof { proof };
            if self.peers.p2p_request_budget.allow_response_bytes(
                src,
                reply.encoded_size_hint(),
                false,
                now,
            ) {
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    src,
                    &reply,
                );
            }
        }
        Ok(Flow::Continue)
    }

    /// Handles [`P2pMessage::GossipDa2DCellSample`] (`tag 94`): validates 2D Cauchy RS Merkle cell
    /// samples against `(commitment, matrix_k)`, caches bounded samples, and relays novel verified
    /// samples across the mesh.
    pub(super) fn on_gossip_da2d_cell_sample(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        const MAX_DA_COMMITMENTS: usize = 64;
        const MAX_DA_SAMPLES_PER_COMMITMENT: usize = 64;
        let P2pMessage::GossipDa2DCellSample {
            commitment,
            matrix_k,
            sample_bytes,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked
            || !self.peers.p2p_request_budget.allow_request(src, now)
            || !self.allow_da_cell_sample(src, now)
        {
            return Ok(Flow::Continue);
        }
        let k = usize::from(matrix_k);
        if commitment == Hash32::ZERO
            || k == 0
            || k > xcr_wire_protocol::shred::MAX_DA_2D_K
            || sample_bytes.is_empty()
            || sample_bytes.len() > xcr_p2p::p2p::MAX_DA_2D_CELL_SAMPLE_WIRE_BYTES
        {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        }
        // [HI-24]: Bind `GossipDa2DCellSample` strictly to active registered unpaused extension
        // rollups so peers cannot amplify random unregistered commitments across the mesh.
        if !self.is_active_extension_da_commitment(&commitment) {
            return Ok(Flow::Continue);
        }
        let Some(samples) = xcr_ledger_executor::decode_da_2d_cell_samples(&sample_bytes) else {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        };
        if samples.is_empty()
            || !samples
                .iter()
                .all(|sample| sample.verify(commitment.as_bytes(), k))
        {
            self.record_peer_misbehavior(src, 2);
            return Ok(Flow::Continue);
        }
        if !self.consensus.da_cell_samples.contains_key(&commitment)
            && self.consensus.da_cell_samples.len() >= MAX_DA_COMMITMENTS
            && let Some(oldest) = self.consensus.da_cell_samples.keys().next().copied()
        {
            self.consensus.da_cell_samples.remove(&oldest);
        }
        let bucket = self
            .consensus
            .da_cell_samples
            .entry(commitment)
            .or_default();
        // [RB3-MED-04]: Stop forwarding once `bucket` is full (`MAX_DA_SAMPLES_PER_COMMITMENT`)
        // so a 65th sample can never bypass dedup to infinitely amplify `broadcast_reliable`.
        if bucket.len() >= MAX_DA_SAMPLES_PER_COMMITMENT || bucket.contains(&sample_bytes) {
            return Ok(Flow::Continue);
        }
        bucket.push(sample_bytes.clone());
        broadcast_reliable(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            &mut self.peers.gossip_outbox,
            Some(src),
            &P2pMessage::GossipDa2DCellSample {
                commitment,
                matrix_k,
                sample_bytes,
            },
        );
        Ok(Flow::Continue)
    }

    /// Handles Stage-2 [`P2pMessage::ConsensusTxOp`] (`tag 76`): validates envelope domain,
    /// expiry, optional outer authentication, dry-runs the FULL [`ConsensusTx`] envelope
    /// (preserving `builder_tip`, `access_list`, and `paymaster_voucher` through
    /// `xcr_ledger_executor::consensus_dispatch::execute_consensus_tx_on_shard`), admits the full
    /// envelope keyed by `consensus_tx_op_id`, and relays newly admitted envelopes across the mesh.
    pub(super) fn on_consensus_tx_op(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::ConsensusTxOp { tx } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked {
            return Ok(Flow::Continue);
        }
        let Some(op_id) = xcr_p2p::rpc::consensus_tx_op_id(&self.config.chain, &tx) else {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        };
        // Check deduplication BEFORE deducting from either request bucket.
        if self.settlement.contract_ops.contains_held(&op_id) {
            if self.peers.private_relay.cancel(&op_id) {
                self.drive_bft_dag();
            }
            return Ok(Flow::Continue);
        }
        let allowed = if self.is_seal_or_dag_referenced_op(&op_id) {
            self.peers.p2p_request_budget.allow_consensus_request(src, now)
        } else {
            self.peers.p2p_request_budget.allow_gossip_request(src, now)
        };
        if !allowed {
            return Ok(Flow::Continue);
        }
        let Some(ctx) = xcr_contracts::consensus_tx::ConsensusTx::decode(&tx) else {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        };
        let expected_chain =
            xcr_contracts::consensus_tx::consensus_chain_id_hash(&self.config.chain);
        if ctx.chain_id_hash != expected_chain
            || ctx.shard_id != self.consensus.active_shard_id
            || ctx.expiry_epoch < self.consensus.active_epoch
        {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        }
        let Some(inner_opt) = contract_ops::validate_consensus_tx_payload(&ctx) else {
            return Ok(Flow::Continue);
        };
        if !self.admin_received_on_loopback(src)
            && matches!(
                inner_opt,
                Some(
                    NodeRpcRequest::RegisterAccount { .. }
                        | NodeRpcRequest::SponsoredRegisterAccount { .. }
                )
            )
            && !account_registration_allowed(src.ip(), now)
        {
            return Ok(Flow::Continue);
        }
        match ctx.outer_auth() {
            Ok(Some(_auth)) => {
                // [HI-28]: Resolve the canonical outer-auth payer strictly via protocol
                // `xcr_state_transition::consensus_dispatch::consensus_tx_outer_payer` (never
                // `explicit_operation_spenders(...).into_iter().next()`!).
                let Some(expected_payer) =
                    xcr_state_transition::consensus_dispatch::consensus_tx_outer_payer(
                        &self.config.chain,
                        &ctx,
                        &self.durability.ledger,
                    )
                else {
                    self.record_peer_misbehavior(src, 1);
                    return Ok(Flow::Continue);
                };
                if !ctx.verify_outer_auth_in(
                    &*self.durability.ledger,
                    &self.config.chain,
                    &expected_payer,
                ) {
                    self.record_peer_misbehavior(src, 2);
                    return Ok(Flow::Continue);
                }
            }
            Ok(None) => {}
            Err(_) => {
                self.record_peer_misbehavior(src, 1);
                return Ok(Flow::Continue);
            }
        }
        let wrapped_req = NodeRpcRequest::SubmitConsensusTx {
            tx_bytes: tx.clone(),
        };
        // Lane 1 ingress policy: keep body if referenced by a certified seal, but mark
        // `eligible = false` so upgraded validators neither propose nor re-gossip blocked txs.
        let eligible = self.lane1_ingress_block_reason_for_consensus_tx(&ctx).is_none()
            && matches!(
                self.check_contract_op(&wrapped_req, tx.len()),
                Ok(contract_ops::OpCheck::WouldRun { .. })
            );
        if eligible {
            self.settlement.contract_ops.drop_receipt(&op_id);
            self.maybe_issue_relay_ack(src, xcr_ponc::RelayTrafficKind::ContractOp, 5, &op_id);
        }
        let admitted = self.settlement.contract_ops.admit_consensus_tx(
            op_id,
            tx.clone(),
            &ctx.payload,
            eligible,
            now,
        );
        if self.consensus.bft_dag.is_certified_op(&op_id) {
            self.settlement
                .contract_ops
                .persist_certified_dag_op(self.consensus.active_epoch, op_id);
        }
        if admitted && eligible
        {
            self.broadcast_contract_op_gossip(Some(src), &P2pMessage::ConsensusTxOp { tx });
            self.drive_bft_dag();
        }
        Ok(Flow::Continue)
    }

    /// Handles Stage-2 [`P2pMessage::EncryptedTxEnvelope`] (`tag 77`): validates mode, commitment
    /// hash, ciphertext bounds, and minimum bond fee; if a `CommitReveal` ciphertext reveals a
    /// canonical `ConsensusTx` matching `commit_hash`, routes it into [`Self::on_consensus_tx_op`].
    pub(super) fn on_encrypted_tx_envelope(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::EncryptedTxEnvelope { envelope } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked || !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        if !xcr_contracts::consensus_tx::EncryptedEnvelope::is_valid_mode(envelope.mode)
            || envelope.commit_hash == Hash32::ZERO
            || envelope.ciphertext.is_empty()
            || envelope.ciphertext.len()
                > xcr_contracts::consensus_tx::MAX_ENCRYPTED_CIPHERTEXT_BYTES
            || envelope.bond_fee.is_zero()
        {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        }
        if envelope.mode == xcr_contracts::consensus_tx::MODE_COMMIT_REVEAL
            && let Some(ctx) =
                xcr_contracts::consensus_tx::ConsensusTx::decode(&envelope.ciphertext)
            && ctx.try_tx_id(&self.config.chain).ok() == Some(envelope.commit_hash)
        {
            return self.on_consensus_tx_op(
                src,
                P2pMessage::ConsensusTxOp {
                    tx: envelope.ciphertext,
                },
            );
        }
        Ok(Flow::Continue)
    }

    /// Handles Stage-2 [`P2pMessage::CompactBlockAnnounce`] (`tag 78`): validates bounds and
    /// triggers epoch seal catch-up when a peer announces a newer or missing sealed epoch.
    pub(super) fn on_compact_block_announce(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::CompactBlockAnnounce {
            epoch,
            seal_id,
            nonce: _,
            short_ids,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked || !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        if seal_id == Hash32::ZERO || short_ids.len() > xcr_p2p::p2p::MAX_COMPACT_BLOCK_SHORT_IDS {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        }
        if epoch > self.consensus.active_epoch && self.peers.wan_sync.peer.is_none() {
            self.catch_up_with(src, epoch);
        } else if epoch == self.consensus.active_epoch
            && self.durability.seal_chain.get(epoch).is_none()
            && self.peers.wan_sync.peer.is_none()
        {
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                src,
                &P2pMessage::RequestSeal { epoch, seal_id },
            );
        }
        Ok(Flow::Continue)
    }

    /// Handles Stage-2 [`P2pMessage::SyncRangeResponse`] (`tag 80`): validates header bounds and
    /// penalizes malformed or oversized unsolicited Merkle-range responses.
    pub(super) fn on_sync_range_response(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SyncRangeResponse {
            root,
            items,
            boundary_proof,
            has_more: _,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        if root == Hash32::ZERO
            || items.len() > xcr_p2p::p2p::MAX_SYNC_RANGE_ITEMS
            || boundary_proof.len() > xcr_p2p::p2p::MAX_SYNC_BOUNDARY_PROOF_BYTES
        {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        }
        // Range-sync responses are only applied when verified against an expected state root;
        // full verified snap-sync pulls via `WanSyncMachine` (`SyncChunkResponse`).
        if self.peers.wan_sync.peer.is_none() && !items.is_empty() {
            self.record_peer_misbehavior(src, 1);
        }
        Ok(Flow::Continue)
    }

    /// Handles Stage-2 [`P2pMessage::FinalityCommitCompact`] (`tag 81`): validates canonical
    /// transaction digest and Merkle depth, and pulls the full certified [`P2pMessage::FinalityCommit`]
    /// from `src` when `tx.id` is not yet finalized locally.
    pub(super) fn on_finality_commit_compact(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::FinalityCommitCompact {
            tx,
            fee_worker: _,
            fee_burned: _,
            batch_id,
            merkle_proof,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked || !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        if batch_id == Hash32::ZERO
            || merkle_proof.len() > xcr_p2p::p2p::MAX_COMPACT_FINALITY_PROOF_DEPTH
            || tx.id != xcr_consensus::tx_signing_digest_for_tx(&self.config.chain, &tx)
        {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        }
        if !self.durability.ledger.finalized_txs.contains(&tx.id) {
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                src,
                &P2pMessage::RequestCommits {
                    missing_tx_ids: vec![tx.id],
                },
            );
        }
        Ok(Flow::Continue)
    }
}
