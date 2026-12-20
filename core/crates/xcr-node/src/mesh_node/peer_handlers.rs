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

//! Peer discovery and session setup: gossip of peers, handshakes, hello, version checks and hole punching.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Session admission, per-IP/per-subnet caps, and misbehavior/ban scoring
//!   delegate to `xcr_wire_protocol::session_machine::PeerAdmissionTable`; this module retains
//!   live handshake packet dispatch, committee protection, and hole-punch orchestration.

use super::*;

impl NodeState {
    /// Whether `peer_id` or `sock` belongs to an active/recent `QuorumCommittee` member, anchor,
    /// or configured seed peer protected against Sybil session eviction (`NODE-08`).
    pub(super) fn is_protected_session_peer(&self, sock: &SocketAddr, peer_id: &Address) -> bool {
        self.committee
            .as_ref()
            .is_some_and(|c| c.get_member(peer_id).is_some())
            || self
                .committee_history
                .iter()
                .any(|c| c.get_member(peer_id).is_some())
            || self.anchors.contains(sock)
            || self
                .cfg
                .seed_peers
                .iter()
                .any(|&s| xcr_p2p::canonical_peer_addr(s) == *sock)
    }

    /// Admits an authenticated `EstablishedPeer` into `self.sessions` under strict total
    /// (`<= 2,048`), outbound reservation (`25%` reserved for outbound so inbound floods never
    /// eclipse outbound connectivity, `H-4`), per-IP (`<= 4`), and per-subnet (`/16` IPv4 / `/32`
    /// IPv6 `<= MAX_PEER_SESSIONS_PER_SUBNET`, `IFR-09`) bounds while deduplicating by
    /// `peer.address` and protecting `QuorumCommittee` members (`NODE-08`), and binds the secret
    /// `SessionCipher` fragment key on `self.endpoint` (`NODE-04`).
    pub(super) fn admit_established_session(
        &mut self,
        src: SocketAddr,
        peer: EstablishedPeer,
    ) -> bool {
        let src = xcr_p2p::canonical_peer_addr(src);
        let now_ms = self.elapsed_boot_ms();
        let direction = if peer.outbound {
            PeerDirection::Outbound
        } else {
            PeerDirection::Inbound
        };
        if self.peer_admission.is_banned(src, now_ms) {
            return false;
        }
        let protected = self.is_protected_session_peer(&src, &peer.address);
        let is_committee_member = self
            .committee
            .as_ref()
            .is_some_and(|c| c.get_member(&peer.address).is_some())
            || self
                .committee_history
                .iter()
                .any(|c| c.get_member(&peer.address).is_some());
        let session_secret = *peer.cipher.session_id.as_bytes();
        let peer_address = peer.address;

        // Caps run while any earlier socket for this identity is still in the table.
        // Those sockets are removed only after this one is admitted. A rejected handshake
        // then leaves the existing session in place.

        // 2a. Enforce `/16` IPv4 (`+ ::ffff:`) and `/32` IPv6 cap (`MAX_PEER_SESSIONS_PER_SUBNET`,
        // `IFR-09`) across inbound and discovered peers (loopback and explicit `seed_peers` exempt):
        if !self.sessions.contains_key(&src)
            && !peer_subnet_admission_allowed(src, self.sessions.keys(), &self.cfg.seed_peers)
        {
            if is_committee_member {
                let target_bucket = xcr_consensus::IpSubnetBucket::of_ip(src.ip());
                let victim = self
                    .sessions
                    .iter()
                    .filter(|(s, p)| {
                        xcr_consensus::IpSubnetBucket::of_ip(s.ip()) == target_bucket
                            && p.address != peer_address
                            && !self.is_protected_session_peer(s, &p.address)
                    })
                    .min_by_key(|(_, p)| (p.hello.is_some(), p.outbound, p.last_heard))
                    .map(|(&s, _)| s);
                if let Some(evict) = victim {
                    self.sessions.remove(&evict);
                    self.peer_admission.remove_peer(evict);
                    self.gossip_outbox.remove_peer(evict);
                    self.endpoint.clear_peer_session(&evict);
                }
                if !peer_subnet_admission_allowed(src, self.sessions.keys(), &self.cfg.seed_peers) {
                    return false;
                }
            } else {
                return false;
            }
        }

        // 2b. Enforce per-IP limit on non-loopback unprotected sessions (`C-5` strict loopback check):
        if !self.endpoint.admin_received_on_loopback(src)
            && !protected
            && !self.sessions.contains_key(&src)
        {
            let same_ip_count = self.sessions.keys().filter(|s| s.ip() == src.ip()).count();
            if same_ip_count >= MAX_SESSIONS_PER_IP {
                if !peer.outbound {
                    return false;
                }
                if let Some(evict) = self
                    .sessions
                    .iter()
                    .filter(|(s, p)| {
                        s.ip() == src.ip()
                            && p.address != peer_address
                            && !self.is_protected_session_peer(s, &p.address)
                    })
                    .min_by_key(|(_, p)| (p.hello.is_some(), p.outbound, p.last_heard))
                    .map(|(&s, _)| s)
                {
                    self.sessions.remove(&evict);
                    self.peer_admission.remove_peer(evict);
                    self.gossip_outbox.remove_peer(evict);
                    self.endpoint.clear_peer_session(&evict);
                } else {
                    return false;
                }
            }
        }

        // 2c. Reserve `OUTBOUND_SESSION_RESERVE` (25% of `MAX_ESTABLISHED_SESSIONS`) strictly for
        // outbound sessions so inbound connection floods can never consume 100% of slots (`H-4`):
        if !peer.outbound && !self.sessions.contains_key(&src) {
            let inbound_count = self.sessions.values().filter(|p| !p.outbound).count();
            if inbound_count >= MAX_INBOUND_SESSIONS {
                let victim = self
                    .sessions
                    .iter()
                    .filter(|(s, p)| {
                        !p.outbound
                            && p.address != peer_address
                            && !self.is_protected_session_peer(s, &p.address)
                    })
                    .min_by_key(|(_, p)| (p.hello.is_some(), p.last_heard))
                    .map(|(&s, _)| s);
                if let Some(evict) = victim {
                    self.sessions.remove(&evict);
                    self.peer_admission.remove_peer(evict);
                    self.gossip_outbox.remove_peer(evict);
                    self.endpoint.clear_peer_session(&evict);
                } else {
                    return false;
                }
            }
        }

        // 3. Enforce global `MAX_ESTABLISHED_SESSIONS = 2_048`, never evicting protected committee
        // peers and evicting unprotected inbound peers before outbound peers:
        while !self.sessions.contains_key(&src) && self.sessions.len() >= MAX_ESTABLISHED_SESSIONS {
            let evict = self
                .sessions
                .iter()
                .filter(|(s, p)| {
                    p.address != peer_address
                        && !self.is_protected_session_peer(s, &p.address)
                        && (peer.outbound || !p.outbound)
                })
                .min_by_key(|(_, p)| (p.outbound, p.hello.is_some(), p.last_heard))
                .map(|(&s, _)| s);
            if let Some(victim) = evict {
                self.sessions.remove(&victim);
                self.peer_admission.remove_peer(victim);
                self.gossip_outbox.remove_peer(victim);
                self.endpoint.clear_peer_session(&victim);
            } else {
                return false;
            }
        }

        if !self.sessions.contains_key(&src) {
            if protected {
                let _ = self.peer_admission.try_admit(src, direction, now_ms);
            } else if self
                .peer_admission
                .try_admit(src, direction, now_ms)
                .is_err()
            {
                return false;
            }
        }

        let is_outbound = peer.outbound;
        self.sessions.insert(src, peer);
        self.endpoint
            .set_peer_session_keys(src, session_secret, is_outbound);
        if protected {
            self.endpoint.set_peer_protected(src, true);
        }
        if is_committee_member {
            self.endpoint.set_peer_committee(src, true);
        }
        self.dial_failures.remove(&src);

        // One identity, one socket: drop the previous ones now that this one is in the table.
        let stale_same_id: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(s_addr, existing)| **s_addr != src && existing.address == peer_address)
            .map(|(&s_addr, _)| s_addr)
            .collect();
        for old_sock in stale_same_id {
            self.sessions.remove(&old_sock);
            self.peer_admission.remove_peer(old_sock);
            self.gossip_outbox.remove_peer(old_sock);
            self.endpoint.clear_peer_session(&old_sock);
        }
        true
    }

    /// Accepts a hole-punch probe ONLY when it matches an active, short-lived local
    /// [`HolePunchPlan`] registered for `src` with a non-`None` `expected_session_nonce` (`C-5`).
    /// Unsolicited unauthenticated probes without an active plan are dropped without dialing or
    /// modifying `known_targets`.
    fn remember_probe_source(&mut self, src: SocketAddr, payload: &[u8]) {
        const HOLE_PUNCH_PLAN_TTL: Duration = Duration::from_secs(15);
        let now = Instant::now();
        self.pending_hole_punch_plans.retain(|_, (_, created)| {
            now.saturating_duration_since(*created) < HOLE_PUNCH_PLAN_TTL
        });
        let canon_src = xcr_p2p::canonical_peer_addr(src);
        let Some((plan, _)) = self.pending_hole_punch_plans.get(&canon_src).copied() else {
            return;
        };
        let Some((sender, nonce, _seq)) = HolePunchPlan::verify_probe_payload(
            payload,
            &self.local_address,
            Some(plan.session_nonce),
        ) else {
            return;
        };
        if sender != plan.target_peer || nonce != plan.session_nonce {
            return;
        }
        self.pending_hole_punch_plans.remove(&canon_src);
        if self.known_targets.len() < MAX_KNOWN_TARGETS
            && peer_subnet_admission_allowed(canon_src, &self.known_targets, &self.cfg.seed_peers)
            && peer_subnet_admission_allowed(canon_src, self.sessions.keys(), &self.cfg.seed_peers)
        {
            self.known_targets.insert(canon_src);
        }
    }

    /// Exchange LAN/DHT peers and re-gossip this epoch's shares every second.
    pub(super) fn gossip_peers(&mut self) -> io::Result<()> {
        if self.last_peer_gossip.elapsed() >= Duration::from_millis(1_000) {
            let now_unix = current_unix_secs();
            let discovered_lan: Vec<SocketAddr> = if let Some(ref lan) = self.lan_beacon {
                let _ = lan.send_signed_beacon(self.identity.validator_keypair_mut(), now_unix);
                lan.poll_verified_lan_peers(now_unix)
                    .into_iter()
                    .map(|desc| desc.socket_addr)
                    .collect()
            } else {
                Vec::new()
            };
            if !discovered_lan.is_empty() {
                self.absorb_resolved_seeds(&discovered_lan);
            }
            if !self.sessions.is_empty() {
                self.last_peer_gossip = Instant::now();
                // C-2: Replace 1s global `DiscoverPing` fanout across all sessions with
                // randomized `1..=2` peers per tick so 2,048-peer nodes do not emit O(S)
                // discovery storms every second.
                const DISCOVER_PING_PEERS_PER_TICK: usize = 2;
                let mut ping_pool: Vec<SocketAddr> = self.sessions.keys().copied().collect();
                xcr_p2p::wallet_peers::shuffle_addrs(&mut ping_pool);
                let ping_targets = &ping_pool[..ping_pool.len().min(DISCOVER_PING_PEERS_PER_TICK)];
                broadcast_encrypted_to_targets(
                    &mut self.endpoint,
                    &mut self.sessions,
                    ping_targets,
                    &P2pMessage::DiscoverPing {
                        target: self.local_address,
                    },
                );
                if self.alt_transports.has_alt_drivers() {
                    let record_bytes = self.alt_transports.local_record_bytes();
                    if !record_bytes.is_empty() {
                        broadcast_encrypted_to_targets(
                            &mut self.endpoint,
                            &mut self.sessions,
                            ping_targets,
                            &P2pMessage::AnnounceTransportLocators { record_bytes },
                        );
                    }
                }
                self.ask_for_genesis_proof();
                if self.sessions.len() <= xcr_p2p::EAGER_GOSSIP_FANOUT + 1 {
                    for sh in self.share_dag.shares() {
                        if let Some(&(val_pk, rew_pk)) = self.share_meta.get(&sh.author) {
                            broadcast_encrypted(
                                &mut self.endpoint,
                                &mut self.sessions,
                                None,
                                &P2pMessage::GossipShare {
                                    share: sh.clone(),
                                    author_pubkey: val_pk,
                                    reward_pubkey: rew_pk,
                                },
                            );
                        }
                    }
                } else if !self.standby_locked {
                    let share_ids: Vec<Hash32> = self
                        .share_dag
                        .shares()
                        .iter()
                        .filter(|sh| self.share_meta.contains_key(&sh.author))
                        .map(|sh| sh.id)
                        .collect();
                    if !share_ids.is_empty() {
                        let ready_socks: Vec<SocketAddr> = self
                            .sessions
                            .iter()
                            .filter(|(_, p)| p.hello.is_some())
                            .map(|(&a, _)| a)
                            .collect();
                        let (eager_socks, _) =
                            self.sketch_tracker.partition_peers(&ready_socks, None);
                        for peer_sock in eager_socks {
                            if let Some(remote_peer) =
                                self.sessions.get(&peer_sock).map(|p| p.address)
                            {
                                let salt_nonce = self.sketch_tracker.alloc_salt_nonce();
                                let sketch = xcr_p2p::build_sketch(
                                    &self.local_address,
                                    &remote_peer,
                                    xcr_p2p::GOSSIP_SKETCH_KIND_SHARES,
                                    self.active_epoch,
                                    salt_nonce,
                                    &share_ids,
                                );
                                let _ = send_encrypted(
                                    &mut self.endpoint,
                                    &mut self.sessions,
                                    peer_sock,
                                    &sketch,
                                );
                            }
                        }
                    }
                }
            } else {
                self.last_peer_gossip = Instant::now();
            }
        }

        Ok(())
    }

    /// A handshake packet: start, answer or complete an encrypted session (backwards-compatible
    /// V3 AND post-lattice agile V4 `SLH-DSA-256s` + versioned KEMs, `[E-04]`).
    pub(super) fn on_handshake(&mut self, src: SocketAddr, frame: WireFrame) -> io::Result<Flow> {
        {
            let Some(neg) = xcr_p2p::NegotiatedHandshakePacket::decode(&frame.payload) else {
                // The 53-byte probe is not a handshake flight. It carries no
                // return-routability cookie, so it does not authorize dialing `src`.
                self.remember_probe_source(src, &frame.payload);
                return Ok(Flow::Continue);
            };
            let hs = match neg {
                xcr_p2p::NegotiatedHandshakePacket::V3(hs) => hs,
                xcr_p2p::NegotiatedHandshakePacket::V4(v4) => {
                    return self.on_handshake_v4(src, v4);
                }
            };
            match hs {
                P2pHandshakePacket::HolePunchProbe { .. } => {
                    self.remember_probe_source(src, &frame.payload);
                }
                // Flight 1: a node wants a session. Answer with fresh keys; who it is comes
                // later, and until then it is only a source address with no session. Nothing
                // is spent on it unless it echoes the cookie this address was handed: a sender
                // with a forged address never sees one.
                P2pHandshakePacket::Init {
                    cookie,
                    init: init_msg,
                } => {
                    if !self.endpoint.verify_cookie(src, &cookie) {
                        return Ok(Flow::Continue);
                    }
                    // Both dialled at once: the side with the smaller fresh key stays the
                    // initiator, and so does a side that has already sent its proof.
                    if let Some((ours, _)) = self.pending_handshakes.get(&src) {
                        if ours.answered() || *ours.ephemeral_pub() <= init_msg.ephemeral_pub {
                            return Ok(Flow::Continue);
                        }
                        self.pending_handshakes.remove(&src);
                    }
                    self.handshake_counter = self.handshake_counter.wrapping_add(1);
                    let ent = domain_hash(
                        "XCR.MESH.HS_RESP.V1",
                        &[
                            &self.handshake_counter.to_le_bytes(),
                            &xcr_crypto::os_random_32(),
                        ],
                    )
                    .0;
                    if let Some(resp_msg) = self.inbound_handshakes.on_init(
                        &self.identity,
                        src,
                        &init_msg,
                        &ent,
                        Instant::now(),
                    ) {
                        let reply_payload = P2pHandshakePacket::Resp(resp_msg).encode();
                        let _ = self.endpoint.send_1rtt_raw(
                            src,
                            ChannelTag::P2pHandshake,
                            &reply_payload,
                        );
                    }
                }
                // Flight 2: the answer to a handshake we started. Prove who we are.
                P2pHandshakePacket::Resp(resp_msg) => {
                    if let Some((init_state, started)) = self.pending_handshakes.get_mut(&src)
                        && let Some(auth) = init_state.answer(&self.identity, &resp_msg)
                    {
                        *started = Instant::now();
                        let payload = P2pHandshakePacket::InitiatorAuth(auth).encode();
                        let _ =
                            self.endpoint
                                .send_1rtt_raw(src, ChannelTag::P2pHandshake, &payload);
                    }
                }
                // Flight 3: the initiator's proof. Only now is it a peer with a session.
                P2pHandshakePacket::InitiatorAuth(auth) => {
                    if let Some((cipher, reply, remote)) =
                        self.inbound_handshakes
                            .on_auth(&self.identity, src, &auth, Instant::now())
                    {
                        let remote_addr = remote.address();
                        if remote_addr != self.local_address {
                            self.pending_handshakes.remove(&src);
                            let peer = EstablishedPeer {
                                address: remote_addr,
                                static_x25519: remote.static_pub,
                                cipher,
                                last_heard: Instant::now(),
                                hello: None,
                                hello_sent: false,
                                hello_sent_at: Instant::now(),
                                since: Instant::now(),
                                outbound: false,
                            };
                            if self.admit_established_session(src, peer) {
                                self.record_peer_seen(remote_addr, Instant::now());
                                self.bundle_sent_to.remove(&src);
                                let reply_payload =
                                    P2pHandshakePacket::ResponderAuth(reply).encode();
                                let _ = self.endpoint.send_1rtt_raw(
                                    src,
                                    ChannelTag::P2pHandshake,
                                    &reply_payload,
                                );
                            }
                        }
                    }
                }
                // Flight 4: the responder's proof, which completes a handshake we started.
                P2pHandshakePacket::ResponderAuth(auth) => {
                    // A flight that isn't for our handshake changes nothing: the real one
                    // can still arrive.
                    let matches = self
                        .pending_handshakes
                        .get(&src)
                        .is_some_and(|(init_state, _)| init_state.confirms(&auth));
                    let finished = if matches {
                        self.pending_handshakes
                            .remove(&src)
                            .map(|(init_state, _)| init_state.finish(&self.identity, &auth))
                    } else {
                        None
                    };
                    if let Some(Ok((cipher, remote))) = finished
                        && remote.address() != self.local_address
                    {
                        let remote_addr = remote.address();
                        self.inbound_handshakes.forget(&src);
                        let peer = EstablishedPeer {
                            address: remote_addr,
                            static_x25519: remote.static_pub,
                            cipher,
                            last_heard: Instant::now(),
                            hello: None,
                            hello_sent: false,
                            hello_sent_at: Instant::now(),
                            since: Instant::now(),
                            outbound: true,
                        };
                        if self.admit_established_session(src, peer) {
                            self.record_peer_seen(remote_addr, Instant::now());
                            self.send_hello(src);
                            let _ = send_encrypted(
                                &mut self.endpoint,
                                &mut self.sessions,
                                src,
                                &P2pMessage::DiscoverPing {
                                    target: self.local_address,
                                },
                            );
                            let _ = send_encrypted(
                                &mut self.endpoint,
                                &mut self.sessions,
                                src,
                                &P2pMessage::ValidatorKeyBundle {
                                    bundle: self.identity.validator_key_bundle().clone(),
                                },
                            );
                            self.bundle_sent_to.insert(src);
                        }
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// Handles agile Handshake V4 (`SLH-DSA-256s` + versioned KEMs `ML-KEM-768`/`ML-KEM-1024`,
    /// `[E-04]`) on the same `ChannelTag::P2pHandshake` wire channel alongside V3.
    fn on_handshake_v4(
        &mut self,
        src: SocketAddr,
        pkt: xcr_p2p::HandshakePacketV4,
    ) -> io::Result<Flow> {
        let agile_local = xcr_crypto::AgilePeerIdentity::from_peer_identity(&self.identity);
        match pkt {
            xcr_p2p::HandshakePacketV4::Init { cookie, init } => {
                if !self.endpoint.verify_cookie(src, &cookie) {
                    return Ok(Flow::Continue);
                }
                self.handshake_counter = self.handshake_counter.wrapping_add(1);
                let ent = domain_hash(
                    "XCR.MESH.HS_RESP.V1",
                    &[
                        &self.handshake_counter.to_le_bytes(),
                        &xcr_crypto::os_random_32(),
                    ],
                )
                .0;
                if let Some(resp) = self.inbound_handshakes.on_init_v4(
                    &agile_local,
                    src,
                    &init,
                    &ent,
                    Instant::now(),
                ) {
                    let payload = xcr_p2p::HandshakePacketV4::Resp(resp).encode();
                    let _ = self
                        .endpoint
                        .send_1rtt_raw(src, ChannelTag::P2pHandshake, &payload);
                }
            }
            xcr_p2p::HandshakePacketV4::InitiatorAuth(auth) => {
                if let Some((cipher, reply, remote)) =
                    self.inbound_handshakes
                        .on_auth_v4(&agile_local, src, &auth, Instant::now())
                {
                    let remote_addr = remote.address();
                    if remote_addr != self.local_address {
                        self.pending_handshakes.remove(&src);
                        let peer = EstablishedPeer {
                            address: remote_addr,
                            static_x25519: remote.static_pub,
                            cipher,
                            last_heard: Instant::now(),
                            hello: None,
                            hello_sent: false,
                            hello_sent_at: Instant::now(),
                            since: Instant::now(),
                            outbound: false,
                        };
                        if self.admit_established_session(src, peer) {
                            self.record_peer_seen(remote_addr, Instant::now());
                            self.bundle_sent_to.remove(&src);
                            let reply_payload =
                                xcr_p2p::HandshakePacketV4::ResponderAuth(reply).encode();
                            let _ = self.endpoint.send_1rtt_raw(
                                src,
                                ChannelTag::P2pHandshake,
                                &reply_payload,
                            );
                        }
                    }
                }
            }
            xcr_p2p::HandshakePacketV4::Resp(_) | xcr_p2p::HandshakePacketV4::ResponderAuth(_) => {}
        }
        Ok(Flow::Continue)
    }

    /// Sends our `Hello` on the session with `src`, once per session.
    pub(super) fn send_hello(&mut self, src: SocketAddr) {
        let Some(peer) = self.sessions.get_mut(&src) else {
            return;
        };
        if std::mem::replace(&mut peer.hello_sent, true) {
            return;
        }
        peer.hello_sent_at = Instant::now();
        let hello = P2pMessage::Hello {
            chain_id_hash: hello_chain_id_hash(
                self.cfg.network.chain_id(),
                self.cfg.network.run(),
                &self.cfg.network.genesis_hash(),
            ),
            protocol_version: self.rules.rules_at(self.active_epoch).version,
            max_known_version: self.rules.max_known_version(),
            build_number: xcr_primitives::BUILD_NUMBER,
            feature_bits: 0,
        };
        let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &hello);
        // The replacement release policies first, so the peer can check a manifest signed by
        // the current policy.
        for manifest_text in self.swarm_updater.authority_chain_texts() {
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::AnnounceNodeRelease { manifest_text },
            );
        }
        if let Some(manifest_text) = self.swarm_updater.latest_manifest_text() {
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::AnnounceNodeRelease { manifest_text },
            );
        }
    }

    /// A peer's protocol version: refuse another network, record it, and answer with ours.
    pub(super) fn on_hello(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::Hello {
            chain_id_hash,
            protocol_version,
            max_known_version,
            build_number,
            ..
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if chain_id_hash
            != hello_chain_id_hash(
                self.cfg.network.chain_id(),
                self.cfg.network.run(),
                &self.cfg.network.genesis_hash(),
            )
        {
            eprintln!(
                "[upgrade] {src} is on a different network (chain id mismatch); disconnecting"
            );
            self.sessions.remove(&src);
            let now_ms = self.elapsed_boot_ms();
            let _ =
                self.peer_admission
                    .record_misbehavior(src, DEFAULT_BAN_SCORE_THRESHOLD, now_ms);
            self.gossip_outbox.remove_peer(src);
            self.endpoint.clear_peer_session(&src);
            self.known_targets.remove(&src);
            return Ok(Flow::Continue);
        }
        let Some(peer) = self.sessions.get_mut(&src) else {
            return Ok(Flow::Continue);
        };
        let first = peer.hello.is_none();
        peer.hello = Some((protocol_version, max_known_version, build_number));
        if first {
            // Ours may have been lost on the way: answer its first `Hello` with ours again.
            peer.hello_sent = false;
        }
        // Same network and run: now it may be found, dialled again and synced from.
        let descriptor = PeerDescriptor::new(peer.address, peer.static_x25519, src);
        let inbound_public = !peer.outbound && xcr_p2p::is_public_ip(&src.ip());
        if inbound_public {
            self.nat_detector.record_inbound_reachability(true);
        }
        let _ = self.eclipse_pool.mark_tried(src);
        let peer_topo = if xcr_p2p::is_public_ip(&src.ip()) {
            xcr_p2p::NatTopology::PublicDirect(src)
        } else {
            xcr_p2p::NatTopology::EndpointIndependentCone {
                local_bind: src,
                external_mapped: src,
            }
        };
        self.hole_punch_relay
            .register_peer(descriptor.clone(), peer_topo);
        let dht_addrs: Vec<SocketAddr> = self
            .dht
            .all_peers()
            .into_iter()
            .map(|d| d.socket_addr)
            .collect();
        if self.dht.get_peer(&descriptor.address).is_some()
            || peer_subnet_admission_allowed(src, &dht_addrs, &self.cfg.seed_peers)
        {
            self.dht.upsert_peer(descriptor);
        }
        if self.known_targets.len() < MAX_KNOWN_TARGETS
            && peer_subnet_admission_allowed(src, &self.known_targets, &self.cfg.seed_peers)
        {
            self.known_targets.insert(src);
        }
        self.hello_backoff.remove(&src);
        self.dial_failures.remove(&src);
        self.send_hello(src);
        if first {
            // Advertise our verified 32 KiB release swarm bitfields (`[S3-10]`, CW4b) so peers
            // immediately know which chunks we can seed without round-trip probing.
            for bitfield in self.swarm_updater.local_swarm_bitfields() {
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::SwarmBitfield { bitfield },
                );
            }
            // Reliably send our hybrid validator key bundle after `Hello` so jitter reordering
            // before `Hello` can never drop a committee member's bundle (`frames.rs` ignores
            // non-`Hello` frames until `Hello` arrives, leaving `ReliableGossip` unacked to retry).
            let our_bundle = P2pMessage::ValidatorKeyBundle {
                bundle: self.identity.validator_key_bundle().clone(),
            };
            send_reliable_to_peers(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                &[src],
                &our_bundle,
            );
            self.bundle_sent_to.insert(src);
            let record_bytes = self.alt_transports.local_record_bytes();
            if !record_bytes.is_empty() {
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::AnnounceTransportLocators { record_bytes },
                );
            }
        }
        if self.awaiting_initial_sync && self.wan_sync.peer.is_none() {
            self.wan_sync.begin(src);
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::SyncChunkRequest {
                    snapshot_id: 0,
                    page: 0,
                },
            );
        }
        Ok(Flow::Continue)
    }

    /// Warns the operator, at most every 10 minutes, when a third or more of the peers that
    /// announced a version know a newer protocol than this release: an upgrade is scheduled
    /// that this node will not follow.
    pub(super) fn check_peer_versions(&mut self) {
        if self
            .last_upgrade_warning
            .is_some_and(|t| t.elapsed() < Duration::from_secs(600))
        {
            return;
        }
        let ours = self.rules.max_known_version();
        let announced: Vec<(u16, u16, u64)> =
            self.sessions.values().filter_map(|p| p.hello).collect();
        let newer: Vec<&(u16, u16, u64)> =
            announced.iter().filter(|(_, max, _)| *max > ours).collect();
        if newer.is_empty() || newer.len() * 3 < announced.len() {
            return;
        }
        let highest = newer.iter().map(|(_, max, _)| *max).max().unwrap_or(ours);
        let newest_build = newer.iter().map(|(_, _, b)| *b).max().unwrap_or(0);
        eprintln!(
            "[upgrade] UPGRADE REQUIRED: {} of {} peers run protocol version {highest} (build {newest_build}); this node knows up to version {ours} (build {}). Update before the upgrade activates or this node will stop following the network. See docs/UPGRADES.md.",
            newer.len(),
            announced.len(),
            xcr_primitives::BUILD_NUMBER,
        );
        self.last_upgrade_warning = Some(Instant::now());
    }

    pub(super) fn on_discover_pong(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::DiscoverPong {
            observed_caller_addr,
            closest_peers,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            let _ = self
                .nat_detector
                .record_observation(src, observed_caller_addr);
            for peer_desc in closest_peers {
                if peer_desc.address != self.local_address
                    && peer_desc.socket_addr != self.actual_bind
                {
                    // A suggestion to dial, not yet a peer: it enters the routing table (and is
                    // passed on to others) only once it says `Hello` itself.
                    let canon = xcr_p2p::canonical_peer_addr(peer_desc.socket_addr);
                    // H-7: Reject un-dialable addresses, loopback from non-loopback peers, and
                    // non-public suggestions from public peers (unless LocalDevnet).
                    let ssrf_safe = self.cfg.network == NetworkProfile::LocalDevnet
                        || ((!canon.ip().is_loopback() || src.ip().is_loopback())
                            && (!xcr_p2p::is_public_ip(&src.ip())
                                || xcr_p2p::is_public_ip(&canon.ip())));
                    if self.endpoint.can_dial(&canon)
                        && ssrf_safe
                        && self.known_targets.len() < MAX_KNOWN_TARGETS
                        && peer_subnet_admission_allowed(
                            canon,
                            &self.known_targets,
                            &self.cfg.seed_peers,
                        )
                        && peer_subnet_admission_allowed(
                            canon,
                            self.sessions.keys(),
                            &self.cfg.seed_peers,
                        )
                    {
                        self.known_targets.insert(canon);
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_request_hole_punch(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestHolePunch { target_peer } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            let now = Instant::now();
            if !self.p2p_request_budget.allow_request(src, now) {
                return Ok(Flow::Continue);
            }
            if let Some(target_desc) = self.dht.get_peer(&target_peer)
                && let Some(caller_session) = self.sessions.get(&src)
            {
                let caller_desc =
                    PeerDescriptor::new(caller_session.address, caller_session.static_x25519, src);
                let target_sock = target_desc.socket_addr;
                let to_caller = P2pMessage::HolePunchRendezvous { peer: target_desc };
                let to_target = P2pMessage::HolePunchRendezvous { peer: caller_desc };
                let total_bytes = to_caller
                    .encoded_size_hint()
                    .saturating_add(to_target.encoded_size_hint());
                if !self
                    .p2p_request_budget
                    .allow_response_bytes(src, total_bytes, false, now)
                {
                    return Ok(Flow::Continue);
                }
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &to_caller);
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    target_sock,
                    &to_target,
                );
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_hole_punch_rendezvous(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::HolePunchRendezvous { peer } = msg else {
            unreachable!("dispatched by message type")
        };
        const MAX_RENDEZVOUS_PER_PEER_PER_MIN: u32 = 4;
        const MAX_RENDEZVOUS_RATE_ENTRIES: usize = 2_048;
        const MAX_PENDING_HOLE_PUNCH_PLANS: usize = 64;
        const HOLE_PUNCH_PLAN_TTL: Duration = Duration::from_secs(15);

        let now = Instant::now();
        // H-7: Per-peer rate limit on `on_hole_punch_rendezvous` to prevent probe reflection spam.
        let canon_src = xcr_p2p::canonical_peer_addr(src);
        self.hole_punch_rendezvous_limits.retain(|_, (since, _)| {
            now.saturating_duration_since(*since) < Duration::from_secs(60)
        });
        if !self.hole_punch_rendezvous_limits.contains_key(&canon_src)
            && self.hole_punch_rendezvous_limits.len() >= MAX_RENDEZVOUS_RATE_ENTRIES
            && let Some(oldest) = self
                .hole_punch_rendezvous_limits
                .iter()
                .min_by_key(|(_, (since, _))| *since)
                .map(|(k, _)| *k)
        {
            self.hole_punch_rendezvous_limits.remove(&oldest);
        }
        let rl = self
            .hole_punch_rendezvous_limits
            .entry(canon_src)
            .or_insert((now, 0));
        if rl.1 >= MAX_RENDEZVOUS_PER_PEER_PER_MIN {
            return Ok(Flow::Continue);
        }
        rl.1 += 1;

        let addr = xcr_p2p::canonical_peer_addr(peer.socket_addr);
        // `NODE-07`: Never insert unverified `PeerDescriptor`s into `self.dht` (only `on_hello`
        // after mutual PQ handshake may do so!), require a routable public IP when introduced by
        // a public peer, and enforce `MAX_KNOWN_TARGETS`.
        let allowed_family = self.cfg.network == NetworkProfile::LocalDevnet
            || ((!addr.ip().is_loopback() || src.ip().is_loopback())
                && (!xcr_p2p::is_public_ip(&src.ip()) || xcr_p2p::is_public_ip(&addr.ip())));
        if peer.address != self.local_address
            && addr != self.actual_bind
            && self.endpoint.can_dial(&addr)
            && allowed_family
            && peer_subnet_admission_allowed(addr, self.sessions.keys(), &self.cfg.seed_peers)
            && (self.known_targets.contains(&addr)
                || (self.known_targets.len() < MAX_KNOWN_TARGETS
                    && peer_subnet_admission_allowed(
                        addr,
                        &self.known_targets,
                        &self.cfg.seed_peers,
                    )))
        {
            self.known_targets.insert(addr);
            // C-5: Register a short-lived local `HolePunchPlan` with a shared session nonce
            // derived from the authenticated introducer + sorted peer pair + minute bucket so
            // only matching probes are accepted.
            let introducer_addr = self
                .sessions
                .get(&canon_src)
                .map(|s| s.address)
                .unwrap_or(Address::ZERO);
            let (lo, hi) = if self.local_address.0 <= peer.address.0 {
                (self.local_address.0, peer.address.0)
            } else {
                (peer.address.0, self.local_address.0)
            };
            let bucket = current_unix_secs() / 60;
            let nonce_hash = domain_hash(
                "XCR.HOLE_PUNCH.SESSION_NONCE.V1",
                &[introducer_addr.as_bytes(), &lo, &hi, &bucket.to_le_bytes()],
            );
            let session_nonce = u64::from_le_bytes(nonce_hash.0[..8].try_into().unwrap());
            let plan = HolePunchPlan {
                session_nonce,
                target_peer: peer.address,
                target_static_x25519: peer.static_x25519,
                target_external_addr: addr,
                probe_packets: HolePunchPlan::DEFAULT_PROBE_PACKETS,
                retry_spacing_ms: HolePunchPlan::DEFAULT_RETRY_SPACING_MS,
            };
            self.pending_hole_punch_plans
                .retain(|_, (_, c)| now.saturating_duration_since(*c) < HOLE_PUNCH_PLAN_TTL);
            if !self.pending_hole_punch_plans.contains_key(&addr)
                && self.pending_hole_punch_plans.len() >= MAX_PENDING_HOLE_PUNCH_PLANS
                && let Some(oldest) = self
                    .pending_hole_punch_plans
                    .iter()
                    .min_by_key(|(_, (_, c))| *c)
                    .map(|(k, _)| *k)
            {
                self.pending_hole_punch_plans.remove(&oldest);
            }
            self.pending_hole_punch_plans.insert(addr, (plan, now));
            let probe_payload = plan.encode_probe_payload(&self.local_address, 0);
            let _ = self.endpoint.send_hole_punch_probe(addr, &probe_payload);
        }
        Ok(Flow::Continue)
    }

    /// Handles an inbound iterative Kademlia `FIND_NODE` RPC (`[S3-02]`, `[S3-09]`).
    pub(super) fn on_kademlia_find_node(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::KademliaFindNode {
            query_id,
            target,
            max_results,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if !self.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        let reply =
            xcr_p2p::PeerEndpointStore::handle_find_node(query_id, target, max_results, &self.dht);
        if self
            .p2p_request_budget
            .allow_response_bytes(src, reply.encoded_size_hint(), false, now)
        {
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
        }
        Ok(Flow::Continue)
    }

    /// Handles an inbound `KademliaFindNodeReply`, advancing iterative `alpha = 3` Kademlia
    /// lookups and admitting routable peers into candidate discovery (`[S3-02]`, `[S3-09]`).
    pub(super) fn on_kademlia_find_node_reply(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::KademliaFindNodeReply {
            query_id,
            closest_peers,
            ..
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let Some(responder) = self.sessions.get(&src).map(|p| p.address) else {
            return Ok(Flow::Continue);
        };
        let now = Instant::now();
        for peer_desc in &closest_peers {
            self.consider_kademlia_peer_candidate(src, peer_desc.socket_addr, false);
        }
        let (next_rpcs, _done) =
            self.kademlia_driver
                .on_find_node_reply(query_id, responder, closest_peers, now);
        self.dispatch_kademlia_rpcs(next_rpcs);
        Ok(Flow::Continue)
    }

    /// Stores a cryptographically signed [`PeerEndpointRecord`] published to the local Kademlia
    /// DHT (`[S3-02]`, `[S3-09]`).
    pub(super) fn on_publish_peer_endpoint(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::PublishPeerEndpoint { record } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if !self.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        let target_addr = record.address;
        if self.endpoint_store.put(record.clone(), now) {
            // If this record belongs to an active committee member, immediately prioritize dialing
            // its verified direct endpoint for committee full-mesh convergence (`[S3-02]`).
            if self
                .committee
                .as_ref()
                .is_some_and(|c| c.get_member(&target_addr).is_some())
            {
                self.committee_endpoints.insert(target_addr, record.clone());
                self.dial_committee_endpoint_record(&record);
            }
        }
        Ok(Flow::Continue)
    }

    /// Answers an inbound `LookupPeerEndpoint` Kademlia DHT query (`[S3-02]`).
    pub(super) fn on_lookup_peer_endpoint(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::LookupPeerEndpoint { query_id, target } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if !self.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        let reply = self
            .endpoint_store
            .handle_lookup(query_id, target, &self.dht, now);
        if self
            .p2p_request_budget
            .allow_response_bytes(src, reply.encoded_size_hint(), false, now)
        {
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
        }
        Ok(Flow::Continue)
    }

    /// Processes an inbound `PeerEndpointRecordReply`, advancing iterative lookup or dialing a
    /// resolved committee member directly into priority committee slots (`[S3-02]`).
    pub(super) fn on_peer_endpoint_record_reply(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::PeerEndpointRecordReply {
            query_id,
            record,
            closer_peers,
            ..
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let Some(responder) = self.sessions.get(&src).map(|p| p.address) else {
            return Ok(Flow::Continue);
        };
        let now = Instant::now();
        for peer_desc in &closer_peers {
            self.consider_kademlia_peer_candidate(src, peer_desc.socket_addr, false);
        }
        let (next_rpcs, done) = self.kademlia_driver.on_endpoint_record_reply(
            query_id,
            responder,
            record,
            closer_peers,
            now,
        );
        self.dispatch_kademlia_rpcs(next_rpcs);
        if let Some(res) = done
            && let Some(rec) = res.endpoint_record
        {
            self.endpoint_store.put(rec.clone(), now);
            if self
                .committee
                .as_ref()
                .is_some_and(|c| c.get_member(&rec.address).is_some())
            {
                self.committee_endpoints.insert(rec.address, rec.clone());
                self.dial_committee_endpoint_record(&rec);
            }
        }
        Ok(Flow::Continue)
    }

    /// Processes an inbound `P2pMessage::HolePunchRelay` (`[S3-09]`, `[S3-10]`): either acts as
    /// rendezvous/circuit-relay coordinator when `target != self.local_address`, or executes a
    /// received coordinated hole-punch plan / handles circuit-relayed payload when addressed to us.
    pub(super) fn on_hole_punch_relay(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let now = Instant::now();
        if !self.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        let Some(sender_addr) = self.sessions.get(&src).map(|p| p.address) else {
            return Ok(Flow::Continue);
        };
        if let P2pMessage::HolePunchRelay {
            target,
            is_circuit_data,
            ref payload,
            ..
        } = msg
            && target == self.local_address
        {
            if !is_circuit_data && let Some(plan) = HolePunchPlan::decode(payload) {
                let canon_target = xcr_p2p::canonical_peer_addr(plan.target_external_addr);
                if self.endpoint.can_dial(&canon_target) {
                    self.pending_hole_punch_plans
                        .insert(canon_target, (plan, now));
                    let _ = plan.execute_punch(&mut self.endpoint, &self.local_address);
                }
            }
            return Ok(Flow::Continue);
        }

        match self
            .hole_punch_relay
            .handle_relay_message(sender_addr, src, &msg, now)
        {
            xcr_p2p::RelayForwardAction::HolePunchCoordinate {
                to_initiator: (init_sock, init_msg),
                to_target: (targ_sock, targ_msg),
            } => {
                let total = init_msg
                    .encoded_size_hint()
                    .saturating_add(targ_msg.encoded_size_hint());
                if self
                    .p2p_request_budget
                    .allow_response_bytes(src, total, false, now)
                {
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        init_sock,
                        &init_msg,
                    );
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        targ_sock,
                        &targ_msg,
                    );
                }
            }
            xcr_p2p::RelayForwardAction::ForwardCircuitData { to_addr, message } => {
                if self.p2p_request_budget.allow_response_bytes(
                    src,
                    message.encoded_size_hint(),
                    false,
                    now,
                ) {
                    let _ =
                        send_encrypted(&mut self.endpoint, &mut self.sessions, to_addr, &message);
                }
            }
            xcr_p2p::RelayForwardAction::Denied(_) => {}
        }
        Ok(Flow::Continue)
    }

    fn consider_kademlia_peer_candidate(
        &mut self,
        src: SocketAddr,
        candidate: SocketAddr,
        is_committee: bool,
    ) {
        let canon = xcr_p2p::canonical_peer_addr(candidate);
        if canon == self.actual_bind || !self.endpoint.can_dial(&canon) {
            return;
        }
        let ssrf_safe = self.cfg.network == NetworkProfile::LocalDevnet
            || ((!canon.ip().is_loopback() || src.ip().is_loopback())
                && (!xcr_p2p::is_public_ip(&src.ip()) || xcr_p2p::is_public_ip(&canon.ip())));
        if !ssrf_safe {
            return;
        }
        if (is_committee || self.known_targets.len() < MAX_KNOWN_TARGETS)
            && (is_committee
                || (peer_subnet_admission_allowed(
                    canon,
                    &self.known_targets,
                    &self.cfg.seed_peers,
                ) && peer_subnet_admission_allowed(
                    canon,
                    self.sessions.keys(),
                    &self.cfg.seed_peers,
                )))
        {
            self.known_targets.insert(canon);
        }
    }

    fn dispatch_kademlia_rpcs(&mut self, rpcs: Vec<xcr_p2p::OutboundKademliaRpc>) {
        for rpc in rpcs {
            let sock = xcr_p2p::canonical_peer_addr(rpc.to_peer.socket_addr);
            if self.sessions.get(&sock).is_some_and(|p| p.hello.is_some()) {
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, sock, &rpc.message);
            } else if sock != self.actual_bind
                && self.endpoint.can_dial(&sock)
                && self.known_targets.len() < MAX_KNOWN_TARGETS
            {
                self.known_targets.insert(sock);
            }
        }
    }

    /// Dials a verified committee member's signed [`PeerEndpointRecord`] directly into
    /// priority-protected committee slots (`[S3-02]`).
    fn dial_committee_endpoint_record(&mut self, record: &xcr_p2p::PeerEndpointRecord) {
        if record.address == self.local_address {
            return;
        }
        if self
            .sessions
            .values()
            .any(|p| p.address == record.address && p.hello.is_some())
        {
            return;
        }
        for &raw_addr in &record.direct_addrs {
            let addr = xcr_p2p::canonical_peer_addr(raw_addr);
            if addr == self.actual_bind || !self.endpoint.can_dial(&addr) {
                continue;
            }
            self.endpoint.set_peer_committee(addr, true);
            self.known_targets.insert(addr);
            if !self.sessions.contains_key(&addr) && !self.pending_handshakes.contains_key(&addr) {
                let _ = initiate_handshake(
                    &mut self.endpoint,
                    &self.identity,
                    self.inbound_handshakes.network_id(),
                    addr,
                    &mut self.pending_handshakes,
                    &mut self.handshake_counter,
                );
            }
            break;
        }
    }

    /// Publishes this node's signed [`PeerEndpointRecord`] when on the active committee (or every
    /// 60s), resolves missing committee member endpoints via iterative XCR Kademlia, prunes stale
    /// K-buckets, and refreshes committee priority queues (`[S3-02]`, `[S3-09]`, `[S3-14]`).
    pub(super) fn tend_committee_kademlia_mesh(&mut self) {
        let now = Instant::now();
        // 1. Poll iterative Kademlia query timeouts & prune unresponsive peers from K-buckets.
        let (retry_rpcs, finished) = self.kademlia_driver.poll_timeouts(now, &mut self.dht);
        self.dispatch_kademlia_rpcs(retry_rpcs);
        for res in finished {
            if let Some(rec) = res.endpoint_record {
                self.endpoint_store.put(rec.clone(), now);
                if self
                    .committee
                    .as_ref()
                    .is_some_and(|c| c.get_member(&rec.address).is_some())
                {
                    self.committee_endpoints.insert(rec.address, rec.clone());
                    self.dial_committee_endpoint_record(&rec);
                }
            }
        }
        let _ = self.dht.prune_if_due(
            now,
            &mut self.last_kademlia_prune,
            xcr_p2p::K_BUCKET_PRUNE_INTERVAL,
        );
        self.endpoint_store.prune_expired(now);

        if self.sessions.is_empty() {
            return;
        }

        // 2. Periodically publish our signed `PeerEndpointRecord` so committee peers find us in
        // O(log N) Kademlia hops.
        let am_committee = self
            .committee
            .as_ref()
            .is_some_and(|c| c.get_member(&self.local_address).is_some());
        let publish_interval = if am_committee {
            Duration::from_secs(15)
        } else {
            Duration::from_secs(60)
        };
        let publish_due = self
            .last_endpoint_publish
            .is_none_or(|t| now.saturating_duration_since(t) >= publish_interval);
        if publish_due {
            let mut direct_addrs = Vec::new();
            let (nat_kind, ext_opt) = match self.nat_detector.classify() {
                xcr_p2p::NatTopology::PublicDirect(a) => (1u8, Some(a)),
                xcr_p2p::NatTopology::EndpointIndependentCone {
                    external_mapped, ..
                } => (2u8, Some(external_mapped)),
                xcr_p2p::NatTopology::SymmetricNatRelayRequired { .. } => (3u8, None),
                xcr_p2p::NatTopology::Unknown => (0u8, None),
            };
            if let Some(ext) = ext_opt {
                let canon = xcr_p2p::canonical_peer_addr(ext);
                if canon.port() != 0 {
                    direct_addrs.push(canon);
                }
            }
            if direct_addrs.is_empty() && self.actual_bind.port() != 0 {
                let canon = xcr_p2p::canonical_peer_addr(self.actual_bind);
                if self.cfg.network == NetworkProfile::LocalDevnet
                    || xcr_p2p::is_public_ip(&canon.ip())
                {
                    direct_addrs.push(canon);
                }
            }
            let relay_peers: Vec<Address> = self
                .sessions
                .iter()
                .filter(|(sock, p)| {
                    p.hello.is_some()
                        && (self.cfg.network == NetworkProfile::LocalDevnet
                            || xcr_p2p::is_public_ip(&sock.ip()))
                })
                .map(|(_, p)| p.address)
                .take(xcr_wire_protocol::p2p::MAX_PEER_ENDPOINT_RELAYS)
                .collect();
            if !direct_addrs.is_empty() || !relay_peers.is_empty() {
                self.endpoint_publish_seq = self.endpoint_publish_seq.saturating_add(1);
                let mut record = xcr_p2p::PeerEndpointRecord {
                    address: self.local_address,
                    epoch: self.active_epoch,
                    seq: self.endpoint_publish_seq,
                    nat_kind,
                    direct_addrs,
                    relay_peers,
                    public_key: self.local_val_pk,
                    signature: Vec::new(),
                };
                if record.sign(self.identity.validator_keypair_mut()) {
                    self.last_endpoint_publish = Some(now);
                    self.endpoint_store.put(record.clone(), now);
                    let targets: Vec<SocketAddr> = self
                        .dht
                        .closest_peers(&self.local_address, 8)
                        .into_iter()
                        .map(|d| d.socket_addr)
                        .filter(|s| self.sessions.get(s).is_some_and(|p| p.hello.is_some()))
                        .collect();
                    let msg = P2pMessage::PublishPeerEndpoint { record };
                    if targets.is_empty() {
                        let fallback: Vec<SocketAddr> = self
                            .sessions
                            .iter()
                            .filter(|(_, p)| p.hello.is_some())
                            .map(|(&s, _)| s)
                            .take(4)
                            .collect();
                        broadcast_encrypted_to_targets(
                            &mut self.endpoint,
                            &mut self.sessions,
                            &fallback,
                            &msg,
                        );
                    } else {
                        broadcast_encrypted_to_targets(
                            &mut self.endpoint,
                            &mut self.sessions,
                            &targets,
                            &msg,
                        );
                    }
                }
            }
        }

        // 3. Look up & dial missing committee members every 2s via Kademlia `LookupPeerEndpoint`
        // so active committee members converge to a full-mesh directly on priority slots (`[S3-02]`).
        if now.saturating_duration_since(self.last_committee_lookup) >= Duration::from_secs(2) {
            self.last_committee_lookup = now;
            self.sync_committee_transport_priority();
            let missing_members: Vec<Address> = self
                .committee
                .as_ref()
                .map(|c| {
                    c.members()
                        .iter()
                        .map(|m| m.address)
                        .filter(|addr| {
                            *addr != self.local_address
                                && !self
                                    .sessions
                                    .values()
                                    .any(|p| p.address == *addr && p.hello.is_some())
                        })
                        .take(4)
                        .collect()
                })
                .unwrap_or_default();
            for member in missing_members {
                if let Some(rec) = self.endpoint_store.get(&member, now).cloned() {
                    self.committee_endpoints.insert(member, rec.clone());
                    self.dial_committee_endpoint_record(&rec);
                    continue;
                }
                let mut seeds = self.dht.closest_peers(&member, xcr_p2p::KADEMLIA_K);
                if seeds.is_empty() {
                    seeds = self
                        .sessions
                        .iter()
                        .filter(|(_, p)| p.hello.is_some())
                        .map(|(&sock, p)| PeerDescriptor::new(p.address, p.static_x25519, sock))
                        .take(xcr_p2p::KADEMLIA_ALPHA)
                        .collect();
                }
                let (_qid, rpcs) = self
                    .kademlia_driver
                    .start_lookup_endpoint(member, seeds, now);
                self.dispatch_kademlia_rpcs(rpcs);
            }

            // Refresh at most 1 stale Kademlia routing bucket per maintenance cycle (`[S3-09]`).
            let stale_buckets = self.dht.stale_buckets_to_refresh(
                now,
                &self.kademlia_bucket_refreshed,
                xcr_p2p::K_BUCKET_REFRESH_INTERVAL,
            );
            if let Some(&bucket_idx) = stale_buckets.first() {
                self.kademlia_bucket_refreshed[bucket_idx] = Some(now);
                let mut target_bytes = self.local_address.0;
                let byte_pos = bucket_idx / 8;
                let bit_pos = 7 - (bucket_idx % 8);
                if byte_pos < 32 {
                    target_bytes[byte_pos] ^= 1u8 << bit_pos;
                }
                let target = Address::from_bytes(target_bytes);
                let seeds = self.dht.closest_peers(&target, xcr_p2p::KADEMLIA_K);
                let (_qid, rpcs) = self.kademlia_driver.start_find_node(target, seeds, now);
                self.dispatch_kademlia_rpcs(rpcs);
            }
        }
    }
}

#[cfg(test)]
mod session_reservation_tests {
    use super::*;

    fn synthetic_peer(seed: u32, outbound: bool, last_heard: Instant) -> EstablishedPeer {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&seed.to_le_bytes());
        EstablishedPeer {
            address: Address::from_bytes(id),
            static_x25519: id,
            cipher: SessionCipher::new(Hash32::from_bytes(id), [1u8; 32], [2u8; 32]),
            last_heard,
            hello: Some((1, 1, 1)),
            hello_sent: true,
            hello_sent_at: last_heard,
            since: last_heard,
            outbound,
        }
    }

    fn distinct_subnet_addr(idx: u32) -> SocketAddr {
        // Distinct `/32` buckets inside RFC 4193 private IPv6 ULA space (`fd00::/8`), giving
        // 65,536 independent `IpSubnetBucket::V6Slash32` buckets with zero public IPv4 literals.
        SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                0xfd00,
                (idx & 0xffff) as u16,
                0,
                0,
                0,
                0,
                0,
                1,
            )),
            9730,
        )
    }

    /// Proves H-4 outbound session reservation: an inbound connection flood can NEVER consume
    /// the reserved 25% (`OUTBOUND_SESSION_RESERVE = 512`) outbound slots or evict outbound peers,
    /// while outbound dials freely fill all reserved slots up to `MAX_ESTABLISHED_SESSIONS = 2,048`.
    #[test]
    fn inbound_flood_preserves_25_percent_outbound_session_reserve() {
        let dir =
            std::env::temp_dir().join(format!("xcr_h4_outbound_reserve_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut node = build_mesh_node_state(
            MeshPeerConfig {
                network: NetworkProfile::LocalDevnet,
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                data_dir: dir.clone(),
                seed_peers: Vec::new(),
                min_quorum_peers: 1,
                epoch_interval: Duration::from_secs(60),
                rules: None,
            },
            None,
        )
        .unwrap();

        assert_eq!(OUTBOUND_SESSION_RESERVE, MAX_ESTABLISHED_SESSIONS / 4);
        assert_eq!(
            MAX_INBOUND_SESSIONS,
            MAX_ESTABLISHED_SESSIONS - OUTBOUND_SESSION_RESERVE
        );

        let base_time = Instant::now();
        // 1. Flood `MAX_INBOUND_SESSIONS + 25` inbound sessions across distinct `/16` subnets.
        for i in 0..(MAX_INBOUND_SESSIONS as u32 + 25) {
            let addr = distinct_subnet_addr(i);
            let peer = synthetic_peer(
                i + 1,
                false,
                base_time + Duration::from_micros(u64::from(i)),
            );
            assert!(node.admit_established_session(addr, peer));
        }
        let inbound_after_flood = node.sessions.values().filter(|p| !p.outbound).count();
        assert_eq!(
            inbound_after_flood, MAX_INBOUND_SESSIONS,
            "inbound flood must cap strictly at MAX_INBOUND_SESSIONS ({MAX_INBOUND_SESSIONS})"
        );
        assert_eq!(node.sessions.len(), MAX_INBOUND_SESSIONS);

        // 2. Now admit `OUTBOUND_SESSION_RESERVE` outbound sessions: every single one must fit
        // into the reserved 25% slots without evicting any outbound peer.
        let out_base = 10_000u32;
        for i in 0..(OUTBOUND_SESSION_RESERVE as u32) {
            let addr = distinct_subnet_addr(out_base + i);
            let peer = synthetic_peer(
                out_base + i + 1,
                true,
                base_time + Duration::from_millis(10) + Duration::from_micros(u64::from(i)),
            );
            assert!(
                node.admit_established_session(addr, peer),
                "outbound peer {i} must be admitted into reserved 25% slots"
            );
        }
        let outbound_count = node.sessions.values().filter(|p| p.outbound).count();
        let inbound_count = node.sessions.values().filter(|p| !p.outbound).count();
        assert_eq!(outbound_count, OUTBOUND_SESSION_RESERVE);
        assert_eq!(inbound_count, MAX_INBOUND_SESSIONS);
        assert_eq!(node.sessions.len(), MAX_ESTABLISHED_SESSIONS);

        // 3. Another inbound flooder at full capacity must ONLY evict inbound peers and NEVER
        // reduce the reserved outbound count!
        let extra_addr = distinct_subnet_addr(20_000);
        let extra_inbound = synthetic_peer(99_999, false, base_time + Duration::from_secs(1));
        assert!(node.admit_established_session(extra_addr, extra_inbound));
        assert_eq!(
            node.sessions.values().filter(|p| p.outbound).count(),
            OUTBOUND_SESSION_RESERVE,
            "inbound arrival must never evict outbound sessions"
        );
        assert_eq!(
            node.sessions.values().filter(|p| !p.outbound).count(),
            MAX_INBOUND_SESSIONS
        );

        drop(node);
        let _ = fs::remove_dir_all(&dir);
    }
}
