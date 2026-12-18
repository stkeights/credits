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
    /// (`<= 2,048`), per-IP (`<= 4`), and per-subnet (`/16` IPv4 / `/48` IPv6
    /// `<= MAX_PEER_SESSIONS_PER_SUBNET`, `IFR-09`) bounds while deduplicating by `peer.address`
    /// and protecting `QuorumCommittee` members (`NODE-08`), and binds the secret `SessionCipher`
    /// fragment key on `self.endpoint` (`NODE-04`).
    pub(super) fn admit_established_session(
        &mut self,
        src: SocketAddr,
        peer: EstablishedPeer,
    ) -> bool {
        let src = xcr_p2p::canonical_peer_addr(src);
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

        // 2a. Enforce `/16` IPv4 (`+ ::ffff:`) and `/48` IPv6 cap (`MAX_PEER_SESSIONS_PER_SUBNET`,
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
                    self.endpoint.clear_peer_session(&evict);
                }
                if !peer_subnet_admission_allowed(src, self.sessions.keys(), &self.cfg.seed_peers) {
                    return false;
                }
            } else {
                return false;
            }
        }

        // 2b. Enforce per-IP limit on non-loopback unprotected sessions:
        if !src.ip().is_loopback() && !protected && !self.sessions.contains_key(&src) {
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
                    self.endpoint.clear_peer_session(&evict);
                } else {
                    return false;
                }
            }
        }

        // 3. Enforce global `MAX_ESTABLISHED_SESSIONS = 2_048`, never evicting protected committee peers:
        while !self.sessions.contains_key(&src) && self.sessions.len() >= MAX_ESTABLISHED_SESSIONS {
            let evict = self
                .sessions
                .iter()
                .filter(|(s, p)| {
                    p.address != peer_address && !self.is_protected_session_peer(s, &p.address)
                })
                .min_by_key(|(_, p)| (p.hello.is_some(), p.outbound, p.last_heard))
                .map(|(&s, _)| s);
            if let Some(victim) = evict {
                self.sessions.remove(&victim);
                self.endpoint.clear_peer_session(&victim);
            } else {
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
            if let Some(ref lan) = self.lan_beacon {
                let _ = lan.send_beacon();
                // The beacon MAC is an unkeyed hash and the beacon path has no per-node
                // key, so the port in the frame is not a dial target. Drain the socket only.
                let _ = lan.poll_discovered_peers();
            }
            if !self.sessions.is_empty() {
                self.last_peer_gossip = Instant::now();
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::DiscoverPing {
                        target: self.local_address,
                    },
                );
                if self.alt_transports.has_alt_drivers() {
                    let record_bytes = self.alt_transports.local_record_bytes();
                    if !record_bytes.is_empty() {
                        broadcast_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            None,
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

    /// A handshake packet: start, answer or complete an encrypted session.
    pub(super) fn on_handshake(&mut self, src: SocketAddr, frame: WireFrame) -> io::Result<Flow> {
        {
            let Some(hs) = P2pHandshakePacket::decode(&frame.payload) else {
                // The 53-byte probe is not a handshake flight. It carries no
                // return-routability cookie, so it does not authorize dialing `src`.
                self.remember_probe_source(src, &frame.payload);
                return Ok(Flow::Continue);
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
                                self.peers_seen.insert(remote_addr, Instant::now());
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
                    let finished = self
                        .pending_handshakes
                        .get(&src)
                        .map(|(init_state, _)| init_state.finish(&self.identity, &auth));
                    // A flight that isn't for our handshake changes nothing: the real one
                    // can still arrive.
                    if !matches!(finished, Some(Err(HandshakeAuthError::NotForThisHandshake))) {
                        self.pending_handshakes.remove(&src);
                    }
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
                            self.peers_seen.insert(remote_addr, Instant::now());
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
            chain_id_hash: hello_chain_id_hash(self.cfg.network.chain_id(), self.cfg.network.run()),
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
        if chain_id_hash != hello_chain_id_hash(self.cfg.network.chain_id(), self.cfg.network.run())
        {
            eprintln!(
                "[upgrade] {src} is on a different network (chain id mismatch); disconnecting"
            );
            self.sessions.remove(&src);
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
        let descriptor = PeerDescriptor {
            address: peer.address,
            static_x25519: peer.static_x25519,
            socket_addr: src,
        };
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
            if let Some(target_desc) = self.dht.get_peer(&target_peer)
                && let Some(caller_session) = self.sessions.get(&src)
            {
                let caller_desc = PeerDescriptor {
                    address: caller_session.address,
                    static_x25519: caller_session.static_x25519,
                    socket_addr: src,
                };
                let target_sock = target_desc.socket_addr;
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::HolePunchRendezvous { peer: target_desc },
                );
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    target_sock,
                    &P2pMessage::HolePunchRendezvous { peer: caller_desc },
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
}
