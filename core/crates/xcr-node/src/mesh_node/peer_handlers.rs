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
    /// Resolves the canonical consensus validator `Address` for an established peer (`CR-15`),
    /// consulting `self.peers.v4_validator_addrs` for post-lattice Handshake V4 sessions whose
    /// agile transport identity differs from their consensus validator identity.
    pub(super) fn effective_peer_validator_addr(
        &self,
        sock: SocketAddr,
        session: &EstablishedPeer,
    ) -> Address {
        let canon = xcr_p2p::canonical_peer_addr(sock);
        self.peers
            .v4_validator_addrs
            .get(&canon)
            .copied()
            .unwrap_or(session.address)
    }

    /// Returns whether the peer at `(sock, peer_id)` matches any member in `committee` (either
    /// directly via `peer_id` or via a verified Handshake V4 committee validator binding in
    /// `self.peers.v4_validator_addrs`, `RB3-MED-02`).
    pub(super) fn session_matches_committee(
        &self,
        sock: &SocketAddr,
        peer_id: &Address,
        committee: &QuorumCommittee,
    ) -> bool {
        if committee.get_member(peer_id).is_some() {
            return true;
        }
        let canon = xcr_p2p::canonical_peer_addr(*sock);
        self.peers
            .v4_validator_addrs
            .get(&canon)
            .is_some_and(|val_addr| committee.get_member(val_addr).is_some())
    }

    /// Resolves a verified consensus validator `Address` for a Handshake V4 peer, checking
    /// cryptographically verified `(static_x25519, agile_addr)` dual-key bindings first and
    /// falling back to any distinct DHT descriptor sharing the same Noise `static_x25519` key
    /// (`RB3-MED-02`, `C3`).
    pub(super) fn resolve_validator_addr_for_v4(
        &self,
        static_x25519: &[u8; 32],
        agile_addr: Address,
    ) -> Option<Address> {
        if let Some(&val_addr) = self
            .peers
            .verified_v4_bindings
            .get(&(*static_x25519, agile_addr))
        {
            return Some(val_addr);
        }
        self.peers
            .dht
            .all_peers()
            .into_iter()
            .find(|desc| desc.static_x25519 == *static_x25519 && desc.address != agile_addr)
            .map(|desc| desc.address)
    }

    /// Returns `true` when `sock` is actively suppressed as an alternate/NAT-reflexive socket
    /// for a peer that currently holds a healthy greeted session on another socket (`C3`).
    pub(super) fn is_suppressed_alt_socket(&self, sock: &SocketAddr, now: Instant) -> bool {
        let canon = xcr_p2p::canonical_peer_addr(*sock);
        let Some(&(peer_id, suppressed_at)) = self.peers.peer_alt_sockets.get(&canon) else {
            return false;
        };
        if now.saturating_duration_since(suppressed_at) >= ALT_SOCKET_SUPPRESS_TTL {
            return false;
        }
        self.peers.sessions.iter().any(|(&s, p)| {
            s != canon
                && p.address == peer_id
                && p.hello.is_some()
                && now.saturating_duration_since(p.last_heard) < SAME_ID_HEALTHY_WINDOW
        })
    }

    /// Records `sock` as a suppressed alternate socket for `peer_id` under LRU-bounded capacity
    /// [`MAX_ALT_SOCKET_ENTRIES`] (`C3`).
    pub(super) fn record_peer_alt_socket(
        &mut self,
        sock: SocketAddr,
        peer_id: Address,
        now: Instant,
    ) {
        let canon = xcr_p2p::canonical_peer_addr(sock);
        if !self.peers.peer_alt_sockets.contains_key(&canon)
            && self.peers.peer_alt_sockets.len() >= MAX_ALT_SOCKET_ENTRIES
        {
            self.peers
                .peer_alt_sockets
                .retain(|_, (_, at)| now.saturating_duration_since(*at) < ALT_SOCKET_SUPPRESS_TTL);
            if self.peers.peer_alt_sockets.len() >= MAX_ALT_SOCKET_ENTRIES
                && let Some(oldest) = self
                    .peers
                    .peer_alt_sockets
                    .iter()
                    .min_by_key(|(_, (_, at))| *at)
                    .map(|(&k, _)| k)
            {
                self.peers.peer_alt_sockets.remove(&oldest);
            }
        }
        self.peers.peer_alt_sockets.insert(canon, (peer_id, now));
    }

    /// Removes `sock` from `known_targets` unless it is a pinned anchor or configured seed peer
    /// (`C3`).
    pub(super) fn remove_non_pinned_target(&mut self, sock: SocketAddr) {
        let canon = xcr_p2p::canonical_peer_addr(sock);
        let pinned = self.peers.anchors.contains(&canon)
            || self
                .config
                .cfg
                .seed_peers
                .iter()
                .any(|&s| xcr_p2p::canonical_peer_addr(s) == canon);
        if !pinned {
            self.peers.known_targets.remove(&canon);
        }
    }

    /// Whether `peer_id` or `sock` belongs to an active/recent `QuorumCommittee` member, anchor,
    /// or configured seed peer protected against Sybil session eviction (`NODE-08`, `RB3-MED-02`).
    pub(super) fn is_protected_session_peer(&self, sock: &SocketAddr, peer_id: &Address) -> bool {
        self.consensus
            .committee
            .as_ref()
            .is_some_and(|c| self.session_matches_committee(sock, peer_id, c))
            || self
                .consensus
                .committee_history
                .iter()
                .any(|c| self.session_matches_committee(sock, peer_id, c))
            || self.peers.anchors.contains(sock)
            || self
                .config
                .cfg
                .seed_peers
                .iter()
                .any(|&s| xcr_p2p::canonical_peer_addr(s) == *sock)
    }

    /// Removes an established peer session and cleans up every associated transport, admission,
    /// gossip outbox, sketch, V4 validator mapping, and bundle-tracking table (`NODE-M2`).
    pub(super) fn remove_peer_session(&mut self, sock: SocketAddr) {
        let canon = xcr_p2p::canonical_peer_addr(sock);
        if let Some(removed) = self.peers.sessions.remove(&sock) {
            self.peers.telemetry_flow.retire_peer(&removed.telemetry);
            self.peers
                .hole_punch_relay
                .unregister_peer(&removed.address);
            self.peers
                .peer_alt_sockets
                .retain(|_, (id, _)| *id != removed.address);
        }
        self.peers.v4_validator_addrs.remove(&canon);
        self.peers.peer_admission.remove_peer(sock);
        self.peers.gossip_outbox.remove_peer(sock);
        self.peers.endpoint.clear_peer_session(&sock);
        self.peers.bundle_sent_to.remove(&sock);
        // [MD-13]: Evict disconnected peer from swarm release bitfield tracking so stale
        // bitfields never pin chunk scheduling or leak RAM across peer churn.
        self.updater.swarm_updater.on_peer_disconnected(sock);
    }

    /// Admits an authenticated `EstablishedPeer` into `self.sessions` under strict total
    /// (`<= 2,048`), outbound reservation (`25%` reserved for outbound so inbound floods never
    /// eclipse outbound connectivity, `H-4`), per-IP (`<= 4`), and unified `PeerAdmissionTable`
    /// per-subnet (`/24` IPv4 / `/32` IPv6 `<= MAX_PEER_SESSIONS_PER_SUBNET`, `NODE-H9`) bounds
    /// while deduplicating by `peer.address`, rotating keys via `Session::complete_rekey` when
    /// re-handshaking an existing peer (`10 F-04`), protecting `QuorumCommittee` members
    /// (`NODE-08`), and binding the secret session fragment key on `self.endpoint` (`NODE-04`).
    pub(super) fn admit_established_session(
        &mut self,
        src: SocketAddr,
        peer: EstablishedPeer,
    ) -> bool {
        let src = xcr_p2p::canonical_peer_addr(src);
        let now = Instant::now();
        let now_ms = self.elapsed_boot_ms();
        let direction = if peer.outbound {
            PeerDirection::Outbound
        } else {
            PeerDirection::Inbound
        };
        if self.peers.peer_admission.is_banned(src, now_ms)
            || self
                .peers
                .peer_admission
                .is_identity_banned(&Hash32(peer.address.0), now_ms)
        {
            return false;
        }
        let protected = self.is_protected_session_peer(&src, &peer.address);
        let is_committee_member = self
            .consensus
            .committee
            .as_ref()
            .is_some_and(|c| self.session_matches_committee(&src, &peer.address, c))
            || self
                .consensus
                .committee_history
                .iter()
                .any(|c| self.session_matches_committee(&src, &peer.address, c));
        let session_secret = *peer.session.session_id().as_bytes();
        let peer_address = peer.address;

        // Re-handshaking an already-established `(src, peer.address)` rotates AEAD key material
        // in place through `xcr_p2p::Session::complete_rekey_from_session` (`10 F-04`) without
        // disrupting admission counts or evicting peers.
        if let Some(existing) = self.peers.sessions.get_mut(&src)
            && existing.address == peer_address
        {
            // Fragment MAC directional keys (`i2r` / `r2i`) MUST match the direction of THIS
            // handshake (`peer.outbound`), NEVER the sticky `existing.outbound || peer.outbound`
            // admission preference: an opposite-direction re-handshake after peer restart or a
            // responder-initiated periodic rekey would otherwise derive identical TX/RX keys on
            // both peers and permanently blackhole all multi-fragment `XQF3` packets!
            let handshake_is_initiator = peer.outbound;
            let retain_outbound_pref = existing.outbound || handshake_is_initiator;
            if existing
                .session
                .complete_rekey_from_session(peer.session, now)
                .is_ok()
            {
                // S4-03 / CR-11: Preserve `existing.hello` when `peer_id` matches so seamless
                // proactive rekey never drops the peer out of ready/eligible traffic for a `Hello`
                // RTT, while unconditionally clearing `hello_sent` / `last_hello_sent` /
                // `bundle_sent_to` so a restarted peer on the same socket immediately receives our
                // `Hello`, `ValidatorKeyBundle`, and `SwarmBitfield` without a 10-minute blacklist!
                existing.last_heard = now;
                existing.outbound = retain_outbound_pref;
                existing.hello_sent = false;
                existing.last_hello_sent = None;
                existing.hello_sent_at = now;
                existing.since = now;
                self.peers.bundle_sent_to.remove(&src);
                self.peers.endpoint.set_peer_session_keys(
                    src,
                    session_secret,
                    handshake_is_initiator,
                );
                if protected {
                    self.peers.endpoint.set_peer_protected(src, true);
                }
                if is_committee_member {
                    self.peers.endpoint.set_peer_committee(src, true);
                }
                self.peers.dial_failures.remove(&src);
                return true;
            }
            return false;
        }

        // [C3]: If `peer_address` already holds a healthy greeted session on another socket,
        // suppress this alternate/NAT-reflexive socket instead of evicting the healthy session in
        // a ping-pong handshake storm.
        let has_healthy_other_socket = self.peers.sessions.iter().any(|(&s_addr, existing)| {
            s_addr != src
                && existing.address == peer_address
                && existing.hello.is_some()
                && now.saturating_duration_since(existing.last_heard) < SAME_ID_HEALTHY_WINDOW
        });
        if has_healthy_other_socket {
            self.record_peer_alt_socket(src, peer_address, now);
            self.remove_non_pinned_target(src);
            return false;
        }

        // [NODE-H9]: Plan all candidate evictions BEFORE mutating `self.sessions` or
        // `self.peer_admission` so a rejected handshake NEVER evicts an innocent existing peer!
        let mut planned_evictions: Vec<SocketAddr> = Vec::new();
        let already_in_sessions = self.peers.sessions.contains_key(&src);

        // 2a. Unified `/24` IPv4 (`+ ::ffff:`) and `/32` IPv6 cap (`MAX_PEER_SESSIONS_PER_SUBNET`).
        if !already_in_sessions
            && !peer_subnet_admission_allowed(
                src,
                self.peers.sessions.keys(),
                &self.config.cfg.seed_peers,
            )
        {
            if is_committee_member {
                let target_bucket = WireSubnetBucket::of_socket(src);
                let victim = self
                    .peers
                    .sessions
                    .iter()
                    .filter(|(s, p)| {
                        WireSubnetBucket::of_socket(**s) == target_bucket
                            && p.address != peer_address
                            && !self.is_protected_session_peer(s, &p.address)
                    })
                    .min_by_key(|(_, p)| (p.hello.is_some(), p.outbound, p.last_heard))
                    .map(|(&s, _)| s);
                if let Some(evict) = victim {
                    planned_evictions.push(evict);
                } else {
                    return false;
                }
            } else {
                return false;
            }
        }

        // 2b. Per-IP limit on non-loopback unprotected sessions (`C-5` strict loopback check):
        if !self.peers.endpoint.admin_received_on_loopback(src)
            && !protected
            && !already_in_sessions
        {
            let same_ip_count = self
                .peers
                .sessions
                .keys()
                .filter(|s| s.ip() == src.ip() && !planned_evictions.contains(s))
                .count();
            if same_ip_count >= MAX_SESSIONS_PER_IP {
                if !peer.outbound {
                    return false;
                }
                if let Some(evict) = self
                    .peers
                    .sessions
                    .iter()
                    .filter(|(s, p)| {
                        s.ip() == src.ip()
                            && !planned_evictions.contains(s)
                            && p.address != peer_address
                            && !self.is_protected_session_peer(s, &p.address)
                    })
                    .min_by_key(|(_, p)| (p.hello.is_some(), p.outbound, p.last_heard))
                    .map(|(&s, _)| s)
                {
                    planned_evictions.push(evict);
                } else {
                    return false;
                }
            }
        }

        // 2c. Reserve `OUTBOUND_SESSION_RESERVE` (25% of `MAX_ESTABLISHED_SESSIONS`) strictly for
        // outbound sessions so inbound connection floods can never consume 100% of slots (`H-4`).
        // Active committee peers are always exempt so 100% of active committee members can connect.
        if !peer.outbound && !already_in_sessions && !is_committee_member {
            let inbound_count = self
                .peers
                .sessions
                .iter()
                .filter(|(s, p)| !p.outbound && !planned_evictions.contains(s))
                .count();
            if inbound_count >= MAX_INBOUND_SESSIONS {
                let victim = self
                    .peers
                    .sessions
                    .iter()
                    .filter(|(s, p)| {
                        !p.outbound
                            && !planned_evictions.contains(s)
                            && p.address != peer_address
                            && !self.is_protected_session_peer(s, &p.address)
                    })
                    .min_by_key(|(_, p)| (p.hello.is_some(), p.last_heard))
                    .map(|(&s, _)| s);
                if let Some(evict) = victim {
                    planned_evictions.push(evict);
                } else {
                    return false;
                }
            }
        }

        // 3. Reserve dedicated session slots for 100% of active committee members: non-committee
        // peers are capped at `MAX_ESTABLISHED_SESSIONS - active_committee_size` (evicting only
        // unprotected non-committee peers), while active committee members can always claim a
        // slot by evicting any unprotected non-committee peer. Never evict an active committee
        // peer to admit a non-committee peer.
        let active_committee_reserved = self
            .consensus
            .committee
            .as_ref()
            .map_or(0, |c| c.members().len());
        let effective_session_limit = if is_committee_member {
            MAX_ESTABLISHED_SESSIONS
        } else {
            MAX_ESTABLISHED_SESSIONS.saturating_sub(active_committee_reserved)
        };
        while !already_in_sessions
            && self
                .peers
                .sessions
                .len()
                .saturating_sub(planned_evictions.len())
                >= effective_session_limit
        {
            let evict = self
                .peers
                .sessions
                .iter()
                .filter(|(s, p)| {
                    !planned_evictions.contains(s)
                        && p.address != peer_address
                        && !self.is_protected_session_peer(s, &p.address)
                        && (is_committee_member || peer.outbound || !p.outbound)
                })
                .min_by_key(|(_, p)| (p.outbound, p.hello.is_some(), p.last_heard))
                .map(|(&s, _)| s);
            if let Some(victim) = evict {
                planned_evictions.push(victim);
            } else {
                return false;
            }
        }

        for victim in &planned_evictions {
            if let Some(removed) = self.peers.sessions.remove(victim) {
                self.peers.telemetry_flow.retire_peer(&removed.telemetry);
            }
            self.peers
                .v4_validator_addrs
                .remove(&xcr_p2p::canonical_peer_addr(*victim));
            self.peers.peer_admission.remove_peer(*victim);
            self.peers.gossip_outbox.remove_peer(*victim);
            self.peers.endpoint.clear_peer_session(victim);
            self.peers.bundle_sent_to.remove(victim);
            self.updater.swarm_updater.on_peer_disconnected(*victim);
        }

        if !self.peers.sessions.contains_key(&src) {
            if protected {
                let _ = self.peers.peer_admission.try_admit(src, direction, now_ms);
            } else if self
                .peers
                .peer_admission
                .try_admit(src, direction, now_ms)
                .is_err()
            {
                return false;
            }
        }

        let is_outbound = peer.outbound;
        self.peers.sessions.insert(src, peer);
        self.peers
            .endpoint
            .set_peer_session_keys(src, session_secret, is_outbound);
        if protected {
            self.peers.endpoint.set_peer_protected(src, true);
        }
        if is_committee_member {
            self.peers.endpoint.set_peer_committee(src, true);
        }
        self.peers.dial_failures.remove(&src);

        // One identity, one socket: drop the previous stale/pre-hello sockets now that this one
        // is in the table, un-suppress `src`, and suppress the superseded old sockets (`C3`).
        self.peers.peer_alt_sockets.remove(&src);
        let stale_same_id: Vec<SocketAddr> = self
            .peers
            .sessions
            .iter()
            .filter(|(s_addr, existing)| **s_addr != src && existing.address == peer_address)
            .map(|(&s_addr, _)| s_addr)
            .collect();
        for old_sock in stale_same_id {
            if let Some(removed) = self.peers.sessions.remove(&old_sock) {
                self.peers.telemetry_flow.retire_peer(&removed.telemetry);
            }
            self.peers
                .v4_validator_addrs
                .remove(&xcr_p2p::canonical_peer_addr(old_sock));
            self.peers.peer_admission.remove_peer(old_sock);
            self.peers.gossip_outbox.remove_peer(old_sock);
            self.peers.endpoint.clear_peer_session(&old_sock);
            self.peers.bundle_sent_to.remove(&old_sock);
            self.updater.swarm_updater.on_peer_disconnected(old_sock);
            self.record_peer_alt_socket(old_sock, peer_address, now);
            self.remove_non_pinned_target(old_sock);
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
        self.peers
            .pending_hole_punch_plans
            .retain(|_, (_, created)| {
                now.saturating_duration_since(*created) < HOLE_PUNCH_PLAN_TTL
            });
        let canon_src = xcr_p2p::canonical_peer_addr(src);
        let Some((plan, _)) = self.peers.pending_hole_punch_plans.get(&canon_src).copied() else {
            return;
        };
        let Some((sender, nonce, _seq)) = HolePunchPlan::verify_probe_payload(
            payload,
            &self.identity.local_address,
            Some(plan.session_nonce),
        ) else {
            return;
        };
        if sender != plan.target_peer || nonce != plan.session_nonce {
            return;
        }
        self.peers.pending_hole_punch_plans.remove(&canon_src);
        if self.peers.known_targets.len() < MAX_KNOWN_TARGETS
            && peer_subnet_admission_allowed(
                canon_src,
                &self.peers.known_targets,
                &self.config.cfg.seed_peers,
            )
            && peer_subnet_admission_allowed(
                canon_src,
                self.peers.sessions.keys(),
                &self.config.cfg.seed_peers,
            )
        {
            self.peers.known_targets.insert(canon_src);
        }
    }

    /// Exchange LAN/DHT peers and re-gossip this epoch's shares every second.
    pub(super) fn gossip_peers(&mut self) -> io::Result<()> {
        if self.peers.last_peer_gossip.elapsed() >= Duration::from_millis(1_000) {
            let now_unix = current_unix_secs();
            let discovered_lan: Vec<SocketAddr> = if let Some(ref lan) = self.peers.lan_beacon {
                let _ = lan
                    .send_signed_beacon(self.identity.identity.validator_keypair_mut(), now_unix);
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
            if !self.peers.sessions.is_empty() {
                self.peers.last_peer_gossip = Instant::now();
                // C-2: Replace 1s global `DiscoverPing` fanout across all sessions with
                // randomized `1..=2` peers per tick so 2,048-peer nodes do not emit O(S)
                // discovery storms every second.
                const DISCOVER_PING_PEERS_PER_TICK: usize = 2;
                let mut ping_pool: Vec<SocketAddr> = self.peers.sessions.keys().copied().collect();
                xcr_p2p::wallet_peers::shuffle_addrs(&mut ping_pool);
                let ping_targets = &ping_pool[..ping_pool.len().min(DISCOVER_PING_PEERS_PER_TICK)];
                broadcast_encrypted_to_targets(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    ping_targets,
                    &P2pMessage::DiscoverPing {
                        target: self.identity.local_address,
                    },
                );
                if self.peers.alt_transports.has_alt_drivers() {
                    let record_bytes = self.peers.alt_transports.local_record_bytes();
                    if !record_bytes.is_empty() {
                        broadcast_encrypted_to_targets(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            ping_targets,
                            &P2pMessage::AnnounceTransportLocators { record_bytes },
                        );
                    }
                }
                self.ask_for_genesis_proof();
                if self.peers.sessions.len() <= xcr_p2p::EAGER_GOSSIP_FANOUT + 1 {
                    for sh in self.consensus.share_dag.shares() {
                        if let Some(&(val_pk, rew_pk)) = self.consensus.share_meta.get(&sh.author) {
                            broadcast_encrypted(
                                &mut self.peers.endpoint,
                                &mut self.peers.sessions,
                                None,
                                &P2pMessage::GossipShare {
                                    share: sh.clone(),
                                    author_pubkey: val_pk,
                                    reward_pubkey: rew_pk,
                                },
                            );
                        }
                    }
                }
                // Note (`NODE-H8`): on wide meshes (`sessions.len() > EAGER_GOSSIP_FANOUT + 1`),
                // `flush_gossip_sketches` in `share_gossip.rs` rotates IBLT/Minisketch summaries
                // across EVERY peer via `GossipSketchTracker::collect_due_sketches` without
                // redundant eager-peer duplicates.
            } else {
                self.peers.last_peer_gossip = Instant::now();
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
                    if !self.peers.endpoint.verify_cookie(src, &cookie)
                        || self.is_suppressed_alt_socket(&src, Instant::now())
                    {
                        return Ok(Flow::Continue);
                    }
                    // Both dialled at once: the side with the smaller fresh key stays the
                    // initiator, and so does a side that has already sent its proof.
                    if let Some((ours, _)) = self.peers.pending_handshakes.get(&src) {
                        if ours.answered() || *ours.ephemeral_pub() <= init_msg.ephemeral_pub {
                            return Ok(Flow::Continue);
                        }
                        self.peers.pending_handshakes.remove(&src);
                    }
                    self.peers.handshake_counter = self.peers.handshake_counter.wrapping_add(1);
                    let ent = domain_hash(
                        "XCR.MESH.HS_RESP.V1",
                        &[
                            &self.peers.handshake_counter.to_le_bytes(),
                            &xcr_crypto::os_random_32(),
                        ],
                    )
                    .0;
                    if let Some(resp_msg) = self.peers.inbound_handshakes.on_init(
                        &self.identity.identity,
                        src,
                        &init_msg,
                        &ent,
                        Instant::now(),
                    ) {
                        let reply_payload = P2pHandshakePacket::Resp(resp_msg).encode();
                        let _ = self.peers.endpoint.send_1rtt_raw(
                            src,
                            ChannelTag::P2pHandshake,
                            &reply_payload,
                        );
                    }
                }
                // Flight 2: the answer to a handshake we started. Prove who we are.
                P2pHandshakePacket::Resp(resp_msg) => {
                    if let Some((init_state, started)) = self.peers.pending_handshakes.get_mut(&src)
                        && let Some(auth) = init_state.answer(&self.identity.identity, &resp_msg)
                    {
                        *started = Instant::now();
                        let payload = P2pHandshakePacket::InitiatorAuth(auth).encode();
                        let _ = self.peers.endpoint.send_1rtt_raw(
                            src,
                            ChannelTag::P2pHandshake,
                            &payload,
                        );
                    }
                }
                // Flight 3: the initiator's proof. Only now is it a peer with a session.
                P2pHandshakePacket::InitiatorAuth(auth) => {
                    if let Some((cipher, reply, remote)) = self.peers.inbound_handshakes.on_auth(
                        &self.identity.identity,
                        src,
                        &auth,
                        Instant::now(),
                    ) {
                        let remote_addr = remote.address();
                        if remote_addr != self.identity.local_address {
                            self.peers.pending_handshakes.remove(&src);
                            let now = Instant::now();
                            let session_seed = *cipher.session_id.as_bytes();
                            let peer = EstablishedPeer {
                                address: remote_addr,
                                static_x25519: remote.static_pub,
                                session: xcr_p2p::Session::with_default_policy_jittered(
                                    cipher,
                                    now,
                                    session_seed,
                                ),
                                last_heard: now,
                                hello: None,
                                hello_sent: false,
                                hello_sent_at: now,
                                last_hello_sent: None,
                                since: now,
                                outbound: false,
                                v4_inbound_flight4_pending: false,
                                telemetry: PeerTelemetryState::default(),
                            };
                            let was_rekey = self
                                .peers
                                .sessions
                                .get(&xcr_p2p::canonical_peer_addr(src))
                                .is_some_and(|e| e.address == remote_addr);
                            if self.admit_established_session(src, peer) {
                                self.record_peer_seen(remote_addr, Instant::now());
                                self.peers.bundle_sent_to.remove(&src);
                                let reply_payload =
                                    P2pHandshakePacket::ResponderAuth(reply).encode();
                                let _ = self.peers.endpoint.send_1rtt_raw(
                                    src,
                                    ChannelTag::P2pHandshake,
                                    &reply_payload,
                                );
                                // [CR-11]: Immediately emit `Hello` on in-place rekey so a
                                // restarted initiator receives `Hello` right behind Flight 3.
                                if was_rekey {
                                    self.send_hello(src);
                                }
                            }
                        }
                    }
                }
                // Flight 4: the responder's proof, which completes a handshake we started.
                P2pHandshakePacket::ResponderAuth(auth) => {
                    // A flight that isn't for our handshake changes nothing: the real one
                    // can still arrive.
                    let matches = self
                        .peers
                        .pending_handshakes
                        .get(&src)
                        .is_some_and(|(init_state, _)| init_state.confirms(&auth));
                    let finished = if matches {
                        self.peers
                            .pending_handshakes
                            .remove(&src)
                            .map(|(init_state, _)| {
                                init_state.finish(&self.identity.identity, &auth)
                            })
                    } else {
                        None
                    };
                    if let Some(Ok((cipher, remote))) = finished
                        && remote.address() != self.identity.local_address
                    {
                        let remote_addr = remote.address();
                        self.peers.inbound_handshakes.forget(&src);
                        let now = Instant::now();
                        let session_seed = *cipher.session_id.as_bytes();
                        let peer = EstablishedPeer {
                            address: remote_addr,
                            static_x25519: remote.static_pub,
                            session: xcr_p2p::Session::with_default_policy_jittered(
                                cipher,
                                now,
                                session_seed,
                            ),
                            last_heard: now,
                            hello: None,
                            hello_sent: false,
                            hello_sent_at: now,
                            last_hello_sent: None,
                            since: now,
                            outbound: true,
                            v4_inbound_flight4_pending: false,
                            telemetry: PeerTelemetryState::default(),
                        };
                        if self.admit_established_session(src, peer) {
                            self.record_peer_seen(remote_addr, Instant::now());
                            self.send_hello(src);
                            let _ = send_encrypted(
                                &mut self.peers.endpoint,
                                &mut self.peers.sessions,
                                src,
                                &P2pMessage::DiscoverPing {
                                    target: self.identity.local_address,
                                },
                            );
                            let _ = send_encrypted(
                                &mut self.peers.endpoint,
                                &mut self.peers.sessions,
                                src,
                                &P2pMessage::ValidatorKeyBundle {
                                    bundle: self.identity.identity.validator_key_bundle().clone(),
                                },
                            );
                            self.peers.bundle_sent_to.insert(src);
                        }
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// Handles agile Handshake V4 (`SLH-DSA-256s` + versioned KEMs `ML-KEM-768`/`ML-KEM-1024`,
    /// `[E-04]`, `Item 10`) on the same `ChannelTag::P2pHandshake` wire channel alongside V3,
    /// supporting ALL 4 flights (`Init`, `Resp`, `InitiatorAuth`, `ResponderAuth`) using the
    /// node's configured suite-agile identity (`self.identity.agile_identity`).
    fn on_handshake_v4(
        &mut self,
        src: SocketAddr,
        pkt: xcr_p2p::HandshakePacketV4,
    ) -> io::Result<Flow> {
        self.on_handshake_v4_at(src, pkt, Instant::now())
    }

    pub(super) fn on_handshake_v4_at(
        &mut self,
        src: SocketAddr,
        pkt: xcr_p2p::HandshakePacketV4,
        now: Instant,
    ) -> io::Result<Flow> {
        let local_agile_addr = self.identity.agile_identity.address();
        match pkt {
            xcr_p2p::HandshakePacketV4::Init { cookie, init } => {
                if !self.peers.endpoint.verify_cookie(src, &cookie)
                    || self.is_suppressed_alt_socket(&src, now)
                {
                    return Ok(Flow::Continue);
                }
                // V3-parity simultaneous-open tie-breaker (`C3`, `MD-12`): the side with the
                // smaller fresh ephemeral X25519 key stays the initiator, and so does a side that
                // has already processed Flight 2 (`chosen_suite.is_some()` or answered V3).
                let canon_src = xcr_p2p::canonical_peer_addr(src);
                if let Some(ours) = self.peers.pending_handshakes_v4.get(&canon_src) {
                    if ours.chosen_suite.is_some()
                        || ours.state.is_none()
                        || ours.ephemeral_pub <= init.ephemeral_pub
                    {
                        return Ok(Flow::Continue);
                    }
                    self.peers.pending_handshakes_v4.remove(&canon_src);
                }
                if let Some((ours_v3, _)) = self.peers.pending_handshakes.get(&canon_src) {
                    if ours_v3.answered() || *ours_v3.ephemeral_pub() <= init.ephemeral_pub {
                        return Ok(Flow::Continue);
                    }
                    self.peers.pending_handshakes.remove(&canon_src);
                }
                self.peers.handshake_counter = self.peers.handshake_counter.wrapping_add(1);
                let ent = domain_hash(
                    "XCR.MESH.HS_RESP.V1",
                    &[
                        &self.peers.handshake_counter.to_le_bytes(),
                        &xcr_crypto::os_random_32(),
                    ],
                )
                .0;
                if let Some(resp) = self.peers.inbound_handshakes.on_init_v4(
                    &self.identity.agile_identity,
                    src,
                    &init,
                    &ent,
                    now,
                ) {
                    let payload = xcr_p2p::HandshakePacketV4::Resp(resp).encode();
                    let _ =
                        self.peers
                            .endpoint
                            .send_1rtt_raw(src, ChannelTag::P2pHandshake, &payload);
                }
            }
            // Flight 2 (outbound initiator): answer responder's `HandshakeRespV4` with our
            // `HandshakeAuthV4` (`SLH-DSA-256s` / `HybridMlDsa87` / `Hybrid65`).
            xcr_p2p::HandshakePacketV4::Resp(resp_msg) => {
                let canon_src = xcr_p2p::canonical_peer_addr(src);
                if let Some(pending) = self.peers.pending_handshakes_v4.get_mut(&canon_src)
                    && let Some(init_state) = pending.state.as_mut()
                    && let Some(auth) = init_state.answer(&self.identity.agile_identity, &resp_msg)
                {
                    pending.chosen_suite = Some(resp_msg.chosen_suite);
                    pending.started = now;
                    let payload = xcr_p2p::HandshakePacketV4::InitiatorAuth(auth).encode();
                    pending.last_flight_payload = payload.clone();
                    pending.last_sent = now;
                    pending.resends = 0;
                    let _ =
                        self.peers
                            .endpoint
                            .send_1rtt_raw(src, ChannelTag::P2pHandshake, &payload);
                }
            }
            // Flight 3 (inbound responder): verify initiator's `HandshakeAuthV4` and admit session.
            xcr_p2p::HandshakePacketV4::InitiatorAuth(auth) => {
                let canon_src = xcr_p2p::canonical_peer_addr(src);
                let mut auth_hash_in = Vec::with_capacity(auth.ciphertext.len() + 16);
                auth_hash_in.extend_from_slice(&auth.ciphertext);
                auth_hash_in.extend_from_slice(&auth.tag);
                let auth_digest = Hash32(xcr_crypto::sha3_256(&auth_hash_in));
                if let Some((cipher, reply, remote)) = self.peers.inbound_handshakes.on_auth_v4(
                    &self.identity.agile_identity,
                    src,
                    &auth,
                    now,
                ) {
                    let remote_addr = remote.address();
                    if remote_addr != self.identity.local_address && remote_addr != local_agile_addr
                    {
                        self.peers.pending_handshakes.remove(&src);
                        self.peers.pending_handshakes_v4.remove(&canon_src);
                        if let Some(val_addr) =
                            self.resolve_validator_addr_for_v4(&remote.static_pub, remote_addr)
                        {
                            self.peers.v4_validator_addrs.insert(canon_src, val_addr);
                        }
                        let session_now = Instant::now();
                        let session_seed = *cipher.session_id.as_bytes();
                        let peer = EstablishedPeer {
                            address: remote_addr,
                            static_x25519: remote.static_pub,
                            session: xcr_p2p::Session::with_default_policy_jittered(
                                cipher,
                                session_now,
                                session_seed,
                            ),
                            last_heard: session_now,
                            hello: None,
                            hello_sent: false,
                            hello_sent_at: session_now,
                            last_hello_sent: None,
                            since: session_now,
                            outbound: false,
                            v4_inbound_flight4_pending: true,
                            telemetry: PeerTelemetryState::default(),
                        };
                        let was_rekey = self
                            .peers
                            .sessions
                            .get(&canon_src)
                            .is_some_and(|e| e.address == remote_addr);
                        if self.admit_established_session(src, peer) {
                            self.record_peer_seen(remote_addr, session_now);
                            self.peers.bundle_sent_to.remove(&src);
                            let reply_payload =
                                xcr_p2p::HandshakePacketV4::ResponderAuth(reply).encode();
                            if !self.peers.v4_responder_auth_cache.contains_key(&canon_src)
                                && self.peers.v4_responder_auth_cache.len()
                                    >= peers::MAX_V4_RESPONDER_AUTH_CACHE
                                && let Some(oldest) = self
                                    .peers
                                    .v4_responder_auth_cache
                                    .iter()
                                    .min_by_key(|(_, e)| e.created_at)
                                    .map(|(&k, _)| k)
                            {
                                self.peers.v4_responder_auth_cache.remove(&oldest);
                            }
                            self.peers.v4_responder_auth_cache.insert(
                                canon_src,
                                peers::CachedV4ResponderAuth {
                                    auth_digest,
                                    reply_payload: reply_payload.clone(),
                                    created_at: now,
                                    last_sent: now,
                                    resends: 0,
                                },
                            );
                            let _ = self.peers.endpoint.send_1rtt_raw(
                                src,
                                ChannelTag::P2pHandshake,
                                &reply_payload,
                            );
                            if was_rekey {
                                self.send_hello(src);
                            }
                        } else {
                            self.peers.v4_validator_addrs.remove(&canon_src);
                        }
                    }
                } else if let Some(cached) = self.peers.v4_responder_auth_cache.get_mut(&canon_src)
                    && cached.auth_digest == auth_digest
                    && now.saturating_duration_since(cached.created_at)
                        < xcr_p2p::INBOUND_HANDSHAKE_TTL_SLH_DSA
                    && cached.resends < peers::MAX_V4_FLIGHT_RESENDS
                    && now.saturating_duration_since(cached.last_sent)
                        >= peers::V4_RESPONDER_AUTH_RESEND_INTERVAL
                {
                    cached.last_sent = now;
                    cached.resends = cached.resends.saturating_add(1);
                    let reply_payload = cached.reply_payload.clone();
                    let _ = self.peers.endpoint.send_1rtt_raw(
                        src,
                        ChannelTag::P2pHandshake,
                        &reply_payload,
                    );
                }
            }
            // Flight 4 (outbound initiator): pre-validate `ResponderAuth` suite length, readiness,
            // and non-zero AEAD tag BEFORE consuming `pending_handshakes_v4` (`RB3-MED-02`), so
            // single-packet UDP spoofs, premature Flight-4s, wrong-suite packets, and zero-tag
            // junk NEVER abort an active outbound V4 handshake. If a full-size exact-suite spoofed
            // packet still consumes `InitiatorHandshakeV4::finish` (`NotForThisHandshake`),
            // immediately re-initiate a bounded fresh V4 handshake (up to
            // `MAX_V4_INVALID_AUTH_RETRIES`) without ever downgrading to V3.
            xcr_p2p::HandshakePacketV4::ResponderAuth(auth) => {
                let canon_src = xcr_p2p::canonical_peer_addr(src);
                let (init_state, prev_retries) = {
                    let Some(pending) = self.peers.pending_handshakes_v4.get_mut(&canon_src) else {
                        return Ok(Flow::Continue);
                    };
                    let Some(chosen_suite) = pending.chosen_suite else {
                        return Ok(Flow::Continue);
                    };
                    let min_ct_len = min_v4_auth_ciphertext_len(chosen_suite);
                    if auth.ciphertext.len() < min_ct_len
                        || auth.ciphertext.len() > xcr_crypto::HandshakeAuthV4::MAX_WIRE_LEN
                        || auth.tag == [0u8; 16]
                    {
                        return Ok(Flow::Continue);
                    }
                    let Some(st) = pending.state.take() else {
                        return Ok(Flow::Continue);
                    };
                    (st, pending.invalid_auth_attempts)
                };
                match init_state.finish(&self.identity.agile_identity, &auth) {
                    Ok((cipher, remote)) => {
                        self.peers.pending_handshakes_v4.remove(&canon_src);
                        if remote.address() != self.identity.local_address
                            && remote.address() != local_agile_addr
                        {
                            let remote_addr = remote.address();
                            self.peers.inbound_handshakes.forget(&src);
                            if let Some(val_addr) =
                                self.resolve_validator_addr_for_v4(&remote.static_pub, remote_addr)
                            {
                                self.peers.v4_validator_addrs.insert(canon_src, val_addr);
                            }
                            let session_now = Instant::now();
                            let session_seed = *cipher.session_id.as_bytes();
                            let peer = EstablishedPeer {
                                address: remote_addr,
                                static_x25519: remote.static_pub,
                                session: xcr_p2p::Session::with_default_policy_jittered(
                                    cipher,
                                    session_now,
                                    session_seed,
                                ),
                                last_heard: session_now,
                                hello: None,
                                hello_sent: false,
                                hello_sent_at: session_now,
                                last_hello_sent: None,
                                since: session_now,
                                outbound: true,
                                v4_inbound_flight4_pending: false,
                                telemetry: PeerTelemetryState::default(),
                            };
                            if self.admit_established_session(src, peer) {
                                self.record_peer_seen(remote_addr, session_now);
                                self.send_hello(src);
                                let _ = send_encrypted(
                                    &mut self.peers.endpoint,
                                    &mut self.peers.sessions,
                                    src,
                                    &P2pMessage::DiscoverPing {
                                        target: self.identity.local_address,
                                    },
                                );
                                let _ = send_encrypted(
                                    &mut self.peers.endpoint,
                                    &mut self.peers.sessions,
                                    src,
                                    &P2pMessage::ValidatorKeyBundle {
                                        bundle: self
                                            .identity
                                            .identity
                                            .validator_key_bundle()
                                            .clone(),
                                    },
                                );
                                self.peers.bundle_sent_to.insert(src);
                            } else {
                                self.peers.v4_validator_addrs.remove(&canon_src);
                            }
                        }
                    }
                    Err(xcr_crypto::HandshakeAuthError::NotForThisHandshake) => {
                        self.peers.pending_handshakes_v4.remove(&canon_src);
                        let next_retries = prev_retries.saturating_add(1);
                        if next_retries < MAX_V4_INVALID_AUTH_RETRIES {
                            let net_id = self.peers.inbound_handshakes.network_id();
                            let _ = initiate_handshake_v4_with_retries(
                                &mut self.peers.endpoint,
                                &self.identity.agile_identity,
                                net_id,
                                canon_src,
                                &mut self.peers.pending_handshakes_v4,
                                &mut self.peers.handshake_counter,
                                next_retries,
                            );
                        }
                    }
                    Err(xcr_crypto::HandshakeAuthError::BadProof) => {
                        self.peers.pending_handshakes_v4.remove(&canon_src);
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// Sends our `Hello` on the session with `src`, once per session.
    pub(super) fn send_hello(&mut self, src: SocketAddr) {
        let Some(peer) = self.peers.sessions.get_mut(&src) else {
            return;
        };
        if std::mem::replace(&mut peer.hello_sent, true) {
            return;
        }
        let now = Instant::now();
        peer.hello_sent_at = now;
        peer.last_hello_sent = Some(now);
        let hello = P2pMessage::Hello {
            chain_id_hash: hello_chain_id_hash(
                self.config.cfg.network.chain_id(),
                self.config
                    .operational_pins
                    .network_run(self.config.cfg.network),
                &self.config.cfg.network.genesis_hash(),
            ),
            protocol_version: self
                .config
                .rules
                .rules_at(self.consensus.active_epoch)
                .version,
            max_known_version: self.config.rules.max_known_version(),
            build_number: xcr_primitives::BUILD_NUMBER,
            feature_bits: 0,
        };
        let _ = send_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            src,
            &hello,
        );
        // The replacement release policies first, so the peer can check a manifest signed by
        // the current policy.
        for manifest_text in self.updater.swarm_updater.authority_chain_texts() {
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                src,
                &P2pMessage::AnnounceNodeRelease { manifest_text },
            );
        }
        if let Some(manifest_text) = self.updater.swarm_updater.latest_manifest_text() {
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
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
                self.config.cfg.network.chain_id(),
                self.config
                    .operational_pins
                    .network_run(self.config.cfg.network),
                &self.config.cfg.network.genesis_hash(),
            )
        {
            crate::logging::log_event(
                crate::logging::LogLevel::Warn,
                "upgrade",
                &format!("{src} is on a different network (chain id mismatch); disconnecting"),
            );
            self.remove_peer_session(src);
            let now_ms = self.elapsed_boot_ms();
            let _ = self.peers.peer_admission.record_misbehavior(
                src,
                DEFAULT_BAN_SCORE_THRESHOLD,
                now_ms,
            );
            self.peers.known_targets.remove(&src);
            return Ok(Flow::Continue);
        }
        let Some(peer) = self.peers.sessions.get_mut(&src) else {
            return Ok(Flow::Continue);
        };
        let first = peer.hello.is_none();
        let needs_intro = first || !self.peers.bundle_sent_to.contains(&src);
        peer.hello = Some((protocol_version, max_known_version, build_number));
        peer.v4_inbound_flight4_pending = false;
        const HELLO_RESEND: Duration = Duration::from_millis(500);
        if needs_intro
            || !peer.hello_sent
            || peer.hello_sent_at.elapsed() >= HELLO_RESEND
            || peer
                .last_hello_sent
                .is_none_or(|t| t.elapsed() >= HELLO_RESEND)
        {
            // [CR-11] / [S4-03]: Always reply with our `Hello` when `!peer.hello_sent`, after
            // session rotation (`needs_intro`), or past the 500 ms resend guard so a restarted
            // peer re-handshaking on the same socket NEVER hits a 10-minute blacklist!
            peer.hello_sent = false;
        }
        // Same network and run: now it may be found, dialled again and synced from.
        let descriptor = PeerDescriptor::new(peer.address, peer.static_x25519, src);
        let inbound_public = !peer.outbound && xcr_p2p::is_public_ip(&src.ip());
        if inbound_public {
            self.peers.nat_detector.record_inbound_reachability(true);
        }
        let _ = self.peers.eclipse_pool.mark_tried(src);
        let peer_topo = if xcr_p2p::is_public_ip(&src.ip()) {
            xcr_p2p::NatTopology::PublicDirect(src)
        } else {
            xcr_p2p::NatTopology::EndpointIndependentCone {
                local_bind: src,
                external_mapped: src,
            }
        };
        self.peers
            .hole_punch_relay
            .register_peer(descriptor.clone(), peer_topo);
        let dht_addrs: Vec<SocketAddr> = self
            .peers
            .dht
            .all_peers()
            .into_iter()
            .map(|d| d.socket_addr)
            .collect();
        if self.peers.dht.get_peer(&descriptor.address).is_some()
            || peer_subnet_admission_allowed(src, &dht_addrs, &self.config.cfg.seed_peers)
        {
            self.peers.dht.upsert_peer(descriptor);
        }
        if self.peers.known_targets.len() < MAX_KNOWN_TARGETS
            && peer_subnet_admission_allowed(
                src,
                &self.peers.known_targets,
                &self.config.cfg.seed_peers,
            )
        {
            self.peers.known_targets.insert(src);
        }
        self.peers.hello_backoff.remove(&src);
        self.peers.dial_failures.remove(&src);
        self.peers
            .v4_responder_auth_cache
            .remove(&xcr_p2p::canonical_peer_addr(src));
        self.send_hello(src);
        self.flush_pending_dial_rpcs(src);
        if needs_intro {
            // Advertise our verified 32 KiB release swarm bitfields (`[S3-10]`, CW4b) so peers
            // immediately know which chunks we can seed without round-trip probing.
            for bitfield in self.updater.swarm_updater.local_swarm_bitfields() {
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    src,
                    &P2pMessage::SwarmBitfield { bitfield },
                );
            }
            // Reliably send our hybrid validator key bundle after `Hello` so jitter reordering
            // before `Hello` can never drop a committee member's bundle (`frames.rs` ignores
            // non-`Hello` frames until `Hello` arrives, leaving `ReliableGossip` unacked to retry).
            let our_bundle = P2pMessage::ValidatorKeyBundle {
                bundle: self.identity.identity.validator_key_bundle().clone(),
            };
            send_reliable_to_peers(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                &mut self.peers.gossip_outbox,
                &[src],
                &our_bundle,
            );
            self.peers.bundle_sent_to.insert(src);
            // [RB3-MED-02] / [RB5-MED-02]: When this node authenticates V4 transport with an agile
            // post-lattice identity (`SLH-DSA-256s` / `HybridMlDsa87`) whose address differs from
            // its consensus validator address, immediately send a validator-signed
            // `PeerEndpointRecord` carrying both any NAT-detected external socket address and
            // `self.peers.actual_bind` (deduped) so the remote peer grants full committee eviction
            // protection and priority queueing on this V4 session.
            if self.identity.agile_identity.address() != self.identity.local_address {
                self.publish_v4_validator_endpoint_to(&[src]);
            }
            let record_bytes = self.peers.alt_transports.local_record_bytes();
            if !record_bytes.is_empty() {
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    src,
                    &P2pMessage::AnnounceTransportLocators { record_bytes },
                );
            }
        }
        if self.peers.awaiting_initial_sync
            && self.peers.wan_sync.peer.is_none()
            && (!self.consensus.standby_locked || self.can_transitively_unlock_now())
        {
            self.peers.wan_sync.begin(src);
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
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
            .peers
            .last_upgrade_warning
            .is_some_and(|t| t.elapsed() < Duration::from_secs(600))
        {
            return;
        }
        let ours = self.config.rules.max_known_version();
        let announced: Vec<(u16, u16, u64)> = self
            .peers
            .sessions
            .values()
            .filter_map(|p| p.hello)
            .collect();
        let newer: Vec<&(u16, u16, u64)> =
            announced.iter().filter(|(_, max, _)| *max > ours).collect();
        let newest_peer_build = announced.iter().map(|(_, _, b)| *b).max().unwrap_or(0);
        let peers_ahead = announced
            .iter()
            .filter(|(_, _, b)| *b > xcr_primitives::BUILD_NUMBER)
            .count();
        let newest_release = self
            .updater
            .swarm_updater
            .status_snapshot(
                self.consensus.active_epoch,
                &self.config.rules,
                &announced,
            )
            .latest_seen_build;
        let release_ahead = newest_release > xcr_primitives::BUILD_NUMBER;
        let protocol_behind = !newer.is_empty() && newer.len() * 3 >= announced.len();
        if !protocol_behind && peers_ahead == 0 && !release_ahead {
            return;
        }
        let highest = newer.iter().map(|(_, max, _)| *max).max().unwrap_or(ours);
        let newest_build = newest_peer_build.max(newest_release);
        let message = if protocol_behind {
            format!(
                "UPGRADE REQUIRED: {} of {} peers run protocol version {highest} (build {newest_build}); this node knows up to version {ours} (build {}). Update before the upgrade activates or this node will stop following the network. See docs/UPGRADES.md.",
                newer.len(),
                announced.len(),
                xcr_primitives::BUILD_NUMBER,
            )
        } else {
            format!(
                "OUT OF DATE: this miner is build {}; newest build seen is {newest_build} ({peers_ahead} of {} connected peers). Update this miner and wallet. See docs/UPGRADES.md.",
                xcr_primitives::BUILD_NUMBER,
                announced.len(),
            )
        };
        crate::logging::log_event(crate::logging::LogLevel::Error, "upgrade", &message);
        self.peers.last_upgrade_warning = Some(Instant::now());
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
            let now = Instant::now();
            if let Some(peer) = self.peers.sessions.get_mut(&src)
                && let Some(sent_at) = peer.telemetry.last_ping_sent_at.take()
            {
                let sample_ms = u32::try_from(now.saturating_duration_since(sent_at).as_millis())
                    .unwrap_or(u32::MAX);
                peer.telemetry.rtt_ewma_ms = Some(local_telemetry::update_ewma_rtt(
                    peer.telemetry.rtt_ewma_ms,
                    sample_ms,
                ));
            }
            let ext_before = match self.peers.nat_detector.classify() {
                xcr_p2p::NatTopology::PublicDirect(a) => Some(xcr_p2p::canonical_peer_addr(a)),
                xcr_p2p::NatTopology::EndpointIndependentCone {
                    external_mapped, ..
                } => Some(xcr_p2p::canonical_peer_addr(external_mapped)),
                _ => None,
            };
            let _ = self
                .peers
                .nat_detector
                .record_observation(src, observed_caller_addr);
            let ext_after = match self.peers.nat_detector.classify() {
                xcr_p2p::NatTopology::PublicDirect(a) => Some(xcr_p2p::canonical_peer_addr(a)),
                xcr_p2p::NatTopology::EndpointIndependentCone {
                    external_mapped, ..
                } => Some(xcr_p2p::canonical_peer_addr(external_mapped)),
                _ => None,
            };
            if ext_after.is_some()
                && ext_after != ext_before
                && self.identity.agile_identity.address() != self.identity.local_address
            {
                let targets: Vec<SocketAddr> = self
                    .peers
                    .sessions
                    .iter()
                    .filter(|(_, p)| p.hello.is_some())
                    .map(|(&addr, _)| addr)
                    .collect();
                if !targets.is_empty() {
                    self.publish_v4_validator_endpoint_to(&targets);
                }
            }
            for peer_desc in closest_peers {
                if peer_desc.address != self.identity.local_address
                    && peer_desc.socket_addr != self.peers.actual_bind
                {
                    // A suggestion to dial, not yet a peer: it enters the routing table (and is
                    // passed on to others) only once it says `Hello` itself.
                    let canon = xcr_p2p::canonical_peer_addr(peer_desc.socket_addr);
                    // H-7: Reject un-dialable addresses, loopback from non-loopback peers, and
                    // non-public suggestions from public peers (unless LocalDevnet).
                    let ssrf_safe = self.config.cfg.network == NetworkProfile::LocalDevnet
                        || ((!canon.ip().is_loopback() || src.ip().is_loopback())
                            && (!xcr_p2p::is_public_ip(&src.ip())
                                || xcr_p2p::is_public_ip(&canon.ip())));
                    if self.peers.endpoint.can_dial(&canon)
                        && ssrf_safe
                        && self.peers.known_targets.len() < MAX_KNOWN_TARGETS
                        && peer_subnet_admission_allowed(
                            canon,
                            &self.peers.known_targets,
                            &self.config.cfg.seed_peers,
                        )
                        && peer_subnet_admission_allowed(
                            canon,
                            self.peers.sessions.keys(),
                            &self.config.cfg.seed_peers,
                        )
                    {
                        self.peers.known_targets.insert(canon);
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
            if !self.peers.p2p_request_budget.allow_request(src, now) {
                return Ok(Flow::Continue);
            }
            if let Some(target_desc) = self.peers.dht.get_peer(&target_peer)
                && let Some(caller_session) = self.peers.sessions.get(&src)
            {
                // [CR-15]: Use `effective_peer_validator_addr` so V4 peers with distinct agile/
                // validator identities advertise their canonical validator address in rendezvous.
                let caller_addr = self.effective_peer_validator_addr(src, caller_session);
                let caller_desc =
                    PeerDescriptor::new(caller_addr, caller_session.static_x25519, src);
                let target_sock = target_desc.socket_addr;
                let to_caller = P2pMessage::HolePunchRendezvous { peer: target_desc };
                let to_target = P2pMessage::HolePunchRendezvous { peer: caller_desc };
                let total_bytes = to_caller
                    .encoded_size_hint()
                    .saturating_add(to_target.encoded_size_hint());
                if !self
                    .peers
                    .p2p_request_budget
                    .allow_response_bytes(src, total_bytes, false, now)
                {
                    return Ok(Flow::Continue);
                }
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    src,
                    &to_caller,
                );
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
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
        self.peers
            .hole_punch_rendezvous_limits
            .retain(|_, (since, _)| {
                now.saturating_duration_since(*since) < Duration::from_secs(60)
            });
        if !self
            .peers
            .hole_punch_rendezvous_limits
            .contains_key(&canon_src)
            && self.peers.hole_punch_rendezvous_limits.len() >= MAX_RENDEZVOUS_RATE_ENTRIES
            && let Some(oldest) = self
                .peers
                .hole_punch_rendezvous_limits
                .iter()
                .min_by_key(|(_, (since, _))| *since)
                .map(|(k, _)| *k)
        {
            self.peers.hole_punch_rendezvous_limits.remove(&oldest);
        }
        let rl = self
            .peers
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
        let allowed_family = self.config.cfg.network == NetworkProfile::LocalDevnet
            || ((!addr.ip().is_loopback() || src.ip().is_loopback())
                && (!xcr_p2p::is_public_ip(&src.ip()) || xcr_p2p::is_public_ip(&addr.ip())));
        if peer.address != self.identity.local_address
            && addr != self.peers.actual_bind
            && self.peers.endpoint.can_dial(&addr)
            && allowed_family
            && peer_subnet_admission_allowed(
                addr,
                self.peers.sessions.keys(),
                &self.config.cfg.seed_peers,
            )
            && (self.peers.known_targets.contains(&addr)
                || (self.peers.known_targets.len() < MAX_KNOWN_TARGETS
                    && peer_subnet_admission_allowed(
                        addr,
                        &self.peers.known_targets,
                        &self.config.cfg.seed_peers,
                    )))
        {
            self.peers.known_targets.insert(addr);
            // C-5: Register a short-lived local `HolePunchPlan` with a shared session nonce
            // derived from the authenticated introducer + sorted peer pair + minute bucket so
            // only matching probes are accepted.
            let introducer_addr = self
                .peers
                .sessions
                .get(&canon_src)
                .map(|s| self.effective_peer_validator_addr(canon_src, s))
                .unwrap_or(Address::ZERO);
            let (lo, hi) = if self.identity.local_address.0 <= peer.address.0 {
                (self.identity.local_address.0, peer.address.0)
            } else {
                (peer.address.0, self.identity.local_address.0)
            };
            let bucket = current_unix_secs() / 60;
            let nonce_hash = domain_hash(
                "XCR.HOLE_PUNCH.SESSION_NONCE.V1",
                &[introducer_addr.as_bytes(), &lo, &hi, &bucket.to_le_bytes()],
            );
            let nh = &nonce_hash.0;
            let session_nonce =
                u64::from_le_bytes([nh[0], nh[1], nh[2], nh[3], nh[4], nh[5], nh[6], nh[7]]);
            let plan = HolePunchPlan {
                session_nonce,
                target_peer: peer.address,
                target_static_x25519: peer.static_x25519,
                target_external_addr: addr,
                probe_packets: HolePunchPlan::DEFAULT_PROBE_PACKETS,
                retry_spacing_ms: HolePunchPlan::DEFAULT_RETRY_SPACING_MS,
            };
            self.peers
                .pending_hole_punch_plans
                .retain(|_, (_, c)| now.saturating_duration_since(*c) < HOLE_PUNCH_PLAN_TTL);
            if !self.peers.pending_hole_punch_plans.contains_key(&addr)
                && self.peers.pending_hole_punch_plans.len() >= MAX_PENDING_HOLE_PUNCH_PLANS
                && let Some(oldest) = self
                    .peers
                    .pending_hole_punch_plans
                    .iter()
                    .min_by_key(|(_, (_, c))| *c)
                    .map(|(k, _)| *k)
            {
                self.peers.pending_hole_punch_plans.remove(&oldest);
            }
            self.peers
                .pending_hole_punch_plans
                .insert(addr, (plan, now));
            let probe_payload = plan.encode_probe_payload(&self.identity.local_address, 0);
            let _ = self
                .peers
                .endpoint
                .send_hole_punch_probe(addr, &probe_payload);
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
        if !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        let reply = xcr_p2p::PeerEndpointStore::handle_find_node(
            query_id,
            target,
            max_results,
            &self.peers.dht,
        );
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
        let Some(responder) = self.peers.sessions.get(&src).map(|p| p.address) else {
            return Ok(Flow::Continue);
        };
        let now = Instant::now();
        // [HI-21]: Filter `closest_peers` with `is_kademlia_peer_ssrf_safe` and `can_dial` BEFORE
        // feeding them to `kademlia_driver`, preventing hop-2+ SSRF / amplification dialing!
        let mut safe_closest = Vec::with_capacity(closest_peers.len());
        for peer_desc in closest_peers {
            if self.is_kademlia_peer_ssrf_safe(src, peer_desc.socket_addr) {
                self.consider_kademlia_peer_candidate(src, peer_desc.socket_addr, false);
                safe_closest.push(peer_desc);
            }
        }
        let (next_rpcs, _done) =
            self.peers
                .kademlia_driver
                .on_find_node_reply(query_id, responder, safe_closest, now);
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
        if !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        let target_addr = record.address;
        self.peers.sync_kademlia_epoch(self.consensus.active_epoch);
        if self
            .peers
            .endpoint_store
            .put_from(record.clone(), Some(src), now)
        {
            // [RB3-MED-02] / [C3]: Bind `target_addr` as `src`'s verified committee validator
            // address when proven either via dual-key binding (`relay_peers == [Address(static_x25519),
            // session_addr]` signed by `target_addr`, working cleanly behind NAT/relays) OR via
            // direct socket match (`direct_addrs` contains `canon_src`), while enforcing anti-Sybil
            // 1 healthy V4 session per `target_addr`.
            let canon_src = xcr_p2p::canonical_peer_addr(src);
            if let Some((session_addr, session_static_x25519)) = self
                .peers
                .sessions
                .get(&canon_src)
                .map(|p| (p.address, p.static_x25519))
            {
                let dual_key_proven = session_addr != target_addr
                    && record.relay_peers.len() == 2
                    && record.relay_peers[0] == Address::from_bytes(session_static_x25519)
                    && record.relay_peers[1] == session_addr;
                let direct_addr_proven = record
                    .direct_addrs
                    .iter()
                    .any(|&a| xcr_p2p::canonical_peer_addr(a) == canon_src);
                if dual_key_proven || direct_addr_proven {
                    let another_healthy_bound =
                        self.peers
                            .v4_validator_addrs
                            .iter()
                            .any(|(&other_sock, &bound_val)| {
                                other_sock != canon_src
                                    && bound_val == target_addr
                                    && self.peers.sessions.get(&other_sock).is_some_and(|p| {
                                        p.hello.is_some()
                                            && now.saturating_duration_since(p.last_heard)
                                                < SAME_ID_HEALTHY_WINDOW
                                    })
                            });
                    if !another_healthy_bound {
                        let stale_sockets: Vec<SocketAddr> = self
                            .peers
                            .v4_validator_addrs
                            .iter()
                            .filter(|&(&other_sock, &bound_val)| {
                                other_sock != canon_src && bound_val == target_addr
                            })
                            .map(|(&s, _)| s)
                            .collect();
                        for old_sock in stale_sockets {
                            self.peers.v4_validator_addrs.remove(&old_sock);
                        }
                        self.peers.v4_validator_addrs.insert(canon_src, target_addr);
                        if dual_key_proven {
                            let binding_key = (session_static_x25519, session_addr);
                            if !self.peers.verified_v4_bindings.contains_key(&binding_key)
                                && self.peers.verified_v4_bindings.len() >= MAX_ESTABLISHED_SESSIONS
                                && let Some(evict_key) =
                                    self.peers.verified_v4_bindings.keys().next().copied()
                            {
                                self.peers.verified_v4_bindings.remove(&evict_key);
                            }
                            self.peers
                                .verified_v4_bindings
                                .insert(binding_key, target_addr);
                        }
                        if self.is_protected_session_peer(&canon_src, &session_addr) {
                            self.peers.endpoint.set_peer_protected(canon_src, true);
                        }
                        self.sync_committee_transport_priority();
                    }
                }
            }
            // If this record belongs to an active committee member, immediately prioritize dialing
            // its verified direct endpoint for committee full-mesh convergence (`[S3-02]`).
            if self
                .consensus
                .committee
                .as_ref()
                .is_some_and(|c| c.get_member(&target_addr).is_some())
            {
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
        if !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        let reply = self
            .peers
            .endpoint_store
            .handle_lookup(query_id, target, &self.peers.dht, now);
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
        let Some(responder) = self.peers.sessions.get(&src).map(|p| p.address) else {
            return Ok(Flow::Continue);
        };
        let now = Instant::now();
        self.peers.sync_kademlia_epoch(self.consensus.active_epoch);
        // [HI-21]: Filter `closer_peers` for SSRF safety and dialability BEFORE passing into
        // `kademlia_driver.on_endpoint_record_reply`!
        let mut safe_closer = Vec::with_capacity(closer_peers.len());
        for peer_desc in closer_peers {
            if self.is_kademlia_peer_ssrf_safe(src, peer_desc.socket_addr) {
                self.consider_kademlia_peer_candidate(src, peer_desc.socket_addr, false);
                safe_closer.push(peer_desc);
            }
        }
        let (next_rpcs, done) = self.peers.kademlia_driver.on_endpoint_record_reply(
            query_id,
            responder,
            record,
            safe_closer,
            now,
        );
        self.dispatch_kademlia_rpcs(next_rpcs);
        if let Some(res) = done
            && let Some(rec) = res.endpoint_record
        {
            self.peers
                .endpoint_store
                .put_from(rec.clone(), Some(src), now);
            if self
                .consensus
                .committee
                .as_ref()
                .is_some_and(|c| c.get_member(&rec.address).is_some())
            {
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
        if !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        let Some(sender_addr) = self.peers.sessions.get(&src).map(|p| p.address) else {
            return Ok(Flow::Continue);
        };
        if let P2pMessage::HolePunchRelay {
            initiator,
            target,
            is_circuit_data,
            ref payload,
            ..
        } = msg
            && (target == self.identity.local_address
                || (!is_circuit_data
                    && !payload.is_empty()
                    && initiator == self.identity.local_address))
        {
            const MAX_PENDING_HOLE_PUNCH_PLANS: usize = 64;
            const HOLE_PUNCH_PLAN_TTL: Duration = Duration::from_secs(15);
            let allow_loopback = self.config.cfg.network == NetworkProfile::LocalDevnet;
            let decoded_plan = if allow_loopback {
                HolePunchPlan::decode_allow_loopback(payload)
            } else {
                HolePunchPlan::decode(payload)
            };
            if !is_circuit_data && let Some(plan) = decoded_plan {
                let canon_target = xcr_p2p::canonical_peer_addr(plan.target_external_addr);
                if self.peers.endpoint.can_dial(&canon_target) {
                    self.peers.pending_hole_punch_plans.retain(|_, (_, c)| {
                        now.saturating_duration_since(*c) < HOLE_PUNCH_PLAN_TTL
                    });
                    if !self
                        .peers
                        .pending_hole_punch_plans
                        .contains_key(&canon_target)
                        && self.peers.pending_hole_punch_plans.len() >= MAX_PENDING_HOLE_PUNCH_PLANS
                        && let Some(oldest) = self
                            .peers
                            .pending_hole_punch_plans
                            .iter()
                            .min_by_key(|(_, (_, c))| *c)
                            .map(|(k, _)| *k)
                    {
                        self.peers.pending_hole_punch_plans.remove(&oldest);
                    }
                    self.peers
                        .pending_hole_punch_plans
                        .insert(canon_target, (plan, now));
                    let _ = if allow_loopback {
                        plan.execute_punch_allow_loopback(
                            &mut self.peers.endpoint,
                            &self.identity.local_address,
                        )
                    } else {
                        plan.execute_punch(&mut self.peers.endpoint, &self.identity.local_address)
                    };
                }
            }
            return Ok(Flow::Continue);
        }

        match self
            .peers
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
                    .peers
                    .p2p_request_budget
                    .allow_response_bytes(src, total, false, now)
                {
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        init_sock,
                        &init_msg,
                    );
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        targ_sock,
                        &targ_msg,
                    );
                }
            }
            xcr_p2p::RelayForwardAction::ForwardCircuitData { to_addr, message } => {
                if self.peers.p2p_request_budget.allow_response_bytes(
                    src,
                    message.encoded_size_hint(),
                    false,
                    now,
                ) {
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        to_addr,
                        &message,
                    );
                }
            }
            xcr_p2p::RelayForwardAction::Denied(_) => {}
        }
        Ok(Flow::Continue)
    }

    /// Initiates coordinated UDP NAT hole punching toward `target_peer` through an active
    /// connected relay session (preferring `preferred_relays` when non-empty), sending both
    /// `RequestHolePunch` (tag 3) and `HolePunchRelay` (tag 87) (`[S3-09]`, `[S3-10]`).
    pub(super) fn request_nat_hole_punch(
        &mut self,
        target_peer: Address,
        preferred_relays: &[Address],
    ) -> bool {
        if target_peer == self.identity.local_address {
            return false;
        }
        let relay_sock = if !preferred_relays.is_empty() {
            preferred_relays.iter().find_map(|relay_id| {
                self.peers
                    .sessions
                    .iter()
                    .find(|(_, p)| {
                        p.hello.is_some() && p.address == *relay_id && p.address != target_peer
                    })
                    .map(|(&sock, _)| sock)
            })
        } else {
            self.peers
                .sessions
                .iter()
                .find(|(_, p)| p.hello.is_some() && p.address != target_peer)
                .map(|(&sock, _)| sock)
        };
        let Some(relay_sock) = relay_sock else {
            return false;
        };
        self.peers.handshake_counter = self.peers.handshake_counter.wrapping_add(1);
        let session_nonce = self.peers.handshake_counter;
        let initiator_addr = match self.peers.nat_detector.classify_at(Instant::now()) {
            xcr_p2p::NatTopology::PublicDirect(a) => a,
            xcr_p2p::NatTopology::EndpointIndependentCone {
                external_mapped, ..
            } => external_mapped,
            _ => self.peers.actual_bind,
        };
        let req_msg = P2pMessage::RequestHolePunch { target_peer };
        let relay_msg = P2pMessage::HolePunchRelay {
            session_nonce,
            initiator: self.identity.local_address,
            target: target_peer,
            initiator_addr,
            is_circuit_data: false,
            payload: Vec::new(),
        };
        let sent_req = send_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            relay_sock,
            &req_msg,
        )
        .is_ok();
        let sent_relay = send_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            relay_sock,
            &relay_msg,
        )
        .is_ok();
        sent_req && sent_relay
    }

    /// Checks whether a Kademlia-suggested `candidate` from `src` is safe to admit and dial
    /// without SSRF into loopback/private/link-local addresses (`HI-21`, `DA-C2-02`).
    pub(super) fn is_kademlia_peer_ssrf_safe(
        &self,
        src: SocketAddr,
        candidate: SocketAddr,
    ) -> bool {
        let canon = xcr_p2p::canonical_peer_addr(candidate);
        if canon == self.peers.actual_bind || !self.peers.endpoint.can_dial(&canon) {
            return false;
        }
        // [HI-21]: A public remote peer MUST NEVER inject loopback, RFC1918, or link-local
        // addresses on ANY network profile (including LocalDevnet).
        if xcr_p2p::is_public_ip(&src.ip()) && !xcr_p2p::is_public_ip(&canon.ip()) {
            return false;
        }
        if self.config.cfg.network == NetworkProfile::LocalDevnet {
            return true;
        }
        // [DA-C2-02]: On Mainnet/TestnetBeta, NEVER bypass public-IP enforcement when
        // `actual_bind` is a wildcard (`0.0.0.0` / `::`) or private interface! Strictly require
        // a publicly routable IP.
        xcr_p2p::is_public_ip(&canon.ip())
            && xcr_p2p::kademlia_table::is_routable_dht_ip(&canon.ip())
    }

    fn consider_kademlia_peer_candidate(
        &mut self,
        src: SocketAddr,
        candidate: SocketAddr,
        is_committee: bool,
    ) {
        let canon = xcr_p2p::canonical_peer_addr(candidate);
        if !self.is_kademlia_peer_ssrf_safe(src, canon) {
            return;
        }
        if (is_committee || self.peers.known_targets.len() < MAX_KNOWN_TARGETS)
            && (is_committee
                || (peer_subnet_admission_allowed(
                    canon,
                    &self.peers.known_targets,
                    &self.config.cfg.seed_peers,
                ) && peer_subnet_admission_allowed(
                    canon,
                    self.peers.sessions.keys(),
                    &self.config.cfg.seed_peers,
                )))
        {
            self.peers.known_targets.insert(canon);
        }
    }

    /// Flushes any queued hop-2+ Kademlia RPCs (`PendingDialRpc`, `S4-13`) targeting `peer` as
    /// soon as its encrypted session completes `Hello`.
    pub(super) fn flush_pending_dial_rpcs(&mut self, peer: SocketAddr) {
        const PENDING_DIAL_RPC_TTL: Duration = Duration::from_secs(15);
        let canon = xcr_p2p::canonical_peer_addr(peer);
        let now = Instant::now();
        let mut to_send = Vec::new();
        let mut keep = VecDeque::with_capacity(self.peers.pending_dial_rpcs.len());
        while let Some((target, msg, queued_at)) = self.peers.pending_dial_rpcs.pop_front() {
            if now.saturating_duration_since(queued_at) >= PENDING_DIAL_RPC_TTL {
                continue;
            }
            if target == canon {
                to_send.push(msg);
            } else {
                keep.push_back((target, msg, queued_at));
            }
        }
        self.peers.pending_dial_rpcs = keep;
        for msg in to_send {
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                canon,
                &msg,
            );
        }
    }

    pub(super) fn dispatch_kademlia_rpcs(&mut self, rpcs: Vec<xcr_p2p::OutboundKademliaRpc>) {
        const MAX_PENDING_DIAL_RPCS: usize = 64;
        const MAX_PENDING_KAD_DIALS: usize = 16;
        const PENDING_DIAL_RPC_TTL: Duration = Duration::from_secs(15);
        let now = Instant::now();
        let now_ms = self.elapsed_boot_ms();
        self.peers.pending_dial_rpcs.retain(|(_, _, queued_at)| {
            now.saturating_duration_since(*queued_at) < PENDING_DIAL_RPC_TTL
        });
        let mut new_dials_this_pass = 0usize;
        for rpc in rpcs {
            let sock = xcr_p2p::canonical_peer_addr(rpc.to_peer.socket_addr);
            if self
                .peers
                .sessions
                .get(&sock)
                .is_some_and(|p| p.hello.is_some())
            {
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    sock,
                    &rpc.message,
                );
            } else {
                // [HI-21] / [DA-C2-02] / [DA-C3 F-13]: Enforce strict public-IP SSRF checks (with
                // NO wildcard `0.0.0.0` / `::` bypass on Mainnet/Testnet), subnet-admission,
                // ban-table, exponential dial-failure backoff (`now - last_try < 2^fails`), and
                // bounded pending-dial caps on EVERY hop-2+ on-demand Kademlia dial!
                let ssrf_safe = self.config.cfg.network == NetworkProfile::LocalDevnet
                    || (xcr_p2p::is_public_ip(&sock.ip())
                        && xcr_p2p::kademlia_table::is_routable_dht_ip(&sock.ip()));
                let dial_backed_off =
                    self.peers
                        .dial_failures
                        .get(&sock)
                        .is_some_and(|&(fails, last_try)| {
                            let backoff = Duration::from_secs(1u64 << fails.min(5));
                            now.saturating_duration_since(last_try) < backoff
                        });
                let pending_dials = self.peers.cookie_requested_at.len()
                    + self.peers.pending_handshakes.len()
                    + self.peers.pending_handshakes_v4.len();
                if sock == self.peers.actual_bind
                    || !self.peers.endpoint.can_dial(&sock)
                    || !ssrf_safe
                    || self.is_suppressed_alt_socket(&sock, now)
                    || self.peers.peer_admission.is_banned(sock, now_ms)
                    || dial_backed_off
                    || !peer_subnet_admission_allowed(
                        sock,
                        self.peers.sessions.keys(),
                        &self.config.cfg.seed_peers,
                    )
                {
                    continue;
                }
                if self.peers.known_targets.len() < MAX_KNOWN_TARGETS
                    && peer_subnet_admission_allowed(
                        sock,
                        &self.peers.known_targets,
                        &self.config.cfg.seed_peers,
                    )
                {
                    self.peers.known_targets.insert(sock);
                }
                // S4-13: Queue the hop-2+ RPC in the bounded `pending_dial_rpcs` table (`<= 64`)
                // and kick off a bounded on-demand dial so multi-hop Kademlia lookups converge
                // without opening an amplification vector.
                while self.peers.pending_dial_rpcs.len() >= MAX_PENDING_DIAL_RPCS {
                    self.peers.pending_dial_rpcs.pop_front();
                }
                self.peers
                    .pending_dial_rpcs
                    .push_back((sock, rpc.message, now));
                if pending_dials.saturating_add(new_dials_this_pass) >= MAX_PENDING_KAD_DIALS {
                    continue;
                }
                if !self.peers.sessions.contains_key(&sock)
                    && !self.peers.pending_handshakes.contains_key(&sock)
                    && !self.peers.pending_handshakes_v4.contains_key(&sock)
                    && !self.peers.cookie_requested_at.contains_key(&sock)
                    && !self.peers.hello_backoff.contains_key(&sock)
                {
                    new_dials_this_pass += 1;
                    if self.peers.endpoint.peer_cookie(&sock).is_none() {
                        if self.peers.endpoint.request_cookie(sock).is_ok() {
                            self.peers.cookie_requested_at.insert(sock, now);
                        }
                    } else if self.identity.prefer_handshake_v4 {
                        let _ = initiate_handshake_v4(
                            &mut self.peers.endpoint,
                            &self.identity.agile_identity,
                            self.peers.inbound_handshakes.network_id(),
                            sock,
                            &mut self.peers.pending_handshakes_v4,
                            &mut self.peers.handshake_counter,
                        );
                    } else {
                        let _ = initiate_handshake(
                            &mut self.peers.endpoint,
                            &self.identity.identity,
                            self.peers.inbound_handshakes.network_id(),
                            sock,
                            &mut self.peers.pending_handshakes,
                            &mut self.peers.handshake_counter,
                        );
                    }
                }
            }
        }
    }

    /// Signs and sends a `PublishPeerEndpoint` carrying both our NAT-detected external socket
    /// address (if known) and `self.peers.actual_bind` (deduped) so post-lattice V4 peers bind our
    /// consensus validator address cleanly behind NAT as well as on direct binds (`RB5-MED-02`).
    fn publish_v4_validator_endpoint_to(&mut self, targets: &[SocketAddr]) {
        let (nat_kind, ext_opt) = match self.peers.nat_detector.classify() {
            xcr_p2p::NatTopology::PublicDirect(a) => (1u8, Some(a)),
            xcr_p2p::NatTopology::EndpointIndependentCone {
                external_mapped, ..
            } => (2u8, Some(external_mapped)),
            xcr_p2p::NatTopology::SymmetricNatRelayRequired { .. } => (3u8, None),
            xcr_p2p::NatTopology::Unknown => (
                if xcr_p2p::is_public_ip(&self.peers.actual_bind.ip()) {
                    1u8
                } else {
                    2u8
                },
                None,
            ),
        };
        let mut direct_addrs = Vec::with_capacity(2);
        if let Some(ext) = ext_opt {
            let canon_ext = xcr_p2p::canonical_peer_addr(ext);
            if canon_ext.port() != 0 && xcr_p2p::kademlia_table::is_routable_dht_ip(&canon_ext.ip())
            {
                direct_addrs.push(canon_ext);
            }
        }
        let canon_bind = xcr_p2p::canonical_peer_addr(self.peers.actual_bind);
        if canon_bind.port() != 0
            && xcr_p2p::kademlia_table::is_routable_dht_ip(&canon_bind.ip())
            && !direct_addrs.contains(&canon_bind)
        {
            direct_addrs.push(canon_bind);
        }
        let relay_peers = vec![
            Address::from_bytes(self.identity.agile_identity.static_pub()),
            self.identity.agile_identity.address(),
        ];
        self.peers.endpoint_publish_seq = self.peers.endpoint_publish_seq.saturating_add(1);
        let mut record = xcr_p2p::PeerEndpointRecord {
            address: self.identity.local_address,
            epoch: self.consensus.active_epoch,
            seq: self.peers.endpoint_publish_seq,
            nat_kind,
            direct_addrs,
            relay_peers,
            public_key: self.identity.local_val_pk,
            signature: Vec::new(),
        };
        if record.sign(self.identity.identity.validator_keypair_mut()) {
            let msg = P2pMessage::PublishPeerEndpoint { record };
            for &target in targets {
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    target,
                    &msg,
                );
            }
        }
    }

    /// Dials a verified committee member's signed [`PeerEndpointRecord`] directly into
    /// priority-protected committee slots (`[S3-02]`, `RB5-MED-02`), honoring
    /// `self.identity.prefer_handshake_v4` and `v4_validator_addrs`.
    pub(super) fn dial_committee_endpoint_record(&mut self, record: &xcr_p2p::PeerEndpointRecord) {
        if record.address == self.identity.local_address {
            return;
        }
        if self.peers.sessions.iter().any(|(&sock, p)| {
            let eff = self
                .peers
                .v4_validator_addrs
                .get(&xcr_p2p::canonical_peer_addr(sock))
                .copied()
                .unwrap_or(p.address);
            eff == record.address && p.hello.is_some()
        }) {
            return;
        }
        let now_dial = Instant::now();
        let require_public_ips = self.config.cfg.network != NetworkProfile::LocalDevnet;
        for &raw_addr in &record.direct_addrs {
            let addr = xcr_p2p::canonical_peer_addr(raw_addr);
            if addr == self.peers.actual_bind
                || !self.peers.endpoint.can_dial(&addr)
                || (require_public_ips && !xcr_p2p::is_public_ip(&addr.ip()))
                || self.is_suppressed_alt_socket(&addr, now_dial)
            {
                continue;
            }
            self.peers.endpoint.set_peer_committee(addr, true);
            self.peers.known_targets.insert(addr);
            if !self.peers.sessions.contains_key(&addr)
                && !self.peers.pending_handshakes.contains_key(&addr)
                && !self.peers.pending_handshakes_v4.contains_key(&addr)
            {
                if self.identity.prefer_handshake_v4 {
                    let _ = initiate_handshake_v4(
                        &mut self.peers.endpoint,
                        &self.identity.agile_identity,
                        self.peers.inbound_handshakes.network_id(),
                        addr,
                        &mut self.peers.pending_handshakes_v4,
                        &mut self.peers.handshake_counter,
                    );
                } else {
                    let _ = initiate_handshake(
                        &mut self.peers.endpoint,
                        &self.identity.identity,
                        self.peers.inbound_handshakes.network_id(),
                        addr,
                        &mut self.peers.pending_handshakes,
                        &mut self.peers.handshake_counter,
                    );
                }
            }
            break;
        }
    }

    /// Publishes this node's signed [`PeerEndpointRecord`] when on the active committee (or every
    /// 60s), resolves missing committee member endpoints via iterative XCR Kademlia, prunes stale
    /// K-buckets, and refreshes committee priority queues (`[S3-02]`, `[S3-09]`, `[S3-14]`).
    pub(super) fn tend_committee_kademlia_mesh(&mut self) {
        let now = Instant::now();
        self.peers.sync_kademlia_epoch(self.consensus.active_epoch);
        // 1. Poll iterative Kademlia query timeouts & prune unresponsive peers from K-buckets.
        let (retry_rpcs, finished) = self
            .peers
            .kademlia_driver
            .poll_timeouts(now, &mut self.peers.dht);
        self.dispatch_kademlia_rpcs(retry_rpcs);
        for res in finished {
            if let Some(rec) = res.endpoint_record {
                self.peers.endpoint_store.put(rec.clone(), now);
                if self
                    .consensus
                    .committee
                    .as_ref()
                    .is_some_and(|c| c.get_member(&rec.address).is_some())
                {
                    self.dial_committee_endpoint_record(&rec);
                }
            }
        }
        let _ = self.peers.dht.prune_if_due(
            now,
            &mut self.peers.last_kademlia_prune,
            xcr_p2p::K_BUCKET_PRUNE_INTERVAL,
        );
        self.peers.endpoint_store.prune_expired(now);

        if self.peers.sessions.is_empty() {
            return;
        }

        // 2. Periodically publish our signed `PeerEndpointRecord` so committee peers find us in
        // O(log N) Kademlia hops.
        let am_committee = self
            .consensus
            .committee
            .as_ref()
            .is_some_and(|c| c.get_member(&self.identity.local_address).is_some());
        let publish_interval = if am_committee {
            Duration::from_secs(15)
        } else {
            Duration::from_secs(60)
        };
        let publish_due = self
            .peers
            .last_endpoint_publish
            .is_none_or(|t| now.saturating_duration_since(t) >= publish_interval);
        if publish_due {
            let mut direct_addrs = Vec::new();
            let (nat_kind, ext_opt) = match self.peers.nat_detector.classify() {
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
            if direct_addrs.is_empty() && self.peers.actual_bind.port() != 0 {
                let canon = xcr_p2p::canonical_peer_addr(self.peers.actual_bind);
                if self.config.cfg.network == NetworkProfile::LocalDevnet
                    || xcr_p2p::is_public_ip(&canon.ip())
                {
                    direct_addrs.push(canon);
                }
            }
            let relay_peers: Vec<Address> = self
                .peers
                .sessions
                .iter()
                .filter(|(sock, p)| {
                    p.hello.is_some()
                        && (self.config.cfg.network == NetworkProfile::LocalDevnet
                            || xcr_p2p::is_public_ip(&sock.ip()))
                })
                .map(|(_, p)| p.address)
                .take(xcr_wire_protocol::p2p::MAX_PEER_ENDPOINT_RELAYS)
                .collect();
            if !direct_addrs.is_empty() || !relay_peers.is_empty() {
                self.peers.endpoint_publish_seq = self.peers.endpoint_publish_seq.saturating_add(1);
                let mut record = xcr_p2p::PeerEndpointRecord {
                    address: self.identity.local_address,
                    epoch: self.consensus.active_epoch,
                    seq: self.peers.endpoint_publish_seq,
                    nat_kind,
                    direct_addrs,
                    relay_peers,
                    public_key: self.identity.local_val_pk,
                    signature: Vec::new(),
                };
                if record.sign(self.identity.identity.validator_keypair_mut()) {
                    self.peers.last_endpoint_publish = Some(now);
                    self.peers.endpoint_store.put(record.clone(), now);
                    let targets: Vec<SocketAddr> = self
                        .peers
                        .dht
                        .closest_peers(&self.identity.local_address, 8)
                        .into_iter()
                        .map(|d| d.socket_addr)
                        .filter(|s| {
                            self.peers
                                .sessions
                                .get(s)
                                .is_some_and(|p| p.hello.is_some())
                        })
                        .collect();
                    let msg = P2pMessage::PublishPeerEndpoint { record };
                    if targets.is_empty() {
                        let fallback: Vec<SocketAddr> = self
                            .peers
                            .sessions
                            .iter()
                            .filter(|(_, p)| p.hello.is_some())
                            .map(|(&s, _)| s)
                            .take(4)
                            .collect();
                        broadcast_encrypted_to_targets(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            &fallback,
                            &msg,
                        );
                    } else {
                        broadcast_encrypted_to_targets(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            &targets,
                            &msg,
                        );
                    }
                }
            }
            if self.identity.agile_identity.address() != self.identity.local_address {
                let ready_targets: Vec<SocketAddr> = self
                    .peers
                    .sessions
                    .iter()
                    .filter(|(_, p)| p.hello.is_some())
                    .map(|(&s, _)| s)
                    .collect();
                if !ready_targets.is_empty() {
                    self.publish_v4_validator_endpoint_to(&ready_targets);
                    self.peers.last_endpoint_publish = Some(now);
                }
            }
        }

        // 3. Look up & dial missing committee members every 2s via Kademlia `LookupPeerEndpoint`
        // so active committee members converge to a full-mesh directly on priority slots (`[S3-02]`).
        if now.saturating_duration_since(self.peers.last_committee_lookup) >= Duration::from_secs(2)
        {
            self.peers.last_committee_lookup = now;
            self.proactively_dial_missing_committee_members(now, 4);

            // Refresh at most 1 stale Kademlia routing bucket per maintenance cycle (`[S3-09]`,
            // `S4-13`), using canonical `KademliaRoutingTable::random_target_in_bucket` so bucket
            // bit ordering (`bucket_idx = 255 - leading_same`) is never inverted.
            let stale_buckets = self.peers.dht.stale_buckets_to_refresh(
                now,
                &self.peers.kademlia_bucket_refreshed,
                xcr_p2p::K_BUCKET_REFRESH_INTERVAL,
            );
            if let Some(&bucket_idx) = stale_buckets.first() {
                self.peers.kademlia_bucket_refreshed[bucket_idx] = Some(now);
                let entropy = xcr_crypto::os_random_32();
                let target = KademliaRoutingTable::random_target_in_bucket(
                    &self.identity.local_address,
                    bucket_idx,
                    &entropy,
                );
                let seeds = self.peers.dht.closest_peers(&target, xcr_p2p::KADEMLIA_K);
                let (_qid, rpcs) = self
                    .peers
                    .kademlia_driver
                    .start_find_node(target, seeds, now);
                self.dispatch_kademlia_rpcs(rpcs);
            }

            // S4-08: Keep `NodeSwarmUpdater` synced with Kademlia network-scale estimate and drain
            // any completed-seeder `SwarmBitfield` broadcasts promptly.
            let estimated_nodes = self.estimate_network_nodes();
            self.updater
                .swarm_updater
                .set_estimated_network_nodes(estimated_nodes);
            if self
                .updater
                .swarm_updater
                .has_pending_seeder_bitfield_broadcast()
            {
                let connected: Vec<(SocketAddr, u64)> = self
                    .peers
                    .sessions
                    .iter()
                    .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
                    .collect();
                if !connected.is_empty() {
                    for (peer_addr, req_msg) in
                        self.updater.swarm_updater.poll_swarm_requests(&connected)
                    {
                        let _ = send_encrypted(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            peer_addr,
                            &req_msg,
                        );
                    }
                }
            }
        }
    }

    /// Synchronizes priority queue protection and proactively dials missing active committee
    /// members (up to `max_dials`, or all missing members on epoch rollover).
    pub(in crate::mesh_node) fn proactively_dial_missing_committee_members(
        &mut self,
        now: Instant,
        max_dials: usize,
    ) {
        self.sync_committee_transport_priority();
        let missing_members: Vec<Address> = self
            .consensus
            .committee
            .as_ref()
            .map(|c| {
                c.members()
                    .iter()
                    .map(|m| m.address)
                    .filter(|addr| {
                        *addr != self.identity.local_address
                            && !self.peers.sessions.iter().any(|(sock, p)| {
                                p.hello.is_some()
                                    && (p.address == *addr
                                        || self
                                            .peers
                                            .v4_validator_addrs
                                            .get(&xcr_p2p::canonical_peer_addr(*sock))
                                            == Some(addr))
                            })
                    })
                    .take(max_dials)
                    .collect()
            })
            .unwrap_or_default();
        for member in missing_members {
            if let Some(rec) = self.peers.endpoint_store.get(&member, now).cloned() {
                self.dial_committee_endpoint_record(&rec);
                continue;
            }
            let mut seeds = self.peers.dht.closest_peers(&member, xcr_p2p::KADEMLIA_K);
            if seeds.is_empty() {
                seeds = self
                    .peers
                    .sessions
                    .iter()
                    .filter(|(_, p)| p.hello.is_some())
                    .map(|(&sock, p)| PeerDescriptor::new(p.address, p.static_x25519, sock))
                    .take(xcr_p2p::KADEMLIA_ALPHA)
                    .collect();
            }
            let (_qid, rpcs) = self
                .peers
                .kademlia_driver
                .start_lookup_endpoint(member, seeds, now);
            self.dispatch_kademlia_rpcs(rpcs);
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
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(Hash32::from_bytes(id), [1u8; 32], [2u8; 32]),
                last_heard,
            ),
            last_heard,
            hello: Some((1, 1, 1)),
            hello_sent: true,
            hello_sent_at: last_heard,
            last_hello_sent: Some(last_heard),
            since: last_heard,
            outbound,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        }
    }

    fn distinct_subnet_addr(idx: u32) -> SocketAddr {
        // Distinct `/48` buckets inside RFC 4193 private IPv6 ULA space (`fd00::/8`), giving
        // 65,536 independent `IpSubnetBucket::V6Slash48` buckets with zero public IPv4 literals.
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
        let inbound_after_flood = node.peers.sessions.values().filter(|p| !p.outbound).count();
        assert_eq!(
            inbound_after_flood, MAX_INBOUND_SESSIONS,
            "inbound flood must cap strictly at MAX_INBOUND_SESSIONS ({MAX_INBOUND_SESSIONS})"
        );
        assert_eq!(node.peers.sessions.len(), MAX_INBOUND_SESSIONS);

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
        let outbound_count = node.peers.sessions.values().filter(|p| p.outbound).count();
        let inbound_count = node.peers.sessions.values().filter(|p| !p.outbound).count();
        assert_eq!(outbound_count, OUTBOUND_SESSION_RESERVE);
        assert_eq!(inbound_count, MAX_INBOUND_SESSIONS);
        assert_eq!(node.peers.sessions.len(), MAX_ESTABLISHED_SESSIONS);

        // 3. Another inbound flooder at full capacity must ONLY evict inbound peers and NEVER
        // reduce the reserved outbound count!
        let extra_addr = distinct_subnet_addr(20_000);
        let extra_inbound = synthetic_peer(99_999, false, base_time + Duration::from_secs(1));
        assert!(node.admit_established_session(extra_addr, extra_inbound));
        assert_eq!(
            node.peers.sessions.values().filter(|p| p.outbound).count(),
            OUTBOUND_SESSION_RESERVE,
            "inbound arrival must never evict outbound sessions"
        );
        assert_eq!(
            node.peers.sessions.values().filter(|p| !p.outbound).count(),
            MAX_INBOUND_SESSIONS
        );

        drop(node);
        let _ = fs::remove_dir_all(&dir);
    }
}
