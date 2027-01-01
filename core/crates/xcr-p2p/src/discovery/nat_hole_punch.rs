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

//! Connecting two peers behind home routers: the plan, the probes and the relay that pairs them.
//!
//! Frozen pure `XCHP`/`XCPP` hole-punch wire codecs and session-nonce derivation live in
//! `xcr_wire_protocol::discovery_wire` and are delegated here.

use super::*;
use xcr_wire_protocol::discovery_wire::{
    HolePunchPlan as WireHolePunchPlan, derive_hole_punch_nonce,
};
use xcr_wire_protocol::p2p::{MAX_HOLE_PUNCH_RELAY_PAYLOAD_BYTES, P2pMessage};

/// Duration of one minute-slot bucket for legacy deterministic hole-punch nonces (`60` s).
pub const HOLE_PUNCH_NONCE_SLOT_SECS: u64 = 60;
/// Domain tag for minute-slot hole-punch session nonces shared across introducer and NAT pair.
pub const HOLE_PUNCH_SLOT_NONCE_DOMAIN: &str = "XCR.HOLE_PUNCH.SESSION_NONCE.V1";

/// Default per-peer circuit-relay bandwidth quota (`64 KiB/s`) for symmetric-NAT forwarding
/// (`[S3-10]`).
pub const DEFAULT_CIRCUIT_BYTES_PER_PEER_PER_SEC: usize = 64 * 1024;
/// Default per-peer circuit-relay packet rate cap (`64` datagrams/s, `[S3-10]`).
pub const DEFAULT_CIRCUIT_PACKETS_PER_PEER_PER_SEC: u32 = 64;
/// Default aggregate circuit-relay bandwidth cap across all peers (`4 MiB/s`, `[S3-10]`).
pub const DEFAULT_CIRCUIT_GLOBAL_BYTES_PER_SEC: usize = 4 * 1024 * 1024;

/// Derives the deterministic minute-slot hole-punch nonce for `(introducer, peer_a, peer_b,
/// minute_slot)` with canonical peer-pair ordering so both NATted peers derive the exact same
/// 64-bit nonce.
#[must_use]
pub fn derive_slot_hole_punch_nonce(
    introducer: &Address,
    peer_a: &Address,
    peer_b: &Address,
    minute_slot: u64,
) -> u64 {
    let (lo, hi) = if peer_a.0 <= peer_b.0 {
        (&peer_a.0, &peer_b.0)
    } else {
        (&peer_b.0, &peer_a.0)
    };
    let hash = xcr_crypto::domain_hash(
        HOLE_PUNCH_SLOT_NONCE_DOMAIN,
        &[introducer.as_bytes(), lo, hi, &minute_slot.to_le_bytes()],
    );
    let h = hash.0;
    u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
}

/// Returns BOTH the current and previous minute-slot nonces `[slot, slot.saturating_sub(1)]`
/// eliminating the `:59 -> :00` minute-boundary nonce race (`[S3-10]`).
#[must_use]
pub fn active_slot_hole_punch_nonces(
    introducer: &Address,
    peer_a: &Address,
    peer_b: &Address,
    unix_secs: u64,
) -> [u64; 2] {
    let slot = unix_secs / HOLE_PUNCH_NONCE_SLOT_SECS;
    [
        derive_slot_hole_punch_nonce(introducer, peer_a, peer_b, slot),
        derive_slot_hole_punch_nonce(introducer, peer_a, peer_b, slot.saturating_sub(1)),
    ]
}

/// Coordinated 2-packet UDP hole-punch instruction sent by a common public introducer to each
/// home-NAT peer:
/// - **Packet #1** opens the outbound/inbound NAT state-table mapping on the local home router.
/// - **Packet #2** traverses the remote router's freshly opened pinhole to complete direct P2P!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolePunchPlan {
    pub session_nonce: u64,
    pub target_peer: Address,
    pub target_static_x25519: [u8; 32],
    pub target_external_addr: SocketAddr,
    pub probe_packets: u8,
    pub retry_spacing_ms: u16,
}

#[inline]
pub(super) fn is_valid_hole_punch_target_with_loopback(
    addr: &SocketAddr,
    allow_loopback: bool,
) -> bool {
    addr.port() != 0
        && (crate::kademlia_table::is_public_ip(&addr.ip())
            || ((cfg!(test) || allow_loopback) && addr.ip().is_loopback()))
}

impl HolePunchPlan {
    pub const DEFAULT_PROBE_PACKETS: u8 = WireHolePunchPlan::DEFAULT_PROBE_PACKETS;
    /// Recommended staggered burst size (`3` probes) for reliable home-NAT hole-punching (`[S3-10]`).
    pub const DEFAULT_STAGGERED_PROBES: u8 = 3;
    pub const MAX_PROBE_PACKETS: u8 = WireHolePunchPlan::MAX_PROBE_PACKETS;
    pub const DEFAULT_RETRY_SPACING_MS: u16 = WireHolePunchPlan::DEFAULT_RETRY_SPACING_MS;

    #[inline]
    const fn to_wire(self) -> WireHolePunchPlan {
        WireHolePunchPlan {
            session_nonce: self.session_nonce,
            target_peer: self.target_peer,
            target_static_x25519: self.target_static_x25519,
            target_external_addr: self.target_external_addr,
            probe_packets: self.probe_packets,
            retry_spacing_ms: self.retry_spacing_ms,
        }
    }

    #[inline]
    const fn from_wire(w: WireHolePunchPlan) -> Self {
        Self {
            session_nonce: w.session_nonce,
            target_peer: w.target_peer,
            target_static_x25519: w.target_static_x25519,
            target_external_addr: w.target_external_addr,
            probe_packets: w.probe_packets,
            retry_spacing_ms: w.retry_spacing_ms,
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.to_wire().encode()
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let decoded = if cfg!(test) {
            WireHolePunchPlan::decode_allow_loopback(bytes)?
        } else {
            WireHolePunchPlan::decode(bytes)?
        };
        Some(Self::from_wire(decoded))
    }

    /// Decodes a coordinated [`HolePunchPlan`] allowing loopback endpoints explicitly for
    /// local devnet clusters; Mainnet/Testnet callers MUST use [`Self::decode`].
    #[must_use]
    pub fn decode_allow_loopback(bytes: &[u8]) -> Option<Self> {
        let decoded = WireHolePunchPlan::decode_allow_loopback(bytes)?;
        Some(Self::from_wire(decoded))
    }

    /// Builds an authenticated 53-byte hole-punch probe payload (`seq in 0..probe_packets`).
    #[must_use]
    pub fn encode_probe_payload(&self, sender_address: &Address, seq: u8) -> [u8; 53] {
        self.to_wire().encode_probe_payload(sender_address, seq)
    }

    /// The return-routability cookie echoed by a hole-punch probe, if this layout has one.
    ///
    /// The 53-byte `XCPP` probe and `P2pHandshakePacket::HolePunchProbe` do not carry one.
    /// Their tag is an unkeyed hash, so a probe must not be dialed or stored from its UDP
    /// source. Callers ignore the probe when this returns `None`.
    #[must_use]
    pub fn return_routability_cookie(payload: &[u8]) -> Option<[u8; 8]> {
        WireHolePunchPlan::return_routability_cookie(payload)
    }

    /// Verifies an incoming hole-punch probe payload intended for `local_address`, returning
    /// `(remote_sender_address, session_nonce, probe_seq)` if the session nonce matches an
    /// active local [`HolePunchPlan`] (`expected_session_nonce = Some(nonce)`) and the tag
    /// matches (`C-5`).
    ///
    /// Passing `expected_session_nonce = None` always fails closed (`None`) so unsolicited
    /// probes without an active plan can never be accepted.
    #[must_use]
    pub fn verify_probe_payload(
        payload: &[u8],
        local_address: &Address,
        expected_session_nonce: Option<u64>,
    ) -> Option<(Address, u64, u8)> {
        WireHolePunchPlan::verify_probe_payload(payload, local_address, expected_session_nonce)
    }

    /// Verifies an incoming 53-byte `XCPP` probe against ANY nonce in `accepted_nonces` (e.g.
    /// `[current_slot_nonce, prev_slot_nonce]`), failing closed if `accepted_nonces` is empty
    /// (`[S3-10]`).
    #[must_use]
    pub fn verify_probe_payload_with_nonces(
        payload: &[u8],
        local_address: &Address,
        accepted_nonces: &[u64],
    ) -> Option<(Address, u64, u8)> {
        for &nonce in accepted_nonces {
            if let Some(verified) =
                WireHolePunchPlan::verify_probe_payload(payload, local_address, Some(nonce))
            {
                return Some(verified);
            }
        }
        None
    }

    /// Verifies an incoming 53-byte `XCPP` probe across BOTH the current and previous 60-second
    /// nonce slots `[slot - 1, slot]` so probes sent across a `:59 -> :00` minute rollover or
    /// slight NTP clock skew always succeed (`[S3-10]`).
    #[must_use]
    pub fn verify_probe_payload_for_slot_window(
        payload: &[u8],
        local_address: &Address,
        introducer: &Address,
        remote_peer: &Address,
        unix_secs: u64,
    ) -> Option<(Address, u64, u8)> {
        let nonces =
            active_slot_hole_punch_nonces(introducer, local_address, remote_peer, unix_secs);
        Self::verify_probe_payload_with_nonces(payload, local_address, &nonces)
    }

    /// Executes the UDP punch burst (`2..=8` packets) over `endpoint` (`ChannelTag::P2pHandshake`).
    pub fn execute_punch(
        &self,
        endpoint: &mut DatagramEndpoint,
        local_address: &Address,
    ) -> io::Result<usize> {
        self.execute_punch_inner(endpoint, local_address, false)
    }

    /// Sends UDP hole-punch probes while permitting loopback targets explicitly for `LocalDevnet`.
    pub fn execute_punch_allow_loopback(
        &self,
        endpoint: &mut DatagramEndpoint,
        local_address: &Address,
    ) -> io::Result<usize> {
        self.execute_punch_inner(endpoint, local_address, true)
    }

    fn execute_punch_inner(
        &self,
        endpoint: &mut DatagramEndpoint,
        local_address: &Address,
        allow_loopback: bool,
    ) -> io::Result<usize> {
        if !is_valid_hole_punch_target_with_loopback(&self.target_external_addr, allow_loopback) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hole-punch target must be a routable public IP address",
            ));
        }
        let count = self.probe_packets.clamp(2, Self::MAX_PROBE_PACKETS);
        let mut sent = 0usize;
        for seq in 0..count {
            let probe = self.encode_probe_payload(local_address, seq);
            endpoint.send_hole_punch_probe(self.target_external_addr, &probe)?;
            sent += 1;
        }
        Ok(sent)
    }
}

#[derive(Clone, Debug)]
pub(super) struct RegisteredNatPeer {
    pub(super) descriptor: PeerDescriptor,
    pub(super) topology: NatTopology,
    pub(super) order: u64,
}

impl RegisteredNatPeer {
    pub(super) fn punchable_external_addr_with_loopback(
        &self,
        allow_loopback: bool,
    ) -> Option<SocketAddr> {
        let addr = match self.topology {
            NatTopology::PublicDirect(addr) => Some(addr),
            NatTopology::EndpointIndependentCone {
                external_mapped, ..
            } => Some(external_mapped),
            NatTopology::Unknown | NatTopology::SymmetricNatRelayRequired { .. } => None,
        }?;
        is_valid_hole_punch_target_with_loopback(&addr, allow_loopback).then_some(addr)
    }

    pub(super) fn punchable_external_addr(&self) -> Option<SocketAddr> {
        self.punchable_external_addr_with_loopback(false)
    }
}

/// Default per-peer hole-punch coordination request cap (`8` requests/s, `is_circuit_data = false`).
pub const DEFAULT_COORDINATION_REQUESTS_PER_PEER_PER_SEC: u32 = 8;
/// Default aggregate hole-punch coordination request cap across all peers (`128` requests/s).
pub const DEFAULT_COORDINATION_GLOBAL_PER_SEC: u32 = 128;
/// Maximum peers tracked concurrently by [`HolePunchRelay`].
pub const MAX_HOLE_PUNCH_RELAY_PEERS: usize = 4_096;
/// Maximum peers registered in [`HolePunchRelay`] from any single non-loopback `/24` IPv4 or
/// `/48` IPv6 subnet.
pub const MAX_HOLE_PUNCH_RELAY_PEERS_PER_SUBNET: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelaySubnetBucket {
    Loopback,
    V4Slash24([u8; 3]),
    V6Slash48([u8; 6]),
}

impl RelaySubnetBucket {
    fn of_socket(addr: SocketAddr) -> Self {
        let canonical = crate::canonical_peer_addr(addr);
        let ip = canonical.ip();
        if ip.is_loopback() || ip.is_unspecified() {
            return Self::Loopback;
        }
        match ip {
            std::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::V4Slash24([o[0], o[1], o[2]])
            }
            std::net::IpAddr::V6(v6) => {
                let o = v6.octets();
                Self::V6Slash48([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        }
    }
}

impl RegisteredNatPeer {
    fn subnet_bucket(&self) -> RelaySubnetBucket {
        let addr = match self.topology {
            NatTopology::PublicDirect(a) => a,
            NatTopology::EndpointIndependentCone {
                external_mapped, ..
            } => external_mapped,
            NatTopology::SymmetricNatRelayRequired { latest_observed } => latest_observed,
            NatTopology::Unknown => self.descriptor.socket_addr,
        };
        RelaySubnetBucket::of_socket(addr)
    }
}

/// Reason [`HolePunchRelay::handle_relay_message`] declined a hole-punch or circuit-relay request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayDenyReason {
    /// Message was not a `P2pMessage::HolePunchRelay` or `initiator` did not match the
    /// authenticated session sender.
    InvalidSenderOrMessage,
    /// Sender attempted to relay to itself.
    SelfTarget,
    /// Either initiator or target is not currently registered on this relay.
    UnknownPeer,
    /// Payload exceeded [`MAX_HOLE_PUNCH_RELAY_PAYLOAD_BYTES`] (`2,048` B) or was empty for circuit data.
    InvalidPayloadSize,
    /// Per-peer or global circuit-relay bandwidth/packet quota exceeded (`[S3-10]`).
    QuotaExceeded,
    /// Direct hole-punch requested (`is_circuit_data = false`), but at least one peer has an
    /// unpunchable `SymmetricNatRelayRequired` or `Unknown` topology (use `is_circuit_data = true`).
    NotDirectlyPunchable,
}

/// Routing decision produced by [`HolePunchRelay::handle_relay_message`] for the caller (`xcr-node`)
/// to forward over its active encrypted P2P sessions (`[S3-10]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayForwardAction {
    /// Coordinate a simultaneous direct UDP hole punch between `initiator` and `target`.
    HolePunchCoordinate {
        to_initiator: (SocketAddr, Box<P2pMessage>),
        to_target: (SocketAddr, Box<P2pMessage>),
    },
    /// Forward a bounded symmetric-NAT circuit-relayed datagram (`is_circuit_data = true`) to `to_addr`.
    ForwardCircuitData {
        to_addr: SocketAddr,
        message: Box<P2pMessage>,
    },
    /// Request refused (quota exceeded, unknown peer, spoofing, or oversized payload).
    Denied(RelayDenyReason),
}

#[derive(Clone, Copy, Debug)]
struct CircuitQuotaWindow {
    window_start: Instant,
    bytes: usize,
    packets: u32,
}

/// Rendezvous & symmetric-NAT circuit-relay coordinator hosted implicitly by any public peer to:
/// 1. Introduce two home-NAT peers whose [`NatDetector`] classifications support direct UDP
///    hole-punching (`EndpointIndependentCone` or `PublicDirect`), AND
/// 2. Forward bounded symmetric-NAT circuit-relay datagrams (`P2pMessage::HolePunchRelay {
///    is_circuit_data: true }`) under strict per-peer and global bandwidth/packet quotas (`[S3-10]`).
pub struct HolePunchRelay {
    pub(super) peers: BTreeMap<[u8; 32], RegisteredNatPeer>,
    pub(super) relay_salt: [u8; 32],
    pub(super) next_counter: u64,
    pub(super) next_order: u64,
    per_peer_bytes_per_sec: usize,
    per_peer_packets_per_sec: u32,
    global_bytes_per_sec: usize,
    per_peer_coord_per_sec: u32,
    global_coord_per_sec: u32,
    peer_quotas: BTreeMap<[u8; 32], CircuitQuotaWindow>,
    global_quota: Option<(Instant, usize)>,
    coord_quotas: BTreeMap<[u8; 32], (Instant, u32)>,
    global_coord_quota: Option<(Instant, u32)>,
    allow_loopback: bool,
}

impl Default for HolePunchRelay {
    fn default() -> Self {
        Self::new()
    }
}

impl HolePunchRelay {
    pub const MAX_PEERS: usize = MAX_HOLE_PUNCH_RELAY_PEERS;
    pub const MAX_PEERS_PER_SUBNET: usize = MAX_HOLE_PUNCH_RELAY_PEERS_PER_SUBNET;

    #[must_use]
    pub fn new() -> Self {
        Self::with_circuit_quotas(
            DEFAULT_CIRCUIT_BYTES_PER_PEER_PER_SEC,
            DEFAULT_CIRCUIT_PACKETS_PER_PEER_PER_SEC,
            DEFAULT_CIRCUIT_GLOBAL_BYTES_PER_SEC,
        )
    }

    /// Constructs a [`HolePunchRelay`] with explicit per-peer and global 1-second circuit-relay
    /// bandwidth/packet quotas (`[S3-10]`).
    #[must_use]
    pub fn with_circuit_quotas(
        per_peer_bytes_per_sec: usize,
        per_peer_packets_per_sec: u32,
        global_bytes_per_sec: usize,
    ) -> Self {
        let mut relay_salt = [0u8; 32];
        os_random_fill(&mut relay_salt);
        Self {
            peers: BTreeMap::new(),
            relay_salt,
            next_counter: 1,
            next_order: 1,
            per_peer_bytes_per_sec,
            per_peer_packets_per_sec,
            global_bytes_per_sec,
            per_peer_coord_per_sec: per_peer_packets_per_sec
                .min(DEFAULT_COORDINATION_REQUESTS_PER_PEER_PER_SEC),
            global_coord_per_sec: DEFAULT_COORDINATION_GLOBAL_PER_SEC,
            peer_quotas: BTreeMap::new(),
            global_quota: None,
            coord_quotas: BTreeMap::new(),
            global_coord_quota: None,
            allow_loopback: false,
        }
    }

    /// Enables or disables loopback external mappings for `LocalDevnet` hole-punch coordination.
    /// Defaults to `false` so Mainnet and Testnet strictly require routable public IPs.
    pub fn set_allow_loopback(&mut self, allow: bool) {
        self.allow_loopback = allow;
    }

    #[inline]
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Removes a disconnected peer from the relay registry and clears its quota state.
    pub fn unregister_peer(&mut self, addr: &Address) {
        self.peers.remove(&addr.0);
        self.peer_quotas.remove(&addr.0);
        self.coord_quotas.remove(&addr.0);
    }

    /// Returns the registered session socket address for `addr` (whether public, cone NAT, or
    /// symmetric NAT), usable for delivering circuit-relayed frames (`[S3-10]`).
    #[must_use]
    pub fn registered_socket(&self, addr: &Address) -> Option<SocketAddr> {
        self.peers
            .get(&addr.0)
            .map(|entry| entry.descriptor.socket_addr)
    }

    /// Helper constructing a bounded `P2pMessage::HolePunchRelay { is_circuit_data: true }`
    /// envelope for symmetric-NAT circuit forwarding (`[S3-10]`).
    #[must_use]
    pub fn build_circuit_data_message(
        session_nonce: u64,
        initiator: Address,
        target: Address,
        initiator_addr: SocketAddr,
        payload: Vec<u8>,
    ) -> Option<P2pMessage> {
        if payload.is_empty() || payload.len() > MAX_HOLE_PUNCH_RELAY_PAYLOAD_BYTES {
            return None;
        }
        Some(P2pMessage::HolePunchRelay {
            session_nonce,
            initiator,
            target,
            initiator_addr: crate::canonical_peer_addr(initiator_addr),
            is_circuit_data: true,
            payload,
        })
    }

    fn consume_circuit_quota(&mut self, sender: &Address, bytes: usize, now: Instant) -> bool {
        if self.per_peer_bytes_per_sec == 0
            || self.per_peer_packets_per_sec == 0
            || self.global_bytes_per_sec == 0
        {
            return false;
        }
        let one_sec = Duration::from_secs(1);

        // 1. Check & update global 1-second bandwidth window.
        let global_used = match self.global_quota {
            Some((start, used)) if now.saturating_duration_since(start) < one_sec => used,
            _ => 0,
        };
        if global_used.saturating_add(bytes) > self.global_bytes_per_sec {
            return false;
        }

        // 2. Check per-peer 1-second byte & packet window.
        if !self.peer_quotas.contains_key(&sender.0) && self.peer_quotas.len() >= Self::MAX_PEERS {
            self.peer_quotas
                .retain(|_, w| now.saturating_duration_since(w.window_start) < one_sec);
            if self.peer_quotas.len() >= Self::MAX_PEERS
                && let Some(oldest) = self
                    .peer_quotas
                    .iter()
                    .min_by_key(|(_, w)| w.window_start)
                    .map(|(k, _)| *k)
            {
                self.peer_quotas.remove(&oldest);
            }
        }
        let peer_win = self
            .peer_quotas
            .entry(sender.0)
            .or_insert(CircuitQuotaWindow {
                window_start: now,
                bytes: 0,
                packets: 0,
            });
        if now.saturating_duration_since(peer_win.window_start) >= one_sec {
            peer_win.window_start = now;
            peer_win.bytes = 0;
            peer_win.packets = 0;
        }
        if peer_win.bytes.saturating_add(bytes) > self.per_peer_bytes_per_sec
            || peer_win.packets.saturating_add(1) > self.per_peer_packets_per_sec
        {
            return false;
        }

        // Commit both per-peer and global quota usage.
        peer_win.bytes = peer_win.bytes.saturating_add(bytes);
        peer_win.packets = peer_win.packets.saturating_add(1);
        match &mut self.global_quota {
            Some((start, used)) if now.saturating_duration_since(*start) < one_sec => {
                *used = used.saturating_add(bytes);
            }
            slot => {
                *slot = Some((now, bytes));
            }
        }
        true
    }

    fn consume_coordination_quota(&mut self, sender: &Address, now: Instant) -> bool {
        if self.per_peer_coord_per_sec == 0 || self.global_coord_per_sec == 0 {
            return false;
        }
        let one_sec = Duration::from_secs(1);

        let global_used = match self.global_coord_quota {
            Some((start, used)) if now.saturating_duration_since(start) < one_sec => used,
            _ => 0,
        };
        if global_used.saturating_add(1) > self.global_coord_per_sec {
            return false;
        }

        if !self.coord_quotas.contains_key(&sender.0) && self.coord_quotas.len() >= Self::MAX_PEERS
        {
            self.coord_quotas
                .retain(|_, (start, _)| now.saturating_duration_since(*start) < one_sec);
            if self.coord_quotas.len() >= Self::MAX_PEERS
                && let Some(oldest) = self
                    .coord_quotas
                    .iter()
                    .min_by_key(|(_, (start, _))| *start)
                    .map(|(k, _)| *k)
            {
                self.coord_quotas.remove(&oldest);
            }
        }
        let entry = self.coord_quotas.entry(sender.0).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= one_sec {
            entry.0 = now;
            entry.1 = 0;
        }
        if entry.1.saturating_add(1) > self.per_peer_coord_per_sec {
            return false;
        }

        entry.1 = entry.1.saturating_add(1);
        match &mut self.global_coord_quota {
            Some((start, used)) if now.saturating_duration_since(*start) < one_sec => {
                *used = used.saturating_add(1);
            }
            slot => {
                *slot = Some((now, 1));
            }
        }
        true
    }

    /// Processes an inbound authenticated [`P2pMessage::HolePunchRelay`] from
    /// `(authenticated_sender, sender_socket)` (`[S3-10]`):
    /// - When `is_circuit_data == false`: coordinates direct UDP hole-punching between two
    ///   registered cone/public peers with a fresh cryptographic `session_nonce` (eliminating
    ///   minute-boundary races!).
    /// - When `is_circuit_data == true`: forwards a bounded (`<= 2,048` B) symmetric-NAT circuit
    ///   datagram to `target`'s registered session socket under strict per-peer & global quotas.
    pub fn handle_relay_message(
        &mut self,
        authenticated_sender: Address,
        sender_socket: SocketAddr,
        msg: &P2pMessage,
        now: Instant,
    ) -> RelayForwardAction {
        let P2pMessage::HolePunchRelay {
            session_nonce,
            initiator,
            target,
            is_circuit_data,
            payload,
            ..
        } = msg
        else {
            return RelayForwardAction::Denied(RelayDenyReason::InvalidSenderOrMessage);
        };
        if *initiator != authenticated_sender {
            return RelayForwardAction::Denied(RelayDenyReason::InvalidSenderOrMessage);
        }
        if target == initiator {
            return RelayForwardAction::Denied(RelayDenyReason::SelfTarget);
        }
        if payload.len() > MAX_HOLE_PUNCH_RELAY_PAYLOAD_BYTES {
            return RelayForwardAction::Denied(RelayDenyReason::InvalidPayloadSize);
        }

        if *is_circuit_data {
            if payload.is_empty() {
                return RelayForwardAction::Denied(RelayDenyReason::InvalidPayloadSize);
            }
            let Some(target_entry) = self.peers.get(&target.0) else {
                return RelayForwardAction::Denied(RelayDenyReason::UnknownPeer);
            };
            let to_addr = target_entry.descriptor.socket_addr;
            if !self.consume_circuit_quota(&authenticated_sender, payload.len(), now) {
                return RelayForwardAction::Denied(RelayDenyReason::QuotaExceeded);
            }
            return RelayForwardAction::ForwardCircuitData {
                to_addr,
                message: Box::new(P2pMessage::HolePunchRelay {
                    session_nonce: *session_nonce,
                    initiator: authenticated_sender,
                    target: *target,
                    initiator_addr: crate::canonical_peer_addr(sender_socket),
                    is_circuit_data: true,
                    payload: payload.clone(),
                }),
            };
        }

        // Direct hole-punch coordination (`is_circuit_data == false`), strictly rate-limited per
        // peer and globally so authenticated peers cannot amplify coordination messages.
        if !self.peers.contains_key(&authenticated_sender.0) || !self.peers.contains_key(&target.0)
        {
            return RelayForwardAction::Denied(RelayDenyReason::UnknownPeer);
        }
        if !self.consume_coordination_quota(&authenticated_sender, now) {
            return RelayForwardAction::Denied(RelayDenyReason::QuotaExceeded);
        }
        let Some((plan_a, plan_b)) = self.coordinate_pair(&authenticated_sender, target) else {
            return RelayForwardAction::Denied(RelayDenyReason::NotDirectlyPunchable);
        };
        let init_sock = self.peers[&authenticated_sender.0].descriptor.socket_addr;
        let targ_sock = self.peers[&target.0].descriptor.socket_addr;
        let to_initiator = P2pMessage::HolePunchRelay {
            session_nonce: plan_a.session_nonce,
            initiator: authenticated_sender,
            target: *target,
            initiator_addr: plan_a.target_external_addr,
            is_circuit_data: false,
            payload: plan_a.encode(),
        };
        let to_target = P2pMessage::HolePunchRelay {
            session_nonce: plan_b.session_nonce,
            initiator: authenticated_sender,
            target: *target,
            initiator_addr: plan_b.target_external_addr,
            is_circuit_data: false,
            payload: plan_b.encode(),
        };
        RelayForwardAction::HolePunchCoordinate {
            to_initiator: (init_sock, Box::new(to_initiator)),
            to_target: (targ_sock, Box::new(to_target)),
        }
    }

    /// Registers or updates a connected peer's descriptor and classified [`NatTopology`],
    /// enforcing a strict per-subnet cap (`<= 16` peers per non-loopback `/24` IPv4 or `/48` IPv6)
    /// as well as the global [`Self::MAX_PEERS`] cap.
    pub fn register_peer(&mut self, mut descriptor: PeerDescriptor, topology: NatTopology) {
        descriptor.socket_addr = crate::canonical_peer_addr(descriptor.socket_addr);
        let candidate = RegisteredNatPeer {
            descriptor,
            topology,
            order: self.next_order,
        };
        let sb = candidate.subnet_bucket();
        let key = candidate.descriptor.address.0;

        if sb != RelaySubnetBucket::Loopback {
            let same_subnet_others = self
                .peers
                .iter()
                .filter(|(k, entry)| **k != key && entry.subnet_bucket() == sb)
                .count();
            if same_subnet_others >= Self::MAX_PEERS_PER_SUBNET {
                let evict_in_subnet = self
                    .peers
                    .iter()
                    .filter(|(k, entry)| {
                        **k != key
                            && entry.subnet_bucket() == sb
                            && entry.punchable_external_addr().is_none()
                    })
                    .min_by_key(|(_, entry)| entry.order)
                    .or_else(|| {
                        self.peers
                            .iter()
                            .filter(|(k, entry)| **k != key && entry.subnet_bucket() == sb)
                            .min_by_key(|(_, entry)| entry.order)
                    })
                    .map(|(k, _)| *k);
                if let Some(evict_k) = evict_in_subnet {
                    self.peers.remove(&evict_k);
                    self.peer_quotas.remove(&evict_k);
                    self.coord_quotas.remove(&evict_k);
                }
            }
        }

        if !self.peers.contains_key(&key) && self.peers.len() >= Self::MAX_PEERS {
            let evict_key = self
                .peers
                .iter()
                .filter(|(_, entry)| entry.punchable_external_addr().is_none())
                .min_by_key(|(_, entry)| entry.order)
                .or_else(|| self.peers.iter().min_by_key(|(_, entry)| entry.order))
                .map(|(k, _)| *k);
            if let Some(k) = evict_key {
                self.peers.remove(&k);
                self.peer_quotas.remove(&k);
                self.coord_quotas.remove(&k);
            }
        }
        self.next_order = self.next_order.wrapping_add(1);
        self.peers.insert(key, candidate);
    }

    /// Registers a peer directly from its [`NatDetector`] reflection history.
    pub fn register_from_detector(&mut self, descriptor: PeerDescriptor, detector: &NatDetector) {
        self.register_peer(descriptor, detector.classify());
    }

    /// Produces simultaneous `(plan_for_a, plan_for_b)` 2-packet UDP hole-punch instructions when
    /// both `peer_a` and `peer_b` have consistent endpoint-independent external mappings.
    ///
    /// Returns `None` if either peer is unknown or behind an unpunchable `SymmetricNatRelayRequired`.
    pub fn coordinate_pair(
        &mut self,
        peer_a: &Address,
        peer_b: &Address,
    ) -> Option<(HolePunchPlan, HolePunchPlan)> {
        if peer_a == peer_b {
            return None;
        }
        let entry_a = self.peers.get(&peer_a.0)?;
        let entry_b = self.peers.get(&peer_b.0)?;
        let ext_a = entry_a.punchable_external_addr_with_loopback(self.allow_loopback)?;
        let ext_b = entry_b.punchable_external_addr_with_loopback(self.allow_loopback)?;
        let target_a = entry_a.descriptor.address;
        let static_a = entry_a.descriptor.static_x25519;
        let target_b = entry_b.descriptor.address;
        let static_b = entry_b.descriptor.static_x25519;

        let ctr = self.next_counter;
        self.next_counter = self.next_counter.wrapping_add(1);
        let session_nonce = derive_hole_punch_nonce(&self.relay_salt, ctr, peer_a, peer_b);

        let plan_for_a = HolePunchPlan {
            session_nonce,
            target_peer: target_b,
            target_static_x25519: static_b,
            target_external_addr: ext_b,
            probe_packets: HolePunchPlan::DEFAULT_PROBE_PACKETS,
            retry_spacing_ms: HolePunchPlan::DEFAULT_RETRY_SPACING_MS,
        };
        let plan_for_b = HolePunchPlan {
            session_nonce,
            target_peer: target_a,
            target_static_x25519: static_a,
            target_external_addr: ext_a,
            probe_packets: HolePunchPlan::DEFAULT_PROBE_PACKETS,
            retry_spacing_ms: HolePunchPlan::DEFAULT_RETRY_SPACING_MS,
        };
        Some((plan_for_a, plan_for_b))
    }
}
