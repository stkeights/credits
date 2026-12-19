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
pub(super) fn is_valid_hole_punch_target(addr: &SocketAddr) -> bool {
    addr.port() != 0
        && (crate::kademlia_table::is_public_ip(&addr.ip())
            || (cfg!(test) && addr.ip().is_loopback()))
}

impl HolePunchPlan {
    pub const DEFAULT_PROBE_PACKETS: u8 = WireHolePunchPlan::DEFAULT_PROBE_PACKETS;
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

    /// Executes the UDP punch burst (`2..=8` packets) over `endpoint` (`ChannelTag::P2pHandshake`).
    pub fn execute_punch(
        &self,
        endpoint: &mut DatagramEndpoint,
        local_address: &Address,
    ) -> io::Result<usize> {
        if !is_valid_hole_punch_target(&self.target_external_addr) {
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
    pub(super) fn punchable_external_addr(&self) -> Option<SocketAddr> {
        let addr = match self.topology {
            NatTopology::PublicDirect(addr) => Some(addr),
            NatTopology::EndpointIndependentCone {
                external_mapped, ..
            } => Some(external_mapped),
            NatTopology::Unknown | NatTopology::SymmetricNatRelayRequired { .. } => None,
        }?;
        is_valid_hole_punch_target(&addr).then_some(addr)
    }
}

/// Maximum peers tracked concurrently by [`HolePunchRelay`].
pub const MAX_HOLE_PUNCH_RELAY_PEERS: usize = 4_096;

/// Rendezvous coordinator hosted implicitly by any public peer to introduce two home-NAT peers
/// whose [`NatDetector`] classifications support direct UDP hole-punching (`EndpointIndependentCone`
/// or `PublicDirect`).
pub struct HolePunchRelay {
    pub(super) peers: BTreeMap<[u8; 32], RegisteredNatPeer>,
    pub(super) relay_salt: [u8; 32],
    pub(super) next_counter: u64,
    pub(super) next_order: u64,
}

impl Default for HolePunchRelay {
    fn default() -> Self {
        Self::new()
    }
}

impl HolePunchRelay {
    pub const MAX_PEERS: usize = MAX_HOLE_PUNCH_RELAY_PEERS;

    #[must_use]
    pub fn new() -> Self {
        let mut relay_salt = [0u8; 32];
        os_random_fill(&mut relay_salt);
        Self {
            peers: BTreeMap::new(),
            relay_salt,
            next_counter: 1,
            next_order: 1,
        }
    }

    #[inline]
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Registers or updates a connected peer's descriptor and classified [`NatTopology`].
    pub fn register_peer(&mut self, descriptor: PeerDescriptor, topology: NatTopology) {
        if !self.peers.contains_key(&descriptor.address.0) && self.peers.len() >= Self::MAX_PEERS {
            let evict_key = self
                .peers
                .iter()
                .filter(|(_, entry)| entry.punchable_external_addr().is_none())
                .min_by_key(|(_, entry)| entry.order)
                .or_else(|| self.peers.iter().min_by_key(|(_, entry)| entry.order))
                .map(|(k, _)| *k);
            if let Some(k) = evict_key {
                self.peers.remove(&k);
            }
        }
        let order = self.next_order;
        self.next_order = self.next_order.wrapping_add(1);
        self.peers.insert(
            descriptor.address.0,
            RegisteredNatPeer {
                descriptor,
                topology,
                order,
            },
        );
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
        let ext_a = entry_a.punchable_external_addr()?;
        let ext_b = entry_b.punchable_external_addr()?;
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
