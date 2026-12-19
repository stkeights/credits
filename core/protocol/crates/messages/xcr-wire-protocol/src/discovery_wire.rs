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

//! Pure, zero-I/O codecs and digest derivations for serverless peer discovery (BEP-5/BEP-32
//! Mainline DHT KRPC, `XCL1` LAN multicast beacons, `XCHP`/`XCPP` UDP hole-punching) and salted
//! 64-bit SipHash-2-4 gossip sketch reconciliation (`IFR-20`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Rotating BEP-5 DHT `info_hash` derivation, static `NetworkProfile`
//!   Mainline DHT rendezvous hash, `XCL1` LAN beacons, `XCHP`/`XCPP` hole-punch frames, and
//!   SipHash-2-4 sketch reconciliation keys are live discovery/sync formats; breaking edits
//!   isolate peers or silently break lazy gossip sync.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use xcr_consensus::NetworkProfile;
use xcr_crypto::{ct_eq_slice, domain_hash, sha3_256};
use xcr_primitives::{Address, EpochId, Hash32};

use crate::p2p::{
    GOSSIP_SKETCH_KIND_CONTRACT_OPS, GOSSIP_SKETCH_KIND_SHARES, MAX_GOSSIP_SKETCH_IDS, P2pMessage,
};
use crate::peer::{decode_socket_addr, decode_socket_addr_allow_loopback, encode_socket_addr};

// ── Serverless Discovery Constants & Domain Tags ────────────────────────────────────────────────

/// Seconds per UTC day (`86,400`), rotating the global Mainline DHT rendezvous topic every 24 hours.
pub const SECONDS_PER_UTC_DAY: u64 = 86_400;

/// Standard public BitTorrent Mainline DHT bootstrap routers (independent global DHT infrastructure).
pub const PUBLIC_MAINLINE_DHT_ROUTERS: &[&str] = &[
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "router.utorrent.com:6881",
];

/// Extended list of third-party BEP-5 Mainline DHT entry routers for ownerless discovery.
pub const MAINLINE_DHT_ROUTERS: &[&str] = &[
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "router.utorrent.com:6881",
    "dht.aelitis.com:6881",
];

/// Administratively scoped IPv4 multicast address (`239.255.88.67`, `'X' = 88, 'C' = 67`) for LAN rendezvous.
pub const LAN_RENDEZVOUS_MULTICAST_IPV4: Ipv4Addr = Ipv4Addr::new(239, 255, 88, 67);
/// Default UDP port for local LAN multicast peer discovery (`9509`).
pub const LAN_RENDEZVOUS_PORT: u16 = 9_509;
/// 4-byte wire magic for local LAN rendezvous frames (`"XCL1"`).
pub const LAN_RENDEZVOUS_MAGIC: [u8; 4] = *b"XCL1";
/// Fixed 102-byte length of a [`LanRendezvousFrame`].
pub const LAN_FRAME_LEN: usize = 102;

/// 4-byte wire magic for coordinated UDP hole-punch plans (`"XCHP"`).
pub const HOLE_PUNCH_PLAN_MAGIC: [u8; 4] = *b"XCHP";
/// 4-byte wire magic for 53-byte UDP hole-punch probe payloads (`"XCPP"`).
pub const HOLE_PUNCH_PROBE_MAGIC: [u8; 4] = *b"XCPP";
/// Fixed wire length of a hole-punch probe payload.
pub const HOLE_PUNCH_PROBE_LEN: usize = 53;

/// Maximum accepted KRPC packet size (`8 KiB`).
pub const MAX_KRPC_PACKET_BYTES: usize = 8_192;
/// Maximum bencode nesting depth accepted from untrusted UDP packets.
pub const MAX_BENCODE_DEPTH: usize = 16;
/// Maximum bencode items accepted in one KRPC packet.
pub const MAX_BENCODE_ITEMS: usize = 512;

/// Domain tag for daily rotating BEP-5 `info_hash` derivation.
pub const DHT_RENDEZVOUS_DOMAIN: &str = "XCR.SERVERLESS.DHT_RENDEZVOUS.V1";
/// Domain prefix for static `NetworkProfile` Mainline DHT `sha3_256` rendezvous derivation.
pub const MAINLINE_DHT_RENDEZVOUS_PREFIX: &str = "XCR.MAINLINE_DHT.RENDEZVOUS.V1:";
/// Domain tag for the 16-byte chain tag inside `XCL1` LAN rendezvous beacons.
pub const LAN_BEACON_TAG_DOMAIN: &str = "XCR.SERVERLESS.LAN_BEACON_TAG.V1";
/// Domain tag for the 8-byte integrity digest inside `XCL1` LAN rendezvous beacons.
pub const LAN_BEACON_MAC_DOMAIN: &str = "XCR.SERVERLESS.LAN_BEACON_MAC.V1";
/// Domain tag for the 8-byte probe tag inside `XCPP` hole-punch probes.
pub const HOLE_PUNCH_PROBE_DOMAIN: &str = "XCR.SERVERLESS.HOLE_PUNCH_PROBE.V1";
/// Domain tag for deriving per-pair hole-punch session nonces.
pub const HOLE_PUNCH_NONCE_DOMAIN: &str = "XCR.SERVERLESS.HOLE_PUNCH_NONCE.V1";
/// Domain tag for deriving symmetric per-link SipHash-2-4 gossip sketch keys.
pub const SKETCH_LINK_KEY_DOMAIN: &str = "XCR.P2P.SKETCH_LINK_KEY.V1";
/// Domain tag for deriving per-node gossip sketch rotation seeds.
pub const SKETCH_ROTATION_DOMAIN: &str = "XCR.P2P.SKETCH_ROTATION.V1";

// ── Mainline DHT Rendezvous Info-Hash Derivations ───────────────────────────────────────────────

/// Deterministically derives the 20-byte BEP-5 `info_hash` for `(chain_id, run, utc_day)`.
#[must_use]
pub fn rendezvous_info_hash(chain_id: &str, run: u32, utc_day: u64) -> [u8; 20] {
    let digest = domain_hash(
        DHT_RENDEZVOUS_DOMAIN,
        &[
            chain_id.as_bytes(),
            &run.to_le_bytes(),
            &utc_day.to_le_bytes(),
        ],
    );
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest.0[..20]);
    out
}

/// Returns `[current_utc_day_hash, previous_utc_day_hash]` so peers across UTC midnight boundaries
/// or minor clock skews still find each other on the Mainline DHT.
#[must_use]
pub fn active_rendezvous_info_hashes(
    chain_id: &str,
    run: u32,
    unix_timestamp_secs: u64,
) -> [[u8; 20]; 2] {
    let utc_day = unix_timestamp_secs / SECONDS_PER_UTC_DAY;
    [
        rendezvous_info_hash(chain_id, run, utc_day),
        rendezvous_info_hash(chain_id, run, utc_day.saturating_sub(1)),
    ]
}

/// Derives the deterministic 20-byte static BEP-5 `info_hash` for `network` using SHA3-256.
/// Returns `None` for `NetworkProfile::LocalDevnet`.
#[must_use]
pub fn network_dht_infohash(network: NetworkProfile) -> Option<[u8; 20]> {
    if matches!(network, NetworkProfile::LocalDevnet) {
        return None;
    }
    let mut preimage = Vec::with_capacity(64);
    preimage.extend_from_slice(MAINLINE_DHT_RENDEZVOUS_PREFIX.as_bytes());
    preimage.extend_from_slice(network.chain_id().as_bytes());
    let digest = sha3_256(&preimage);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    Some(out)
}

/// Kademlia 160-bit XOR distance between two BEP-5 node/info hashes.
#[must_use]
pub fn xor_distance(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut d = [0u8; 20];
    for i in 0..20 {
        d[i] = a[i] ^ b[i];
    }
    d
}

// ── IP Classification Helpers ───────────────────────────────────────────────────────────────────

/// Returns `true` iff `ip` is globally routable public unicast (excluding loopback, RFC 1918,
/// link-local, CGNAT, documentation, benchmarking, Teredo/6to4/NAT64, multicast, and reserved).
#[must_use]
pub fn is_public_ip(ip: &IpAddr) -> bool {
    let mut ip = *ip;
    if let IpAddr::V6(v6) = ip
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        ip = IpAddr::V4(v4);
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_zero_net = o[0] == 0;
            let is_reserved_class_e = o[0] >= 240;
            let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;
            let is_6to4_relay = o[0] == 192 && o[1] == 88 && o[2] == 99;
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            let is_benchmarking = o[0] == 198 && (o[1] & 0xfe) == 18;
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_zero_net
                || is_reserved_class_e
                || is_ietf_protocol
                || is_6to4_relay
                || is_cgnat
                || is_benchmarking)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let first = segs[0];
            let is_documentation = first == 0x2001 && segs[1] == 0x0db8;
            let is_teredo = first == 0x2001 && segs[1] == 0x0000;
            let is_6to4 = first == 0x2002;
            let is_nat64 = first == 0x0064 && segs[1] == 0xff9b;
            let is_discard = first == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            let is_v4_compat = segs[0..6] == [0; 6] && !v6.is_loopback() && !v6.is_unspecified();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_documentation
                || is_teredo
                || is_6to4
                || is_nat64
                || is_discard
                || is_v4_compat
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80)
        }
    }
}

/// Returns `true` strictly for loopback, RFC 1918 private, RFC 3927 link-local, RFC 4193 IPv6 ULA,
/// or IPv6 link-local addresses (`NODE-07`).
#[must_use]
pub fn is_lan_or_loopback_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

// ── XCL1 LAN Rendezvous Frame ───────────────────────────────────────────────────────────────────

/// Computes the 16-byte chain tag for an `XCL1` LAN rendezvous frame.
#[must_use]
pub fn compute_lan_chain_tag(chain_id: &str, run: u32) -> [u8; 16] {
    let h = domain_hash(
        LAN_BEACON_TAG_DOMAIN,
        &[chain_id.as_bytes(), &run.to_le_bytes()],
    );
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&h.0[..16]);
    tag
}

/// Computes the 8-byte unkeyed integrity digest for an `XCL1` LAN rendezvous frame.
#[must_use]
pub fn compute_lan_mac(chain_id: &str, run: u32, header_and_body: &[u8]) -> [u8; 8] {
    let h = domain_hash(
        LAN_BEACON_MAC_DOMAIN,
        &[chain_id.as_bytes(), &run.to_le_bytes(), header_and_body],
    );
    let mut mac = [0u8; 8];
    mac.copy_from_slice(&h.0[..8]);
    mac
}

/// 102-byte local LAN discovery frame (`XCL1`) bound to `(chain_id, run)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LanRendezvousFrame {
    pub node_address: Address,
    pub static_x25519: [u8; 32],
    pub p2p_port: u16,
    pub nonce: u64,
}

impl LanRendezvousFrame {
    #[must_use]
    pub fn encode(&self, chain_id: &str, run: u32) -> [u8; LAN_FRAME_LEN] {
        let mut buf = [0u8; LAN_FRAME_LEN];
        buf[0..4].copy_from_slice(&LAN_RENDEZVOUS_MAGIC);
        buf[4..20].copy_from_slice(&compute_lan_chain_tag(chain_id, run));
        buf[20..52].copy_from_slice(self.node_address.as_bytes());
        buf[52..84].copy_from_slice(&self.static_x25519);
        buf[84..86].copy_from_slice(&self.p2p_port.to_le_bytes());
        buf[86..94].copy_from_slice(&self.nonce.to_le_bytes());
        let mac = compute_lan_mac(chain_id, run, &buf[..94]);
        buf[94..102].copy_from_slice(&mac);
        buf
    }

    #[must_use]
    pub fn decode(bytes: &[u8], expected_chain_id: &str, expected_run: u32) -> Option<Self> {
        if bytes.len() != LAN_FRAME_LEN || bytes[0..4] != LAN_RENDEZVOUS_MAGIC {
            return None;
        }
        let expected_tag = compute_lan_chain_tag(expected_chain_id, expected_run);
        if !ct_eq_slice(&bytes[4..20], &expected_tag) {
            return None;
        }
        let expected_mac = compute_lan_mac(expected_chain_id, expected_run, &bytes[..94]);
        if !ct_eq_slice(&bytes[94..102], &expected_mac) {
            return None;
        }
        let p2p_port = u16::from_le_bytes(bytes[84..86].try_into().ok()?);
        if p2p_port == 0 {
            return None;
        }
        Some(Self {
            node_address: Address::from_bytes(bytes[20..52].try_into().ok()?),
            static_x25519: bytes[52..84].try_into().ok()?,
            p2p_port,
            nonce: u64::from_le_bytes(bytes[86..94].try_into().ok()?),
        })
    }
}

// ── XCHP / XCPP UDP Hole-Punching Wire Codec ────────────────────────────────────────────────────

/// Derives a deterministic 64-bit hole-punch session nonce from `(relay_salt, counter, peer_a, peer_b)`.
#[must_use]
pub fn derive_hole_punch_nonce(
    relay_salt: &[u8; 32],
    counter: u64,
    peer_a: &Address,
    peer_b: &Address,
) -> u64 {
    let nonce_hash = domain_hash(
        HOLE_PUNCH_NONCE_DOMAIN,
        &[
            relay_salt,
            &counter.to_le_bytes(),
            peer_a.as_bytes(),
            peer_b.as_bytes(),
        ],
    );
    u64::from_le_bytes(nonce_hash.0[..8].try_into().expect("8-byte slice"))
}

/// Coordinated 2-packet UDP hole-punch instruction (`XCHP`) and 53-byte probe (`XCPP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolePunchPlan {
    pub session_nonce: u64,
    pub target_peer: Address,
    pub target_static_x25519: [u8; 32],
    pub target_external_addr: SocketAddr,
    pub probe_packets: u8,
    pub retry_spacing_ms: u16,
}

impl HolePunchPlan {
    pub const DEFAULT_PROBE_PACKETS: u8 = 2;
    pub const MAX_PROBE_PACKETS: u8 = 8;
    pub const DEFAULT_RETRY_SPACING_MS: u16 = 25;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(98);
        out.extend_from_slice(&HOLE_PUNCH_PLAN_MAGIC);
        out.extend_from_slice(&self.session_nonce.to_le_bytes());
        out.extend_from_slice(self.target_peer.as_bytes());
        out.extend_from_slice(&self.target_static_x25519);
        encode_socket_addr(&self.target_external_addr, &mut out);
        out.push(self.probe_packets);
        out.extend_from_slice(&self.retry_spacing_ms.to_le_bytes());
        out
    }

    fn decode_inner(bytes: &[u8], allow_loopback: bool) -> Option<Self> {
        if bytes.len() < 86 || bytes[0..4] != HOLE_PUNCH_PLAN_MAGIC {
            return None;
        }
        let session_nonce = u64::from_le_bytes(bytes[4..12].try_into().ok()?);
        let target_peer = Address::from_bytes(bytes[12..44].try_into().ok()?);
        let target_static_x25519: [u8; 32] = bytes[44..76].try_into().ok()?;
        let mut pos = 76usize;
        let target_external_addr = if allow_loopback {
            decode_socket_addr_allow_loopback(bytes, &mut pos)?
        } else {
            decode_socket_addr(bytes, &mut pos)?
        };
        let target_ok = target_external_addr.port() != 0
            && (is_public_ip(&target_external_addr.ip())
                || (allow_loopback && target_external_addr.ip().is_loopback()));
        if !target_ok || pos + 3 != bytes.len() {
            return None;
        }
        let probe_packets = bytes[pos];
        if probe_packets == 0 || probe_packets > Self::MAX_PROBE_PACKETS {
            return None;
        }
        let retry_spacing_ms = u16::from_le_bytes(bytes[pos + 1..pos + 3].try_into().ok()?);
        Some(Self {
            session_nonce,
            target_peer,
            target_static_x25519,
            target_external_addr,
            probe_packets,
            retry_spacing_ms,
        })
    }

    /// Decodes an `XCHP` hole-punch plan, requiring a globally routable public IP target.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        Self::decode_inner(bytes, false)
    }

    /// Like [`Self::decode`], permitting loopback targets for deterministic local tests.
    #[must_use]
    pub fn decode_allow_loopback(bytes: &[u8]) -> Option<Self> {
        Self::decode_inner(bytes, true)
    }

    /// Builds a 53-byte `XCPP` hole-punch probe payload (`seq in 0..probe_packets`).
    #[must_use]
    pub fn encode_probe_payload(
        &self,
        sender_address: &Address,
        seq: u8,
    ) -> [u8; HOLE_PUNCH_PROBE_LEN] {
        let mut buf = [0u8; HOLE_PUNCH_PROBE_LEN];
        buf[0..4].copy_from_slice(&HOLE_PUNCH_PROBE_MAGIC);
        buf[4..12].copy_from_slice(&self.session_nonce.to_le_bytes());
        buf[12..44].copy_from_slice(sender_address.as_bytes());
        buf[44] = seq;
        let tag = domain_hash(
            HOLE_PUNCH_PROBE_DOMAIN,
            &[&buf[..45], self.target_peer.as_bytes()],
        );
        buf[45..53].copy_from_slice(&tag.0[..8]);
        buf
    }

    /// The return-routability cookie echoed by a hole-punch probe (always `None` for `XCPP`).
    #[must_use]
    pub fn return_routability_cookie(payload: &[u8]) -> Option<[u8; 8]> {
        let _ = payload;
        None
    }

    /// Verifies an incoming 53-byte `XCPP` probe intended for `local_address`, failing closed when
    /// `expected_session_nonce` is `None`.
    #[must_use]
    pub fn verify_probe_payload(
        payload: &[u8],
        local_address: &Address,
        expected_session_nonce: Option<u64>,
    ) -> Option<(Address, u64, u8)> {
        let exp = expected_session_nonce?;
        if payload.len() != HOLE_PUNCH_PROBE_LEN || payload[0..4] != HOLE_PUNCH_PROBE_MAGIC {
            return None;
        }
        let nonce = u64::from_le_bytes(payload[4..12].try_into().ok()?);
        if nonce != exp {
            return None;
        }
        let sender = Address::from_bytes(payload[12..44].try_into().ok()?);
        let seq = payload[44];
        let expected_tag = domain_hash(
            HOLE_PUNCH_PROBE_DOMAIN,
            &[&payload[..45], local_address.as_bytes()],
        );
        if !ct_eq_slice(&payload[45..53], &expected_tag.0[..8]) {
            return None;
        }
        Some((sender, nonce, seq))
    }
}

// ── BEP-5 / BEP-32 KRPC Wire Codec ──────────────────────────────────────────────────────────────

/// Compact 26-byte BEP-5 IPv4 DHT routing contact (`[node_id: 20B][ipv4: 4B][port_be: 2B]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainlineDhtNode {
    pub node_id: [u8; 20],
    pub addr: SocketAddrV4,
}

/// Compact 38-byte BEP-32 IPv6 DHT routing contact (`[node_id: 20B][ipv6: 16B][port_be: 2B]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainlineDhtNode6 {
    pub node_id: [u8; 20],
    pub addr: SocketAddrV6,
}

/// Extracted peer endpoints, closer Kademlia DHT contacts, and announce write token from a KRPC packet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KrpcDecodedResponse {
    pub tx_id: Vec<u8>,
    pub query_method: Option<String>,
    pub responder_id: Option<[u8; 20]>,
    pub target_or_info_hash: Option<[u8; 20]>,
    pub peers: Vec<SocketAddr>,
    pub nodes: Vec<MainlineDhtNode>,
    pub nodes6: Vec<MainlineDhtNode6>,
    pub token: Option<Vec<u8>>,
    pub announced_port: Option<u16>,
    pub implied_port: bool,
}

fn format_u64_ascii(mut val: u64, buf: &mut [u8; 20]) -> &[u8] {
    if val == 0 {
        buf[19] = b'0';
        return &buf[19..20];
    }
    let mut pos = 20usize;
    while val > 0 {
        pos -= 1;
        buf[pos] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    &buf[pos..20]
}

#[inline]
fn push_bencode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut num_buf = [0u8; 20];
    let s = format_u64_ascii(bytes.len() as u64, &mut num_buf);
    out.extend_from_slice(s);
    out.push(b':');
    out.extend_from_slice(bytes);
}

#[inline]
fn push_bencode_u64(out: &mut Vec<u8>, val: u64) {
    let mut num_buf = [0u8; 20];
    out.push(b'i');
    out.extend_from_slice(format_u64_ascii(val, &mut num_buf));
    out.push(b'e');
}

/// Encodes a BEP-5 `get_peers` KRPC query with canonically sorted dictionary keys.
#[must_use]
pub fn encode_get_peers(tx_id: &[u8], node_id: &[u8; 20], info_hash: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(104 + tx_id.len());
    out.push(b'd');
    push_bencode_bytes(&mut out, b"a");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, node_id);
    push_bencode_bytes(&mut out, b"info_hash");
    push_bencode_bytes(&mut out, info_hash);
    out.push(b'e');
    push_bencode_bytes(&mut out, b"q");
    push_bencode_bytes(&mut out, b"get_peers");
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"q");
    out.push(b'e');
    out
}

/// Encodes a BEP-5 `find_node` KRPC query with canonically sorted dictionary keys.
#[must_use]
pub fn encode_find_node(tx_id: &[u8], node_id: &[u8; 20], target: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(104 + tx_id.len());
    out.push(b'd');
    push_bencode_bytes(&mut out, b"a");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, node_id);
    push_bencode_bytes(&mut out, b"target");
    push_bencode_bytes(&mut out, target);
    out.push(b'e');
    push_bencode_bytes(&mut out, b"q");
    push_bencode_bytes(&mut out, b"find_node");
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"q");
    out.push(b'e');
    out
}

/// Encodes a BEP-5 `announce_peer` KRPC query with canonically sorted dictionary keys.
#[must_use]
pub fn encode_announce_peer(
    tx_id: &[u8],
    node_id: &[u8; 20],
    info_hash: &[u8; 20],
    port: u16,
    token: &[u8],
    implied_port: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(144 + tx_id.len() + token.len());
    out.push(b'd');
    push_bencode_bytes(&mut out, b"a");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, node_id);
    push_bencode_bytes(&mut out, b"implied_port");
    push_bencode_u64(&mut out, u64::from(implied_port));
    push_bencode_bytes(&mut out, b"info_hash");
    push_bencode_bytes(&mut out, info_hash);
    push_bencode_bytes(&mut out, b"port");
    push_bencode_u64(&mut out, u64::from(port));
    push_bencode_bytes(&mut out, b"token");
    push_bencode_bytes(&mut out, token);
    out.push(b'e');
    push_bencode_bytes(&mut out, b"q");
    push_bencode_bytes(&mut out, b"announce_peer");
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"q");
    out.push(b'e');
    out
}

/// Encodes a BEP-5 `get_peers` KRPC response carrying compact 6-byte IPv4 `values`, 26-byte `nodes`, and `token`.
#[must_use]
pub fn encode_get_peers_response(
    tx_id: &[u8],
    responder_id: &[u8; 20],
    peers: &[SocketAddrV4],
    nodes: &[MainlineDhtNode],
    token: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + peers.len() * 8 + nodes.len() * 26 + token.len());
    out.push(b'd');
    push_bencode_bytes(&mut out, b"r");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, responder_id);
    if !nodes.is_empty() {
        let mut packed_nodes = Vec::with_capacity(nodes.len() * 26);
        for n in nodes {
            packed_nodes.extend_from_slice(&n.node_id);
            packed_nodes.extend_from_slice(&n.addr.ip().octets());
            packed_nodes.extend_from_slice(&n.addr.port().to_be_bytes());
        }
        push_bencode_bytes(&mut out, b"nodes");
        push_bencode_bytes(&mut out, &packed_nodes);
    }
    if !token.is_empty() {
        push_bencode_bytes(&mut out, b"token");
        push_bencode_bytes(&mut out, token);
    }
    if !peers.is_empty() {
        push_bencode_bytes(&mut out, b"values");
        out.push(b'l');
        for peer in peers {
            let mut compact = [0u8; 6];
            compact[0..4].copy_from_slice(&peer.ip().octets());
            compact[4..6].copy_from_slice(&peer.port().to_be_bytes());
            push_bencode_bytes(&mut out, &compact);
        }
        out.push(b'e');
    }
    out.push(b'e');
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"r");
    out.push(b'e');
    out
}

/// Encodes a BEP-32 `get_peers` KRPC response carrying compact 18-byte IPv6 `values`, 38-byte `nodes6`, and `token`.
#[must_use]
pub fn encode_get_peers_response_v6(
    tx_id: &[u8],
    responder_id: &[u8; 20],
    peers: &[SocketAddrV6],
    nodes6: &[MainlineDhtNode6],
    token: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + peers.len() * 20 + nodes6.len() * 38 + token.len());
    out.push(b'd');
    push_bencode_bytes(&mut out, b"r");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, responder_id);
    if !nodes6.is_empty() {
        let mut packed = Vec::with_capacity(nodes6.len() * 38);
        for n in nodes6 {
            packed.extend_from_slice(&n.node_id);
            packed.extend_from_slice(&n.addr.ip().octets());
            packed.extend_from_slice(&n.addr.port().to_be_bytes());
        }
        push_bencode_bytes(&mut out, b"nodes6");
        push_bencode_bytes(&mut out, &packed);
    }
    if !token.is_empty() {
        push_bencode_bytes(&mut out, b"token");
        push_bencode_bytes(&mut out, token);
    }
    if !peers.is_empty() {
        push_bencode_bytes(&mut out, b"values");
        out.push(b'l');
        for peer in peers {
            let mut compact = [0u8; 18];
            compact[0..16].copy_from_slice(&peer.ip().octets());
            compact[16..18].copy_from_slice(&peer.port().to_be_bytes());
            push_bencode_bytes(&mut out, &compact);
        }
        out.push(b'e');
    }
    out.push(b'e');
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"r");
    out.push(b'e');
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BencodeVal<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    List(Vec<BencodeVal<'a>>),
    Dict(Vec<(&'a [u8], BencodeVal<'a>)>),
}

impl<'a> BencodeVal<'a> {
    fn get_bytes(&self, key: &[u8]) -> Option<&'a [u8]> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| {
            if *k == key
                && let Self::Bytes(b) = v
            {
                Some(*b)
            } else {
                None
            }
        })
    }

    fn get_int(&self, key: &[u8]) -> Option<i64> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| {
            if *k == key
                && let Self::Int(n) = v
            {
                Some(*n)
            } else {
                None
            }
        })
    }

    fn get_list(&self, key: &[u8]) -> Option<&[BencodeVal<'a>]> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| {
            if *k == key
                && let Self::List(items) = v
            {
                Some(items.as_slice())
            } else {
                None
            }
        })
    }

    fn get_dict(&self, key: &[u8]) -> Option<&BencodeVal<'a>> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| {
            if *k == key && matches!(v, Self::Dict(_)) {
                Some(v)
            } else {
                None
            }
        })
    }
}

fn parse_bencode_bytes<'a>(input: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let start = *pos;
    if start >= input.len() || !input[start].is_ascii_digit() {
        return None;
    }
    let mut len = 0usize;
    let mut digits = 0usize;
    while *pos < input.len() && input[*pos].is_ascii_digit() {
        let d = (input[*pos] - b'0') as usize;
        if digits == 1 && len == 0 {
            return None;
        }
        len = len.checked_mul(10)?.checked_add(d)?;
        *pos += 1;
        digits += 1;
        if digits > 6 || len > MAX_KRPC_PACKET_BYTES {
            return None;
        }
    }
    if *pos >= input.len() || input[*pos] != b':' {
        return None;
    }
    *pos += 1;
    let end = pos.checked_add(len)?;
    let slice = input.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

fn parse_bencode_value<'a>(
    input: &'a [u8],
    pos: &mut usize,
    depth: usize,
    budget: &mut usize,
) -> Option<BencodeVal<'a>> {
    if depth > MAX_BENCODE_DEPTH || *budget == 0 || *pos >= input.len() {
        return None;
    }
    *budget -= 1;
    match input[*pos] {
        b'i' => {
            *pos += 1;
            let neg = if *pos < input.len() && input[*pos] == b'-' {
                *pos += 1;
                true
            } else {
                false
            };
            if *pos >= input.len() || !input[*pos].is_ascii_digit() {
                return None;
            }
            let first_digit = input[*pos];
            let mut acc = 0i64;
            let mut count = 0usize;
            while *pos < input.len() && input[*pos].is_ascii_digit() {
                let d = i64::from(input[*pos] - b'0');
                acc = if neg {
                    acc.checked_mul(10)?.checked_sub(d)?
                } else {
                    acc.checked_mul(10)?.checked_add(d)?
                };
                *pos += 1;
                count += 1;
                if count > 19 {
                    return None;
                }
            }
            if (neg && acc == 0) || (first_digit == b'0' && count > 1) {
                return None;
            }
            if *pos >= input.len() || input[*pos] != b'e' {
                return None;
            }
            *pos += 1;
            Some(BencodeVal::Int(acc))
        }
        b'l' => {
            *pos += 1;
            let mut items = Vec::new();
            while *pos < input.len() && input[*pos] != b'e' {
                items.push(parse_bencode_value(input, pos, depth + 1, budget)?);
            }
            if *pos >= input.len() || input[*pos] != b'e' {
                return None;
            }
            *pos += 1;
            Some(BencodeVal::List(items))
        }
        b'd' => {
            *pos += 1;
            let mut entries = Vec::new();
            while *pos < input.len() && input[*pos] != b'e' {
                if *budget == 0 {
                    return None;
                }
                *budget -= 1;
                let key = parse_bencode_bytes(input, pos)?;
                let val = parse_bencode_value(input, pos, depth + 1, budget)?;
                entries.push((key, val));
            }
            if *pos >= input.len() || input[*pos] != b'e' {
                return None;
            }
            *pos += 1;
            Some(BencodeVal::Dict(entries))
        }
        b'0'..=b'9' => parse_bencode_bytes(input, pos).map(BencodeVal::Bytes),
        _ => None,
    }
}

fn is_acceptable_krpc_v4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
    let loopback_disallowed = !allow_loopback && ip.is_loopback();
    !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_private()
        && !ip.is_link_local()
        && !is_cgnat
        && !loopback_disallowed
        && o[0] != 0
        && o[0] < 240
}

fn is_acceptable_krpc_v6(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    if ip.to_ipv4_mapped().is_some() {
        return false;
    }
    let segs = ip.segments();
    let first = segs[0];
    let loopback_disallowed = !allow_loopback && ip.is_loopback();
    let is_teredo = first == 0x2001 && segs[1] == 0x0000;
    let is_6to4 = first == 0x2002;
    let is_nat64 = first == 0x0064 && segs[1] == 0xff9b;
    let is_discard = first == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
    let is_v4_compat = segs[0..6] == [0; 6] && !ip.is_loopback() && !ip.is_unspecified();
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !loopback_disallowed
        && !is_teredo
        && !is_6to4
        && !is_nat64
        && !is_discard
        && !is_v4_compat
        && (first & 0xfe00) != 0xfc00
        && (first & 0xffc0) != 0xfe80
}

fn decode_krpc_inner(packet: &[u8], allow_loopback: bool) -> Option<KrpcDecodedResponse> {
    if packet.is_empty() || packet.len() > MAX_KRPC_PACKET_BYTES {
        return None;
    }
    let mut pos = 0usize;
    let mut budget = MAX_BENCODE_ITEMS;
    let root = parse_bencode_value(packet, &mut pos, 0, &mut budget)?;
    if pos != packet.len() {
        return None;
    }

    let tx_id = root.get_bytes(b"t")?.to_vec();
    let msg_type = root.get_bytes(b"y")?;
    let mut out = KrpcDecodedResponse {
        tx_id,
        ..KrpcDecodedResponse::default()
    };

    match msg_type {
        b"r" => {
            let r_dict = root.get_dict(b"r")?;
            if let Some(id_slice) = r_dict.get_bytes(b"id")
                && let Ok(id) = id_slice.try_into()
            {
                out.responder_id = Some(id);
            }
            if let Some(tok) = r_dict.get_bytes(b"token") {
                out.token = Some(tok.to_vec());
            }
            if let Some(vals) = r_dict.get_list(b"values") {
                for item in vals {
                    let BencodeVal::Bytes(b) = item else {
                        continue;
                    };
                    if b.len() == 6 {
                        let port = u16::from_be_bytes([b[4], b[5]]);
                        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                        if port != 0 && is_acceptable_krpc_v4(ip, allow_loopback) {
                            let sa = SocketAddr::V4(SocketAddrV4::new(ip, port));
                            if !out.peers.contains(&sa) {
                                out.peers.push(sa);
                            }
                        }
                    } else if b.len() == 18 {
                        let ip_octets: [u8; 16] = b[0..16].try_into().ok()?;
                        let port = u16::from_be_bytes([b[16], b[17]]);
                        let ip = Ipv6Addr::from(ip_octets);
                        if port != 0 && is_acceptable_krpc_v6(ip, allow_loopback) {
                            let sa = SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0));
                            if !out.peers.contains(&sa) {
                                out.peers.push(sa);
                            }
                        }
                    }
                }
            }
            if let Some(nodes_raw) = r_dict.get_bytes(b"nodes")
                && nodes_raw.len() % 26 == 0
            {
                for chunk in nodes_raw.as_chunks::<26>().0 {
                    let node_id: [u8; 20] = chunk[0..20].try_into().ok()?;
                    let ip = Ipv4Addr::new(chunk[20], chunk[21], chunk[22], chunk[23]);
                    let port = u16::from_be_bytes([chunk[24], chunk[25]]);
                    if port != 0 && is_acceptable_krpc_v4(ip, allow_loopback) {
                        out.nodes.push(MainlineDhtNode {
                            node_id,
                            addr: SocketAddrV4::new(ip, port),
                        });
                    }
                }
            }
            if let Some(nodes_raw) = r_dict.get_bytes(b"nodes6")
                && nodes_raw.len() % 38 == 0
            {
                for chunk in nodes_raw.as_chunks::<38>().0 {
                    let node_id: [u8; 20] = chunk[0..20].try_into().ok()?;
                    let octets: [u8; 16] = chunk[20..36].try_into().ok()?;
                    let ip = Ipv6Addr::from(octets);
                    let port = u16::from_be_bytes([chunk[36], chunk[37]]);
                    if port != 0 && is_acceptable_krpc_v6(ip, allow_loopback) {
                        out.nodes6.push(MainlineDhtNode6 {
                            node_id,
                            addr: SocketAddrV6::new(ip, port, 0, 0),
                        });
                    }
                }
            }
            Some(out)
        }
        b"q" => {
            let method = core::str::from_utf8(root.get_bytes(b"q")?).ok()?.to_owned();
            let a_dict = root.get_dict(b"a")?;
            if let Some(id_slice) = a_dict.get_bytes(b"id")
                && let Ok(id) = id_slice.try_into()
            {
                out.responder_id = Some(id);
            }
            if let Some(ih) = a_dict
                .get_bytes(b"info_hash")
                .or_else(|| a_dict.get_bytes(b"target"))
                && let Ok(arr) = ih.try_into()
            {
                out.target_or_info_hash = Some(arr);
            }
            if let Some(tok) = a_dict.get_bytes(b"token") {
                out.token = Some(tok.to_vec());
            }
            if let Some(port_val) = a_dict.get_int(b"port")
                && let Ok(p) = u16::try_from(port_val)
            {
                out.announced_port = Some(p);
            }
            out.implied_port = a_dict.get_int(b"implied_port") == Some(1);
            out.query_method = Some(method);
            Some(out)
        }
        _ => None,
    }
}

/// Safely parses a BEP-5/BEP-32 KRPC packet (`<= 8 KiB`), rejecting loopback/private/bogon peers.
#[must_use]
pub fn decode_krpc_peers_and_nodes(packet: &[u8]) -> Option<KrpcDecodedResponse> {
    decode_krpc_inner(packet, false)
}

/// Like [`decode_krpc_peers_and_nodes`], permitting loopback contacts for local tests.
#[must_use]
pub fn decode_krpc_peers_and_nodes_allow_loopback(packet: &[u8]) -> Option<KrpcDecodedResponse> {
    decode_krpc_inner(packet, true)
}

// ── Salted 64-Bit SipHash-2-4 Gossip Sketch Reconciliation (IFR-20) ────────────────────────────

/// Number of connected peers receiving immediate full-envelope push for low latency (`IFR-20`).
pub const EAGER_GOSSIP_FANOUT: usize = 3;

#[inline]
const fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Zero-dependency **SipHash-2-4** keyed PRF (`2` compression rounds, `4` finalization rounds).
#[must_use]
pub fn siphash24(k0: u64, k1: u64, msg: &[u8]) -> u64 {
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    let (chunks, rem) = msg.as_chunks::<8>();
    for chunk in chunks {
        let m = u64::from_le_bytes(*chunk);
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut last = ((msg.len() as u64) & 0xff) << 56;
    for (idx, &byte) in rem.iter().enumerate() {
        last |= (byte as u64) << (idx * 8);
    }
    v3 ^= last;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= last;

    v2 ^= 0xff;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

/// Derives symmetric per-link SipHash-2-4 keys `(k0, k1)` from `(peer_a, peer_b, epoch, salt_nonce)`.
#[must_use]
pub fn derive_link_sketch_keys(
    peer_a: &Address,
    peer_b: &Address,
    epoch: EpochId,
    salt_nonce: u64,
) -> (u64, u64) {
    let (lo, hi) = if peer_a.as_bytes() <= peer_b.as_bytes() {
        (peer_a, peer_b)
    } else {
        (peer_b, peer_a)
    };
    let digest = domain_hash(
        SKETCH_LINK_KEY_DOMAIN,
        &[
            lo.as_bytes(),
            hi.as_bytes(),
            &epoch.0.to_le_bytes(),
            &salt_nonce.to_le_bytes(),
        ],
    );
    let k0 = u64::from_le_bytes(digest.0[0..8].try_into().expect("first 8 digest bytes"));
    let k1 = u64::from_le_bytes(digest.0[8..16].try_into().expect("second 8 digest bytes"));
    (k0, k1)
}

/// Derives `(rotation_seed, initial_nonce)` deterministically for `local_peer` so distinct nodes
/// select diverse eager push neighborhoods.
#[must_use]
pub fn derive_sketch_rotation_seed(local_peer: &Address) -> (u64, u64) {
    let seed_hash = domain_hash(SKETCH_ROTATION_DOMAIN, &[local_peer.as_bytes()]);
    let rotation_seed = u64::from_le_bytes(seed_hash.0[0..8].try_into().expect("8-byte slice"));
    let initial_nonce =
        u64::from_le_bytes(seed_hash.0[8..16].try_into().expect("8-byte slice")).max(1);
    (rotation_seed, initial_nonce)
}

/// Computes the 64-bit link-salted short ID of `item_id`.
#[inline]
#[must_use]
pub fn compute_short_id(k0: u64, k1: u64, item_id: &Hash32) -> u64 {
    siphash24(k0, k1, item_id.as_bytes())
}

/// Computes a fast order-independent fingerprint of `ids` at `epoch` for idle-link suppression.
#[must_use]
pub fn fingerprint_sketch_ids(epoch: EpochId, ids: &[Hash32]) -> u64 {
    let mut xor_acc = 0u64;
    let mut sum_acc = 0u64;
    for id in ids {
        let h = siphash24(0x5843_525f_534b_5443, epoch.0, id.as_bytes());
        xor_acc ^= h;
        sum_acc = sum_acc.wrapping_add(h.rotate_left(7));
    }
    xor_acc ^ sum_acc
}

/// Builds a bounded [`P2pMessage::GossipSketch`] carrying up to [`MAX_GOSSIP_SKETCH_IDS`] (`256`)
/// deduplicated 64-bit short IDs for the link `(local_peer, remote_peer)`.
#[must_use]
pub fn build_sketch(
    local_peer: &Address,
    remote_peer: &Address,
    kind: u8,
    epoch: EpochId,
    salt_nonce: u64,
    item_ids: &[Hash32],
) -> P2pMessage {
    let (k0, k1) = derive_link_sketch_keys(local_peer, remote_peer, epoch, salt_nonce);
    let mut seen = BTreeSet::new();
    let mut short_ids = Vec::with_capacity(item_ids.len().min(MAX_GOSSIP_SKETCH_IDS));
    for id in item_ids {
        if short_ids.len() >= MAX_GOSSIP_SKETCH_IDS {
            break;
        }
        let sid = compute_short_id(k0, k1, id);
        if seen.insert(sid) {
            short_ids.push(sid);
        }
    }
    P2pMessage::GossipSketch {
        kind,
        epoch,
        salt_nonce,
        short_ids,
    }
}

/// Returns the deduplicated 64-bit short IDs from `remote_short_ids` absent from `local_item_ids`.
#[must_use]
pub fn diff_incoming_sketch(
    local_peer: &Address,
    remote_peer: &Address,
    kind: u8,
    epoch: EpochId,
    salt_nonce: u64,
    remote_short_ids: &[u64],
    local_item_ids: &[Hash32],
) -> Vec<u64> {
    if (kind != GOSSIP_SKETCH_KIND_SHARES && kind != GOSSIP_SKETCH_KIND_CONTRACT_OPS)
        || remote_short_ids.is_empty()
    {
        return Vec::new();
    }
    let (k0, k1) = derive_link_sketch_keys(local_peer, remote_peer, epoch, salt_nonce);
    let local_short_ids: BTreeSet<u64> = local_item_ids
        .iter()
        .map(|id| compute_short_id(k0, k1, id))
        .collect();
    let mut seen = BTreeSet::new();
    let mut missing = Vec::new();
    for &sid in remote_short_ids.iter().take(MAX_GOSSIP_SKETCH_IDS) {
        if !local_short_ids.contains(&sid) && seen.insert(sid) {
            missing.push(sid);
        }
    }
    missing
}

/// Resolves `requested_short_ids` back to matching full [`Hash32`] item IDs from `local_item_ids`.
#[must_use]
pub fn resolve_requested_short_ids(
    local_peer: &Address,
    remote_peer: &Address,
    epoch: EpochId,
    salt_nonce: u64,
    requested_short_ids: &[u64],
    local_item_ids: &[Hash32],
) -> Vec<Hash32> {
    if requested_short_ids.is_empty() || local_item_ids.is_empty() {
        return Vec::new();
    }
    let (k0, k1) = derive_link_sketch_keys(local_peer, remote_peer, epoch, salt_nonce);
    let wanted: BTreeSet<u64> = requested_short_ids
        .iter()
        .copied()
        .take(MAX_GOSSIP_SKETCH_IDS)
        .collect();
    let mut seen_items = BTreeSet::new();
    let mut out = Vec::new();
    for id in local_item_ids {
        if out.len() >= MAX_GOSSIP_SKETCH_IDS {
            break;
        }
        if wanted.contains(&compute_short_id(k0, k1, id)) && seen_items.insert(*id) {
            out.push(*id);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendezvous_hashes_and_mainline_network_infohash() {
        let [today, yesterday] =
            active_rendezvous_info_hashes("xcr-mainnet-2027", 1, 20_000 * SECONDS_PER_UTC_DAY);
        assert_ne!(today, yesterday);
        assert_eq!(today, rendezvous_info_hash("xcr-mainnet-2027", 1, 20_000));

        assert!(network_dht_infohash(NetworkProfile::LocalDevnet).is_none());
        let main = network_dht_infohash(NetworkProfile::Mainnet).unwrap();
        let beta = network_dht_infohash(NetworkProfile::TestnetBeta).unwrap();
        assert_ne!(main, beta);
    }

    #[test]
    fn xcl1_lan_beacon_roundtrip_and_chain_isolation() {
        let frame = LanRendezvousFrame {
            node_address: Address::from_bytes([0x11; 32]),
            static_x25519: [0x22; 32],
            p2p_port: 9400,
            nonce: 0xdead_beef,
        };
        let wire = frame.encode("xcr-mainnet-2027", 1);
        assert_eq!(&wire[..4], &LAN_RENDEZVOUS_MAGIC);
        assert_eq!(
            LanRendezvousFrame::decode(&wire, "xcr-mainnet-2027", 1),
            Some(frame)
        );
        assert!(LanRendezvousFrame::decode(&wire, "xcr-testnet-beta-2027", 1).is_none());
        let mut tampered = wire;
        tampered[101] ^= 0x01;
        assert!(LanRendezvousFrame::decode(&tampered, "xcr-mainnet-2027", 1).is_none());
    }

    #[test]
    fn xchp_and_xcpp_hole_punch_roundtrip_and_fail_closed() {
        let target_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 9400));
        let plan = HolePunchPlan {
            session_nonce: derive_hole_punch_nonce(
                &[0x44; 32],
                1,
                &Address::from_bytes([1; 32]),
                &Address::from_bytes([2; 32]),
            ),
            target_peer: Address::from_bytes([2; 32]),
            target_static_x25519: [0x33; 32],
            target_external_addr: target_addr,
            probe_packets: HolePunchPlan::DEFAULT_PROBE_PACKETS,
            retry_spacing_ms: HolePunchPlan::DEFAULT_RETRY_SPACING_MS,
        };
        let encoded = plan.encode();
        assert_eq!(&encoded[..4], &HOLE_PUNCH_PLAN_MAGIC);
        assert_eq!(HolePunchPlan::decode(&encoded), Some(plan));

        let sender = Address::from_bytes([1; 32]);
        let probe = plan.encode_probe_payload(&sender, 0);
        assert_eq!(&probe[..4], &HOLE_PUNCH_PROBE_MAGIC);
        assert_eq!(HolePunchPlan::return_routability_cookie(&probe), None);
        // Unsolicited (`None`) fails closed
        assert!(HolePunchPlan::verify_probe_payload(&probe, &plan.target_peer, None).is_none());
        assert_eq!(
            HolePunchPlan::verify_probe_payload(
                &probe,
                &plan.target_peer,
                Some(plan.session_nonce)
            ),
            Some((sender, plan.session_nonce, 0))
        );
    }

    #[test]
    fn krpc_encode_decode_roundtrip_v4_and_v6() {
        let node_id = [0xaa; 20];
        let ih = [0xbb; 20];
        let q = encode_get_peers(b"t1", &node_id, &ih);
        let dq = decode_krpc_peers_and_nodes(&q).unwrap();
        assert_eq!(dq.query_method.as_deref(), Some("get_peers"));
        assert_eq!(dq.responder_id, Some(node_id));
        assert_eq!(dq.target_or_info_hash, Some(ih));

        let peer_v4 = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 9400);
        let node_v4 = MainlineDhtNode {
            node_id: [0xcc; 20],
            addr: SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 6881),
        };
        let resp = encode_get_peers_response(b"t1", &node_id, &[peer_v4], &[node_v4], b"tok");
        let dr = decode_krpc_peers_and_nodes(&resp).unwrap();
        assert_eq!(dr.peers, alloc::vec![SocketAddr::V4(peer_v4)]);
        assert_eq!(dr.nodes, alloc::vec![node_v4]);
        assert_eq!(dr.token.as_deref(), Some(b"tok".as_slice()));
    }

    #[test]
    fn sketch_reconciliation_roundtrip_and_rotation_seed() {
        let a = Address::from_bytes([0x01; 32]);
        let b = Address::from_bytes([0x02; 32]);
        assert_eq!(
            derive_link_sketch_keys(&a, &b, EpochId(5), 7),
            derive_link_sketch_keys(&b, &a, EpochId(5), 7)
        );
        let (seed, nonce) = derive_sketch_rotation_seed(&a);
        assert!(nonce >= 1);
        assert_eq!((seed, nonce), derive_sketch_rotation_seed(&a));

        let items_a = [
            Hash32::from_bytes([1; 32]),
            Hash32::from_bytes([2; 32]),
            Hash32::from_bytes([3; 32]),
        ];
        let items_b = [Hash32::from_bytes([1; 32])];
        let P2pMessage::GossipSketch { short_ids, .. } =
            build_sketch(&a, &b, GOSSIP_SKETCH_KIND_SHARES, EpochId(5), 7, &items_a)
        else {
            panic!("expected GossipSketch");
        };
        let missing = diff_incoming_sketch(
            &b,
            &a,
            GOSSIP_SKETCH_KIND_SHARES,
            EpochId(5),
            7,
            &short_ids,
            &items_b,
        );
        assert_eq!(missing.len(), 2);
        let resolved = resolve_requested_short_ids(&a, &b, EpochId(5), 7, &missing, &items_a);
        assert_eq!(resolved, alloc::vec![items_a[1], items_a[2]]);
    }
}
