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

//! Finding peers on the same local network by multicast beacon.
//!
//! Frozen pure `XCL1` LAN beacon framing and IP-scope filtering live in
//! `xcr_wire_protocol::discovery_wire` and are re-exported here.

use super::*;
use std::net::IpAddr;
use xcr_crypto::{Keypair, PublicKey, SignatureScheme};
use xcr_wire_protocol::discovery_wire::compute_lan_chain_tag;

pub use xcr_wire_protocol::discovery_wire::{LanRendezvousFrame, is_lan_or_loopback_ip};

/// Wire magic for authenticated `XCL2` LAN rendezvous beacons signed by the sender's agile PQ
/// validator keypair (`[S3-09]`, `[CRIT-2]`).
pub const SIGNED_LAN_BEACON_MAGIC: [u8; 4] = *b"XCL2";
/// Signing domain for `XCL2` authenticated LAN rendezvous beacons.
pub const SIGNED_LAN_BEACON_DOMAIN: &str = "XCR.SERVERLESS.LAN_BEACON_SIGNED.V2";
/// Maximum allowed timestamp skew (`120` seconds) for `XCL2` signed LAN beacons.
pub const SIGNED_LAN_BEACON_MAX_SKEW_SECS: u64 = 120;
/// Maximum wire length of one `XCL2` signed LAN beacon (`40 KiB`, accommodating `SLH-DSA-256s`).
pub const MAX_SIGNED_LAN_BEACON_BYTES: usize = 40 * 1024;

/// Returns `true` iff `bind_addr` is eligible for LAN multicast/broadcast rendezvous (`[CRIT-2]`):
/// - Rejects loopback binds (`127.0.0.0/8`, `::1`) and port `0`.
/// - Accepts explicit private/link-local LAN binds.
/// - Accepts wildcard binds (`0.0.0.0:port` and `[::]:port`) instead of silently skipping them,
///   so default `xcr-console` Mainnet/Testnet nodes discover local LAN peers automatically!
#[must_use]
pub fn is_lan_discovery_bind_eligible(bind_addr: SocketAddr) -> bool {
    if bind_addr.port() == 0 || xcr_net_socket::is_loopback_addr(bind_addr) {
        return false;
    }
    bind_addr.ip().is_unspecified() || is_lan_or_loopback_ip(bind_addr.ip())
}

/// Cryptographically authenticated LAN discovery beacon (`XCL2`) proving ownership of
/// `node_address` via an agile PQ signature over `(chain_id, run, node_address, static_x25519,
/// p2p_port, timestamp_unix, nonce)` (`[S3-09]`, `[CRIT-2]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedLanRendezvousFrame {
    pub node_address: Address,
    pub static_x25519: [u8; 32],
    pub p2p_port: u16,
    pub timestamp_unix: u64,
    pub nonce: u64,
    pub public_key: PublicKey,
    pub signature: Vec<u8>,
}

impl SignedLanRendezvousFrame {
    fn signing_digest(&self, chain_id: &str, run: u32) -> xcr_primitives::Hash32 {
        xcr_crypto::domain_hash_shake256_256(
            SIGNED_LAN_BEACON_DOMAIN,
            &[
                chain_id.as_bytes(),
                &run.to_le_bytes(),
                self.node_address.as_bytes(),
                &self.static_x25519,
                &self.p2p_port.to_le_bytes(),
                &self.timestamp_unix.to_le_bytes(),
                &self.nonce.to_le_bytes(),
                &[self.public_key.scheme as u8],
                self.public_key.merkle_root.as_bytes(),
            ],
        )
    }

    /// Creates and signs an `XCL2` LAN beacon using `kp`.
    #[must_use]
    pub fn sign(
        kp: &mut Keypair,
        chain_id: &str,
        run: u32,
        static_x25519: [u8; 32],
        p2p_port: u16,
        timestamp_unix: u64,
        nonce: u64,
    ) -> Option<Self> {
        if p2p_port == 0 {
            return None;
        }
        let mut frame = Self {
            node_address: kp.address(),
            static_x25519,
            p2p_port,
            timestamp_unix,
            nonce,
            public_key: kp.public_key(),
            signature: Vec::new(),
        };
        let digest = frame.signing_digest(chain_id, run);
        frame.signature = xcr_crypto::sign_agile_envelope(kp, digest.as_bytes()).ok()?;
        Some(frame)
    }

    /// Encodes this `XCL2` beacon into wire bytes bound to `(chain_id, run)`.
    #[must_use]
    pub fn encode(&self, chain_id: &str, run: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(137 + self.signature.len());
        out.extend_from_slice(&SIGNED_LAN_BEACON_MAGIC);
        out.extend_from_slice(&compute_lan_chain_tag(chain_id, run));
        out.extend_from_slice(self.node_address.as_bytes());
        out.extend_from_slice(&self.static_x25519);
        out.extend_from_slice(&self.p2p_port.to_le_bytes());
        out.extend_from_slice(&self.timestamp_unix.to_le_bytes());
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.push(self.public_key.scheme as u8);
        out.extend_from_slice(self.public_key.merkle_root.as_bytes());
        out.extend_from_slice(&(self.signature.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decodes and cryptographically verifies an `XCL2` LAN beacon for `(chain_id, run)` within
    /// `±SIGNED_LAN_BEACON_MAX_SKEW_SECS` of `now_unix`.
    #[must_use]
    pub fn decode_and_verify(
        bytes: &[u8],
        expected_chain_id: &str,
        expected_run: u32,
        now_unix: u64,
    ) -> Option<Self> {
        const FIXED_HEADER: usize = 4 + 16 + 32 + 32 + 2 + 8 + 8 + 1 + 32 + 2;
        if bytes.len() < FIXED_HEADER
            || bytes.len() > MAX_SIGNED_LAN_BEACON_BYTES
            || bytes[0..4] != SIGNED_LAN_BEACON_MAGIC
        {
            return None;
        }
        let expected_tag = compute_lan_chain_tag(expected_chain_id, expected_run);
        if !xcr_crypto::ct_eq_slice(&bytes[4..20], &expected_tag) {
            return None;
        }
        let node_address = Address::from_bytes(bytes[20..52].try_into().ok()?);
        let static_x25519: [u8; 32] = bytes[52..84].try_into().ok()?;
        let p2p_port = u16::from_le_bytes(bytes[84..86].try_into().ok()?);
        if p2p_port == 0 {
            return None;
        }
        let timestamp_unix = u64::from_le_bytes(bytes[86..94].try_into().ok()?);
        if timestamp_unix.abs_diff(now_unix) > SIGNED_LAN_BEACON_MAX_SKEW_SECS {
            return None;
        }
        let nonce = u64::from_le_bytes(bytes[94..102].try_into().ok()?);
        let scheme = SignatureScheme::from_u8(bytes[102])?;
        let merkle_root = xcr_primitives::Hash32(bytes[103..135].try_into().ok()?);
        let public_key = PublicKey {
            scheme,
            merkle_root,
        };
        if public_key.to_address() != node_address {
            return None;
        }
        let sig_len = usize::from(u16::from_le_bytes([bytes[135], bytes[136]]));
        if sig_len == 0 || FIXED_HEADER.checked_add(sig_len)? != bytes.len() {
            return None;
        }
        let frame = Self {
            node_address,
            static_x25519,
            p2p_port,
            timestamp_unix,
            nonce,
            public_key,
            signature: bytes[FIXED_HEADER..].to_vec(),
        };
        let digest = frame.signing_digest(expected_chain_id, expected_run);
        xcr_crypto::verify_agile_signature_bytes(
            &frame.public_key,
            digest.as_bytes(),
            &frame.signature,
            None,
            None,
        )
        .ok()?;
        Some(frame)
    }
}

/// Non-blocking Wi-Fi / Ethernet LAN rendezvous helper (`239.255.88.67:9509`) enabling automatic
/// peer discovery with zero internet connectivity and zero bootstrap servers.
pub struct LanRendezvousBeacon {
    pub(super) socket: UdpSocket,
    pub(super) target_addr: SocketAddr,
    pub(super) chain_id: String,
    pub(super) run: u32,
    pub(super) local_address: Address,
    pub(super) static_x25519: [u8; 32],
    pub(super) p2p_port: u16,
    pub(super) resolved_local_addrs: Vec<SocketAddr>,
}

impl LanRendezvousBeacon {
    /// Binds to the standard LAN multicast group `239.255.88.67:9509` (falling back to an
    /// ephemeral local port for outbound beacons if another local daemon already holds `9509`),
    /// resolving active non-loopback local LAN interface addresses and joining multicast on them
    /// so nodes bound to `0.0.0.0` or `[::]` participate cleanly (`[CRIT-2]`).
    pub fn bind_multicast(
        chain_id: &str,
        run: u32,
        local_address: Address,
        static_x25519: [u8; 32],
        p2p_port: u16,
    ) -> io::Result<Self> {
        let preferred = SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::UNSPECIFIED,
            LAN_RENDEZVOUS_PORT,
        ));
        let socket = UdpSocket::bind(preferred).or_else(|_| {
            UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
        })?;
        socket.set_nonblocking(true)?;
        let _ = socket.set_multicast_loop_v4(true);
        let _ = socket.set_multicast_ttl_v4(1);
        let _ = socket.join_multicast_v4(&LAN_RENDEZVOUS_MULTICAST_IPV4, &Ipv4Addr::UNSPECIFIED);

        let resolved_local_addrs =
            xcr_net_socket::resolve_local_lan_addrs(SocketAddr::from(([0u16; 8], p2p_port)));
        for addr in &resolved_local_addrs {
            if let IpAddr::V4(v4) = addr.ip()
                && is_lan_or_loopback_ip(IpAddr::V4(v4))
            {
                let _ = socket.join_multicast_v4(&LAN_RENDEZVOUS_MULTICAST_IPV4, &v4);
            }
        }

        Ok(Self {
            socket,
            target_addr: SocketAddr::V4(SocketAddrV4::new(
                LAN_RENDEZVOUS_MULTICAST_IPV4,
                LAN_RENDEZVOUS_PORT,
            )),
            chain_id: chain_id.to_owned(),
            run,
            local_address,
            static_x25519,
            p2p_port,
            resolved_local_addrs,
        })
    }

    /// Binds a LAN rendezvous beacon for a node's actual `local_bind` (including wildcard
    /// `0.0.0.0:port` or `[::]:port` binds), resolving concrete non-loopback local interface
    /// addresses instead of skipping unspecified binds (`[CRIT-2]`).
    pub fn bind_for_local_bind(
        local_bind: SocketAddr,
        chain_id: &str,
        run: u32,
        local_address: Address,
        static_x25519: [u8; 32],
    ) -> io::Result<Self> {
        if !is_lan_discovery_bind_eligible(local_bind) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "local bind address is not eligible for LAN discovery",
            ));
        }
        let mut beacon = Self::bind_multicast(
            chain_id,
            run,
            local_address,
            static_x25519,
            local_bind.port(),
        )?;
        beacon.resolved_local_addrs = xcr_net_socket::resolve_local_lan_addrs(local_bind);
        if let IpAddr::V4(v4) = local_bind.ip()
            && !v4.is_unspecified()
        {
            let _ = beacon
                .socket
                .join_multicast_v4(&LAN_RENDEZVOUS_MULTICAST_IPV4, &v4);
        }
        Ok(beacon)
    }

    /// Binds to explicit `(bind_addr, target_addr)` endpoints (useful for deterministic local
    /// loopback tests or custom subnet broadcast targets).
    pub fn bind_custom(
        bind_addr: SocketAddr,
        target_addr: SocketAddr,
        chain_id: &str,
        run: u32,
        local_address: Address,
        static_x25519: [u8; 32],
        p2p_port: u16,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_nonblocking(true)?;
        let resolved_local_addrs = if bind_addr.ip().is_unspecified() {
            xcr_net_socket::resolve_local_lan_addrs(SocketAddr::new(bind_addr.ip(), p2p_port))
        } else if !xcr_net_socket::is_loopback_addr(bind_addr) && p2p_port != 0 {
            vec![SocketAddr::new(bind_addr.ip(), p2p_port)]
        } else {
            Vec::new()
        };
        Ok(Self {
            socket,
            target_addr,
            chain_id: chain_id.to_owned(),
            run,
            local_address,
            static_x25519,
            p2p_port,
            resolved_local_addrs,
        })
    }

    /// Non-loopback local interface socket addresses resolved for this beacon (`[CRIT-2]`).
    #[inline]
    #[must_use]
    pub fn resolved_local_addrs(&self) -> &[SocketAddr] {
        &self.resolved_local_addrs
    }

    /// Active local P2P port advertised in beacons.
    #[inline]
    #[must_use]
    pub const fn advertised_p2p_port(&self) -> u16 {
        self.p2p_port
    }

    #[inline]
    pub fn local_beacon_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    #[inline]
    pub fn set_target_addr(&mut self, target_addr: SocketAddr) {
        self.target_addr = target_addr;
    }

    /// Transmits a single non-blocking `LanRendezvousFrame` to the configured multicast/LAN target.
    pub fn send_beacon(&self) -> io::Result<()> {
        let mut n = [0u8; 8];
        os_random_fill(&mut n);
        let frame = LanRendezvousFrame {
            node_address: self.local_address,
            static_x25519: self.static_x25519,
            p2p_port: self.p2p_port,
            nonce: u64::from_le_bytes(n),
        };
        let wire = frame.encode(&self.chain_id, self.run);
        match self.socket.send_to(&wire, self.target_addr) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Transmits a cryptographically signed `XCL2` LAN beacon (`[S3-09]`, `[CRIT-2]`) so peers on
    /// the local LAN verify the sender's validator identity before adding it as a dial target.
    pub fn send_signed_beacon(&self, kp: &mut Keypair, now_unix: u64) -> io::Result<()> {
        let mut n = [0u8; 8];
        os_random_fill(&mut n);
        let Some(frame) = SignedLanRendezvousFrame::sign(
            kp,
            &self.chain_id,
            self.run,
            self.static_x25519,
            self.p2p_port,
            now_unix,
            u64::from_le_bytes(n),
        ) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "could not sign LAN beacon frame",
            ));
        };
        let wire = frame.encode(&self.chain_id, self.run);
        match self.socket.send_to(&wire, self.target_addr) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Drains queued LAN beacons without blocking and returns cryptographically verified `XCL2`
    /// peers (excluding self-echoes, foreign chains/runs, stale timestamps, and non-LAN sources).
    /// Unauthenticated `XCL1` beacons are drained safely without becoming dial targets (`[S3-09]`).
    pub fn poll_verified_lan_peers(&self, now_unix: u64) -> Vec<PeerDescriptor> {
        const MAX_LAN_BEACONS_PER_TICK: usize = 64;
        let mut buf = vec![0u8; MAX_SIGNED_LAN_BEACON_BYTES];
        let mut discovered = Vec::new();
        for _ in 0..MAX_LAN_BEACONS_PER_TICK {
            match self.socket.recv_from(&mut buf) {
                Ok((len, raw_src)) => {
                    let src = crate::canonical_peer_addr(raw_src);
                    if !is_lan_or_loopback_ip(src.ip()) {
                        continue;
                    }
                    if len >= 4 && buf[0..4] == SIGNED_LAN_BEACON_MAGIC {
                        let Some(frame) = SignedLanRendezvousFrame::decode_and_verify(
                            &buf[..len],
                            &self.chain_id,
                            self.run,
                            now_unix,
                        ) else {
                            continue;
                        };
                        if frame.node_address == self.local_address {
                            continue;
                        }
                        let dial_addr = SocketAddr::new(src.ip(), frame.p2p_port);
                        let desc =
                            PeerDescriptor::new(frame.node_address, frame.static_x25519, dial_addr);
                        if !discovered
                            .iter()
                            .any(|p: &PeerDescriptor| p.address == desc.address)
                        {
                            discovered.push(desc);
                        }
                    } else {
                        let _ = LanRendezvousFrame::decode(&buf[..len], &self.chain_id, self.run);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    break;
                }
                Err(_) => break,
            }
        }
        discovered
    }

    /// Drains queued LAN beacons without blocking.
    ///
    /// `compute_lan_mac` is an unkeyed hash and `XCL1` beacons have no per-node key, so unkeyed
    /// `XCL1` frames are consumed and never returned as dial targets. Signed `XCL2` beacons are
    /// authenticated and returned when present (`[S3-09]`, `[CRIT-2]`).
    pub fn poll_discovered_peers(&self) -> Vec<PeerDescriptor> {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.poll_verified_lan_peers(now_unix)
    }
}
