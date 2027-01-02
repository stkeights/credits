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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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
//! Frozen pure `XCL1` and `XCL2` LAN beacon framing and IP-scope filtering live in
//! `xcr_wire_protocol::discovery_wire` and are delegated/re-exported here.

use super::*;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use xcr_crypto::Keypair;
use xcr_crypto::x25519::is_canonical_high_order_x25519_point;
use xcr_wire_protocol::discovery_wire::compute_lan_chain_tag;

pub use xcr_wire_protocol::discovery_wire::{
    LanRendezvousFrame, MAX_SIGNED_LAN_BEACON_BYTES, SIGNED_LAN_BEACON_DOMAIN,
    SIGNED_LAN_BEACON_MAGIC, SIGNED_LAN_BEACON_MAX_SKEW_SECS, SignedLanRendezvousFrame,
    is_lan_or_loopback_ip,
};

/// Maximum `(node_address, nonce)` replay entries retained per [`LanRendezvousBeacon`].
const MAX_LAN_BEACON_REPLAY_ENTRIES: usize = 1_024;
/// Maximum failed or accepted `XCL2` verification attempts allowed per non-loopback LAN IP per tick.
const MAX_LAN_VERIFY_ATTEMPTS_PER_IP_PER_TICK: usize = 2;

#[derive(Default)]
struct LanBeaconReplayCache {
    seen: HashMap<(Address, u64), u64>,
    order: VecDeque<(Address, u64)>,
}

impl LanBeaconReplayCache {
    fn prune(&mut self, now_unix: u64) {
        let window = SIGNED_LAN_BEACON_MAX_SKEW_SECS.saturating_mul(2);
        self.seen.retain(|_, ts| ts.abs_diff(now_unix) <= window);
        if self.order.len() > self.seen.len().saturating_mul(2).saturating_add(64) {
            self.order.retain(|k| self.seen.contains_key(k));
        }
    }

    fn contains(&mut self, addr: Address, nonce: u64, now_unix: u64) -> bool {
        self.prune(now_unix);
        self.seen.contains_key(&(addr, nonce))
    }

    fn record(&mut self, addr: Address, nonce: u64, timestamp_unix: u64, now_unix: u64) {
        self.prune(now_unix);
        let key = (addr, nonce);
        if self.seen.contains_key(&key) {
            return;
        }
        while self.seen.len() >= MAX_LAN_BEACON_REPLAY_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                if let Some(&first) = self.seen.keys().next() {
                    self.seen.remove(&first);
                } else {
                    break;
                }
                continue;
            };
            self.seen.remove(&oldest);
        }
        self.seen.insert(key, timestamp_unix);
        self.order.push_back(key);
    }
}

/// Decodes and verifies a signed `XCL2` LAN beacon via `xcr_wire_protocol::discovery_wire`,
/// additionally enforcing canonical high-order X25519 key validation (`is_canonical_high_order_x25519_point`).
#[must_use]
pub fn decode_and_verify_signed_lan_beacon(
    bytes: &[u8],
    expected_chain_id: &str,
    expected_run: u32,
    now_unix: u64,
) -> Option<SignedLanRendezvousFrame> {
    if bytes.len() < SignedLanRendezvousFrame::FIXED_HEADER_LEN
        || bytes.len() > MAX_SIGNED_LAN_BEACON_BYTES
        || bytes[0..4] != SIGNED_LAN_BEACON_MAGIC
    {
        return None;
    }
    let static_x25519: [u8; 32] = bytes[52..84].try_into().ok()?;
    if !is_canonical_high_order_x25519_point(&static_x25519) {
        return None;
    }
    let frame = SignedLanRendezvousFrame::decode_and_verify(
        bytes,
        expected_chain_id,
        expected_run,
        now_unix,
    )?;
    if !is_canonical_high_order_x25519_point(&frame.static_x25519) {
        return None;
    }
    Some(frame)
}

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
    replay_cache: Mutex<LanBeaconReplayCache>,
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
            replay_cache: Mutex::new(LanBeaconReplayCache::default()),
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
            replay_cache: Mutex::new(LanBeaconReplayCache::default()),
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
        if !is_canonical_high_order_x25519_point(&self.static_x25519) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "LAN beacon static_x25519 must be a canonical high-order X25519 point",
            ));
        }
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
        let wire = frame
            .try_encode(&self.chain_id, self.run)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        match self.socket.send_to(&wire, self.target_addr) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Drains queued LAN beacons without blocking and returns cryptographically verified `XCL2`
    /// peers (excluding self-echoes, foreign chains/runs, stale timestamps, non-canonical X25519
    /// keys, replayed `(node_address, nonce)` beacons, and non-LAN sources), capped at 32 peers
    /// per tick and `<= 1` peer per non-loopback LAN source IP (`[S3-09]`, `10 F-05`).
    ///
    /// Pre-signature IP filtering, chain-tag validation, canonical X25519 validation, and replay
    /// nonce deduplication run BEFORE expensive agile PQ signature verification. Unauthenticated
    /// `XCL1` beacons are drained safely without becoming dial targets.
    pub fn poll_verified_lan_peers(&self, now_unix: u64) -> Vec<PeerDescriptor> {
        const MAX_LAN_BEACONS_PER_TICK: usize = 64;
        const MAX_VERIFIED_LAN_PEERS_PER_TICK: usize = 32;
        let expected_tag = compute_lan_chain_tag(&self.chain_id, self.run);
        let mut buf = vec![0u8; MAX_SIGNED_LAN_BEACON_BYTES];
        let mut discovered: Vec<PeerDescriptor> = Vec::new();
        let mut seen_non_loopback_ips: HashSet<IpAddr> = HashSet::new();
        let mut ip_verify_attempts: HashMap<IpAddr, usize> = HashMap::new();
        for _ in 0..MAX_LAN_BEACONS_PER_TICK {
            if discovered.len() >= MAX_VERIFIED_LAN_PEERS_PER_TICK {
                break;
            }
            match self.socket.recv_from(&mut buf) {
                Ok((len, raw_src)) => {
                    let src = crate::canonical_peer_addr(raw_src);
                    // Pre-signature IP scope and per-IP admission filters.
                    if !is_lan_or_loopback_ip(src.ip()) {
                        continue;
                    }
                    if len >= 4 && buf[0..4] == SIGNED_LAN_BEACON_MAGIC {
                        if !src.ip().is_loopback() {
                            if seen_non_loopback_ips.contains(&src.ip()) {
                                continue;
                            }
                            let attempts = ip_verify_attempts.entry(src.ip()).or_insert(0);
                            if *attempts >= MAX_LAN_VERIFY_ATTEMPTS_PER_IP_PER_TICK {
                                continue;
                            }
                            *attempts += 1;
                        }
                        if !(SignedLanRendezvousFrame::FIXED_HEADER_LEN
                            ..=MAX_SIGNED_LAN_BEACON_BYTES)
                            .contains(&len)
                            || !xcr_crypto::ct_eq_slice(&buf[4..20], &expected_tag)
                        {
                            continue;
                        }
                        let Ok(addr_bytes) = <[u8; 32]>::try_from(&buf[20..52]) else {
                            continue;
                        };
                        let header_addr = Address::from_bytes(addr_bytes);
                        if header_addr == self.local_address {
                            continue;
                        }
                        let Ok(x25519_bytes) = <[u8; 32]>::try_from(&buf[52..84]) else {
                            continue;
                        };
                        if !is_canonical_high_order_x25519_point(&x25519_bytes) {
                            continue;
                        }
                        let Ok(port_bytes) = <[u8; 2]>::try_from(&buf[84..86]) else {
                            continue;
                        };
                        if u16::from_le_bytes(port_bytes) == 0 {
                            continue;
                        }
                        let Ok(ts_bytes) = <[u8; 8]>::try_from(&buf[86..94]) else {
                            continue;
                        };
                        let header_ts = u64::from_le_bytes(ts_bytes);
                        if header_ts.abs_diff(now_unix) > SIGNED_LAN_BEACON_MAX_SKEW_SECS {
                            continue;
                        }
                        let Ok(nonce_bytes) = <[u8; 8]>::try_from(&buf[94..102]) else {
                            continue;
                        };
                        let header_nonce = u64::from_le_bytes(nonce_bytes);
                        let is_replay = self
                            .replay_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .contains(header_addr, header_nonce, now_unix);
                        if is_replay {
                            continue;
                        }

                        let Some(frame) = decode_and_verify_signed_lan_beacon(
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
                        self.replay_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .record(
                                frame.node_address,
                                frame.nonce,
                                frame.timestamp_unix,
                                now_unix,
                            );
                        if !src.ip().is_loopback() {
                            seen_non_loopback_ips.insert(src.ip());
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
                        // Safely consume legacy unkeyed `XCL1` / garbage frames without admitting
                        // unauthenticated dial targets (`10 F-05`).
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
