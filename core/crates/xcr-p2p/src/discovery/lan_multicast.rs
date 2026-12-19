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

pub use xcr_wire_protocol::discovery_wire::{LanRendezvousFrame, is_lan_or_loopback_ip};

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
}

impl LanRendezvousBeacon {
    /// Binds to the standard LAN multicast group `239.255.88.67:9509` (falling back to an
    /// ephemeral local port for outbound beacons if another local daemon already holds `9509`).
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
        })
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
        Ok(Self {
            socket,
            target_addr,
            chain_id: chain_id.to_owned(),
            run,
            local_address,
            static_x25519,
            p2p_port,
        })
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

    /// Drains queued LAN beacons without blocking.
    ///
    /// `compute_lan_mac` is an unkeyed hash and this path has no per-node key, so a decoded
    /// beacon is not a dial target. The frame is consumed and nothing is returned.
    pub fn poll_discovered_peers(&self) -> Vec<PeerDescriptor> {
        const MAX_LAN_BEACONS_PER_TICK: usize = 64;
        let mut buf = [0u8; 256];
        for _ in 0..MAX_LAN_BEACONS_PER_TICK {
            match self.socket.recv_from(&mut buf) {
                Ok((len, src)) => {
                    if !is_lan_or_loopback_ip(src.ip()) {
                        continue;
                    }
                    // Foreign chains and a bad header still fail `decode`. A frame that
                    // decodes is not authenticated, so its port is not a dial target.
                    let _ = LanRendezvousFrame::decode(&buf[..len], &self.chain_id, self.run);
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
        Vec::new()
    }
}
