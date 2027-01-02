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

//! **100% Serverless Cold Peer Discovery & NAT Traversal (`Stage 1` Open-Internet Bootstrap)**.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Frozen pure rotating BEP-5 DHT `info_hash` derivation, KRPC bencode
//!   codec, `XCL1` LAN beacon codec, and `XCHP`/`XCPP` hole-punch codecs live in
//!   `xcr_wire_protocol::discovery_wire` and are re-exported/delegated here.
//!
//! Eliminates all reliance on Credits-operated seed servers, DNS records, or central relays:
//! 1. **Rotating Daily Mainline DHT Rendezvous (`BEP-5` KRPC):** Nodes derive a deterministic
//!    20-byte `info_hash` from `(chain_id, run, utc_day)` and exchange compact 6-byte peer records
//!    over the global multi-million-node BitTorrent Mainline Kademlia DHT.
//! 2. **Zero-Internet Local LAN Multicast Rendezvous (`239.255.88.67:9509`):** Non-blocking UDP
//!    multicast/local beacon (`LanRendezvousBeacon`) bound cryptographically to `(chain_id, run)`
//!    so laptops/phones on any Wi-Fi or Ethernet LAN discover each other with zero internet access.
//! 3. **2-Packet UDP Hole-Punching Coordinator (`HolePunchPlan` / `HolePunchRelay`):** Pairs with
//!    [`NatDetector`] (`EndpointIndependentCone` / `PublicDirect`) so two home-NAT nodes sharing
//!    any common public peer exchange simultaneous 2-packet punch probes to open a direct P2P path.

use std::collections::{BTreeMap, HashSet};
use std::io;
#[cfg(test)]
use std::net::SocketAddrV6;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use xcr_crypto::os_random_fill;
use xcr_primitives::Address;

use crate::DatagramEndpoint;
use crate::kademlia_table::PeerDescriptor;
use crate::nat_detector::{NatDetector, NatTopology};

pub use crate::mainline_dht::{
    DEFAULT_MAINLINE_DHT_ROUTERS, DEFAULT_MAINLINE_DHT_ROUTERS as PUBLIC_MAINLINE_DHT_ROUTERS,
};
pub use xcr_wire_protocol::discovery_wire::{
    LAN_RENDEZVOUS_MAGIC, LAN_RENDEZVOUS_MULTICAST_IPV4, LAN_RENDEZVOUS_PORT, SECONDS_PER_UTC_DAY,
    active_rendezvous_info_hashes, rendezvous_info_hash,
};

mod krpc_decode;
mod krpc_encode;
mod lan_multicast;
mod mainline_dht;
mod nat_hole_punch;

pub use krpc_decode::*;
pub use krpc_encode::*;
pub use lan_multicast::*;
pub use mainline_dht::*;
pub use nat_hole_punch::*;

#[cfg(test)]
mod tests;
