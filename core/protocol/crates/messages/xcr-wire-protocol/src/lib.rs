// Frozen. A change here breaks the network.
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

//! The network protocol (`xcr-wire-protocol`): the byte layout of every message nodes and wallets exchange.
//!
//! This crate is part of the rules layer (`docs/UPGRADES.md` §10): a node that encodes or
//! decodes one of these messages differently can no longer talk to the rest of the network, so a
//! change here is a network upgrade. The bytes of every message are pinned by
//! `tests/vectors/{rpc_wire,p2p_wire}.txt`.
//!
//! It holds formats only. Sockets, the encrypted transport, the DHT and the RPC client that
//! send these messages live in `xcr-net-link`, which re-exports everything here under its old paths.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
// `wire_table!` takes one step per message; the request table has over a hundred.
#![recursion_limit = "1024"]

extern crate alloc;

pub mod alt_wire;
pub mod cold_sign_wire;
pub mod discovery_wire;
pub mod frame;
pub mod p2p;
pub mod peer;
#[cfg(any(test, feature = "release-suite"))]
mod release_probe;
#[cfg(any(test, feature = "release-suite"))]
mod release_suite;
pub mod release_wire;
pub mod rpc;
pub mod rpc_family;
pub mod rpc_guardian;
pub mod rpc_inheritance;
pub mod rpc_key_rotation;
pub mod rpc_node_update;
pub mod rpc_vault;
pub mod session_machine;
pub mod shred;
pub mod sync_machine;
pub mod transport_frame;
pub mod update_abi;
pub mod update_machine;
#[doc(hidden)]
#[cfg(any(test, feature = "std"))]
pub mod wire_test_kit;

#[cfg(feature = "release-suite")]
pub use release_suite::check_pinned_messages;

#[cfg(any(test, feature = "release-suite"))]
pub use release_probe::release_probe;

pub use frame::{
    ChannelTag, MAX_WIRE_VERSION, MIN_WIRE_VERSION, RelayReceipt, WIRE_MAGIC, WIRE_VERSION,
    WireFrame,
};

/// Largest single UDP datagram payload carried without fragmentation (IPv6-safe MTU awareness).
pub const MAX_SINGLE_UDP_DATAGRAM_BYTES: usize = 1_200;

/// Largest packet that may be sent at all (fragmented when above one datagram). Sized at 4 MiB so
/// full 64-validator `SLH-DSA-SHAKE-256s` (`29,857 B`) `SealCertificate`s (`2.36 MiB`),
/// `DagVertex`es, `RelayReceiptBundle`s, and `768 KiB` release manifests all fit inside one
/// unified transport limit (`[E-04]`). Message limits here are checked against it, so it is part
/// of the wire format; both `WireFrame::decode` and the transport in `xcr-net-link` enforce it.
pub const MAX_FRAGMENTED_PACKET_BYTES: usize = 4 * 1024 * 1024;

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.7", note = "split into `rpc_family` and `rpc_guardian`")]
pub mod rpc_family_guardian {
    pub use super::rpc_family::*;
    pub use super::rpc_guardian::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.7", note = "renamed to `rpc_inheritance`")]
pub mod rpc_legacy {
    pub use super::rpc_inheritance::*;
}
