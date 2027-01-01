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

//! Real OS `std::net::UdpSocket` datagram transport (`XQ02`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: `XQ02` 1-RTT datagram framing, `XCR1` outer wire envelope dispatch,
//!   and `MAX_DATAGRAM_BYTES` MTU rules live in `xcr_wire_protocol::transport_frame` and are
//!   re-exported/delegated here; breaking edits partition the mesh.
//!
//! Every packet is one `XCR1` [`WireFrame`](crate::WireFrame) behind a small header (magic,
//! packet type, connection id, packet number). There is one packet type, the 1-RTT datagram:
//! delivery is best effort and whatever must arrive is retried above the transport (gossip
//! acknowledgements, sync cursors, RPC retries), inside the session's AEAD where a peer has one.
//! A packet larger than one datagram ([`MAX_DATAGRAM_BYTES`]) is split into fragments.
//!
//! The transport once also had reliable frames with acknowledgements and selective ACKs. Nothing
//! sent them, while every node still answered them, so they are gone and their packet types no
//! longer parse (`XQ01` is retired).

use std::time::Duration;

mod datagram_endpoint;
mod fragments;
mod retry_cookie;
mod session;
mod xq02_header;

pub use datagram_endpoint::*;
pub use fragments::*;
pub use retry_cookie::*;
pub use session::{SESSION_REKEY_GRACE_MS, Session, SessionOpenError, SessionRekeyError};
pub use xq02_header::*;

pub use xcr_wire_protocol::transport_frame::QUIC_UDP_MAGIC;

const HEADER_LEN: usize = xcr_wire_protocol::transport_frame::XQ02_HEADER_LEN;

/// Maximum peer sessions tracked concurrently by [`DatagramEndpoint`] before the oldest idle one
/// is evicted (an unauthenticated one first).
pub const MAX_TRACKED_PEERS: usize = 4_096;

/// Maximum unauthenticated return-routability cookie entries cached outside `DatagramEndpoint::peers`
/// so spoofed `XQF2`/`XQR1` UDP probes can never allocate or evict established P2P peer slots.
pub const MAX_PREAUTH_COOKIES: usize = 2_048;

/// Rotation window (`60s`) for [`StatelessCookieGuard`] return-routability secrets.
pub const COOKIE_ROTATION_WINDOW: Duration = Duration::from_secs(60);

#[cfg(test)]
mod tests;
