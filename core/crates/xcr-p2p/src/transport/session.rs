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

//! Per-peer session state: the packet number and whether the peer is authenticated or protected.

use std::time::Instant;

use crate::transport::fragments::FragReplayWindow;

pub(crate) struct PeerSession {
    pub(super) next_1rtt_seq: u64,
    pub(super) established: bool,
    /// Never evicted to make room for another peer: a long-standing peer the node keeps as an
    /// anchor ([`super::DatagramEndpoint::set_peer_protected`]).
    pub(super) protected: bool,
    pub(super) last_active: Instant,
    /// Directional per-session `XQF3` fragment authentication key for outbound datagrams (`M-1`).
    pub(super) frag_tx_key: Option<[u8; 32]>,
    /// Directional per-session `XQF3` fragment authentication key for inbound datagrams (`M-1`).
    pub(super) frag_rx_key: Option<[u8; 32]>,
    /// Sliding 128-bit replay window tracking completed `XQF3` `message_id`s (`M-1`).
    pub(super) frag_replay: FragReplayWindow,
    /// The return-routability cookie this peer handed us, and when: echoed in every fragment we
    /// send it, and readable through [`super::DatagramEndpoint::peer_cookie`].
    pub(super) send_cookie: Option<([u8; 8], Instant)>,
    /// When we last asked this peer for a cookie, so a dialler can't flood it with requests.
    pub(super) cookie_requested: Option<Instant>,
}

impl Drop for PeerSession {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.frag_tx_key {
            xcr_crypto::zeroize_bytes(key);
        }
        if let Some(ref mut key) = self.frag_rx_key {
            xcr_crypto::zeroize_bytes(key);
        }
    }
}

impl PeerSession {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            next_1rtt_seq: 0,
            established: false,
            protected: false,
            last_active: now,
            frag_tx_key: None,
            frag_rx_key: None,
            frag_replay: FragReplayWindow::default(),
            send_cookie: None,
            cookie_requested: None,
        }
    }
}
