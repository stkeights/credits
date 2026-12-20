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

#![no_main]
#![forbid(unsafe_code)]

//! Coverage-guided `libFuzzer` harness for `P2pMessage`, `SyncItem`, `P2pHandshakePacket`,
//! `GossipStealthOutputV3`, `GossipHolderSignal`, and `ConsensusTxOp` wire codecs.

use libfuzzer_sys::fuzz_target;
use xcr_consensus::decode_holder_signal_op;
use xcr_p2p::{P2pHandshakePacket, P2pMessage, SyncItem};

fuzz_target!(|data: &[u8]| {
    // 1. P2pMessage decode + fallible try_encode round-trip invariance.
    if let Some(msg) = P2pMessage::decode(data) {
        if let P2pMessage::PublishPeerEndpoint { ref record } = msg {
            let _ = record.verify();
        }
        if let P2pMessage::GossipHolderSignal { ref signal_bytes } = msg {
            let _ = decode_holder_signal_op(signal_bytes);
        }
        if let Ok(reencoded) = msg.try_encode() {
            assert_eq!(P2pMessage::decode(&reencoded), Some(msg));
        }
    }

    // 2. Targeted tag-prefixed P2P dispatch for GossipStealthOutputV3 (90),
    //    GossipHolderSignal (89), ConsensusTxOp (76), PublishPeerEndpoint (84),
    //    and SwarmBitfield (88).
    for tag in [76u8, 84, 86, 88, 89, 90] {
        let mut framed = Vec::with_capacity(1 + data.len());
        framed.push(tag);
        framed.extend_from_slice(data);
        if let Some(msg) = P2pMessage::decode(&framed) {
            let _ = msg.try_encode();
        }
    }

    // 3. Framed SyncItem decode + fallible try_encode_framed round-trip.
    let mut pos = 0usize;
    while pos < data.len() {
        let before = pos;
        match SyncItem::decode_framed(data, &mut pos) {
            Some(item) => {
                let mut reencoded = Vec::new();
                if item.try_encode_framed(&mut reencoded).is_ok() {
                    let mut p2 = 0usize;
                    assert_eq!(SyncItem::decode_framed(&reencoded, &mut p2), Some(item));
                    assert_eq!(p2, reencoded.len());
                }
                if pos <= before {
                    break;
                }
            }
            None => break,
        }
    }

    // 4. Handshake packet decode (V3 + tagged).
    let _ = P2pHandshakePacket::decode(data);
    for tag in 1u8..=8 {
        let mut tagged = Vec::with_capacity(1 + data.len());
        tagged.push(tag);
        tagged.extend_from_slice(data);
        let _ = P2pHandshakePacket::decode(&tagged);
    }
});
