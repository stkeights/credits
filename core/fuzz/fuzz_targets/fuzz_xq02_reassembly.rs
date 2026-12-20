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

//! Coverage-guided `libFuzzer` harness for `XQ02` datagram framing, `XQF2`/`XQF3` fragment parsing
//! & MAC authentication, `FragReplayWindow`, `PreauthByteCount`, bounded `XQF2`/`XQF3` chunk
//! reassembly, and `RadioReassembler`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use xcr_p2p::{RadioReassembler, TransportLocator, WireFrame, Xq02Header};
use xcr_wire_protocol::transport_frame::{
    FRAG_CHUNK_BYTES, FragReplayWindow, FragmentHeader, MAX_FRAGMENTS, PreauthByteCount,
    PreauthSend, decode_cookie_reply, decode_cookie_request, encode_xqf2_fragment,
    encode_xqf3_fragment, parse_fragment, verify_authenticated_fragment,
};

fuzz_target!(|data: &[u8]| {
    let frag_key = [0x5Au8; 32];

    // 1. Outer XQ02 + XCR1 WireFrame + stateless cookie framing.
    if let Some(pkt) = Xq02Header::decode(data) {
        let reencoded = pkt.encode();
        assert_eq!(Xq02Header::decode(&reencoded), Some(pkt));
    }
    let _ = WireFrame::decode(data);
    let _ = decode_cookie_request(data);
    let _ = decode_cookie_reply(data);
    let _ = FragmentHeader::parse(data);
    let _ = verify_authenticated_fragment(data, &frag_key);

    if let Some(parsed) = parse_fragment(data) {
        let reencoded = if parsed.is_authenticated {
            encode_xqf3_fragment(
                &frag_key,
                parsed.message_id,
                parsed.index,
                parsed.count,
                parsed.chunk,
            )
        } else {
            encode_xqf2_fragment(
                parsed.cookies,
                parsed.message_id,
                parsed.index,
                parsed.count,
                parsed.chunk,
            )
        };
        if let Some(buf) = reencoded {
            assert!(parse_fragment(&buf).is_some());
        }
    }

    // 2. Drive multi-datagram XQF2/XQF3 fragment reassembly + FragReplayWindow + RadioReassembler
    //    by splitting `data` into length-prefixed hostile datagrams.
    let mut replay = FragReplayWindow::default();
    let mut pending: BTreeMap<u64, (u16, BTreeMap<u16, Vec<u8>>)> = BTreeMap::new();
    let mut preauth = PreauthByteCount::default();
    let mut radio = RadioReassembler::default();
    let radio_src = TransportLocator::OverlayPubkeyRoute([0x22; 32]);
    let base_time = Instant::now();

    let mut pos = 0usize;
    let mut step = 0u64;
    while pos + 2 <= data.len() && step < 64 {
        let len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        let end = pos.saturating_add(len).min(data.len());
        let dgram = &data[pos..end];
        pos = end;
        step += 1;

        preauth.note_received(dgram.len() as u64);
        let _ = preauth.allow(dgram.len() as u64, PreauthSend::RpcResponse);

        // Feed RadioReassembler with advancing simulated clock.
        let now = base_time + Duration::from_millis(step.saturating_mul(250));
        let _ = radio.absorb_authenticated(dgram, &frag_key, &radio_src, now);

        // Feed XQF2/XQF3 bounded reassembler state machine.
        if let Some(parsed) = parse_fragment(dgram) {
            if parsed.is_authenticated && !verify_authenticated_fragment(dgram, &frag_key) {
                continue;
            }
            if replay.is_replayed(parsed.message_id) {
                continue;
            }
            if pending.len() >= 16 && !pending.contains_key(&parsed.message_id) {
                continue;
            }
            let entry = pending
                .entry(parsed.message_id)
                .or_insert_with(|| (parsed.count, BTreeMap::new()));
            if entry.0 != parsed.count || usize::from(parsed.count) > MAX_FRAGMENTS {
                continue;
            }
            entry
                .1
                .entry(parsed.index)
                .or_insert_with(|| parsed.chunk.to_vec());
            if entry.1.len() == usize::from(entry.0) {
                let Some((count, parts)) = pending.remove(&parsed.message_id) else {
                    continue;
                };
                let mut assembled = Vec::with_capacity(usize::from(count) * FRAG_CHUNK_BYTES);
                for idx in 0..count {
                    if let Some(chunk) = parts.get(&idx) {
                        assembled.extend_from_slice(chunk);
                    }
                }
                replay.mark_completed(parsed.message_id);
                let _ = Xq02Header::decode(&assembled);
            }
        }
    }
});
