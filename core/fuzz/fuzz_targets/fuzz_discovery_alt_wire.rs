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

#![no_main]
#![forbid(unsafe_code)]

//! Coverage-guided `libFuzzer` harness for `discovery_wire` (Mainline DHT KRPC bencode,
//! `XCL1`/`XCL2` LAN rendezvous, `XDR1` router cache, hole-punch plans), `alt_wire` (`XAL1` link
//! envelope, `XRF1` radio fragments, KISS framing, `XDTN` DTN bundles, `XLB1` loopback frames),
//! and `shred` (Reed-Solomon + Merkle shred wire codec and verifier).

use libfuzzer_sys::fuzz_target;
use xcr_primitives::Address;
use xcr_wire_protocol::alt_wire::{
    AltLinkEnvelope, DtnBundle, KissDecoder, LoopbackEndpoint, MultiTransportPeerRecord,
    TransportLocator, decode_bridge_commit, decode_overlay_bridge_packet, decode_radio_fragment,
    kiss_decode_frame,
};
use xcr_wire_protocol::discovery_wire::{
    HolePunchPlan, LanRendezvousFrame, SignedLanRendezvousFrame, decode_dht_routers,
    decode_dht_routers_allow_loopback, decode_krpc_peers_and_nodes,
    decode_krpc_peers_and_nodes_allow_loopback,
};
use xcr_wire_protocol::shred::{Shred, verify_shred};

fuzz_target!(|data: &[u8]| {
    let link_key = [0x42u8; 32];
    let local_addr = Address::from_bytes([0x11; 32]);

    // 1. discovery_wire: Mainline DHT KRPC bencode, XDR1 router list, XCL1/XCL2 LAN frames,
    //    and hole-punch plans/probes.
    let _ = decode_krpc_peers_and_nodes(data);
    let _ = decode_krpc_peers_and_nodes_allow_loopback(data);
    let _ = decode_dht_routers(data);
    let _ = decode_dht_routers_allow_loopback(data);
    if let Some(frame) = LanRendezvousFrame::decode(data, "xcr-devnet-local", 0) {
        let reencoded = frame.encode("xcr-devnet-local", 0);
        assert_eq!(
            LanRendezvousFrame::decode(&reencoded, "xcr-devnet-local", 0),
            Some(frame)
        );
    }
    let _ = SignedLanRendezvousFrame::decode_and_verify(data, "xcr-devnet-local", 0, 1_800_000_000);
    let _ = HolePunchPlan::decode(data);
    let _ = HolePunchPlan::decode_allow_loopback(data);
    let _ = HolePunchPlan::return_routability_cookie(data);
    let _ = HolePunchPlan::verify_probe_payload(data, &local_addr, Some(12345));

    // 2. alt_wire: TransportLocator, MultiTransportPeerRecord, LocalityBridgeCommit,
    //    overlay packets, XAL1 AltLinkEnvelope, XRF1 RadioFragment, KISS, XDTN DtnBundle,
    //    and XLB1 LoopbackEndpoint.
    let mut loc_pos = 0usize;
    if let Some(loc) = TransportLocator::decode_from(data, &mut loc_pos) {
        let mut buf = Vec::new();
        if loc.encode_into(&mut buf) {
            let mut rp = 0usize;
            assert_eq!(TransportLocator::decode_from(&buf, &mut rp), Some(loc));
        }
    }
    let _ = MultiTransportPeerRecord::from_bytes(data);
    let _ = decode_bridge_commit(data);
    let _ = decode_overlay_bridge_packet(data);
    let _ = AltLinkEnvelope::open(data, &link_key);
    let _ = decode_radio_fragment(data);
    let _ = kiss_decode_frame(data);
    let mut kiss = KissDecoder::default();
    let _ = kiss.feed(data);
    if let Some(bundle) = DtnBundle::decode(data)
        && let Some(reencoded) = bundle.encode()
    {
        assert_eq!(DtnBundle::decode(&reencoded), Some(bundle));
    }
    if let Some(ep) =
        LoopbackEndpoint::open(TransportLocator::OverlayPubkeyRoute([0x22; 32]), link_key)
    {
        let _ = ep.open_frame(data);
    }

    // 3. Shred wire decode, round-trip encode, and Merkle verification.
    if let Some(shred) = Shred::decode(data) {
        let _ = verify_shred(&shred, &[0x33; 32]);
        if let Ok(reencoded) = shred.try_encode() {
            assert_eq!(Shred::decode(&reencoded), Some(shred));
        }
    }
});
