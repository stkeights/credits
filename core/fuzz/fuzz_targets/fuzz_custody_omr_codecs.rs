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

//! Coverage-guided `libFuzzer` harness for Oblivious Message Retrieval (`omr`: `DetectionKey`,
//! `PvwClueKey`, `OmrClue`, `OmrDigest`), `custody_codecs` (sidecars, segments, social recovery,
//! ownership proofs, pairing), `xcr-codec::xpsbt`, `xcr-codec::bech32m`, and
//! `xcr-crypto::multichain_hd` (`base58_decode*`, segwit bech32, Solana/XRPL address parsers,
//! multichain sealed records).

use libfuzzer_sys::fuzz_target;
use xcr_codec::bech32m::{decode_bech32m, decode_bech32m_u5, decode_bech32m_with_max_len};
use xcr_codec::xpsbt::Xpsbt;
use xcr_consensus::NetworkProfile;
use xcr_crypto::StealthKeypair;
use xcr_crypto::custody_codecs::sidecars::{
    SEGMENT_HEADER_LEN, decode_pq_scan_cache_v2_prefix, decode_presigned_heartbeat_schedule,
    decode_segment_frame, decode_segment_header, decode_segment_index, decode_stealth_cursor,
    decode_stealth_outbox_records, decode_stealth_output_v2_record,
};
use xcr_crypto::custody_codecs::{
    DevicePairingSessionV2, open_sos_guardian_book_bytes, open_sos_kit_bytes, open_sos_pack_text,
    read_ownership_proof, verify_ownership,
};
use xcr_crypto::multichain_hd::{
    BASE58_BITCOIN, BASE58_RIPPLE, base58_decode, base58_decode_check, bech32_decode_segwit,
    open_multichain_history, open_multichain_state, solana_parse_address, xrpl_decode_ed25519_seed,
    xrpl_parse_classic, xrpl_parse_x_address,
};
use xcr_crypto::omr::{DetectionKey, OmrClue, OmrDigest, PvwClueKey};
use xcr_primitives::Address;

fuzz_target!(|data: &[u8]| {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let seed = [0x42u8; 32];
    let acct = Address::from_bytes([0x11; 32]);
    let text = String::from_utf8_lossy(data);

    // 1. Oblivious Message Retrieval (PVW + BFV) wire codecs.
    let _ = PvwClueKey::from_bytes(data);
    let _ = DetectionKey::from_bytes(data);
    let _ = OmrClue::from_bytes(data);
    let _ = OmrDigest::from_bytes(data);

    // 2. Custody codecs: sidecars, segment log headers/frames/indices, social recovery,
    //    ownership proofs, and pairing V2.
    let _ = decode_stealth_cursor(data, &acct);
    let _ = decode_pq_scan_cache_v2_prefix(data);
    let _ = decode_presigned_heartbeat_schedule(data);
    let _ = decode_stealth_output_v2_record(data);
    let _ = decode_stealth_outbox_records(data);
    if data.len() >= SEGMENT_HEADER_LEN {
        let mut hdr = [0u8; SEGMENT_HEADER_LEN];
        hdr.copy_from_slice(&data[..SEGMENT_HEADER_LEN]);
        let _ = decode_segment_header(&hdr, 0, Some(&seed), "XCR.FUZZ.SEG.V1");
    }
    let _ = decode_segment_frame(data, Some(&seed), "XCR.FUZZ.SEG.V1", 0, 4096);
    let _ = decode_segment_index(data, Some(&seed), "XCR.FUZZ.SEG.V1");
    let _ = open_sos_kit_bytes(&seed, data);
    let _ = open_sos_guardian_book_bytes(&seed, data);
    let guardian = StealthKeypair::from_seed(&[0x33; 32]);
    let _ = open_sos_pack_text(&guardian, &text);
    let _ = read_ownership_proof(&chain, &text);
    let _ = verify_ownership(&chain, &text, "fuzz-statement");
    let pairing = DevicePairingSessionV2::from_keygen_seeds(&[0x12; 32], &[0x34; 32]);
    let _ = pairing.complete(&text, &[0u16; 6], None);

    // 3. XPSBT (Partially Signed Bundle / Transaction) codec.
    if let Ok(xpsbt) = Xpsbt::decode(data, 64)
        && let Ok(reencoded) = xpsbt.encode()
    {
        assert_eq!(Xpsbt::decode(&reencoded, 64).ok(), Some(xpsbt));
    }

    // 4. Bech32m codecs.
    let _ = decode_bech32m(&text);
    let _ = decode_bech32m_with_max_len(&text, 1024);
    let _ = decode_bech32m_u5(&text, 1024, false);

    // 5. Multichain HD Base58 / Base58Check / SegWit / Solana / XRPL / sealed records.
    let _ = base58_decode(BASE58_BITCOIN, &text);
    let _ = base58_decode_check(BASE58_BITCOIN, &text);
    let _ = base58_decode(BASE58_RIPPLE, &text);
    let _ = base58_decode_check(BASE58_RIPPLE, &text);
    let _ = bech32_decode_segwit("bc", &text);
    let _ = solana_parse_address(&text);
    let _ = xrpl_parse_classic(&text);
    let _ = xrpl_decode_ed25519_seed(&text);
    let _ = xrpl_parse_x_address(&text);
    let _ = open_multichain_history(&seed, data);
    let _ = open_multichain_state(&seed, data);
});
