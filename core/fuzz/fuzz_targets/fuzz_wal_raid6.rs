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

//! Coverage-guided `libFuzzer` harness for `WalEngine::from_replayed_wal_bytes`, `XCRWAL02`
//! framing, `WalChunkReassembler`, `XCRSCRB2` RAID-6 dual-sector healing, `XCRPGRD2`, `XBN2`,
//! and seal/epoch envelopes.

use libfuzzer_sys::fuzz_target;
use xcr_state::disk_formats::{
    decode_bridge_nullifiers_strict, decode_epoch_state_envelope,
    decode_payment_guards_journal_strict, decode_seal_snapshot_envelope, decode_wal_record_frame,
    parse_wal_parity_header, verify_and_heal_wal_bytes,
};
use xcr_state::wal_engine::WalEngine;
use xcr_state::wal_header::{WalChunk, WalChunkReassembler};
use xcr_state::wal_record::WAL_MAGIC;
use xcr_state::{EpochStateHeader, StateInclusionProof, WalRecord};

fuzz_target!(|data: &[u8]| {
    // 1. Direct disk-format and WAL record decoders.
    let _ = WalRecord::from_tagged_bytes(data);
    let _ = decode_wal_record_frame(data, &mut 0);
    let _ = decode_payment_guards_journal_strict(data);
    let _ = decode_bridge_nullifiers_strict(data);
    let _ = parse_wal_parity_header(data);
    let _ = decode_seal_snapshot_envelope(data);
    let _ = decode_epoch_state_envelope(data);
    let _ = EpochStateHeader::from_bytes(data);
    let _ = StateInclusionProof::from_bytes(data);

    // 2. Full WalEngine replay from raw bytes and WAL_MAGIC-prefixed bytes.
    let _ = WalEngine::from_replayed_wal_bytes(data, None);
    let mut wal_prefixed = Vec::with_capacity(WAL_MAGIC.len() + data.len());
    wal_prefixed.extend_from_slice(&WAL_MAGIC);
    wal_prefixed.extend_from_slice(data);
    let _ = WalEngine::from_replayed_wal_bytes(&wal_prefixed, None);

    // 3. Split input into (wal_bytes, parity_sidecar) to exercise XCRSCRB2 RAID-6 dual-sector
    //    ECC healing + WalEngine replay with parity.
    if data.len() >= 16 {
        let split = data.len() / 2;
        let mut wal_copy = data[..split].to_vec();
        let parity_slice = &data[split..];
        let _ = verify_and_heal_wal_bytes(&mut wal_copy, parity_slice);
        let _ = WalEngine::from_replayed_wal_bytes(&wal_copy, Some(parity_slice));
    }

    // 4. WalChunk + WalChunkReassembler out-of-order / duplicate / oversized stress.
    let mut reasm = WalChunkReassembler::new();
    let mut pos = 0usize;
    while pos + 2 <= data.len() {
        let len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        let end = pos.saturating_add(len).min(data.len());
        if let Some(chunk) = WalChunk::from_bytes(&data[pos..end]) {
            let _ = reasm.push(chunk);
        }
        pos = end;
    }
});
