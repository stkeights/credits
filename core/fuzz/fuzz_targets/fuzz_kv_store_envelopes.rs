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

//! Coverage-guided `libFuzzer` harness for `xcr-state::disk_formats::kv_store` (SST/WAL/manifest/
//! trailer/snapshot) and `xcr-state::disk_formats::node_envelopes`.

use libfuzzer_sys::fuzz_target;
use xcr_primitives::Hash32;
use xcr_state::disk_formats::{
    DiskSnapshotHeader, DiskSnapshotPageIndexEntry, DiskSnapshotTrailer, KvBloomFilter, KvManifest,
    KvSstTrailer, KvSstV2Trailer, decode_bridge_nullifiers, decode_epoch_state_envelope,
    decode_kv_record, decode_kv_sst_footer, decode_kv_sst_meta, decode_kv_sst_sparse_index,
    decode_kv_wal_payload, decode_last_seal_shares_envelope, decode_node_key_file,
    decode_payment_guards_journal, decode_pool_spend_votes, decode_proposed_seal,
    decode_recursive_anchors, decode_seal_chain_file, decode_seal_chain_record,
    decode_seal_chain_root, decode_seal_index_entry, decode_seal_segment_record_frame,
    decode_seal_snapshot_envelope, decode_side_log_bytes, decode_stealth_directory,
    decode_stealth_directory_recover, decode_stealth_memos_bytes,
    decode_stealth_memos_bytes_recover, decode_stealth_v3_meta_bytes,
    decode_stealth_v3_meta_bytes_recover, decode_validator_bundles_envelope,
    decode_wallet_seed_file, kv_sst_decode_all_records, kv_sst_lookup_bytes,
    kv_sst_lookup_in_block, kv_wal_has_valid_frame_in_tail, replay_kv_wal_bytes,
};

fuzz_target!(|data: &[u8]| {
    // 1. LSM KV-store manifest, bloom filter, WAL, SST v1/v2 trailers, lookup, and disk snapshots.
    if let Ok(manifest) = KvManifest::decode(data)
        && let Ok(reencoded) = manifest.encode()
    {
        assert_eq!(KvManifest::decode(&reencoded).ok(), Some(manifest));
    }
    let _ = KvBloomFilter::decode(data);
    let _ = KvSstTrailer::decode(data, data.len() as u64);
    let _ = KvSstV2Trailer::decode(data, data.len() as u64);
    let mut pos = 0usize;
    let _ = decode_kv_record(data, &mut pos);
    let _ = decode_kv_wal_payload(data);
    let _ = kv_wal_has_valid_frame_in_tail(data);
    let _ = replay_kv_wal_bytes(data);
    let _ = decode_kv_sst_footer(data);
    let _ = decode_kv_sst_sparse_index(data, data.len() as u64);
    if let Ok(meta) = decode_kv_sst_meta(data) {
        let _ = kv_sst_lookup_bytes(data, &meta, b"fuzz-key");
    }
    let _ = kv_sst_lookup_in_block(data, b"fuzz-key");
    let _ = kv_sst_decode_all_records(data);
    let _ = DiskSnapshotHeader::decode_body(data, Hash32([0x11; 32]));
    let _ = DiskSnapshotPageIndexEntry::decode(data);
    let _ = DiskSnapshotTrailer::decode(data, data.len() as u64);

    // 2. Node state / seal / stealth / bridge / journal / anchor disk envelopes.
    let mut rec_pos = 0usize;
    let _ = decode_seal_chain_record(data, &mut rec_pos);
    let _ = decode_seal_chain_file(data);
    let _ = decode_seal_chain_root(data);
    let _ = decode_seal_snapshot_envelope(data);
    let _ = decode_epoch_state_envelope(data);
    let _ = decode_last_seal_shares_envelope(data);
    let _ = decode_stealth_v3_meta_bytes(data);
    let _ = decode_stealth_v3_meta_bytes_recover(data);
    let _ = decode_stealth_memos_bytes(data);
    let _ = decode_stealth_memos_bytes_recover(data);
    let _ = decode_stealth_directory(data);
    let _ = decode_stealth_directory_recover(data);
    let _ = decode_payment_guards_journal(data);
    let _ = decode_pool_spend_votes(data);
    let _ = decode_side_log_bytes(data, *b"XCRSLOG1", "XCR.FUZZ.SIDELOG.V1");
    let _ = decode_bridge_nullifiers(data);
    let _ = decode_node_key_file(data);
    let _ = decode_wallet_seed_file(data);
    if data.len() >= 32 {
        let mut entry = [0u8; 32];
        entry.copy_from_slice(&data[..32]);
        let _ = decode_seal_index_entry(&entry);
    }
    let _ = decode_seal_segment_record_frame(data);
    let _ = decode_recursive_anchors(data);
    let _ = decode_proposed_seal(data);
    let _ = decode_validator_bundles_envelope(data);
});
