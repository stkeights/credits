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

//! Freeze pins for closed-pool circuit / note / era digests.
//! Opening Mainnet deposits later must be flag-only — these bytes stay fixed.

use xcr_crypto::domain_hash;
use xcr_stark_circuits::closed_pool_freeze::{
    CLEAN_ORIGIN_AIR_ID, HOLDER_SIGNAL_AIR_ID, NOTE_FORMAT_DOMAINS, POOL_LEGACY_SWEEP_AIR_ID,
    POOL_SPEND_AIR_ID, PQ_SOLVENCY_AIR_ID, pin_vector,
};
use xcr_stark_circuits::pool::{MAX_NOTE_ERA, NF_DOMAIN, global_position, nullifier_domain};
use xcr_stark_circuits::{PQ_SOLVENCY_AIR_ID_NEXT, pq_reserves_digests_match_pins};

#[test]
fn closed_pool_circuit_ids_are_pinned() {
    assert_eq!(POOL_SPEND_AIR_ID, "xcr-pool-spend-v1");
    assert_eq!(POOL_LEGACY_SWEEP_AIR_ID, "xcr-pool-legacy-sweep-v1");
    assert_eq!(CLEAN_ORIGIN_AIR_ID, "xcr-stark-clean-origin-v3");
    assert_eq!(HOLDER_SIGNAL_AIR_ID, "xcr-stark-holder-signal-v1");
    assert_eq!(PQ_SOLVENCY_AIR_ID, "XCR.STARK.PQ_SOLVENCY_RESERVES.V2");
    assert_eq!(PQ_SOLVENCY_AIR_ID_NEXT, "XCR.STARK.PQ_SOLVENCY_RESERVES.V3");
    assert!(pq_reserves_digests_match_pins());
}

#[test]
fn closed_pool_note_era_and_nullifier_pins_match_vector() {
    let pins: std::collections::BTreeMap<_, _> = pin_vector().into_iter().collect();
    assert_eq!(pins["ak_domain"], 1);
    assert_eq!(pins["nkc_domain"], 2);
    assert_eq!(pins["owner_domain"], 3);
    assert_eq!(pins["cm_domain"], 4);
    assert_eq!(pins["lk_domain"], 5);
    assert_eq!(pins["nf_domain"], 1 << 32);
    assert_eq!(pins["tree_depth"], 32);
    assert_eq!(pins["max_note_era"], u64::from(MAX_NOTE_ERA));
    assert_eq!(pins["era0_pos0"], 0);
    assert_eq!(pins["era1_pos0"], 1u64 << 32);
    assert_eq!(pins["nf_domain_era0"], NF_DOMAIN);
    assert_eq!(pins["nf_domain_era1"], NF_DOMAIN + (1u64 << 32));
    assert!(pins["clean_nf_domain"] < NF_DOMAIN);
    assert!(pins["signal_nf_domain"] < NF_DOMAIN);

    assert!(nullifier_domain(global_position(MAX_NOTE_ERA, u32::MAX)).is_some());
    assert!(nullifier_domain(global_position(MAX_NOTE_ERA + 1, 0)).is_none());
}

#[test]
fn closed_pool_note_format_domains_hash_stably() {
    for domain in NOTE_FORMAT_DOMAINS {
        let dig = domain_hash(domain, &[b"closed-pool-freeze"]);
        assert_ne!(dig.as_bytes(), &[0u8; 32], "{domain}");
    }
    assert!(
        NOTE_FORMAT_DOMAINS.contains(&"XCR.POOL.NOTE.VIEWTAG.V1"),
        "view-tag domain missing"
    );
    assert!(
        NOTE_FORMAT_DOMAINS.contains(&"XCR.POOL.NOTE.CHEAPKEX.V1"),
        "cheap-KEX successor domain missing"
    );
}

#[test]
fn encrypted_note_reserves_view_tag_byte() {
    use xcr_stark_circuits::pool::{SpendingKey, create_note};
    use xcr_stark_circuits::pool_tx::{note_bytes, note_from_bytes};

    let bob = SpendingKey::from_seed(&[0x18; 32]);
    let (_note, enc) = create_note(&bob.address(), 7, b"tag", &[9; 32]).expect("note");
    assert_eq!(
        enc.view_tag, 0,
        "cheap KEX not activated; reserved byte stays 0"
    );
    let bytes = note_bytes(&enc);
    // cm (32) ‖ view_tag (1) …
    assert_eq!(bytes[32], 0);
    let parsed = note_from_bytes(&bytes).expect("round-trip");
    assert_eq!(parsed.view_tag, 0);
    assert_eq!(parsed, enc);

    let mut tagged = enc.clone();
    tagged.view_tag = 0xA5;
    let tagged_bytes = note_bytes(&tagged);
    assert_eq!(tagged_bytes[32], 0xA5);
    assert_eq!(
        note_from_bytes(&tagged_bytes).expect("tagged").view_tag,
        0xA5
    );
}
