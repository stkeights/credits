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

use super::*;

/// Paging returns every unclaimed output exactly once, in address order, however many
/// there are. Nodes used to list only the first 32.
#[test]
fn stealth_pages_cover_every_unclaimed_output() {
    let dir = std::env::temp_dir().join(format!("xcr_stealth_pages_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let mut announcements = BTreeMap::new();
    for i in 0..150u32 {
        let addr = Address::from_bytes(domain_hash("TEST.STEALTH", &[&i.to_le_bytes()]).0);
        ledger
            .append(WalRecord::RecordFastFinality {
                tx_id: domain_hash("TEST.TX", &[&i.to_le_bytes()]),
                sender: Address::from_bytes([0; 32]),
                new_nonce: 0,
                new_balance: Amount::ZERO,
                new_daily_spent: Amount::ZERO,
                day_index: 0,
                recipient_stealth: addr,
                // Every tenth output is already claimed (zero) and must not be listed.
                stealth_amount: Amount::from_bits(u128::from(i % 10)),
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: None,
                epoch: xcr_primitives::EpochId(0),
            })
            .unwrap();
        announcements.insert(addr, ([1u8; 32], 7u8, vec![2u8; 4]));
    }
    let memos = BTreeMap::new();
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page = stealth_output_page(&ledger, &announcements, &memos, after);
        assert!(page.len() <= xcr_p2p::STEALTH_OUTPUTS_PER_PAGE);
        let full = page.len() == xcr_p2p::STEALTH_OUTPUTS_PER_PAGE;
        after = page.last().map(|o| o.0);
        seen.extend(page.into_iter().map(|o| o.0));
        if !full {
            break;
        }
    }
    assert_eq!(seen.len(), 135);
    assert!(seen.windows(2).all(|w| w[0] < w[1]), "in order, no repeats");
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-SAFE-09a: when a node starts, announcements and memos of claimed stealth outputs
/// are dropped and those of unclaimed outputs are kept, so the announcement cap never refills with
/// spent entries.
#[test]
fn start_up_drops_announcements_and_memos_of_claimed_stealth_outputs() {
    let dir = std::env::temp_dir().join(format!("xcr_stealth_prune_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let addr = |i: u32| Address::from_bytes(domain_hash("TEST.PRUNE", &[&i.to_le_bytes()]).0);
    for (i, bits) in [(0u32, 5u64), (1, 0)] {
        ledger
            .append(WalRecord::RecordFastFinality {
                tx_id: domain_hash("TEST.PRUNE.TX", &[&i.to_le_bytes()]),
                sender: Address::from_bytes([0; 32]),
                new_nonce: 0,
                new_balance: Amount::ZERO,
                new_daily_spent: Amount::ZERO,
                day_index: 0,
                recipient_stealth: addr(i),
                stealth_amount: Amount::from_bits(u128::from(bits)),
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: None,
                epoch: xcr_primitives::EpochId(0),
            })
            .unwrap();
    }
    // 0 is unclaimed, 1 is claimed (zero), 2 was never seen by this ledger.
    let mut announcements = BTreeMap::new();
    let mut memos = BTreeMap::new();
    for i in 0..3 {
        announcements.insert(addr(i), ([1u8; 32], 7u8, vec![2u8; 4]));
        memos.insert(addr(i), vec![3u8; 8]);
    }
    super::startup::prune_spent_stealth_entries(&ledger, &mut announcements, &mut memos);
    assert_eq!(announcements.keys().copied().collect::<Vec<_>>(), [addr(0)]);
    assert_eq!(memos.keys().copied().collect::<Vec<_>>(), [addr(0)]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stealth_v3_pages_round_trip_janus_tag_and_out_ciphertext() {
    let dir = std::env::temp_dir().join(format!("xcr_stealth_v3_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let recipient = xcr_crypto::StealthKeypair::from_seed(&[0x44; 32]);
    let (mut out, _) =
        xcr_crypto::derive_stealth_output(&recipient.meta_address(), &[0x55; 32]).unwrap();
    out.out_ciphertext = vec![0xAB; 48];
    let parsed = xcr_crypto::StealthOutput::from_bytes(&out.to_bytes()).unwrap();
    assert_eq!(parsed, out);

    ledger
        .append(WalRecord::KeepStealthRemainder {
            one_time_address: out.one_time_address,
            amount: Amount::from_credits(2).unwrap(),
        })
        .unwrap();

    let mut announcements = BTreeMap::new();
    announcements.insert(
        out.one_time_address,
        (out.ephemeral_pub, out.view_tag, out.kem_ciphertext.clone()),
    );
    let extras = StealthExtraCandidates::new();
    let mut memos = BTreeMap::new();
    memos.insert(out.one_time_address, vec![0xCD; 24]);

    let key = stealth_v3_meta_key(&out.ephemeral_pub, out.view_tag, &out.kem_ciphertext);
    append_stealth_v3_meta(
        &dir,
        &out.one_time_address,
        &key,
        &out.janus_tag,
        &out.out_ciphertext,
    );
    let v3_meta = load_stealth_v3_meta(&dir);
    let page = stealth_output_page_v3_with_candidates(
        &ledger,
        &announcements,
        &extras,
        &memos,
        &v3_meta,
        None,
    );
    assert_eq!(page.len(), 1);
    let (addr, amt, eph, vt, memo, kem_ct, janus_tag, out_ct) = &page[0];
    assert_eq!(*addr, out.one_time_address);
    assert_eq!(*amt, Amount::from_credits(2).unwrap());
    assert_eq!(*eph, out.ephemeral_pub);
    assert_eq!(*vt, out.view_tag);
    assert_eq!(*memo, vec![0xCD; 24]);
    assert_eq!(*kem_ct, out.kem_ciphertext);
    assert_eq!(*janus_tag, out.janus_tag);
    assert_eq!(*out_ct, out.out_ciphertext);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stealth_outputs_since_paginates_filters_view_tag_and_round_trips_rpc_wire() {
    let dir =
        std::env::temp_dir().join(format!("xcr_stealth_outputs_since_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let mut memos = BTreeMap::new();
    let mut v3_meta = StealthV3Meta::new();
    let extras = StealthExtraCandidates::new();

    // 5 unspent outputs + 1 spent output (zero balance), with real valid X25519/ML-KEM-768 keys.
    let recipient = xcr_crypto::StealthKeypair::from_seed(&[0x45; 32]);
    let mut unspent_addrs = Vec::new();
    for i in 0..6u8 {
        let (derived, _) =
            xcr_crypto::derive_stealth_output(&recipient.meta_address(), &[0x60 + i; 32]).unwrap();
        let addr = derived.one_time_address;
        let amount = if i == 5 {
            Amount::ZERO
        } else {
            Amount::from_bits(u128::from(i + 1) * 100)
        };
        let eph = derived.ephemeral_pub;
        let view_tag = if i % 2 == 0 { 0x42 } else { 0x77 };
        let kem_ct = derived.kem_ciphertext;
        ledger
            .append(WalRecord::RecordFastFinality {
                tx_id: domain_hash("TEST.SINCE.TX", &[&[i]]),
                sender: Address::ZERO,
                new_nonce: 0,
                new_balance: Amount::ZERO,
                new_daily_spent: Amount::ZERO,
                day_index: 0,
                recipient_stealth: addr,
                stealth_amount: amount,
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: None,
                epoch: EpochId(0),
            })
            .unwrap();
        xcr_ledger_executor::append_stealth_announcement(&dir, &addr, &eph, view_tag, &kem_ct)
            .expect("append stealth announcement");
        memos.insert(addr, vec![0xaa + i; 8]);
        let key = stealth_v3_meta_key(&eph, view_tag, &kem_ct);
        v3_meta.insert((addr, key), ([i; 16], vec![0xbb + i; 12]));
        if !amount.is_zero() {
            unspent_addrs.push(addr);
        }
    }

    // Wire round-trip check for request tag 246.
    let req = NodeRpcRequest::GetStealthOutputsSince {
        from_seq: 0,
        view_tag_filter: None,
        max_items: 2,
    };
    assert_eq!(NodeRpcRequest::decode(&req.encode()), Some(req));

    // Page 1 (unfiltered, max_items = 2).
    let resp1 = stealth_handlers::stealth_outputs_since_response(
        &dir, &ledger, &extras, &memos, &v3_meta, 0, None, 2,
    );
    assert_eq!(
        NodeRpcResponse::decode(&resp1.encode()),
        Some(resp1.clone())
    );
    let NodeRpcResponse::StealthOutputsSince {
        outputs: out1,
        next_seq: next1,
        total_seq,
        has_more: more1,
    } = resp1
    else {
        panic!("expected StealthOutputsSince");
    };
    assert_eq!(total_seq, 6);
    assert_eq!(out1.len(), 2);
    assert!(more1);
    assert_eq!(out1[0].0, unspent_addrs[0]);
    assert_eq!(out1[0].4, vec![0xaa; 8]);
    assert_eq!(out1[0].6, [0u8; 16]);
    assert_eq!(out1[0].7, vec![0xbb; 12]);

    // Drain remaining pages monotonically and confirm all 5 unspent (and 0 spent) appear.
    let mut collected: Vec<Address> = out1.iter().map(|o| o.0).collect();
    let mut cursor = next1;
    let mut more = more1;
    while more {
        let resp = stealth_handlers::stealth_outputs_since_response(
            &dir, &ledger, &extras, &memos, &v3_meta, cursor, None, 2,
        );
        let NodeRpcResponse::StealthOutputsSince {
            outputs,
            next_seq,
            has_more,
            ..
        } = resp
        else {
            panic!("expected StealthOutputsSince");
        };
        assert!(next_seq >= cursor, "next_seq must be monotonic");
        collected.extend(outputs.iter().map(|o| o.0));
        cursor = next_seq;
        more = has_more;
    }
    assert_eq!(collected, unspent_addrs);

    // View-tag filter returns only 0x42 unspent outputs (indices 0, 2, 4).
    let filtered = stealth_handlers::stealth_outputs_since_response(
        &dir,
        &ledger,
        &extras,
        &memos,
        &v3_meta,
        0,
        Some(0x42),
        16,
    );
    let NodeRpcResponse::StealthOutputsSince {
        outputs: filt_out,
        has_more: filt_more,
        ..
    } = filtered
    else {
        panic!("expected StealthOutputsSince");
    };
    assert!(!filt_more);
    assert_eq!(filt_out.len(), 3);
    assert!(filt_out.iter().all(|o| o.3 == 0x42));

    // Request past total_seq returns empty with next_seq >= from_seq (no cursor regression).
    let past = stealth_handlers::stealth_outputs_since_response(
        &dir, &ledger, &extras, &memos, &v3_meta, 999, None, 10,
    );
    let NodeRpcResponse::StealthOutputsSince {
        outputs: past_out,
        next_seq: past_next,
        has_more: past_more,
        ..
    } = past
    else {
        panic!("expected StealthOutputsSince");
    };
    assert!(past_out.is_empty());
    assert!(!past_more);
    assert!(past_next >= 999);

    let _ = fs::remove_dir_all(&dir);
}
