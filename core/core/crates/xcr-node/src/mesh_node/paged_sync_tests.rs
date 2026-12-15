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

use super::*;

fn tx_item(i: u32) -> SyncItem {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&i.to_le_bytes());
    SyncItem::FinalizedTx(Hash32::from_bytes(b))
}

fn requested_pages(msgs: &[P2pMessage]) -> Vec<u32> {
    msgs.iter()
        .map(|m| match m {
            P2pMessage::SyncChunkRequest { page, .. } => *page,
            _ => panic!("unexpected message"),
        })
        .collect()
}

fn joiner() -> InFlightWanSync {
    let mut s = InFlightWanSync::default();
    s.begin("127.0.0.1:9000".parse().unwrap());
    s
}

/// Pages arriving out of order are held back and applied in order; duplicates are ignored.
#[test]
fn pages_apply_in_order_whatever_order_they_arrive() {
    let mut s = joiner();
    let now = Instant::now();
    assert_eq!(
        s.accept(9, 0, 4, vec![tx_item(0)], now),
        SyncProgress::Progress
    );
    let first = s.requests_due(now);
    assert_eq!(requested_pages(&first), vec![1, 2, 3]);

    assert_eq!(
        s.accept(9, 3, 4, vec![tx_item(3)], now),
        SyncProgress::Progress
    );
    assert_eq!(
        s.accept(9, 2, 4, vec![tx_item(2)], now),
        SyncProgress::Progress
    );
    assert!(s.finalized_txs.len() == 1, "pages 2 and 3 wait for page 1");
    assert_eq!(
        s.accept(9, 3, 4, vec![tx_item(3)], now),
        SyncProgress::Ignored
    );
    assert_eq!(
        s.accept(9, 1, 4, vec![tx_item(1)], now),
        SyncProgress::Complete
    );
    assert_eq!(s.finalized_txs.len(), 4);
    // A page from an earlier, finished part of the sync changes nothing.
    assert_eq!(
        s.accept(9, 1, 4, vec![tx_item(99)], now),
        SyncProgress::Ignored
    );
}

/// No more than `SYNC_PAGE_WINDOW` pages are outstanding, and slow pages are asked again.
#[test]
fn the_window_is_bounded_and_slow_pages_are_retried() {
    let mut s = joiner();
    let now = Instant::now();
    assert!(
        requested_pages(&s.requests_due(now)).is_empty(),
        "page 0 is in flight"
    );
    assert_eq!(
        requested_pages(&s.requests_due(now + SYNC_PAGE_RETRY)),
        vec![0],
        "the first page is retried"
    );
    s.accept(5, 0, 100, vec![tx_item(0)], now);
    let asked = requested_pages(&s.requests_due(now));
    assert_eq!(asked, (1..=SYNC_PAGE_WINDOW as u32).collect::<Vec<_>>());
    assert!(requested_pages(&s.requests_due(now)).is_empty());
    // One page arrives: one new page may be asked for.
    s.accept(5, 2, 100, vec![tx_item(2)], now);
    assert!(
        requested_pages(&s.requests_due(now)).is_empty(),
        "page 2 is held, not applied"
    );
    let w = SYNC_PAGE_WINDOW as u32;
    s.accept(5, 1, 100, vec![tx_item(1)], now);
    assert_eq!(requested_pages(&s.requests_due(now)), vec![w + 1, w + 2]);
    // Everything still outstanding is asked again once it is overdue.
    let retried = requested_pages(&s.requests_due(now + SYNC_PAGE_RETRY));
    assert_eq!(retried, (3..=w + 2).collect::<Vec<_>>());
}

/// A page further ahead than the request window is not stored, and naming `u32::MAX`
/// pages is refused before any of them are kept. The certificate check runs only when
/// the last page is in, so neither may accumulate.
#[test]
fn a_peer_cannot_grow_the_sync_ahead_of_the_window_or_without_a_page_cap() {
    let mut s = joiner();
    let now = Instant::now();
    assert_eq!(
        s.accept(9, 0, 100, vec![tx_item(0)], now),
        SyncProgress::Progress
    );
    let far = 1 + SYNC_PAGE_WINDOW as u32;
    assert_eq!(
        s.accept(9, far, 100, vec![tx_item(far)], now),
        SyncProgress::Ignored
    );
    assert!(s.received.is_empty(), "a page past the window was stored");
    assert_eq!(s.finalized_txs.len(), 1);
    assert_eq!(s.held_bytes, tx_item(0).framed_len());

    let mut fresh = joiner();
    assert_eq!(
        fresh.accept(9, 0, u32::MAX, vec![tx_item(0)], now),
        SyncProgress::OverLimit
    );
    assert!(fresh.finalized_txs.is_empty());
    assert_eq!(fresh.snapshot_id, 0, "the oversized snapshot was started");
    assert_eq!(fresh.held_bytes, 0);
}

/// Items past the byte cap are refused and the page that crossed it is not applied.
#[test]
fn sync_items_stop_at_the_uncertified_byte_cap() {
    let mut s = joiner();
    let now = Instant::now();
    let one = tx_item(1).framed_len();
    assert_eq!(
        s.accept_bounded(4, 0, 3, vec![tx_item(1)], now, 10, one),
        SyncProgress::Progress
    );
    assert_eq!(
        s.accept_bounded(4, 1, 3, vec![tx_item(2)], now, 10, one),
        SyncProgress::OverLimit
    );
    assert_eq!(
        s.finalized_txs.len(),
        1,
        "the page over the cap was applied"
    );
    assert_eq!(s.held_bytes, one);
}

/// If the source peer's snapshot changes, everything gathered so far is dropped.
#[test]
fn a_new_snapshot_starts_the_sync_again() {
    let mut s = joiner();
    let now = Instant::now();
    s.accept(5, 0, 3, vec![tx_item(0)], now);
    s.accept(5, 1, 3, vec![tx_item(1)], now);
    assert_eq!(s.finalized_txs.len(), 2);
    // Only page 0 of a different snapshot may restart the sync.
    assert_eq!(
        s.accept(6, 1, 3, vec![tx_item(7)], now),
        SyncProgress::Ignored
    );
    assert_eq!(
        s.accept(6, 0, 2, vec![tx_item(50)], now),
        SyncProgress::Progress
    );
    assert_eq!(s.finalized_txs.len(), 1);
    assert_eq!(s.snapshot_id, 6);
    // A late page of the old snapshot doesn't mix in.
    assert_eq!(
        s.accept(5, 2, 3, vec![tx_item(2)], now),
        SyncProgress::Ignored
    );
    assert_eq!(
        s.accept(6, 1, 2, vec![tx_item(51)], now),
        SyncProgress::Complete
    );
    assert_eq!(s.finalized_txs.len(), 2);
}

/// Page 0 of a different snapshot drops what was gathered, and it must not reset the stall
/// timer. A peer that sends a new snapshot every couple of seconds would otherwise keep the
/// joiner catching up forever. An empty page does not restart anything.
#[test]
fn a_replacement_snapshot_does_not_reset_the_stall_timer() {
    let mut s = joiner();
    let t0 = Instant::now();
    assert_eq!(
        s.accept(5, 0, 4, vec![tx_item(0)], t0),
        SyncProgress::Progress
    );
    assert_eq!(s.last_progress_at, Some(t0));

    let t1 = t0 + Duration::from_secs(1);
    assert_eq!(
        s.accept(6, 0, 4, vec![], t1),
        SyncProgress::Ignored,
        "an empty page restarted the sync"
    );
    assert_eq!(s.snapshot_id, 5);
    assert_eq!(s.finalized_txs.len(), 1);

    assert_eq!(
        s.accept(6, 0, 4, vec![tx_item(1)], t1),
        SyncProgress::Progress
    );
    assert_eq!(s.snapshot_id, 6);
    assert_eq!(s.finalized_txs.len(), 1);
    assert_eq!(
        s.last_progress_at,
        Some(t0),
        "the new snapshot postponed the stall"
    );

    // The next page of that same snapshot is real progress.
    let t2 = t0 + Duration::from_secs(2);
    assert_eq!(
        s.accept(6, 1, 4, vec![tx_item(2)], t2),
        SyncProgress::Progress
    );
    assert_eq!(s.last_progress_at, Some(t2));
}

#[test]
fn served_pages_cover_the_snapshot_exactly() {
    let items: Vec<SyncItem> = (0..5_000).map(tx_item).collect();
    let pages = SyncPages::new(items.clone());
    assert!(pages.page_count() >= 3);
    let joined: Vec<SyncItem> = (0..pages.page_count())
        .flat_map(|p| pages.page(p).unwrap().to_vec())
        .collect();
    assert_eq!(joined, items);
    assert!(pages.page(pages.page_count()).is_none());
}

/// C-1: A joiner syncing >100 large hybrid-sized `SealLink`s (>5 MiB total, exceeding the 4 MiB
/// `MAX_PRE_CERT_SYNC_BYTES` budget) verifies each link incrementally as pages stream in and
/// deducts verified bytes from `unverified_bytes()`, completing without tripping `OverLimit`.
/// Meanwhile >4 MiB of unverified junk (or links missing bundles) still trips `OverLimit`.
#[test]
fn streaming_over_100_hybrid_seal_links_verifies_without_hitting_pre_cert_over_limit() {
    use xcr_consensus::{SealCertificate, SealPrecommit, SealVoteKind, seal_vote_signing_bytes};
    use xcr_epoch_kernel::seal::{
        SupplyBeforeSeal, committee_root, seal_body_digest, seal_body_digest_v2, seal_header_id,
        seal_outcome, verify_seal_shares,
    };
    use xcr_epoch_kernel::seal_chain::ChainTip;

    let network = NetworkProfile::LocalDevnet;
    let chain = network.chain_domain();
    let rules = RuleSchedule::for_network(network);
    let epoch0_seed = Hash32::from_bytes([0x42; 32]);
    let r0 = rules.rules_at(EpochId(0));

    // 16 hybrid ML-DSA-65 + Schnorr validators -> each SealLink with 16 hybrid precommits is
    // ~55 KiB, so 105 certified links + Epoch 0 > 5.7 MiB (well past 4 MiB MAX_PRE_CERT_SYNC_BYTES).
    let mut validators: Vec<PeerIdentity> = (0u8..16)
        .map(|i| PeerIdentity::from_seed([0xA0 + i; 32]))
        .collect();
    validators.sort_by_key(|v| v.address());

    // Build a valid Epoch 0 GenesisSealLink mined by all 16 validators.
    let mut shares = Vec::with_capacity(validators.len());
    for v in &validators {
        let addr = v.address();
        let pk = v.validator_public_key();
        let share = ComputeShare::mine_cpu_share(
            EpochId(0),
            &epoch0_seed,
            addr,
            None,
            Vec::new(),
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        shares.push((share, pk, pk));
    }
    let verified0 = verify_seal_shares(&rules, EpochId(0), &epoch0_seed, &[], &shares)
        .expect("epoch 0 shares verify");
    let outcome0 = seal_outcome(
        &rules,
        EpochId(0),
        &epoch0_seed,
        Amount::ZERO,
        SupplyBeforeSeal::default(),
        &verified0,
        SecurityEndurancePool::default(),
    );
    let body0 = if outcome0.uses_supply_line_body_v2 {
        seal_body_digest_v2(
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            &shares,
            outcome0.trailing_fee_ems_after_bits,
        )
    } else {
        seal_body_digest(&[], &SealReserves::default(), Amount::ZERO, &shares)
    };
    let seats0 = SealLink::seats_of(&outcome0.next_committee);
    assert_eq!(seats0.len(), 16, "all 16 validators elected into committee");
    let header0 = SealHeader {
        epoch: EpochId(0),
        epoch_seed: epoch0_seed,
        prev_seal_id: Hash32::ZERO,
        time_unix: 1_700_000_000,
        body_digest: body0,
        next_epoch_seed: outcome0.next_epoch_seed,
        next_committee_root: committee_root(&outcome0.next_committee),
        endurance_after: outcome0.endurance_after.balance,
    };
    let mut links = vec![SealLink {
        header: header0,
        proof: SealProof::Genesis(shares),
        next_committee: seats0.clone(),
    }];

    // Build 105 sequential certified hybrid links (epochs 1..=105).
    let state_root = Hash32::from_bytes([0x77; 32]);
    let mut prev_id = links[0].seal_id(&chain);
    let mut cur_seed = outcome0.next_epoch_seed;
    let mut cur_time = 1_700_000_000u64;
    let base_members = outcome0.next_committee.members().to_vec();
    for epoch_num in 1u64..=105 {
        let epoch = EpochId(epoch_num);
        cur_time += 60;
        let next_seed = Hash32::from_bytes({
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&epoch_num.to_le_bytes());
            b
        });
        let next_comm = QuorumCommittee::new(EpochId(epoch_num + 1), base_members.clone());
        let header = SealHeader {
            epoch,
            epoch_seed: cur_seed,
            prev_seal_id: prev_id,
            time_unix: cur_time,
            body_digest: Hash32::from_bytes([0x55; 32]),
            next_epoch_seed: next_seed,
            next_committee_root: committee_root(&next_comm),
            endurance_after: outcome0.endurance_after.balance,
        };
        let seal_id = seal_header_id(&chain, &header);
        let reported_unix = rules
            .rules_at(epoch)
            .median_seal_clock
            .then_some(header.time_unix);
        let vote_msg = seal_vote_signing_bytes(
            &chain,
            epoch,
            0,
            SealVoteKind::Precommit,
            Some(seal_id),
            state_root,
            reported_unix,
            None,
        );
        let precommits = validators
            .iter_mut()
            .map(|v| SealPrecommit {
                validator: v.address(),
                state_root,
                signature: v.validator_keypair_mut().sign(&vote_msg).to_bytes(),
                reported_unix,
                wide_state_commitment: None,
            })
            .collect();
        links.push(SealLink {
            header,
            proof: SealProof::Certified(SealCertificate {
                epoch,
                round: 0,
                seal_id,
                precommits,
            }),
            next_committee: seats0.clone(),
        });
        prev_id = seal_id;
        cur_seed = next_seed;
    }

    // Interleave ValidatorKeyBundles ahead of the links (mirroring on_sync_chunk_request).
    let mut stream_items = Vec::new();
    let mut emitted = BTreeSet::new();
    let bundle_map: BTreeMap<Address, HybridKeyBundle> = validators
        .iter()
        .map(|v| (v.address(), v.validator_key_bundle().clone()))
        .collect();
    for link in &links {
        for (addr, _, _) in &link.next_committee {
            if emitted.insert(*addr)
                && let Some(bundle) = bundle_map.get(addr)
            {
                stream_items.push(SyncItem::ValidatorKeyBundle(bundle.clone()));
            }
        }
        stream_items.push(seal_chain_store::link_item(link));
    }
    let pages = SyncPages::new(stream_items);
    let total_pages = pages.page_count();
    let trusted = vec![ChainTip::genesis(epoch0_seed)];

    let mut sync = joiner();
    let now = Instant::now();
    for p in 0..total_pages {
        let progress = sync.accept_bounded(
            1,
            p,
            total_pages,
            pages.page(p).unwrap().to_vec(),
            now,
            MAX_SYNC_PAGES,
            MAX_PRE_CERT_SYNC_BYTES,
        );
        assert_ne!(
            progress,
            SyncProgress::OverLimit,
            "verified hybrid SealLink stream must not trip OverLimit on page {p}/{total_pages} (held={}, unverified={})",
            sync.held_bytes,
            sync.unverified_bytes(),
        );
        sync.verify_pending_links(&chain, &rules, 1, &trusted, None, |_| None)
            .expect("honest hybrid SealLink must verify incrementally");
        assert_eq!(
            progress == SyncProgress::Complete,
            p + 1 == total_pages,
            "page {p} should only complete on the last page"
        );
    }
    assert_eq!(sync.verified_links, links.len());
    assert!(
        sync.held_bytes > 5 * 1024 * 1024,
        "test must exceed 5 MiB total link bytes, got {}",
        sync.held_bytes
    );
    assert_eq!(
        sync.unverified_bytes(),
        0,
        "all verified link and bundle bytes should be deducted from unverified_bytes"
    );

    // Negative check 1: >4 MiB of unverified junk still trips OverLimit.
    let mut junk_sync = joiner();
    let junk_item = SyncItem::Unrecognized {
        critical: false,
        body: vec![0xEE; 60 * 1024],
    };
    let mut hit_over_limit = false;
    for p in 0..100u32 {
        let progress = junk_sync.accept_bounded(
            2,
            p,
            100,
            vec![junk_item.clone()],
            now,
            MAX_SYNC_PAGES,
            MAX_PRE_CERT_SYNC_BYTES,
        );
        if progress == SyncProgress::OverLimit {
            hit_over_limit = true;
            break;
        }
    }
    assert!(
        hit_over_limit,
        ">4 MiB of unverified junk must still trip SyncProgress::OverLimit"
    );

    // Negative check 2: forged hybrid signature on an incoming SealLink is rejected immediately.
    let mut forged_sync = joiner();
    let mut forged_items = Vec::new();
    for v in &validators {
        forged_items.push(SyncItem::ValidatorKeyBundle(
            v.validator_key_bundle().clone(),
        ));
    }
    forged_items.push(seal_chain_store::link_item(&links[0]));
    let mut bad_link1 = links[1].clone();
    if let SealProof::Certified(ref mut cert) = bad_link1.proof {
        cert.precommits[0].signature[0] ^= 0xFF;
    }
    forged_items.push(seal_chain_store::link_item(&bad_link1));
    let forged_pages = SyncPages::new(forged_items);
    let mut rejected = false;
    for p in 0..forged_pages.page_count() {
        let _ = forged_sync.accept_bounded(
            3,
            p,
            forged_pages.page_count(),
            forged_pages.page(p).unwrap().to_vec(),
            now,
            MAX_SYNC_PAGES,
            MAX_PRE_CERT_SYNC_BYTES,
        );
        if forged_sync
            .verify_pending_links(&chain, &rules, 1, &trusted, None, |_| None)
            .is_err()
        {
            rejected = true;
            break;
        }
    }
    assert!(rejected, "forged SealLink signature must fail verification");
}
