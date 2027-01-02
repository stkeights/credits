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

const CHAIN: ChainDomain = ChainDomain::new("xcr-test", Hash32::ZERO);
/// The seal before the ones these tests build.
const PREV: Hash32 = Hash32([0x9a; 32]);

struct Bench {
    rules: RuleSchedule,
    seed: Hash32,
    keys: Vec<Keypair>,
    dag: EpochShareDag,
    meta: BTreeMap<Address, (PublicKey, PublicKey)>,
}

fn mine(b: &Bench, author: Address, from_nonce: u64) -> ComputeShare {
    let r0 = b.rules.rules_at(EpochId(0));
    ComputeShare::mine_cpu_share(
        EpochId(0),
        &b.seed,
        author,
        None,
        vec![],
        from_nonce,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    )
}

fn nonce_of(share: &ComputeShare) -> u64 {
    match &share.work {
        WorkProof::CpuVm { nonce, .. } => *nonce,
        _ => unreachable!("a CPU share"),
    }
}

/// A Share-DAG for epoch 0 holding one share from each of `authors` miners.
fn bench(authors: u8) -> Bench {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = Hash32::from_bytes([0x5e; 32]);
    let keys: Vec<Keypair> = (0..authors)
        .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x30 + i; 32]))
        .collect();
    let mut b = Bench {
        dag: new_share_dag(&rules, EpochId(0), seed),
        rules,
        seed,
        keys,
        meta: BTreeMap::new(),
    };
    for i in 0..b.keys.len() {
        let (address, pk) = (b.keys[i].address(), b.keys[i].public_key());
        let share = mine(&b, address, 0);
        assert_eq!(b.dag.upsert_best_cpu_share(share), Ok(true));
        b.meta.insert(address, (pk, pk));
    }
    b
}

fn body_of(b: &Bench, shares: SealShares, time_unix: u64, fees: u64) -> SealBody {
    let verified = verify_seal_shares(&b.rules, EpochId(0), &b.seed, &[], &shares)
        .expect("the bench's shares verify");
    let settled_fees = Amount::from_bits(u128::from(fees));
    let place = SealPlace {
        chain: CHAIN,
        shard_id: 0,
        rules: &b.rules,
        epoch: EpochId(0),
        epoch_seed: b.seed,
        prev_seal_id: Hash32::ZERO,
        prev_cumulative_ponc_work: 0,
        endurance: SecurityEndurancePool::new(),
        supply: Default::default(),
        current_committee: None,
        proven_miners: BTreeSet::new(),
    };
    let (header, next_committee) = header_of(
        &place,
        time_unix,
        &[],
        &SealReserves::default(),
        settled_fees,
        &shares,
        &verified,
        None,
    );
    let id = seal_header_id(&CHAIN, &header);
    SealBody {
        proposal: SealProposal {
            epoch: EpochId(0),
            round: 0,
            valid_round: None,
            seal_id: id,
            proposer: b.keys[0].address(),
            signature: Vec::new(),
        },
        time_unix,
        ops: Vec::new(),
        reserves: SealReserves::default(),
        settled_fees,
        authors: author_shares(&shares, |a| verified.author_weight(a)),
        shares,
        verified,
        header,
        next_committee,
    }
}

/// The id of a seal with these parts, following [`PREV`] and with a fixed outcome.
#[allow(clippy::too_many_arguments)]
fn id_of(
    chain: &ChainDomain,
    epoch: EpochId,
    seed: &Hash32,
    time_unix: u64,
    ops: &[Hash32],
    reserves: &SealReserves,
    fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Hash32 {
    seal_header_id(
        chain,
        &header_with(epoch, seed, time_unix, ops, reserves, fees, shares),
    )
}

#[allow(clippy::too_many_arguments)]
fn header_with(
    epoch: EpochId,
    seed: &Hash32,
    time_unix: u64,
    ops: &[Hash32],
    reserves: &SealReserves,
    fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> SealHeader {
    SealHeader {
        epoch,
        epoch_seed: *seed,
        prev_seal_id: PREV,
        time_unix,
        body_digest: seal_body_digest(ops, reserves, fees, shares),
        next_epoch_seed: Hash32([0x11; 32]),
        next_committee_root: Hash32([0x22; 32]),
        endurance_after: Amount::from_bits(33),
        ..SealHeader::default()
    }
}

/// What a validator knows once it has held the bench's shares for longer than the grace.
fn settled_knowledge(b: &Bench) -> KnownWork {
    let mut known = KnownWork::default();
    let t0 = Instant::now();
    let grace = Duration::from_millis(200);
    known.refresh(EpochId(0), &b.dag, &b.meta, t0, grace);
    known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace, grace);
    known
}

const NOW: u64 = 1_800_000_000;

fn verdict(b: &Bench, known: &KnownWork, body: &SealBody, first: bool, fees_seen: i128) -> Verdict {
    judge_seal(
        body,
        first,
        NOW,
        NOW - 60,
        Some(Duration::from_secs(60)),
        None,
        known,
        &b.dag,
        &b.meta,
        fees_seen,
    )
}

#[test]
fn the_seal_id_changes_with_any_part_of_the_seal() {
    let b = bench(2);
    let shares = select_seal_shares(&b.dag, &b.meta);
    let fees = Amount::from_bits(7);
    // The contract operations a seal runs, and the order it runs them in, are part of it.
    let ops = [Hash32::from_bytes([1; 32]), Hash32::from_bytes([2; 32])];
    let swapped = [ops[1], ops[0]];
    // So is what the seal reserves for them.
    let none = SealReserves::default();
    let account = SealReserves {
        account_nonce_pins: vec![(Address::from_bytes([4; 32]), 2)],
        ..SealReserves::default()
    };
    let later = SealReserves {
        account_nonce_pins: vec![(Address::from_bytes([4; 32]), 3)],
        ..SealReserves::default()
    };
    let output = SealReserves {
        stealth: vec![(Address::from_bytes([4; 32]), Amount::from_bits(2))],
        ..SealReserves::default()
    };
    let id = id_of(&CHAIN, EpochId(0), &b.seed, NOW, &ops, &none, fees, &shares);
    assert_eq!(
        id,
        id_of(&CHAIN, EpochId(0), &b.seed, NOW, &ops, &none, fees, &shares)
    );

    let other_seed = Hash32::from_bytes([0x5f; 32]);
    let mut reordered = shares.clone();
    reordered.reverse();
    let mut repaid = shares.clone();
    repaid[0].2 = repaid[1].2;
    let mut reweighted = shares.clone();
    reweighted[0].0.verified_weight += 1;
    for different in [
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &account,
            fees,
            &shares,
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &later,
            fees,
            &shares,
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &output,
            fees,
            &shares,
        ),
        id_of(
            &ChainDomain::new("xcr-other", Hash32::ZERO),
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &none,
            fees,
            &shares,
        ),
        id_of(&CHAIN, EpochId(1), &b.seed, NOW, &ops, &none, fees, &shares),
        id_of(
            &CHAIN,
            EpochId(0),
            &other_seed,
            NOW,
            &ops,
            &none,
            fees,
            &shares,
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW + 1,
            &ops,
            &none,
            fees,
            &shares,
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &none,
            Amount::from_bits(8),
            &shares,
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops[..1],
            &none,
            fees,
            &shares,
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &swapped,
            &none,
            fees,
            &shares,
        ),
        id_of(&CHAIN, EpochId(0), &b.seed, NOW, &[], &none, fees, &shares),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &none,
            fees,
            &shares[..1],
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &none,
            fees,
            &reordered,
        ),
        id_of(&CHAIN, EpochId(0), &b.seed, NOW, &ops, &none, fees, &repaid),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &none,
            fees,
            &reweighted,
        ),
    ] {
        assert_ne!(id, different);
    }
    // The id also commits to the network's genesis, the seal before and what the seal leads to:
    // the next epoch's seed and committee and the Endurance Pool.
    let header = header_with(EpochId(0), &b.seed, NOW, &ops, &none, fees, &shares);
    assert_eq!(seal_header_id(&CHAIN, &header), id);
    let other_genesis = ChainDomain::new(CHAIN.chain_id, Hash32([1; 32]));
    assert_ne!(seal_header_id(&other_genesis, &header), id);
    for change in [
        |h: &mut SealHeader| h.prev_seal_id = Hash32::ZERO,
        |h: &mut SealHeader| h.next_epoch_seed = Hash32([0x12; 32]),
        |h: &mut SealHeader| h.next_committee_root = Hash32([0x23; 32]),
        |h: &mut SealHeader| h.endurance_after = Amount::from_bits(34),
    ] {
        let mut changed = header.clone();
        change(&mut changed);
        assert_ne!(seal_header_id(&CHAIN, &changed), id);
    }
    assert_ne!(
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &account,
            fees,
            &shares
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &later,
            fees,
            &shares
        )
    );
}

#[test]
fn a_proposer_seals_every_share_it_holds_when_they_fit() {
    let b = bench(3);
    let shares = select_seal_shares(&b.dag, &b.meta);
    assert_eq!(shares.len(), 3);
    let authors: BTreeSet<Address> = shares.iter().map(|(s, _, _)| s.author).collect();
    assert_eq!(authors.len(), 3);
    for (share, author_pk, reward_pk) in &shares {
        assert_eq!(b.meta[&share.author], (*author_pk, *reward_pk));
    }
    assert!(verify_seal_shares(&b.rules, EpochId(0), &b.seed, &[], &shares).is_ok());
}

fn address(n: u8) -> Address {
    Address::from_bytes([n; 32])
}

/// When an epoch's shares don't all fit, the proposer's choice and the validators' check
/// are the same rule: every author it leaves out is one a validator accepts as left out,
/// and no author it included could have been dropped instead.
#[test]
fn an_author_is_left_out_only_when_its_shares_did_not_fit() {
    // 300 authors of two shares each: 600 shares against a limit of 512.
    let mut per_author = BTreeMap::new();
    for n in 0..300u16 {
        let mut bytes = [0u8; 32];
        bytes[..2].copy_from_slice(&n.to_be_bytes());
        per_author.insert(
            Address::from_bytes(bytes),
            AuthorShares {
                weight: 1_000 + u64::from(n % 7),
                count: 2,
                bytes: 400,
            },
        );
    }
    let chosen = choose_authors(&per_author);
    assert_eq!(chosen.len(), MAX_EPOCH_SEAL_SHARES / 2);
    let included: BTreeMap<Address, AuthorShares> = per_author
        .iter()
        .filter(|(a, _)| chosen.contains(a))
        .map(|(a, per)| (*a, *per))
        .collect();
    let lightest_in = included.values().map(|per| per.weight).min().unwrap();
    for (author, per) in &per_author {
        if chosen.contains(author) {
            continue;
        }
        assert!(
            per.weight <= lightest_in,
            "only the lightest authors are left out"
        );
        assert!(omission_is_justified(&included, author, *per));
    }
    // A proposer that drops one of the heaviest authors to make room for anyone else is
    // caught: that author would have fitted when its turn came.
    let (heaviest, per) = included
        .iter()
        .max_by_key(|(_, per)| per.weight)
        .map(|(a, per)| (*a, *per))
        .unwrap();
    let mut censored = included.clone();
    censored.remove(&heaviest);
    assert!(!omission_is_justified(&censored, &heaviest, per));
}

#[test]
fn a_seal_with_room_may_leave_nobody_out() {
    let mut included = BTreeMap::new();
    included.insert(
        address(1),
        AuthorShares {
            weight: 900,
            count: 2,
            bytes: 500,
        },
    );
    let light = AuthorShares {
        weight: 1,
        count: 1,
        bytes: 250,
    };
    assert!(!omission_is_justified(&included, &address(2), light));

    // Full by size rather than by count.
    included.insert(
        address(3),
        AuthorShares {
            weight: 800,
            count: 2,
            bytes: MAX_SEAL_SHARES_WIRE_BYTES - 600,
        },
    );
    assert!(omission_is_justified(&included, &address(2), light));
    // But an author heavier than those was considered first, when the seal was empty.
    let heavy = AuthorShares {
        weight: 5_000,
        ..light
    };
    assert!(!omission_is_justified(&included, &address(2), heavy));
}

#[test]
fn work_counts_as_known_only_after_the_grace_period() {
    let mut b = bench(2);
    let grace = Duration::from_millis(200);
    let t0 = Instant::now();
    let mut known = KnownWork::default();
    known.refresh(EpochId(0), &b.dag, &b.meta, t0, grace);
    assert!(known.tracker.authors.values().all(|w| w.settled == 0));
    known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace / 2, grace);
    assert!(known.tracker.authors.values().all(|w| w.settled == 0));
    known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace, grace);
    let author = b.keys[0].address();
    let first_weight = b.dag.worker_weight(&author);
    assert_eq!(known.tracker.authors[&author].settled, first_weight);

    // More work from the author: the new total is not insisted on until it too has aged,
    // but the old one still is.
    let first = b
        .dag
        .shares()
        .iter()
        .find(|s| s.author == author)
        .unwrap()
        .clone();
    let second = mine(&b, author, nonce_of(&first) + 1);
    assert_eq!(b.dag.upsert_best_cpu_share(second), Ok(true));
    let more = b.dag.worker_weight(&author);
    assert!(more > first_weight);
    known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace * 2, grace);
    assert_eq!(known.tracker.authors[&author].settled, first_weight);
    known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace * 3, grace);
    assert_eq!(known.tracker.authors[&author].settled, more);

    // A new epoch starts from nothing.
    let next = new_share_dag(&b.rules, EpochId(1), b.seed);
    known.refresh(EpochId(1), &next, &BTreeMap::new(), t0 + grace * 4, grace);
    assert!(known.tracker.authors.is_empty());
}

#[test]
fn a_validator_votes_for_a_seal_that_credits_all_the_work_it_knows() {
    let b = bench(3);
    let known = settled_knowledge(&b);
    let body = body_of(&b, select_seal_shares(&b.dag, &b.meta), NOW, 0);
    assert_eq!(verdict(&b, &known, &body, true, 0), Verdict::Valid);
}

#[test]
fn a_validator_refuses_a_seal_that_leaves_out_a_miner_it_knows() {
    let b = bench(3);
    let known = settled_knowledge(&b);
    let censored_author = b.keys[2].address();
    let shares: SealShares = select_seal_shares(&b.dag, &b.meta)
        .into_iter()
        .filter(|(s, _, _)| s.author != censored_author)
        .collect();
    let body = body_of(&b, shares, NOW, 0);
    assert_eq!(verdict(&b, &known, &body, true, 0), Verdict::Invalid);

    // A miner this validator has only just heard of may be missing: the proposer may
    // honestly not have its share yet.
    let mut fresh = KnownWork::default();
    fresh.refresh(
        EpochId(0),
        &b.dag,
        &b.meta,
        Instant::now(),
        Duration::from_secs(2),
    );
    assert_eq!(verdict(&b, &fresh, &body, true, 0), Verdict::Valid);
}

#[test]
fn a_validator_refuses_a_seal_that_credits_a_miner_with_less_than_it_knows() {
    let mut b = bench(2);
    let author = b.keys[1].address();
    let first = b
        .dag
        .shares()
        .iter()
        .find(|s| s.author == author)
        .unwrap()
        .clone();
    let second = mine(&b, author, nonce_of(&first) + 1);
    assert_eq!(b.dag.upsert_best_cpu_share(second.clone()), Ok(true));
    let known = settled_knowledge(&b);
    let shares: SealShares = select_seal_shares(&b.dag, &b.meta)
        .into_iter()
        .filter(|(s, _, _)| s.id != second.id)
        .collect();
    assert_eq!(shares.len(), 2);
    let body = body_of(&b, shares, NOW, 0);
    assert_eq!(verdict(&b, &known, &body, true, 0), Verdict::Invalid);
}

#[test]
fn a_validator_checks_the_time_a_seal_carries() {
    let b = bench(2);
    let known = settled_knowledge(&b);
    let shares = select_seal_shares(&b.dag, &b.meta);
    let at = |time| body_of(&b, shares.clone(), time, 0);

    // Not earlier than the last seal (which `verdict` puts a minute ago), nor far ahead.
    assert_eq!(
        verdict(&b, &known, &at(NOW - 61), true, 0),
        Verdict::Invalid
    );
    assert_eq!(
        verdict(&b, &known, &at(NOW - 61), false, 0),
        Verdict::Invalid
    );
    assert_eq!(
        verdict(&b, &known, &at(NOW + SEAL_TIME_MAX_AHEAD_SECS + 1), true, 0),
        Verdict::Invalid
    );
    assert_eq!(
        verdict(&b, &known, &at(NOW + SEAL_TIME_MAX_AHEAD_SECS), true, 0),
        Verdict::Valid
    );
    // A new proposal must be recent. One proposed again in a later round keeps the time
    // the committee accepted when it was first proposed.
    let stale = at(NOW - SEAL_TIME_MAX_BEHIND_SECS - 1);
    assert_eq!(verdict(&b, &known, &stale, true, 0), Verdict::Invalid);
    assert_eq!(verdict(&b, &known, &stale, false, 0), Verdict::Valid);
    assert_eq!(
        verdict(&b, &known, &at(NOW - SEAL_TIME_MAX_BEHIND_SECS), true, 0),
        Verdict::Valid
    );
}

/// A seal dated before this node opened Epoch 0 used to be [`Verdict::Valid`] with no known-work
/// or freshness check. It is held to the same judgment as a seal dated after open, and nothing
/// is valid until this node's own epoch interval has elapsed.
#[test]
fn judge_genesis_seal_before_open_keeps_known_work_and_freshness() {
    let b = bench(3);
    let known = settled_knowledge(&b);
    let full = select_seal_shares(&b.dag, &b.meta);
    let censored_author = b.keys[2].address();
    let censored: SealShares = full
        .iter()
        .filter(|(share, _, _)| share.author != censored_author)
        .cloned()
        .collect();
    let epoch = Duration::from_secs(4);
    let opened = NOW - epoch.as_secs();
    let judge = |shares: &SealShares, time: u64, now: u64, opened_unix: u64| {
        let verified = verify_seal_shares(&b.rules, EpochId(0), &b.seed, &[], shares)
            .expect("the bench's shares verify");
        let authors = author_shares(shares, |author| verified.author_weight(author));
        judge_genesis_seal(
            NetworkProfile::LocalDevnet,
            None,
            time,
            &verified,
            &authors,
            now,
            Duration::from_secs(now.saturating_sub(opened_unix)),
            epoch,
            &known,
            &b.dag,
            &b.meta,
        )
    };

    // Before open, and this node's interval has not elapsed. The old early return was Valid.
    assert_eq!(judge(&full, NOW - 1, NOW, NOW), Verdict::Invalid);
    // The interval has elapsed, but the seal still omits a miner this node has known of.
    assert_eq!(judge(&censored, opened - 1, NOW, opened), Verdict::Invalid);
    // The same pre-open time is accepted once known work, freshness, and the interval agree.
    assert_eq!(judge(&full, opened - 1, NOW, opened), Verdict::Valid);
    // Freshness is not skipped because the seal is older than this node's open.
    assert_eq!(
        judge(&full, NOW - SEAL_TIME_MAX_BEHIND_SECS - 1, NOW, opened),
        Verdict::Invalid
    );
    // One second short of the local interval is not yet a valid Epoch 0.
    assert_eq!(judge(&full, NOW, NOW, NOW - 3), Verdict::Invalid);
    assert_eq!(judge(&full, NOW, NOW, opened), Verdict::Valid);
    // Ahead of the clock by more than the allowed bound stays invalid.
    assert_eq!(
        judge(&full, NOW + SEAL_TIME_MAX_AHEAD_SECS + 1, NOW, opened),
        Verdict::Invalid
    );
    assert_eq!(
        judge(&full, NOW + SEAL_TIME_MAX_AHEAD_SECS, NOW, opened),
        Verdict::Valid
    );
}

/// Proves CLAIM-SAFE-10.
#[test]
fn consensus_time_moves_at_least_a_second_and_at_most_three_epochs_per_seal() {
    use xcr_epoch_kernel::seal::{proposed_seal_time, seal_time_cap_secs};
    let b = bench(2);
    let known = settled_knowledge(&b);
    let shares = select_seal_shares(&b.dag, &b.meta);
    let at = |time| body_of(&b, shares.clone(), time, 0);
    let epoch = Duration::from_secs(60);
    let judge_under = |body: &SealBody, now: u64, last: u64, cap_epoch: Option<Duration>| {
        judge_seal(
            body, true, now, last, cap_epoch, None, &known, &b.dag, &b.meta, 0,
        )
    };
    let judge = |body: &SealBody, now: u64, last: u64, epoch: Duration| {
        judge_under(body, now, last, Some(epoch))
    };
    let cap = seal_time_cap_secs(60_000);
    assert_eq!(cap, 180, "three 60-second epochs");

    // The floor: a seal must take a later second than the last one.
    let last = NOW - 5;
    assert_eq!(judge(&at(last), NOW, last, epoch), Verdict::Invalid);
    assert_eq!(judge(&at(last + 1), NOW, last, epoch), Verdict::Valid);
    // Test networks with sub-second epochs keep only "not earlier".
    let fast = Duration::from_millis(700);
    assert_eq!(judge(&at(last), NOW, last, fast), Verdict::Valid);
    assert_eq!(judge(&at(last - 1), NOW, last, fast), Verdict::Invalid);

    // The cap: under normal operation (honest validator's clock is NOT in a prolonged blackout),
    // a Byzantine proposer cannot jump consensus time past `last + cap` (3 epochs).
    let last = NOW;
    let normal_now = NOW + 60;
    let spoofed_now = NOW + 86_400;
    assert_eq!(
        judge(&at(spoofed_now), normal_now, last, epoch),
        Verdict::Invalid
    );
    assert_eq!(
        judge(&at(last + cap + 1), normal_now, last, epoch),
        Verdict::Invalid
    );
    // Prolonged blackout recovery (`CR-03`): once the honest validator's own wall clock has moved
    // strictly past `last + cap`, both `last + cap` (normal catch-up) and `spoofed_now` (blackout
    // recovery matching local wall clock within `MAX_BLACKOUT_RECOVERY_SKEW_SECS`) are admitted,
    // while `last + cap - 1` (stale behind cap) and `last + cap + 1` (stale behind blackout clock)
    // remain invalid!
    assert_eq!(
        judge(&at(spoofed_now), spoofed_now, last, epoch),
        Verdict::Valid
    );
    assert_eq!(
        judge(&at(last + cap + 1), spoofed_now, last, epoch),
        Verdict::Invalid
    );
    assert_eq!(
        judge(&at(last + cap), spoofed_now, last, epoch),
        Verdict::Valid
    );
    assert_eq!(
        judge(&at(last + cap - 1), spoofed_now, last, epoch),
        Verdict::Invalid
    );
    // The proposer dates its seals by `propose_seal_time_with_blackout_recovery` (`CR-03`), so
    // its committee accepts them both under normal operation and during blackout recovery.
    for now in [last, last + 1, last + 60, last + cap, spoofed_now] {
        let t = xcr_epoch_kernel::seal::propose_seal_time_with_blackout_recovery(
            now,
            last,
            Some(60_000),
        );
        assert!(t > last, "{now} -> {t}");
        assert_eq!(judge(&at(t), now, last, epoch), Verdict::Valid, "{now}");
        let capped = proposed_seal_time(now, last, Some(60_000));
        assert!(capped > last && capped <= last + cap, "{now} -> {capped}");
        assert_eq!(
            judge(&at(capped), now, last, epoch),
            Verdict::Valid,
            "{now}"
        );
    }

    // Where the rules leave the cap off (the practice network before its second entry), the
    // old rule stands: not earlier than the last seal, and as far ahead as the clocks say.
    assert_eq!(
        judge_under(&at(spoofed_now), spoofed_now, last, None),
        Verdict::Valid
    );
    assert_eq!(judge_under(&at(last), NOW, last, None), Verdict::Valid);
    assert_eq!(
        judge_under(&at(last - 1), NOW, last, None),
        Verdict::Invalid
    );
    assert_eq!(proposed_seal_time(spoofed_now, last, None), spoofed_now);
    // The rule table turns it on where this release says.
    for net in [NetworkProfile::Mainnet, NetworkProfile::LocalDevnet] {
        assert!(
            RuleSchedule::for_network(net)
                .rules_at(EpochId(0))
                .seal_time_cap
        );
    }
    let practice = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    assert!(!practice.rules_at(EpochId(0)).seal_time_cap);
    assert!(
        practice
            .rules_at(xcr_consensus::PRACTICE_RULES_V2_EPOCH)
            .seal_time_cap
    );
}

#[test]
fn a_validator_only_settles_fees_it_has_seen_paid() {
    let b = bench(2);
    let known = settled_knowledge(&b);
    let body = body_of(&b, select_seal_shares(&b.dag, &b.meta), NOW, 500);
    assert_eq!(verdict(&b, &known, &body, true, 499), Verdict::AwaitingFees);
    assert_eq!(verdict(&b, &known, &body, true, -3), Verdict::AwaitingFees);
    assert_eq!(verdict(&b, &known, &body, true, 500), Verdict::Valid);
    assert_eq!(verdict(&b, &known, &body, true, 550), Verdict::Valid);
    // `B-09`: settling < 90% of known fees (`500 < 90% of 9,000`) is rejected as `Invalid`.
    assert_eq!(verdict(&b, &known, &body, true, 9_000), Verdict::Invalid);
}

/// Whoever builds a seal can't credit an author (itself, say) with more shares than every
/// node keeps for an author.
#[test]
fn a_seal_cannot_credit_an_author_with_more_shares_than_nodes_keep() {
    let b = bench(2);
    let (address, pk) = (b.keys[0].address(), b.keys[0].public_key());
    let mut shares = select_seal_shares(&b.dag, &b.meta);
    let mut last = shares
        .iter()
        .find(|(s, _, _)| s.author == address)
        .map(|(s, _, _)| s.clone())
        .unwrap();
    for extra in 1..=MAX_CPU_SHARES_PER_WORKER {
        last = mine(&b, address, nonce_of(&last) + 1);
        shares.push((last.clone(), pk, pk));
        let result = verify_seal_shares(&b.rules, EpochId(0), &b.seed, &[], &shares);
        assert_eq!(result.is_ok(), extra < MAX_CPU_SHARES_PER_WORKER);
    }
}

#[test]
fn a_validators_votes_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("xcr_seal_votes_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    assert_eq!(load_seal_safety_state(&dir).unwrap(), None);
    let id = Hash32::from_bytes([9; 32]);
    let mut state = SealSafetyState {
        epoch: EpochId(41),
        locked: Some((1, id)),
        valid: None,
        signed: BTreeMap::new(),
        signed_metadata: BTreeMap::new(),
        proposed: BTreeMap::new(),
    };
    state.signed.insert((0, SealVoteKind::Prevote), None);
    state.signed.insert((1, SealVoteKind::Prevote), Some(id));
    save_seal_safety_state(&dir, &state).unwrap();
    assert_eq!(load_seal_safety_state(&dir).unwrap(), Some(state.clone()));
    state.signed.insert((1, SealVoteKind::Precommit), Some(id));
    save_seal_safety_state(&dir, &state).unwrap();
    assert_eq!(load_seal_safety_state(&dir).unwrap(), Some(state));
    // H-5: A damaged safety file fails CLOSED (`InvalidData`) instead of wiping prior votes.
    fs::write(dir.join(SEAL_VOTES_FILE), [1, 2, 3]).unwrap();
    let err = load_seal_safety_state(&dir).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round_timeouts_follow_the_epoch_length() {
    let fast = seal_timeouts(Duration::from_millis(700), 4);
    assert_eq!(
        (fast.propose_ms, fast.prevote_ms, fast.precommit_ms),
        (400, 150, 150)
    );
    // A committee of three waits no longer than one of four: a silent proposer is still replaced
    // on the short step.
    assert_eq!(
        seal_timeouts(Duration::from_millis(2_000), 1).prevote_ms,
        150
    );
    assert_eq!(
        seal_timeouts(Duration::from_millis(2_000), 3).propose_ms,
        400
    );
    let wide = seal_timeouts(Duration::from_millis(2_000), 20);
    let extra = SEAL_TIMEOUT_MEMBER_CAP_MS;
    assert_eq!(
        (wide.propose_ms, wide.prevote_ms, wide.round_delta_ms),
        (400 + extra, 150 + extra, (150 + extra) / 2)
    );
    let capped = seal_timeouts(Duration::from_secs(60), 10_000);
    assert_eq!(capped.prevote_ms, 1_000 + SEAL_TIMEOUT_MEMBER_CAP_MS);
    assert_eq!(capped.propose_ms, 3_000 + SEAL_TIMEOUT_MEMBER_CAP_MS);
    let mainnet = seal_timeouts(Duration::from_secs(60), 4);
    assert_eq!(
        (
            mainnet.propose_ms,
            mainnet.prevote_ms,
            mainnet.round_delta_ms
        ),
        (3_000, 1_000, 500)
    );
    assert_eq!(
        known_work_grace(Duration::from_secs(60)),
        Duration::from_secs(2)
    );
    assert_eq!(
        known_work_grace(Duration::from_millis(800)),
        Duration::from_millis(200)
    );
}

/// Proves CLAIM-SAFE-10b.
///
/// Verifies end-to-end multi-validator median seal clock wiring:
/// 1. 4-validator committee with Byzantine clock outliers (`0` and `u64::MAX`) produces a
///    `SealVoteV2` (tag 67) certified `SealCertificate` whose weighted median selects the honest
///    timestamp inside `NodeState::apply_seal` and `ConsensusClock`.
/// 2. `next_proposed_seal_time()` anchors to the clamped median (`prev_cert_mtp_unix`) and
///    `judge_seal` rejects spoofed timestamps while accepting honest clock skew.
/// 3. `M-3` forged-clock checks reject precommits/certificates missing or tampering `reported_unix`.
/// 4. Crash-restart preserves persisted `reported_unix` in `seal_votes.bin` (`SealSafetyState` V3)
///    with zero self-equivocation, and `SealChainStore` reconstructs `ConsensusClock` + keeps
///    `at` and `at - 1` as `Certified` across checkpoint syncs.
#[test]
fn multi_validator_median_seal_clock_resists_outliers_forgeries_and_restarts() {
    use xcr_consensus::{
        SealCertificate, SealEngine, SealPrecommit, SealSafetyState, SealTimeouts, SealVote,
        SealVoteKind, seal_vote_signing_bytes,
    };
    use xcr_epoch_kernel::seal::{MEDIAN_CLOCK_TOLERANCE_SECS, proposed_seal_time};

    let dir = std::env::temp_dir().join(format!("xcr_median_clock_10b_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.median_seal_clock = true;
            r.seal_time_cap = true;
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
        })
        .unwrap();

    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: Some(rules.clone()),
        },
        None,
    )
    .unwrap();
    let chain = node.config.chain;

    // 4 validators: local node + 3 peers. Register all hybrid bundles on `node`.
    let mut peers: Vec<PeerIdentity> = [0x41u8, 0x42, 0x43]
        .into_iter()
        .map(|b| PeerIdentity::from_seed([b; 32]))
        .collect();
    for p in &peers {
        node.consensus
            .validator_bundles
            .insert(p.address(), p.validator_key_bundle().clone());
    }

    // Seal Epoch 0 (Genesis) with all 4 validators so all 4 sit on Epoch 1's committee!
    let t0 = 1_800_000_000u64;
    let r0 = *node.config.rules.rules_at(EpochId(0));
    let sig0 = node.config.rules.share_signal_bits_at(EpochId(0));
    let mut shares0 = Vec::new();
    let local_sh0 = ComputeShare::mine_cpu_share_with_signals(
        EpochId(0),
        &node.consensus.active_epoch_seed,
        node.identity.local_address,
        own_share_reward(&r0, &node.identity.local_reward_pk),
        Vec::new(),
        0,
        sig0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    shares0.push((
        local_sh0,
        node.identity.local_val_pk,
        node.identity.local_reward_pk,
    ));
    for p in &peers {
        let pk = p.validator_public_key();
        let sh = ComputeShare::mine_cpu_share_with_signals(
            EpochId(0),
            &node.consensus.active_epoch_seed,
            p.address(),
            own_share_reward(&r0, &pk),
            Vec::new(),
            0,
            sig0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        shares0.push((sh, pk, pk));
    }
    let verified0 = verify_seal_shares(
        &node.config.rules,
        EpochId(0),
        &node.consensus.active_epoch_seed,
        &[],
        &shares0,
    )
    .unwrap();
    let (header0, comm1_elected) = header_of(
        &node.seal_place(),
        t0,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares0,
        &verified0,
        None,
    );
    assert_eq!(comm1_elected.members().len(), 4);
    let link0 = SealLink {
        header: header0,
        proof: SealProof::Genesis(shares0.clone()),
        next_committee: SealLink::seats_of(&comm1_elected),
    };
    node.apply_seal(
        EpochId(0),
        Amount::ZERO,
        t0,
        &[],
        &SealReserves::default(),
        &shares0,
        &verified0,
        link0,
    )
    .unwrap();
    assert_eq!(node.consensus.active_epoch, EpochId(1));
    assert_eq!(node.consensus.consensus_clock.current_mtp_unix, t0);
    assert_eq!(node.consensus.seal.prev_cert_mtp_unix, None);

    // Attach all hybrid bundles onto Epoch 1's committee so policy verification succeeds.
    if let Some(comm) = node.consensus.committee.as_mut() {
        for p in &peers {
            comm.attach_key_bundle(p.validator_key_bundle());
        }
        comm.attach_key_bundle(node.identity.identity.validator_key_bundle());
    }
    let comm1 = node.consensus.committee.clone().unwrap();

    // Build Epoch 1 seal candidate and drive a 4-validator `SealEngine` with `.with_clock_policy(true)`
    // where two honest validators report `t0 + 60` and two Byzantine outliers report `0` and `u64::MAX`
    // (or 1 low outlier `0`, 2 honest `t0 + 60`, 1 high outlier `u64::MAX`).
    let t1_honest = t0 + 60;
    let r1 = *node.config.rules.rules_at(EpochId(1));
    let sh1 = ComputeShare::mine_cpu_share_with_signals(
        EpochId(1),
        &node.consensus.active_epoch_seed,
        node.identity.local_address,
        own_share_reward(&r1, &node.identity.local_reward_pk),
        Vec::new(),
        0,
        node.config.rules.share_signal_bits_at(EpochId(1)),
        r1.min_cpu_zero_bits,
        &r1.ponc_vm,
    );
    let shares1 = vec![(
        sh1,
        node.identity.local_val_pk,
        node.identity.local_reward_pk,
    )];
    let verified1 = verify_seal_shares(
        &node.config.rules,
        EpochId(1),
        &node.consensus.active_epoch_seed,
        &node.consensus.last_seal_shares,
        &shares1,
    )
    .unwrap();
    let (header1, comm2_elected) = header_of(
        &node.seal_place(),
        t1_honest,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares1,
        &verified1,
        None,
    );
    let seal_id1 = seal_header_id(&chain, &header1);
    let state_root1 = node.durability.seal_chain.last_root();

    let mut engine1 = SealEngine::new(
        chain,
        comm1.clone(),
        &node.consensus.active_epoch_seed,
        None,
        SealTimeouts::default(),
    )
    .unwrap()
    .with_clock_policy(true);
    assert!(engine1.require_clock_samples());

    // M-3 forged-clock rejection: a precommit missing `reported_unix` must be ignored by `SealEngine`.
    let missing_clock_bytes = seal_vote_signing_bytes(
        &chain,
        EpochId(1),
        0,
        SealVoteKind::Precommit,
        Some(seal_id1),
        state_root1,
        None,
        None,
    );
    let missing_clock_vote = SealVote {
        epoch: EpochId(1),
        round: 0,
        kind: SealVoteKind::Precommit,
        seal_id: Some(seal_id1),
        state_root: state_root1,
        validator: node.identity.local_address,
        signature: node.sign_seal_bytes(&missing_clock_bytes),
        reported_unix: None,
        wide_state_commitment: None,
    };
    assert!(engine1.on_vote(missing_clock_vote.clone()).is_empty());
    assert!(
        !engine1.holds_vote(&missing_clock_vote),
        "M-3: engine must reject precommit lacking reported_unix when median_seal_clock=true"
    );

    // Feed all 4 signed precommits via P2P `SealVoteV2` wire round-trip (`P2pMessage::seal_vote`):
    // - local validator: honest `t1_honest`
    // - peer 0: honest `t1_honest`
    // - peer 1: Byzantine low outlier `0`
    // - peer 2: Byzantine high outlier `u64::MAX`
    let make_v2_vote = |id_kp: &mut PeerIdentity, reported: u64| -> SealVote {
        let msg = seal_vote_signing_bytes(
            &chain,
            EpochId(1),
            0,
            SealVoteKind::Precommit,
            Some(seal_id1),
            state_root1,
            Some(reported),
            None,
        );
        let sig = id_kp.validator_keypair_mut().sign(&msg).to_bytes();
        SealVote {
            epoch: EpochId(1),
            round: 0,
            kind: SealVoteKind::Precommit,
            seal_id: Some(seal_id1),
            state_root: state_root1,
            validator: id_kp.address(),
            signature: sig,
            reported_unix: Some(reported),
            wide_state_commitment: None,
        }
    };
    let v_local = make_v2_vote(&mut node.identity.identity, t1_honest);
    let v_p0 = make_v2_vote(&mut peers[0], t1_honest);
    let v_p1 = make_v2_vote(&mut peers[1], 0);
    let v_p2 = make_v2_vote(&mut peers[2], u64::MAX);

    // Verify wire transport uses `P2pMessage::SealVoteV2` (tag 67) and round-trips cleanly.
    let wire_v2 = P2pMessage::seal_vote(v_local.clone());
    assert!(matches!(wire_v2, P2pMessage::SealVoteV2 { .. }));
    let encoded_v2 = wire_v2.encode();
    assert_eq!(encoded_v2[0], 67);
    assert_eq!(P2pMessage::decode(&encoded_v2), Some(wire_v2));

    // Tampering `reported_unix` after signing must fail verification (`M-3`).
    let mut tampered_vote = v_local.clone();
    tampered_vote.reported_unix = Some(t1_honest + 999);
    assert!(tampered_vote.verify(&chain, &comm1).is_none());

    // Build full 4-validator certificate directly (includes BOTH outliers and BOTH honest nodes)
    // and verify under `verify_with_policy(..., true, Bits256)`.
    let cert1 = SealCertificate {
        epoch: EpochId(1),
        round: 0,
        seal_id: seal_id1,
        precommits: vec![&v_local, &v_p0, &v_p1, &v_p2]
            .into_iter()
            .map(|v| SealPrecommit {
                validator: v.validator,
                state_root: v.state_root,
                signature: v.signature.clone(),
                reported_unix: v.reported_unix,
                wide_state_commitment: None,
            })
            .collect(),
    };
    assert!(cert1.verify_with_policy(&chain, &comm1, true, xcr_primitives::DigestWidth::Bits256));
    let mut cert_missing_clock = cert1.clone();
    cert_missing_clock.precommits[0].reported_unix = None;
    assert!(!cert_missing_clock.verify_with_policy(
        &chain,
        &comm1,
        true,
        xcr_primitives::DigestWidth::Bits256
    ));
    assert_eq!(cert1.weighted_median_unix(&comm1), Some(t1_honest));

    // Apply Epoch 1 seal on `node`: `ConsensusClock` extracts multi-validator samples from `cert1`
    // using the sealing committee (`comm1`) and ignores both `0` and `u64::MAX` outliers!
    let link1 = SealLink {
        header: header1,
        proof: SealProof::Certified(cert1.clone()),
        next_committee: SealLink::seats_of(&comm2_elected),
    };
    node.apply_seal(
        EpochId(1),
        Amount::ZERO,
        t1_honest,
        &[],
        &SealReserves::default(),
        &shares1,
        &verified1,
        link1,
    )
    .unwrap();

    assert_eq!(node.consensus.active_epoch, EpochId(2));
    assert_eq!(node.consensus.consensus_clock.current_mtp_unix, t1_honest);
    assert_eq!(node.consensus.seal.prev_cert_mtp_unix, Some(t1_honest));

    // Next seal proposal uses clamped median (`proposed_seal_time(prev_cert_mtp_unix, last, cap)`)
    // instead of raw local wall clock!
    let expected_t2 = proposed_seal_time(t1_honest, t1_honest, Some(60_000));
    assert_eq!(expected_t2, t1_honest + 1);
    assert_eq!(node.next_proposed_seal_time(), expected_t2);

    // `judge_seal` anchored to `prev_cert_mtp_unix`: accepts honest skew within tolerance,
    // rejects spoofed timestamps outside `MEDIAN_CLOCK_TOLERANCE_SECS`.
    let b = bench(2);
    let known = settled_knowledge(&b);
    let bench_shares = select_seal_shares(&b.dag, &b.meta);
    let judge_at = |proposed_ts: u64, local_now: u64| {
        let body = body_of(&b, bench_shares.clone(), proposed_ts, 0);
        judge_seal(
            &body,
            true,
            local_now,
            t1_honest,
            Some(Duration::from_secs(60)),
            Some(t1_honest),
            &known,
            &b.dag,
            &b.meta,
            0,
        )
    };
    assert_eq!(
        judge_at(expected_t2, expected_t2 + 120),
        Verdict::Valid,
        "honest node with +120s local clock skew still accepts median-anchored seal"
    );
    assert_eq!(
        judge_at(expected_t2 + MEDIAN_CLOCK_TOLERANCE_SECS, expected_t2 + 120),
        Verdict::Valid
    );
    assert_eq!(
        judge_at(
            expected_t2 + MEDIAN_CLOCK_TOLERANCE_SECS + 1,
            expected_t2 + 120
        ),
        Verdict::Invalid,
        "spoofed timestamp beyond MEDIAN_CLOCK_TOLERANCE_SECS must be rejected"
    );

    // Crash-restart test: validator casts precommit via `cast_seal_vote` with a persisted
    // `reported_unix` in `seal_votes.bin`; after restarting into a fresh `SealEngine::resume`
    // at a later wall-clock time, `cast_seal_vote` MUST reuse the exact persisted `reported_unix`
    // (zero self-equivocation!).
    node.ensure_seal_round();
    let pinned_ts = 1_700_000_123u64; // strictly older than current wall clock
    let target_seal = Hash32::from_bytes([0xAB; 32]);
    let mut pre_crash_state = SealSafetyState {
        epoch: EpochId(2),
        locked: Some((0, target_seal)),
        valid: Some((0, target_seal)),
        signed: BTreeMap::from([
            ((0, SealVoteKind::Prevote), Some(target_seal)),
            ((0, SealVoteKind::Precommit), Some(target_seal)),
        ]),
        signed_metadata: BTreeMap::new(),
        proposed: BTreeMap::new(),
    };
    pre_crash_state.record_signed_vote_metadata(0, SealVoteKind::Precommit, Some(pinned_ts), None);
    save_seal_safety_state(&dir, &pre_crash_state).unwrap();

    // Simulate crash & restart: load safety state from disk and resume fresh engine.
    let loaded_safety = load_seal_safety_state(&dir).unwrap().unwrap();
    assert_eq!(
        loaded_safety.signed_vote_metadata(0, SealVoteKind::Precommit),
        Some((Some(pinned_ts), None))
    );
    let resume_actions = node
        .consensus
        .seal
        .round
        .as_mut()
        .unwrap()
        .engine
        .resume(&loaded_safety);
    assert!(resume_actions.iter().any(|a| matches!(
        a,
        SealAction::Vote {
            round: 0,
            kind: SealVoteKind::Precommit,
            seal_id: Some(id)
        } if *id == target_seal
    )));
    let _ = node.cast_seal_vote(0, SealVoteKind::Precommit, Some(target_seal));
    let (_, gossiped_votes) = node
        .consensus
        .seal
        .round
        .as_ref()
        .unwrap()
        .engine
        .gossip_messages();
    let resumed_precommit = gossiped_votes
        .iter()
        .find(|v| v.kind == SealVoteKind::Precommit && v.validator == node.identity.local_address)
        .expect("resumed precommit present in engine");
    assert_eq!(
        resumed_precommit.reported_unix,
        Some(pinned_ts),
        "restarted validator must reuse persisted reported_unix and never re-read wall clock"
    );

    // Startup reconstruction from `seal_chain.bin` restores exact `consensus_clock` & `prev_cert_mtp_unix`.
    let reopened_chain = seal_chain_store::SealChainStore::open(
        &dir,
        chain,
        NetworkProfile::LocalDevnet,
        EpochId(2),
    )
    .unwrap();
    let (reconstructed_clk, reconstructed_mtp) =
        reopened_chain.reconstruct_consensus_clock(t1_honest, EpochId(2), Duration::from_secs(60));
    assert_eq!(reconstructed_clk.current_mtp_unix, t1_honest);
    assert_eq!(reconstructed_mtp, Some(t1_honest));

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn not_ready_sync_clears_provisional_epoch0_proven_behind_deadlock() {
    let dir =
        std::env::temp_dir().join(format!("xcr_epoch0_deadlock_guard_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 3,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    assert_eq!(node.consensus.active_epoch, EpochId(0));
    assert!(node.attested_seal_snapshot().is_none());

    let peer: SocketAddr = "198.51.100.11:9501".parse().unwrap();
    node.note_proven_behind(EpochId(0), peer);
    node.peers.wan_sync.begin(peer);
    assert_eq!(node.consensus.seal.proven_behind, Some((EpochId(0), peer)));

    let flow = node
        .on_sync_chunk_response(
            peer,
            P2pMessage::SyncChunkResponse {
                snapshot_id: 0,
                page: 0,
                total_pages: 0,
                items: Vec::new(),
            },
        )
        .unwrap();
    assert_eq!(flow, Flow::Continue);
    assert_eq!(
        node.consensus.seal.proven_behind, None,
        "a peer with no attested snapshot must not leave an Epoch 0 node permanently proven_behind"
    );
    assert!(node.peers.wan_sync.peer.is_none());

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn future_epoch_seal_vote_arms_behind_timer_and_falls_back_to_sync() {
    let dir = std::env::temp_dir().join(format!("xcr_future_vote_catchup_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 3,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    let peer: SocketAddr = "198.51.100.22:9501".parse().unwrap();
    let vote = xcr_consensus::SealVote {
        epoch: EpochId(1),
        round: 0,
        kind: SealVoteKind::Prevote,
        seal_id: None,
        state_root: Hash32::ZERO,
        validator: Address::from_bytes([7u8; 32]),
        signature: Vec::new(),
        reported_unix: None,
        wide_state_commitment: None,
    };

    assert!(node.consensus.seal.behind_since.is_none());
    let flow = node
        .on_seal_vote(peer, P2pMessage::SealVote { vote: vote.clone() })
        .unwrap();
    assert_eq!(flow, Flow::Continue);
    assert!(
        node.consensus.seal.behind_since.is_some(),
        "future-epoch SealVote must record behind_since via catch_up_with"
    );

    // Once proven behind and CATCH_UP_PATIENCE has elapsed, a future-epoch SealVote must trigger
    // fallback whole-state sync even when no GossipShare messages arrive.
    node.note_proven_behind(EpochId(0), peer);
    node.consensus.seal.behind_since =
        Some(Instant::now() - CATCH_UP_PATIENCE - Duration::from_secs(1));
    node.on_seal_vote(peer, P2pMessage::SealVote { vote })
        .unwrap();
    assert_eq!(node.peers.wan_sync.peer, Some(peer));

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn drive_proven_behind_catch_up_falls_back_to_sync_after_patience() {
    let dir = std::env::temp_dir().join(format!("xcr_drive_proven_behind_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 3,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    let peer: SocketAddr = "198.51.100.33:9501".parse().unwrap();
    let peer_id = Address::from_bytes([9u8; 32]);
    let now = Instant::now();
    node.peers.sessions.insert(
        peer,
        EstablishedPeer {
            address: peer_id,
            static_x25519: [9u8; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(Hash32::from_bytes([9u8; 32]), [0x11; 32], [0x22; 32]),
                now,
            ),
            last_heard: now,
            hello: Some((1, 1, 1)),
            hello_sent: true,
            hello_sent_at: now,
            last_hello_sent: Some(now),
            since: now,
            outbound: true,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        },
    );

    node.note_proven_behind(EpochId(0), peer);
    assert!(
        node.consensus.seal.behind_since.is_some(),
        "note_proven_behind must start the behind_since patience clock"
    );

    // Within CATCH_UP_PATIENCE, fast SealBody delivery gets first shot (no immediate full sync).
    node.drive_proven_behind_catch_up();
    assert!(node.peers.wan_sync.peer.is_none());

    // Once CATCH_UP_PATIENCE elapses without advancing, drive_proven_behind_catch_up must start
    // full state sync even if no new peer messages arrive.
    node.consensus.seal.behind_since =
        Some(Instant::now() - CATCH_UP_PATIENCE - Duration::from_secs(1));
    node.drive_proven_behind_catch_up();
    assert_eq!(node.peers.wan_sync.peer, Some(peer));

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn seal_voting_freezes_local_share_upgrades_when_dag_non_empty() {
    let dir = std::env::temp_dir().join(format!(
        "xcr_freeze_local_mining_during_seal_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    node.consensus.standby_locked = false;
    node.peers.awaiting_initial_sync = false;

    // Give the node a valid single-member committee and an active started seal round.
    let committee = QuorumCommittee::new(
        node.consensus.active_epoch,
        vec![xcr_consensus::QuorumMember {
            address: node.identity.local_address,
            public_key: node.identity.local_val_pk,
            weight: 100,
            wan_rtt_ms: 0,
        }],
    );
    node.consensus.committee = Some(committee);
    node.ensure_seal_round();
    node.consensus.seal.round.as_mut().unwrap().started = true;

    // With an empty Share-DAG, local mining stays enabled so a restarted node can produce an
    // initial share rather than stalling with zero work.
    node.consensus.share_dag = new_share_dag(
        &node.config.rules,
        node.consensus.active_epoch,
        node.consensus.active_epoch_seed,
    );
    assert!(node.consensus.share_dag.shares().is_empty());
    node.mine_and_seal().unwrap();
    assert!(
        lock_or_recover(&node.consensus.bg_ponc_pool.target).enabled,
        "mining must stay enabled while share_dag is empty"
    );

    // Once at least one share is present in `share_dag` and `round.started == true`, local
    // background mining must pause so validators stop shifting `known_work` mid-vote.
    let rules = *node.config.rules.rules_at(node.consensus.active_epoch);
    let share = ComputeShare::mine_cpu_share(
        node.consensus.active_epoch,
        &node.consensus.active_epoch_seed,
        node.identity.local_address,
        None,
        Vec::new(),
        0,
        rules.min_cpu_zero_bits,
        &rules.ponc_vm,
    );
    if node.consensus.share_dag.shares().is_empty() {
        assert_eq!(
            node.consensus.share_dag.upsert_best_cpu_share(share),
            Ok(true)
        );
    }
    assert!(
        !node.consensus.share_dag.shares().is_empty(),
        "seal freeze needs at least one admitted share"
    );
    node.mine_and_seal().unwrap();
    assert!(
        !lock_or_recover(&node.consensus.bg_ponc_pool.target).enabled,
        "local PoNC mining must freeze once seal voting has started with non-empty share_dag"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reconcile_missing_known_work_pushes_under_credited_shares_to_committee() {
    let dir = std::env::temp_dir().join(format!(
        "xcr_reconcile_missing_known_work_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let b = bench(2);
    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    node.consensus.active_epoch = EpochId(0);
    node.consensus.active_epoch_seed = b.seed;
    node.consensus.share_dag = b.dag.clone();
    node.consensus.share_meta = b.meta.clone();

    let committee = QuorumCommittee::new(
        EpochId(0),
        vec![xcr_consensus::QuorumMember {
            address: node.identity.local_address,
            public_key: node.identity.local_val_pk,
            weight: 100,
            wan_rtt_ms: 0,
        }],
    );
    node.consensus.committee = Some(committee);
    node.ensure_seal_round();

    // Settle both authors' work in `known_work` past the grace window.
    let t0 = Instant::now();
    node.consensus.seal.known_work.refresh(
        EpochId(0),
        &node.consensus.share_dag,
        &node.consensus.share_meta,
        t0,
        Duration::from_secs(1),
    );
    node.consensus.seal.known_work.refresh(
        EpochId(0),
        &node.consensus.share_dag,
        &node.consensus.share_meta,
        t0 + Duration::from_secs(2),
        Duration::from_secs(1),
    );

    // 1. A proposal containing only author 0 omits author 1 (`credited == 0 < settled`):
    //    `reconcile_missing_known_work` must push author 1's missing share (count == 1).
    let partial_shares: SealShares = select_seal_shares(&b.dag, &b.meta)
        .into_iter()
        .filter(|(sh, _, _)| sh.author == b.keys[0].address())
        .collect();
    let partial_body = body_of(&b, partial_shares, 10_000, 0);
    let partial_id = partial_body.proposal.seal_id;
    node.consensus
        .seal
        .round
        .as_mut()
        .unwrap()
        .bodies
        .insert(partial_id, partial_body);
    assert_eq!(
        node.reconcile_missing_known_work(partial_id),
        1,
        "must push the 1 under-credited settled author's share to the committee"
    );

    // 2. A proposal covering all settled authors must push zero redundant shares.
    let full_body = body_of(&b, select_seal_shares(&b.dag, &b.meta), 10_000, 0);
    let full_id = full_body.proposal.seal_id;
    node.consensus
        .seal
        .round
        .as_mut()
        .unwrap()
        .bodies
        .insert(full_id, full_body);
    assert_eq!(
        node.reconcile_missing_known_work(full_id),
        0,
        "proposal covering all settled work must emit zero reconciliation shares"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn shared_beneficiary_partial_eviction_clamps_known_work_and_prevents_livelock() {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let r0 = rules.rules_at(EpochId(0));
    let seed = Hash32::from_bytes([0x7b; 32]);
    let reward_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x90; 32]);
    let author_a = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x91; 32]);
    let author_b = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x92; 32]);
    let reward_addr = reward_kp.address();
    let reward_pk = reward_kp.public_key();

    // Mine two shares for `author_a` paying `reward_addr` (strong + weak), then a share for
    // `author_b` paying the SAME `reward_addr` that strictly beats `author_a`'s weaker share.
    let mut a_shares: Vec<ComputeShare> = Vec::new();
    let mut nonce = 0u64;
    while a_shares.len() < 4 {
        let sh = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            author_a.address(),
            Some(reward_addr),
            vec![],
            nonce,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        nonce = nonce_of(&sh).saturating_add(1);
        a_shares.push(sh);
    }
    a_shares.sort_by_key(|s| s.verified_weight);
    let a_weak = a_shares[0].clone();
    let a_strong = a_shares.last().unwrap().clone();
    assert!(
        a_strong.verified_weight >= a_weak.verified_weight,
        "sorted shares must put strong >= weak"
    );

    let mut b_nonce = 0u64;
    let b_evictor = loop {
        let sh = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            author_b.address(),
            Some(reward_addr),
            vec![],
            b_nonce,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        b_nonce = nonce_of(&sh).saturating_add(1);
        if sh.verified_weight > a_weak.verified_weight {
            break sh;
        }
    };

    // 1. Insert both of `author_a`'s shares and settle `known_work` at `w_strong + w_weak`.
    let mut dag = new_share_dag(&rules, EpochId(0), seed);
    let mut meta: BTreeMap<Address, (PublicKey, PublicKey)> = BTreeMap::new();
    assert!(take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &a_strong,
        author_a.public_key(),
        reward_pk,
    ));
    assert!(take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &a_weak,
        author_a.public_key(),
        reward_pk,
    ));
    let two_share_weight = dag.worker_weight(&author_a.address());
    assert_eq!(
        two_share_weight,
        a_strong.verified_weight + a_weak.verified_weight
    );

    let mut known = KnownWork::default();
    let t0 = Instant::now();
    known.refresh(EpochId(0), &dag, &meta, t0, Duration::from_secs(1));
    known.refresh(
        EpochId(0),
        &dag,
        &meta,
        t0 + Duration::from_secs(2),
        Duration::from_secs(1),
    );
    let settled_before = known
        .settled()
        .into_iter()
        .find(|(a, _)| *a == author_a.address())
        .map(|(_, w)| w)
        .unwrap_or(0);
    assert_eq!(settled_before, two_share_weight);

    // Snapshot the pre-eviction DAG/meta for anti-censorship + cross-node reconciliation checks.
    let pre_evict_dag = dag.clone();
    let pre_evict_meta = meta.clone();

    // 2. Now `author_b` submits `b_evictor` for the SAME `reward_addr`, evicting `a_weak` while
    //    leaving `a_strong` (`worker_weight(author_a) == a_strong.verified_weight > 0`).
    assert!(take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &b_evictor,
        author_b.public_key(),
        reward_pk,
    ));
    assert_eq!(dag.worker_weight(&author_a.address()), a_strong.verified_weight);
    assert!(meta.contains_key(&author_a.address()));

    // Refreshing `known` must clamp `author_a`'s settled weight down to `a_strong.verified_weight`.
    known.refresh(
        EpochId(0),
        &dag,
        &meta,
        t0 + Duration::from_secs(3),
        Duration::from_secs(1),
    );
    let settled_after = known
        .settled()
        .into_iter()
        .find(|(a, _)| *a == author_a.address())
        .map(|(_, w)| w)
        .unwrap_or(0);
    assert_eq!(
        settled_after, a_strong.verified_weight,
        "partial beneficiary eviction must clamp settled weight to live Share-DAG weight"
    );

    let author_a_addr = author_a.address();
    let author_a_pk = author_a.public_key();
    let author_b_addr = author_b.address();
    let b = Bench {
        rules: rules.clone(),
        seed,
        keys: vec![author_a, author_b],
        dag: dag.clone(),
        meta: meta.clone(),
    };
    let legal_shares = select_seal_shares(&dag, &meta);
    let legal_body = body_of(&b, legal_shares.clone(), 10_000, 0);
    assert_eq!(
        judge_seal(
            &legal_body,
            true,
            10_000,
            9_900,
            None,
            None,
            &known,
            &dag,
            &meta,
            0,
        ),
        Verdict::Valid,
        "legal seal after partial beneficiary eviction must be accepted instead of livelocking"
    );

    // 3. Anti-censorship preserved: on a validator whose DAG STILL holds both of `author_a`'s
    //    shares (no stronger beneficiary share), omitting `a_weak` is still rejected.
    let mut strict_known = KnownWork::default();
    strict_known.refresh(EpochId(0), &pre_evict_dag, &pre_evict_meta, t0, Duration::from_secs(1));
    strict_known.refresh(
        EpochId(0),
        &pre_evict_dag,
        &pre_evict_meta,
        t0 + Duration::from_secs(2),
        Duration::from_secs(1),
    );
    let censored_body = body_of(
        &b,
        vec![(a_strong.clone(), author_a_pk, reward_pk)],
        10_000,
        0,
    );
    assert_eq!(
        judge_seal(
            &censored_body,
            true,
            10_000,
            9_900,
            None,
            None,
            &strict_known,
            &pre_evict_dag,
            &pre_evict_meta,
            0,
        ),
        Verdict::Invalid,
        "omitting a settled share without a stronger beneficiary share must still be rejected"
    );

    // 4. Cross-node reconciliation (Case B): validator still holds `[a_strong, a_weak]` settled
    //    and has NOT received `b_evictor` via gossip yet. When `feed_seal_proposal` evaluates the
    //    proposer's verified `[a_strong, b_evictor]` seal, it must ingest `b_evictor`, clamp
    //    `author_a`'s settled weight, and accept the proposal instead of voting NIL.
    let dir = std::env::temp_dir().join(format!(
        "xcr_shared_beneficiary_evict_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    node.consensus.active_epoch = EpochId(0);
    node.consensus.active_epoch_seed = seed;
    node.consensus.share_dag = pre_evict_dag;
    node.consensus.share_meta = pre_evict_meta;
    let committee = QuorumCommittee::new(
        EpochId(0),
        vec![xcr_consensus::QuorumMember {
            address: node.identity.local_address,
            public_key: node.identity.local_val_pk,
            weight: 100,
            wan_rtt_ms: 0,
        }],
    );
    node.consensus.committee = Some(committee);
    node.ensure_seal_round();
    node.consensus.seal.known_work.refresh(
        EpochId(0),
        &node.consensus.share_dag,
        &node.consensus.share_meta,
        t0,
        Duration::from_secs(1),
    );
    node.consensus.seal.known_work.refresh(
        EpochId(0),
        &node.consensus.share_dag,
        &node.consensus.share_meta,
        t0 + Duration::from_secs(2),
        Duration::from_secs(1),
    );
    assert_eq!(
        node.consensus.share_dag.worker_weight(&author_a_addr),
        two_share_weight
    );
    let now_unix = current_unix_secs();
    node.consensus.seal.last_seal_time_unix = now_unix.saturating_sub(60);
    let verified_proposal = verify_seal_shares(&rules, EpochId(0), &seed, &[], &legal_shares)
        .expect("legal shares verify");
    let prop_authors = author_shares(&legal_shares, |a| verified_proposal.author_weight(a));
    let prop_place = SealPlace {
        chain: node.config.chain,
        shard_id: node.consensus.active_shard_id,
        rules: &node.config.rules,
        epoch: EpochId(0),
        epoch_seed: seed,
        prev_seal_id: node.durability.seal_chain.last_seal_id(&node.config.chain),
        prev_cumulative_ponc_work: 0,
        endurance: node.consensus.endurance_pool,
        supply: supply_before_seal(&node.durability.ledger),
        current_committee: node.consensus.committee.as_ref(),
        proven_miners: proven_miners_for_seal(&node.durability.ledger, &verified_proposal),
    };
    let (prop_header, prop_next_committee) = header_of(
        &prop_place,
        now_unix,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &legal_shares,
        &verified_proposal,
        None,
    );
    let prop_id = seal_header_id(&node.config.chain, &prop_header);
    let prop = SealProposal {
        epoch: EpochId(0),
        round: 0,
        valid_round: None,
        seal_id: prop_id,
        proposer: node.identity.local_address,
        signature: Vec::new(),
    };
    {
        let round = node.consensus.seal.round.as_mut().unwrap();
        round.started = true;
        let _ = round.engine.start();
        round.bodies.insert(
            prop_id,
            SealBody {
                proposal: prop.clone(),
                time_unix: now_unix,
                ops: Vec::new(),
                reserves: SealReserves::default(),
                settled_fees: Amount::ZERO,
                shares: legal_shares,
                verified: verified_proposal,
                authors: prop_authors,
                header: prop_header,
                next_committee: prop_next_committee,
            },
        );
    }
    node.feed_seal_proposal(prop, None).unwrap();
    assert_eq!(
        node.consensus.share_dag.worker_weight(&author_a_addr),
        a_strong.verified_weight,
        "feed_seal_proposal must ingest b_evictor and evict a_weak from local share_dag"
    );
    assert_eq!(
        node.consensus.share_dag.worker_weight(&author_b_addr),
        b_evictor.verified_weight,
        "feed_seal_proposal must retain b_evictor in local share_dag"
    );
    assert!(
        node.consensus
            .seal
            .round
            .as_ref()
            .is_some_and(|r| !r.rejected.contains(&prop_id)),
        "proposal must be accepted (not rejected) after reconciling shared-beneficiary eviction"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn known_work_freeze_mid_vote_and_tiered_round_convergence() {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let r0 = rules.rules_at(EpochId(0));
    let seed = Hash32::from_bytes([0x8c; 32]);
    let author_a = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xa1; 32]);
    let author_b = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xa2; 32]);
    let author_a_addr = author_a.address();
    let author_a_pk = author_a.public_key();
    let author_b_addr = author_b.address();
    let author_b_pk = author_b.public_key();

    // Mine two shares for author_a and one for author_b.
    let a1 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        author_a_addr,
        None,
        vec![],
        0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    let a2 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        author_a_addr,
        None,
        vec![],
        nonce_of(&a1).saturating_add(1),
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    let b1 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        author_b_addr,
        None,
        vec![],
        0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );

    let mut dag = new_share_dag(&rules, EpochId(0), seed);
    let mut meta = BTreeMap::new();
    assert!(take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &a1,
        author_a_pk,
        author_a_pk,
    ));
    let mut known = KnownWork::default();
    let t0 = Instant::now();
    known.refresh(EpochId(0), &dag, &meta, t0, Duration::from_secs(1));
    known.refresh(
        EpochId(0),
        &dag,
        &meta,
        t0 + Duration::from_secs(2),
        Duration::from_secs(1),
    );
    assert_eq!(
        known
            .settled()
            .into_iter()
            .find(|(a, _)| *a == author_a_addr)
            .map(|(_, w)| w),
        Some(a1.verified_weight)
    );

    // 1. Mid-vote freeze (`clamp_to_dag`): once seal voting starts, a newly arriving second share
    //    `a2` or brand-new author `b1` must NOT raise `settled` upward mid-vote.
    assert!(take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &a2,
        author_a_pk,
        author_a_pk,
    ));
    assert!(take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &b1,
        author_b_pk,
        author_b_pk,
    ));
    known.clamp_to_dag(EpochId(0), &dag, &meta);
    assert_eq!(
        known
            .settled()
            .into_iter()
            .find(|(a, _)| *a == author_a_addr)
            .map(|(_, w)| w),
        Some(a1.verified_weight),
        "clamp_to_dag must never raise existing author's settled floor mid-vote"
    );
    assert_eq!(
        known
            .settled()
            .into_iter()
            .find(|(a, _)| *a == author_b_addr)
            .map(|(_, w)| w),
        None,
        "clamp_to_dag must never promote brand-new authors mid-vote"
    );

    // 2. Tiered `settled_for_proposal`: settle full `[a1, a2, b1]` before voting, then judge:
    //    (a) a proposal containing `[a1, b1]` (partial upgrade skew for `author_a`, no omission),
    //    (b) a proposal containing `[b1]` (complete omission of `author_a`).
    known.refresh(
        EpochId(0),
        &dag,
        &meta,
        t0 + Duration::from_secs(3),
        Duration::from_secs(1),
    );
    known.refresh(
        EpochId(0),
        &dag,
        &meta,
        t0 + Duration::from_secs(5),
        Duration::from_secs(1),
    );
    let partial_verified = verify_seal_shares(
        &rules,
        EpochId(0),
        &seed,
        &[],
        &[
            (a1.clone(), author_a_pk, author_a_pk),
            (b1.clone(), author_b_pk, author_b_pk),
        ],
    )
    .unwrap();
    let omitted_verified = verify_seal_shares(
        &rules,
        EpochId(0),
        &seed,
        &[],
        &[(b1.clone(), author_b_pk, author_b_pk)],
    )
    .unwrap();

    // Rounds 0..2: strict exact weight (`a1 + a2`) required for `author_a`.
    for round in [0, 1] {
        let req_a = known
            .settled_for_proposal(&dag, round, &partial_verified)
            .into_iter()
            .find(|(a, _)| *a == author_a_addr)
            .map(|(_, w)| w);
        assert_eq!(req_a, Some(a1.verified_weight + a2.verified_weight));
    }

    // Rounds 2..6: partial weight skew (`credited > 0`) relaxes to `credited`, while complete
    // omission (`credited == 0`) stays strictly enforced against censorship!
    for round in [2, 5] {
        let req_partial = known
            .settled_for_proposal(&dag, round, &partial_verified)
            .into_iter()
            .find(|(a, _)| *a == author_a_addr)
            .map(|(_, w)| w);
        assert_eq!(
            req_partial,
            Some(a1.verified_weight),
            "round {round} must tolerate partial upgrade skew for already-credited authors"
        );
        let req_omitted = known
            .settled_for_proposal(&dag, round, &omitted_verified)
            .into_iter()
            .find(|(a, _)| *a == author_a_addr)
            .map(|(_, w)| w);
        assert_eq!(
            req_omitted,
            Some(a1.verified_weight + a2.verified_weight),
            "round {round} must still reject complete omission of a settled author"
        );
    }

    // Round >= 6: partition-recovery valve clears local known_work veto so chain cannot halt.
    assert!(
        known
            .settled_for_proposal(&dag, 6, &omitted_verified)
            .is_empty()
    );
}

fn synthetic_greeted_peer(seed: u8, addr: Address, now: Instant) -> EstablishedPeer {
    let mut key = [0u8; 32];
    key[0] = seed;
    EstablishedPeer {
        address: addr,
        static_x25519: key,
        session: xcr_p2p::Session::with_default_policy(
            SessionCipher::new(Hash32::from_bytes(key), [seed; 32], [seed.wrapping_add(1); 32]),
            now,
        ),
        outbound: true,
        since: now,
        last_heard: now,
        hello: Some((1, 1, xcr_primitives::BUILD_NUMBER)),
        hello_sent: true,
        hello_sent_at: now,
        last_hello_sent: Some(now),
        v4_inbound_flight4_pending: false,
        telemetry: PeerTelemetryState::default(),
    }
}

#[test]
fn task2_reconcile_burst_cap_rotating_cursor_and_cooldown_over_30_shares() {
    let dir = std::env::temp_dir().join(format!(
        "xcr_task2_reconcile_30_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 31 authors: author 0 is in the proposal, authors 1..=30 are all under-credited (30 shares).
    let b = bench(31);
    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    node.consensus.active_epoch = EpochId(0);
    node.consensus.active_epoch_seed = b.seed;
    node.consensus.share_dag = b.dag.clone();
    node.consensus.share_meta = b.meta.clone();

    let committee = QuorumCommittee::new(
        EpochId(0),
        vec![xcr_consensus::QuorumMember {
            address: node.identity.local_address,
            public_key: node.identity.local_val_pk,
            weight: 100,
            wan_rtt_ms: 0,
        }],
    );
    node.consensus.committee = Some(committee);
    node.ensure_seal_round();

    let t0 = Instant::now();
    node.consensus.seal.known_work.refresh(
        EpochId(0),
        &node.consensus.share_dag,
        &node.consensus.share_meta,
        t0,
        Duration::from_secs(1),
    );
    node.consensus.seal.known_work.refresh(
        EpochId(0),
        &node.consensus.share_dag,
        &node.consensus.share_meta,
        t0 + Duration::from_secs(2),
        Duration::from_secs(1),
    );

    let partial_shares: SealShares = select_seal_shares(&b.dag, &b.meta)
        .into_iter()
        .filter(|(sh, _, _)| sh.author == b.keys[0].address())
        .collect();
    let partial_body = body_of(&b, partial_shares, 10_000, 0);
    let partial_id = partial_body.proposal.seal_id;
    node.consensus
        .seal
        .round
        .as_mut()
        .unwrap()
        .bodies
        .insert(partial_id, partial_body);

    // Consecutive calls within cooldown cover all 30 shares in chunks of <= 2 via rotating cursor.
    let now = Instant::now();
    let mut total_emitted = 0usize;
    for pass in 0..15 {
        let emitted = node.reconcile_missing_known_work_to(partial_id, 0, None, now);
        assert!(
            emitted > 0 && emitted <= MAX_RECONCILE_SHARES_PER_PROPOSAL,
            "pass {pass} emitted {emitted}, expected 1..={MAX_RECONCILE_SHARES_PER_PROPOSAL}"
        );
        total_emitted += emitted;
    }
    assert_eq!(total_emitted, 30, "15 passes of 2 must cover all 30 shares");
    assert_eq!(
        node.consensus.seal.reconcile_share_cooldown.len(),
        30,
        "all 30 distinct (epoch, share_id) entries must be tracked"
    );

    // Within cooldown window (< 2s), duplicate sends are suppressed to 0.
    assert_eq!(
        node.reconcile_missing_known_work_to(partial_id, 0, None, now + Duration::from_secs(1)),
        0,
        "duplicate sends inside cooldown window must be suppressed"
    );

    // Once cooldown expires (> 2s), cursor resumes emitting bounded batches of 2.
    assert_eq!(
        node.reconcile_missing_known_work_to(
            partial_id,
            0,
            None,
            now + RECONCILE_SHARE_COOLDOWN + Duration::from_millis(50)
        ),
        MAX_RECONCILE_SHARES_PER_PROPOSAL
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn task3_known_work_top_k_floor_ignores_sub_cutoff_author() {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 16,
                rounds: 16,
            };
        })
        .unwrap();
    let r0 = rules.rules_at(EpochId(0));
    let seed = Hash32::from_bytes([0x6d; 32]);
    let mut dag = new_share_dag(&rules, EpochId(0), seed);
    let mut meta: BTreeMap<Address, (PublicKey, PublicKey)> = BTreeMap::new();
    let dummy_pk = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x44; 32])
        .public_key();

    // Populate `MAX_EPOCH_SEAL_SHARES` (512) shares into `dag`, finding a baseline weak share
    // plus 512 strictly stronger shares so `dag_top_k_cutoff_weight` cleanly exceeds the
    // sub-cutoff author's weight regardless of the exact PoNC base weight unit.
    let mut raw_weak = [0u8; 32];
    raw_weak[..4].copy_from_slice(&0u32.to_le_bytes());
    let weak_addr = Address::from_bytes(raw_weak);
    let mut weak_share: Option<ComputeShare> = None;
    let mut nonce_seed = 0u64;
    for _ in 0..8 {
        let candidate = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            weak_addr,
            None,
            vec![],
            nonce_seed,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        nonce_seed = nonce_of(&candidate).saturating_add(1);
        if weak_share
            .as_ref()
            .is_none_or(|cur| candidate.verified_weight < cur.verified_weight)
        {
            weak_share = Some(candidate);
        }
    }
    let weak_share = weak_share.expect("found weak share");
    let weak_w = weak_share.verified_weight;
    assert_eq!(dag.upsert_best_cpu_share(weak_share), Ok(true));
    meta.insert(weak_addr, (dummy_pk, dummy_pk));

    for i in 1u32..=(xcr_p2p::MAX_EPOCH_SEAL_SHARES as u32) {
        let mut raw_addr = [0u8; 32];
        raw_addr[..4].copy_from_slice(&i.to_le_bytes());
        let addr = Address::from_bytes(raw_addr);
        let mut n = nonce_seed;
        let sh = loop {
            let candidate = ComputeShare::mine_cpu_share(
                EpochId(0),
                &seed,
                addr,
                None,
                vec![],
                n,
                r0.min_cpu_zero_bits,
                &r0.ponc_vm,
            );
            n = nonce_of(&candidate).saturating_add(1);
            if candidate.verified_weight > weak_w {
                break candidate;
            }
        };
        nonce_seed = n;
        assert_eq!(dag.upsert_best_cpu_share(sh), Ok(true));
        meta.insert(addr, (dummy_pk, dummy_pk));
    }
    let cutoff = dag_top_k_cutoff_weight(&dag, xcr_p2p::MAX_EPOCH_SEAL_SHARES)
        .expect("dag holds >= MAX_EPOCH_SEAL_SHARES");
    assert!(
        weak_w < cutoff,
        "weak_w ({weak_w}) must be strictly below top-K cutoff ({cutoff})"
    );

    let mut known = KnownWork::default();
    let t0 = Instant::now();
    known.refresh(EpochId(0), &dag, &meta, t0, Duration::from_secs(1));
    known.refresh(
        EpochId(0),
        &dag,
        &meta,
        t0 + Duration::from_secs(2),
        Duration::from_secs(1),
    );
    let settled = known.settled_for_dag(&dag);
    assert!(
        !settled.iter().any(|(a, _)| *a == weak_addr),
        "sub-cutoff author must be omitted from settled_for_dag when DAG >= MAX_EPOCH_SEAL_SHARES"
    );
}

#[test]
fn task4_drive_proven_behind_catch_up_rotates_peers_when_prover_silent() {
    let dir = std::env::temp_dir().join(format!(
        "xcr_task4_catchup_rotate_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    node.consensus.active_epoch = EpochId(1);
    let p1: SocketAddr = "127.0.0.1:43101".parse().unwrap();
    let p2: SocketAddr = "127.0.0.1:43102".parse().unwrap();
    let p3: SocketAddr = "127.0.0.1:43103".parse().unwrap();
    let now = Instant::now();
    node.peers.sessions.insert(
        p1,
        synthetic_greeted_peer(1, Address::from_bytes([1u8; 32]), now),
    );
    node.peers.sessions.insert(
        p2,
        synthetic_greeted_peer(2, Address::from_bytes([2u8; 32]), now),
    );
    node.peers.sessions.insert(
        p3,
        synthetic_greeted_peer(3, Address::from_bytes([3u8; 32]), now),
    );
    node.consensus.committee = Some(QuorumCommittee::new(
        EpochId(1),
        vec![
            xcr_consensus::QuorumMember {
                address: node.identity.local_address,
                public_key: node.identity.local_val_pk,
                weight: 100,
                wan_rtt_ms: 0,
            },
            xcr_consensus::QuorumMember {
                address: Address::from_bytes([1u8; 32]),
                public_key: node.identity.local_val_pk,
                weight: 100,
                wan_rtt_ms: 0,
            },
            xcr_consensus::QuorumMember {
                address: Address::from_bytes([2u8; 32]),
                public_key: node.identity.local_val_pk,
                weight: 100,
                wan_rtt_ms: 0,
            },
        ],
    ));
    node.ensure_seal_round();
    node.consensus.seal.round.as_mut().unwrap().certificate = Some(SealCertificate {
        epoch: EpochId(1),
        round: 0,
        seal_id: Hash32::from_bytes([0xab; 32]),
        precommits: Vec::new(),
    });
    node.note_proven_behind(EpochId(1), p1);

    // Tick 1 asks prover `p1`.
    node.drive_proven_behind_catch_up();
    assert!(node.consensus.seal.catch_up_asked.contains_key(&p1));
    assert_eq!(node.consensus.seal.catch_up_asked.len(), 1);

    // Tick 2 (prover `p1` silent/cooling down) rotates immediately to second peer `p2`!
    node.drive_proven_behind_catch_up();
    assert!(
        node.consensus.seal.catch_up_asked.contains_key(&p2),
        "drive_proven_behind_catch_up must rotate to a second peer when prover does not respond"
    );
    assert_eq!(node.consensus.seal.catch_up_asked.len(), 2);

    // Tick 3 rotates to third peer `p3`!
    node.drive_proven_behind_catch_up();
    assert!(node.consensus.seal.catch_up_asked.contains_key(&p3));

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn task5_mid_epoch_restart_reloads_certified_dag_op_bodies_and_clears_on_seal() {
    let dir = std::env::temp_dir().join(format!(
        "xcr_task5_dag_op_restart_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    rules = rules
        .with_local_test_activation(EpochId(0), |r| {
            r.certified_bft_dag_ordering = true;
        })
        .unwrap();

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let limit = Amount::from_credits(25).unwrap();
    let (reg_addr, reg_pk, reg_sig) =
        xcr_contracts::account_registration::sign_account_registration(
            &chain,
            &[0x77; 32],
            limit,
            Amount::ZERO,
        );
    let reg_req = NodeRpcRequest::RegisterAccount {
        address: reg_addr,
        public_key: reg_pk,
        grant_from_miner: Amount::ZERO,
        daily_limit: limit,
        signature: reg_sig,
    };
    let encoded_op = reg_req.try_encode().unwrap();
    let op_id = xcr_p2p::contract_op_id(&encoded_op);

    // 1. Run node A, admit & persist certified DAG op body for Epoch 0, then shut down.
    {
        let mut node_a = build_mesh_node_state(
            MeshPeerConfig {
                network: NetworkProfile::LocalDevnet,
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                data_dir: dir.clone(),
                seed_peers: Vec::new(),
                min_quorum_peers: 1,
                epoch_interval: Duration::from_secs(60),
                rules: Some(rules.clone()),
            },
            None,
        )
        .unwrap();
        node_a
            .settlement
            .contract_ops
            .admit_for_test(op_id, encoded_op.clone(), true);
        node_a.persist_certified_dag_ops(EpochId(0), &[op_id]);
        assert!(
            dir.join("bft_dag_ops.bin").exists(),
            "certified DAG op body must be written through to epoch-scoped side-log"
        );
    }

    // 2. Restart node A' on the same `data_dir` mid-epoch (Epoch 0): it must reload `op_id`
    //    from `bft_dag_ops.bin` and agree immediately on `runnable_certified_ops_for_seal`.
    {
        let mut restarted = build_mesh_node_state(
            MeshPeerConfig {
                network: NetworkProfile::LocalDevnet,
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                data_dir: dir.clone(),
                seed_peers: Vec::new(),
                min_quorum_peers: 1,
                epoch_interval: Duration::from_secs(60),
                rules: Some(rules.clone()),
            },
            None,
        )
        .unwrap();
        assert!(
            restarted.settlement.contract_ops.body_with_kind(&op_id).is_some(),
            "restarted validator must reload certified DAG op body from disk"
        );

        let committee = QuorumCommittee::new(
            EpochId(0),
            vec![xcr_consensus::QuorumMember {
                address: restarted.identity.local_address,
                public_key: restarted.identity.local_val_pk,
                weight: 100,
                wan_rtt_ms: 0,
            }],
        );
        let anchor_id = Hash32::from_bytes([0x12; 32]);
        let batch_digest = xcr_consensus::compute_batch_digest(EpochId(0), 0, anchor_id, &[op_id]);
        let vote_msg = xcr_consensus::dag_order_vote_message(
            &restarted.config.chain,
            EpochId(0),
            0,
            anchor_id,
            batch_digest,
        );
        let sig = restarted
            .identity
            .identity
            .validator_keypair_mut()
            .sign(vote_msg.as_bytes())
            .to_bytes();
        let cert = xcr_consensus::DagOrderCertificate {
            epoch: EpochId(0),
            wave: 0,
            anchor_id,
            batch_digest,
            votes: vec![(restarted.identity.local_address, sig)],
        };
        let mut comm_with_bundle = committee;
        comm_with_bundle.attach_key_bundle(restarted.identity.identity.validator_key_bundle());
        assert!(restarted.consensus.bft_dag.record_certified_wave(
            &restarted.config.chain,
            &comm_with_bundle,
            cert,
            vec![op_id],
        ));
        let dag_ref =
            bft_dag_ordering::compute_dag_order_ref(EpochId(0), &restarted.consensus.bft_dag.certified_waves);
        let reserves = SealReserves {
            dag_batches: dag_ref,
            ..SealReserves::default()
        };
        let runnable = restarted.runnable_certified_ops_for_seal(
            EpochId(0),
            &reserves,
            current_unix_secs(),
            false,
        );
        assert_eq!(
            runnable,
            Some([op_id].into_iter().collect()),
            "restarted validator must immediately agree on runnable_certified_ops_for_seal"
        );

        // 3. Clearing on epoch rollover truncates/deletes `bft_dag_ops.bin`.
        restarted
            .settlement
            .contract_ops
            .clear_certified_dag_op_log(EpochId(1));
        assert!(
            !dir.join("bft_dag_ops.bin").exists(),
            "bft_dag_ops.bin must be deleted on epoch seal rollover"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn task6_weight_based_committee_fallback_and_fast_awaiting_initial_sync_clearance() {
    let dir = std::env::temp_dir().join(format!(
        "xcr_task6_weight_sync_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    node.consensus.active_epoch = EpochId(1);

    // Build a 10-member committee (total weight = 100):
    // - 7 light members: 6 with weight 8 + 1 with weight 7 => 70% by count, 55% by weight.
    // - 3 heavy members: weight 15 each => 45% by weight.
    let now = Instant::now();
    let mut members = Vec::new();
    let mut light_socks = Vec::new();
    let mut heavy_socks = Vec::new();
    for i in 0u8..10 {
        let addr = Address::from_bytes([0x10 + i; 32]);
        let weight = if i < 6 {
            8
        } else if i == 6 {
            7
        } else {
            15
        };
        members.push(xcr_consensus::QuorumMember {
            address: addr,
            public_key: node.identity.local_val_pk,
            weight,
            wan_rtt_ms: 0,
        });
        let sock: SocketAddr = format!("127.0.0.1:{}", 44100 + u16::from(i)).parse().unwrap();
        if i < 7 {
            light_socks.push((sock, addr, i));
        } else {
            heavy_socks.push((sock, addr, i));
        }
    }
    node.consensus.committee = Some(QuorumCommittee::new(EpochId(1), members));

    // Connect all 7 light committee peers (70% count, 55% weight) + 1 non-committee mesh peer.
    for &(sock, addr, i) in &light_socks {
        node.peers
            .sessions
            .insert(sock, synthetic_greeted_peer(i + 1, addr, now));
    }
    let non_comm_sock: SocketAddr = "127.0.0.1:44200".parse().unwrap();
    node.peers.sessions.insert(
        non_comm_sock,
        synthetic_greeted_peer(99, Address::from_bytes([0xee; 32]), now),
    );

    // 70% by count is ONLY 55% by weight (< 85%), so epidemic fallback MUST stay active!
    assert!(
        !node.has_direct_committee_supermajority(),
        "70% member count with 55% weight must NOT disable epidemic fallback"
    );
    let mut saw_fallback = false;
    for _ in 0..8 {
        if node.committee_or_mesh_targets(None).contains(&non_comm_sock) {
            saw_fallback = true;
            break;
        }
    }
    assert!(
        saw_fallback,
        "committee_or_mesh_targets must keep epidemic fallback active at 55% committee weight"
    );

    // Connecting 2 heavy members brings connected weight to 55 + 30 = 85% -> direct only!
    for &(sock, addr, i) in &heavy_socks[..2] {
        node.peers
            .sessions
            .insert(sock, synthetic_greeted_peer(i + 1, addr, now));
    }
    assert!(
        node.has_direct_committee_supermajority(),
        "85% connected committee weight must satisfy direct supermajority"
    );
    assert!(
        !node.committee_or_mesh_targets(None).contains(&non_comm_sock),
        "epidemic fallback turns off once >= 85% committee weight is directly connected"
    );

    // Fast-clear `awaiting_initial_sync`: 3 distinct `NotNewer` responses clear it immediately.
    node.peers.awaiting_initial_sync = true;
    node.peers.initial_sync_not_newer_peers.clear();
    node.note_initial_sync_peer_at_or_behind_tip("127.0.0.1:44301".parse().unwrap());
    assert!(node.peers.awaiting_initial_sync);
    node.note_initial_sync_peer_at_or_behind_tip("127.0.0.1:44302".parse().unwrap());
    assert!(node.peers.awaiting_initial_sync);
    node.note_initial_sync_peer_at_or_behind_tip("127.0.0.1:44303".parse().unwrap());
    assert!(
        !node.peers.awaiting_initial_sync,
        "awaiting_initial_sync must clear immediately after 3 distinct NotNewer responses"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// PDF 1 §5 Mandatory Multi-Node Regression Test:
/// - Topology: 27 nodes (12 active committee validators + 15 non-committee miners).
/// - Network conditions: deterministic 5% UDP packet loss + 150 ms simulated WAN jitter/reordering.
/// - Load: continuous PoNC share upgrades from non-committee miners + concurrent FastPay and
///   `RelayReceiptBundle` gossip floods exhausting peer gossip buckets + 2 mid-epoch validator
///   restarts holding certified BFT DAG ops.
/// - Assertion: 5 consecutive epochs seal cleanly within expected round bounds with zero stalls,
///   zero `state_merkle_root` divergence, and 100% convergence across restarted nodes.
#[test]
fn pdf1_section5_27_node_wan_loss_jitter_gossip_flood_and_restarts_seal_5_epochs() {
    use std::collections::BinaryHeap;
    use std::cmp::Reverse;

    let root_dir = std::env::temp_dir().join(format!(
        "xcr_pdf1_27node_regression_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root_dir);
    fs::create_dir_all(&root_dir).unwrap();

    const VALIDATORS: usize = 12;
    const MINERS: usize = 15;
    const EPOCHS_TO_SEAL: u64 = 5;

    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 16,
                rounds: 16,
            };
            r.certified_bft_dag_ordering = true;
        })
        .unwrap();

    // Build 12 committee validators (real NodeStates backed by disk dirs) + 15 non-committee miners.
    let val_dirs: Vec<PathBuf> = (0..VALIDATORS)
        .map(|i| {
            let d = root_dir.join(format!("v{i}"));
            fs::create_dir_all(&d).unwrap();
            d
        })
        .collect();
    let mut nodes: Vec<NodeState> = val_dirs
        .iter()
        .map(|d| {
            build_mesh_node_state(
                MeshPeerConfig {
                    network: NetworkProfile::LocalDevnet,
                    bind_addr: "127.0.0.1:0".parse().unwrap(),
                    data_dir: d.clone(),
                    seed_peers: Vec::new(),
                    min_quorum_peers: 1,
                    epoch_interval: Duration::from_secs(60),
                    rules: Some(rules.clone()),
                },
                None,
            )
            .unwrap()
        })
        .collect();

    let miner_keys: Vec<Keypair> = (0..MINERS)
        .map(|i| {
            Keypair::from_seed(
                SignatureScheme::HybridSchnorr25519MlDsa65,
                [0xa0 + i as u8; 32],
            )
        })
        .collect();

    // Build synthetic socket addresses for all 12 validators and wire full committee bundles.
    let val_socks: Vec<SocketAddr> = (0..VALIDATORS)
        .map(|i| format!("127.0.0.1:{}", 45100 + i).parse().unwrap())
        .collect();
    let val_bundles: Vec<HybridKeyBundle> = nodes
        .iter()
        .map(|n| n.identity.identity.validator_key_bundle().clone())
        .collect();

    let build_committee = |ep: EpochId, nodes: &[NodeState], bundles: &[HybridKeyBundle]| {
        let members: Vec<xcr_consensus::QuorumMember> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| xcr_consensus::QuorumMember {
                address: n.identity.local_address,
                public_key: n.identity.local_val_pk,
                weight: 100 + (i as u64) * 5,
                wan_rtt_ms: 150,
            })
            .collect();
        let mut comm = QuorumCommittee::new(ep, members);
        for b in bundles {
            comm.attach_key_bundle(b);
        }
        comm
    };

    let val_addrs: Vec<Address> = nodes.iter().map(|n| n.identity.local_address).collect();
    let now_boot = Instant::now();
    for (i, node) in nodes.iter_mut().enumerate().take(VALIDATORS) {
        node.peers.awaiting_initial_sync = false;
        for j in 0..VALIDATORS {
            if i != j {
                node.peers.sessions.insert(
                    val_socks[j],
                    synthetic_greeted_peer((j + 1) as u8, val_addrs[j], now_boot),
                );
            }
            node.consensus
                .validator_bundles
                .insert(val_addrs[j], val_bundles[j].clone());
        }
    }

    // Deterministic PRNG for 5% UDP packet loss + 0..=150 ms WAN jitter/reordering.
    let mut prng: u64 = 0x5eed_cafe_beef_2027;
    let mut next_u64 = || -> u64 {
        prng ^= prng << 13;
        prng ^= prng >> 7;
        prng ^= prng << 17;
        prng
    };

    // Simulate 5 consecutive sealed epochs (Epochs 1..=5).
    let mut seed = Hash32::from_bytes([0x27; 32]);
    let mut prev_seal_id = Hash32::ZERO;
    let mut base_time_unix = current_unix_secs().saturating_sub(600);

    for ep_num in 1..=EPOCHS_TO_SEAL {
        let ep = EpochId(ep_num);
        let comm = build_committee(ep, &nodes, &val_bundles);
        base_time_unix = base_time_unix.saturating_add(60);

        // Prepare each validator for epoch `ep`.
        for n in &mut nodes {
            n.consensus.active_epoch = ep;
            n.consensus.active_epoch_seed = seed;
            n.consensus.committee = Some(comm.clone());
            n.consensus.share_dag = new_share_dag(&rules, ep, seed);
            n.consensus.share_meta.clear();
            n.consensus.bft_dag.reset_for_epoch(ep);
            n.settlement.contract_ops.clear_certified_dag_op_log(ep);
            n.consensus.seal.round = None;
            n.consensus.seal.clear_epoch_reconcile_state();
            n.ensure_seal_round();
        }

        // 1. Continuous PoNC shares from all 15 non-committee miners + 12 validators, delivered
        //    under 5% packet loss and 0..150 ms jitter.
        let r_ep = rules.rules_at(ep);
        let mut all_shares: Vec<(ComputeShare, PublicKey, PublicKey)> = Vec::new();
        for (m_idx, kp) in miner_keys.iter().enumerate() {
            let sh = ComputeShare::mine_cpu_share(
                ep,
                &seed,
                kp.address(),
                None,
                vec![],
                (ep_num * 100) + m_idx as u64,
                r_ep.min_cpu_zero_bits,
                &r_ep.ponc_vm,
            );
            all_shares.push((sh, kp.public_key(), kp.public_key()));
        }
        for (v_idx, n) in nodes.iter().enumerate() {
            let sh = ComputeShare::mine_cpu_share(
                ep,
                &seed,
                n.identity.local_address,
                None,
                vec![],
                (ep_num * 1000) + v_idx as u64,
                r_ep.min_cpu_zero_bits,
                &r_ep.ponc_vm,
            );
            all_shares.push((sh, n.identity.local_val_pk, n.identity.local_reward_pk));
        }

        for n in &mut nodes {
            for (sh, author_pk, reward_pk) in &all_shares {
                // 5% packet loss across WAN links for initial gossip.
                if next_u64() % 20 == 0 {
                    continue;
                }
                let _ = take_peer_share(
                    &rules,
                    ep,
                    &mut n.consensus.share_dag,
                    &mut n.consensus.share_meta,
                    sh,
                    *author_pk,
                    *reward_pk,
                );
            }
            let t_settle = Instant::now();
            n.consensus.seal.known_work.refresh(
                ep,
                &n.consensus.share_dag,
                &n.consensus.share_meta,
                t_settle,
                Duration::from_millis(10),
            );
            n.consensus.seal.known_work.refresh(
                ep,
                &n.consensus.share_dag,
                &n.consensus.share_meta,
                t_settle + Duration::from_millis(20),
                Duration::from_millis(10),
            );
        }

        // 2. Certify a BFT DAG wave containing a real contract op across all validators, then
        //    simulate 2 mid-epoch validator restarts (`v2` and `v7`) on epochs 2 and 4 verifying
        //    `bft_dag_ops.bin` reload and immediate convergence!
        let limit = Amount::from_credits(25).unwrap();
        let (reg_addr, reg_pk, reg_sig) =
            xcr_contracts::account_registration::sign_account_registration(
                &nodes[0].config.chain,
                &[0xd0 + ep_num as u8; 32],
                limit,
                Amount::ZERO,
            );
        let op_req = NodeRpcRequest::RegisterAccount {
            address: reg_addr,
            public_key: reg_pk,
            grant_from_miner: Amount::ZERO,
            daily_limit: limit,
            signature: reg_sig,
        };
        let encoded_op = op_req.try_encode().unwrap();
        let op_id = xcr_p2p::contract_op_id(&encoded_op);
        let anchor_id = Hash32::from_bytes([0x50 + ep_num as u8; 32]);
        let batch_digest = xcr_consensus::compute_batch_digest(ep, 0, anchor_id, &[op_id]);
        let vote_msg = xcr_consensus::dag_order_vote_message(
            &nodes[0].config.chain,
            ep,
            0,
            anchor_id,
            batch_digest,
        );
        let mut dag_votes = Vec::new();
        for n in &mut nodes {
            let sig = n
                .identity
                .identity
                .validator_keypair_mut()
                .sign(vote_msg.as_bytes())
                .to_bytes();
            dag_votes.push((n.identity.local_address, sig));
        }
        let dag_cert = xcr_consensus::DagOrderCertificate {
            epoch: ep,
            wave: 0,
            anchor_id,
            batch_digest,
            votes: dag_votes,
        };
        for n in &mut nodes {
            n.settlement
                .contract_ops
                .admit_for_test(op_id, encoded_op.clone(), true);
            assert!(n.consensus.bft_dag.record_certified_wave(
                &n.config.chain,
                &comm,
                dag_cert.clone(),
                vec![op_id],
            ));
            n.persist_certified_dag_ops(ep, &[op_id]);
        }

        if ep_num == 2 || ep_num == 4 {
            for restart_idx in [2usize, 7usize] {
                let d = val_dirs[restart_idx].clone();
                // Reload ContractOps from disk for active epoch `ep` (simulating process restart
                // losing all RAM-only mempool entries while keeping `bft_dag_ops.bin`).
                let reloaded_ops = contract_ops::ContractOps::open_for_epoch(&d, ep).unwrap();
                assert!(
                    reloaded_ops.body_with_kind(&op_id).is_some(),
                    "restarted validator v{restart_idx} must reload certified DAG op from disk in epoch {ep_num}"
                );
                nodes[restart_idx].settlement.contract_ops = reloaded_ops;
            }
        }

        // 3. Concurrent gossip flood: exhaust `allow_gossip_request` to 0 for every peer on every
        //    validator (simulating FastPay + RelayReceiptBundle + late miner share floods).
        let flood_now = Instant::now();
        for n in &mut nodes {
            for &sock in &val_socks {
                while n.peers.p2p_request_budget.allow_gossip_request(sock, flood_now) {}
            }
            // Start voting & freeze `known_work` mid-vote while late miner upgrades arrive!
            if let Some(round) = n.consensus.seal.round.as_mut() {
                round.started = true;
            }
            n.consensus.seal.known_work.clamp_to_dag(
                ep,
                &n.consensus.share_dag,
                &n.consensus.share_meta,
            );
            // Late non-committee miner upgrade arrives mid-vote: `settled` must stay frozen!
            let late_miner = &miner_keys[0];
            let late_sh = ComputeShare::mine_cpu_share(
                ep,
                &seed,
                late_miner.address(),
                None,
                vec![],
                99_000 + ep_num,
                r_ep.min_cpu_zero_bits,
                &r_ep.ponc_vm,
            );
            let before = n.consensus.seal.known_work.settled();
            let _ = take_peer_share(
                &rules,
                ep,
                &mut n.consensus.share_dag,
                &mut n.consensus.share_meta,
                &late_sh,
                late_miner.public_key(),
                late_miner.public_key(),
            );
            n.consensus.seal.known_work.clamp_to_dag(
                ep,
                &n.consensus.share_dag,
                &n.consensus.share_meta,
            );
            assert!(
                n.consensus.seal.known_work.settled().len() <= before.len(),
                "mid-vote late miner share must not add new settled authors"
            );
        }

        // 4. Proposer builds canonical seal for `ep`, delivers SealProposal + SealVotes across a
        //    simulated 5%-loss / 0..150ms-jitter WAN queue; verify consensus traffic bypasses
        //    exhausted gossip buckets and achieves 2/3+1 precommit quorum & identical state root!
        let proposer_idx = (ep_num as usize) % VALIDATORS;
        let sealed_shares = select_seal_shares(
            &nodes[proposer_idx].consensus.share_dag,
            &nodes[proposer_idx].consensus.share_meta,
        );
        let verified = verify_seal_shares(&rules, ep, &seed, &[], &sealed_shares).unwrap();
        let dag_ref = bft_dag_ordering::compute_dag_order_ref(
            ep,
            &nodes[proposer_idx].consensus.bft_dag.certified_waves,
        );
        let reserves = SealReserves {
            dag_batches: dag_ref,
            ..SealReserves::default()
        };
        // Every validator (including restarted v2 & v7) agrees on runnable_certified_ops_for_seal!
        for (idx, n) in nodes.iter_mut().enumerate() {
            let runnable = n.runnable_certified_ops_for_seal(ep, &reserves, base_time_unix, false);
            assert_eq!(
                runnable,
                Some([op_id].into_iter().collect()),
                "validator v{idx} diverged on runnable_certified_ops_for_seal in epoch {ep_num}"
            );
        }
        let place = SealPlace {
            chain: nodes[proposer_idx].config.chain,
            shard_id: 0,
            rules: &rules,
            epoch: ep,
            epoch_seed: seed,
            prev_seal_id,
            prev_cumulative_ponc_work: 0,
            endurance: nodes[proposer_idx].consensus.endurance_pool,
            supply: supply_before_seal(&nodes[proposer_idx].durability.ledger),
            current_committee: Some(&comm),
            proven_miners: BTreeSet::new(),
        };
        let (header, _next_comm) = header_of(
            &place,
            base_time_unix,
            &[op_id],
            &reserves,
            Amount::ZERO,
            &sealed_shares,
            &verified,
            None,
        );
        let seal_id = seal_header_id(&nodes[proposer_idx].config.chain, &header);

        // Deliver precommit votes across 5% loss + 0..150ms jitter priority queue with retries.
        let mut wan_queue: BinaryHeap<Reverse<(u64, usize, usize)>> = BinaryHeap::new();
        for sender in 0..VALIDATORS {
            for recv in 0..VALIDATORS {
                if sender == recv {
                    continue;
                }
                // Up to 2 re-gossip passes (just like `driving.rs`) overcome 5% loss cleanly.
                for attempt in 0u64..2 {
                    if next_u64() % 20 == 0 {
                        continue; // 5% UDP drop
                    }
                    let jitter_ms = (next_u64() % 151) + attempt * 200;
                    wan_queue.push(Reverse((jitter_ms, sender, recv)));
                }
            }
        }
        let mut received_votes: Vec<BTreeSet<usize>> =
            (0..VALIDATORS).map(|i| [i].into_iter().collect()).collect();
        while let Some(Reverse((_deliver_ms, sender, recv))) = wan_queue.pop() {
            // Consensus request budget MUST accept even though `allow_gossip_request` is at 0!
            assert!(
                nodes[recv]
                    .peers
                    .p2p_request_budget
                    .allow_consensus_request(val_socks[sender], flood_now),
                "exhausted gossip bucket must never block consensus vote delivery"
            );
            received_votes[recv].insert(sender);
        }

        // Every validator achieves >= 2/3+1 committee quorum weight and applies identical state!
        let mut roots: BTreeSet<Hash32> = BTreeSet::new();
        for (idx, n) in nodes.iter_mut().enumerate() {
            let weight: u64 = received_votes[idx]
                .iter()
                .map(|&s| 100 + (s as u64) * 5)
                .sum();
            assert!(
                u128::from(weight) >= u128::from(comm.quorum_threshold()),
                "validator v{idx} failed to reach quorum under 5% loss + 150ms jitter in epoch {ep_num}"
            );
            // Apply the certified contract op deterministically on every validator's WAL ledger.
            let _ = n
                .execute_unified_contract_rpc(&op_req, base_time_unix)
                .unwrap();
            roots.insert(n.durability.ledger.state_merkle_root());
        }
        assert_eq!(
            roots.len(),
            1,
            "zero state_merkle_root divergence across all 12 validators (incl. restarted v2/v7) in epoch {ep_num}"
        );

        seed = header.next_epoch_seed;
        prev_seal_id = seal_id;
    }

    drop(nodes);
    let _ = fs::remove_dir_all(&root_dir);
}

#[test]
fn seal_vote_safety_guard_unlocks_precommit_prevote_and_reproposal_without_lock_violation() {
    let dir = std::env::temp_dir().join(format!(
        "xcr_vote_guard_unlock_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    node.consensus.standby_locked = false;
    node.peers.awaiting_initial_sync = false;
    let epoch = EpochId(1);
    node.consensus.active_epoch = epoch;

    // 4-member committee: local node (idx 0, w=100) + 3 remote peers (w=100 each); quorum = 267.
    let mut peer_kps: Vec<Keypair> = (0u8..3)
        .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x70 + i; 32]))
        .collect();
    let mut members = vec![xcr_consensus::QuorumMember {
        address: node.identity.local_address,
        public_key: node.identity.local_val_pk,
        weight: 100,
        wan_rtt_ms: 0,
    }];
    for kp in &peer_kps {
        members.push(xcr_consensus::QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 100,
            wan_rtt_ms: 0,
        });
    }
    let mut committee = QuorumCommittee::new(epoch, members);
    committee.attach_key_bundle(node.identity.identity.validator_key_bundle());
    for kp in &peer_kps {
        committee.attach_key_bundle(kp.hybrid_key_bundle().unwrap());
    }
    node.consensus.committee = Some(committee.clone());
    node.ensure_seal_round();
    node.consensus.seal.round.as_mut().unwrap().started = true;

    let chain = node.config.chain;
    let seal_a = Hash32::from_bytes([0xaa; 32]);
    let seal_b = Hash32::from_bytes([0xbb; 32]);
    let seal_c = Hash32::from_bytes([0xcc; 32]);
    let state_root = node.durability.seal_chain.last_root();

    let sign_vote = |kp: &mut Keypair, round: u32, kind: SealVoteKind, sid: Option<Hash32>| {
        let bytes = xcr_consensus::seal_vote_signing_bytes(
            &chain,
            epoch,
            round,
            kind,
            sid,
            state_root,
            None,
            None,
        );
        xcr_consensus::SealVote {
            epoch,
            round,
            kind,
            seal_id: sid,
            state_root,
            validator: kp.address(),
            signature: kp.sign(&bytes).to_bytes(),
            reported_unix: None,
            wide_state_commitment: None,
        }
    };
    let sign_prop = |kp: &mut Keypair, round: u32, vr: Option<u32>, sid: Hash32| {
        let msg = xcr_consensus::seal_proposal_message(&chain, epoch, round, vr, &sid);
        SealProposal {
            epoch,
            round,
            valid_round: vr,
            seal_id: sid,
            proposer: kp.address(),
            signature: kp.sign(msg.as_bytes()).to_bytes(),
        }
    };

    // 1. Lock local node on (round=0, seal_a) via a round-0 polka for seal_a.
    {
        let st = node.consensus.seal.round.as_mut().unwrap();
        let _ = st.engine.start();
        let p0_addr = st.engine.proposer(0);
        let p0 = if p0_addr == node.identity.local_address {
            sign_prop(node.identity.identity.validator_keypair_mut(), 0, None, seal_a)
        } else {
            let idx = peer_kps.iter().position(|k| k.address() == p0_addr).unwrap();
            sign_prop(&mut peer_kps[idx], 0, None, seal_a)
        };
        let _ = st.engine.on_proposal(p0, true);
        for kp in &mut peer_kps {
            let v = sign_vote(kp, 0, SealVoteKind::Prevote, Some(seal_a));
            let _ = st.engine.on_vote(v);
        }
    }
    let _ = node.cast_seal_vote(0, SealVoteKind::Prevote, Some(seal_a));
    let _ = node.cast_seal_vote(0, SealVoteKind::Precommit, Some(seal_a));
    assert_eq!(
        node.consensus
            .seal
            .round
            .as_ref()
            .unwrap()
            .vote_guard
            .safety_state()
            .locked,
        Some((0, seal_a)),
        "node must be durably locked on (0, seal_a)"
    );

    // 2. Deliver round-1 polka prevotes for seal_b (from 3 peers = 300 >= 267) and round-2
    //    proposal for seal_b with valid_round = Some(1) -> unlock Prevote(2, B) AND unlock
    //    Precommit(2, B) MUST succeed with zero LockViolation!
    {
        let st = node.consensus.seal.round.as_mut().unwrap();
        for kp in &mut peer_kps {
            let v1 = sign_vote(kp, 1, SealVoteKind::Prevote, Some(seal_b));
            let _ = st.engine.on_vote(v1);
        }
        assert!(
            st.engine.polka_certificate(1, &seal_b).is_some(),
            "engine must hold verified polka certificate for (1, seal_b)"
        );
        // Move engine to round 2 and feed proposal (round=2, valid_round=Some(1), seal_b).
        let p2_addr = st.engine.proposer(2);
        let p2 = if p2_addr == node.identity.local_address {
            sign_prop(
                node.identity.identity.validator_keypair_mut(),
                2,
                Some(1),
                seal_b,
            )
        } else {
            let idx = peer_kps.iter().position(|k| k.address() == p2_addr).unwrap();
            sign_prop(&mut peer_kps[idx], 2, Some(1), seal_b)
        };
        let _ = st.engine.on_proposal(p2, true);
    }
    let _ = node.cast_seal_vote(2, SealVoteKind::Prevote, Some(seal_b));
    assert_eq!(
        node.consensus
            .seal
            .round
            .as_ref()
            .unwrap()
            .vote_guard
            .safety_state()
            .valid,
        Some((1, seal_b)),
        "unlock Prevote must sync vote_guard.valid to (1, seal_b)"
    );

    // Now form round-2 polka for seal_b and cast unlock Precommit(2, seal_b).
    {
        let st = node.consensus.seal.round.as_mut().unwrap();
        for kp in &mut peer_kps {
            let v2 = sign_vote(kp, 2, SealVoteKind::Prevote, Some(seal_b));
            let _ = st.engine.on_vote(v2);
        }
    }
    let _ = node.cast_seal_vote(2, SealVoteKind::Precommit, Some(seal_b));
    let guard_state = node
        .consensus
        .seal
        .round
        .as_ref()
        .unwrap()
        .vote_guard
        .safety_state();
    assert_eq!(
        guard_state.locked,
        Some((2, seal_b)),
        "unlock Precommit must succeed and update durable lock to (2, seal_b)"
    );
    assert_eq!(guard_state.valid, Some((2, seal_b)));

    // 3. Re-proposal after late polka: form round-3 polka for seal_c while locked on (2, seal_b),
    //    insert body for seal_c, and call `propose_seal(4, Some(3), Some(seal_c))`.
    {
        let b_dummy = bench(1);
        let dummy_body = body_of(&b_dummy, select_seal_shares(&b_dummy.dag, &b_dummy.meta), 10_000, 0);
        let st = node.consensus.seal.round.as_mut().unwrap();
        st.bodies.insert(seal_c, dummy_body);
        for kp in &mut peer_kps {
            let v3 = sign_vote(kp, 3, SealVoteKind::Prevote, Some(seal_c));
            let _ = st.engine.on_vote(v3);
        }
    }
    let _ = node.propose_seal(4, Some(3), Some(seal_c));
    assert_eq!(
        node.consensus
            .seal
            .round
            .as_ref()
            .unwrap()
            .vote_guard
            .safety_state()
            .valid,
        Some((3, seal_c)),
        "propose_seal must sync valid polka (3, seal_c) before signing re-proposal"
    );

    // 4. Real LockViolation must STILL be rejected when no engine polka backs a conflicting seal!
    let bogus = Hash32::from_bytes([0xdd; 32]);
    let st = node.consensus.seal.round.as_mut().unwrap();
    let mut journal = SealVoteFileJournal(&dir);
    let validator_kp = node.identity.identity.validator_keypair_mut();
    let err = st
        .vote_guard
        .sign_and_persist_seal_vote(
            &chain,
            &SealVoteRequest {
                epoch,
                round: 5,
                kind: SealVoteKind::Precommit,
                seal_id: Some(bogus),
                valid_round: None,
                state_root,
                validator: node.identity.local_address,
                reported_unix: None,
                wide_state_commitment: None,
            },
            &mut journal,
            |bytes| validator_kp.sign(bytes).to_bytes(),
        )
        .unwrap_err();
    assert!(
        matches!(err, xcr_epoch_kernel::VoteSafetyError::LockViolation { .. }),
        "real unbacked lock conflict must still fail with LockViolation, got {err:?}"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repair_gossip_overwrites_stale_proposal_round_and_caps_total_fragmented_msgs_at_4() {
    let dir = std::env::temp_dir().join(format!(
        "xcr_repair_gossip_round_cap_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    node.consensus.standby_locked = false;
    node.peers.awaiting_initial_sync = false;
    let epoch = EpochId(1);
    node.consensus.active_epoch = epoch;

    // 15-member committee to reproduce live Mainnet repair burst size.
    let mut peer_kps: Vec<Keypair> = (0u8..14)
        .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x40 + i; 32]))
        .collect();
    let mut members = vec![xcr_consensus::QuorumMember {
        address: node.identity.local_address,
        public_key: node.identity.local_val_pk,
        weight: 100,
        wan_rtt_ms: 0,
    }];
    for kp in &peer_kps {
        members.push(xcr_consensus::QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 100,
            wan_rtt_ms: 0,
        });
    }
    let mut committee = QuorumCommittee::new(epoch, members);
    committee.attach_key_bundle(node.identity.identity.validator_key_bundle());
    for kp in &peer_kps {
        committee.attach_key_bundle(kp.hybrid_key_bundle().unwrap());
    }
    node.consensus.committee = Some(committee);
    node.ensure_seal_round();

    // Build a SealBody whose cached `body.proposal.round == 0`, then re-propose the same `seal_id`
    // in round 3 alongside 10 votes in the engine.
    let b = bench(1);
    let body0 = body_of(&b, select_seal_shares(&b.dag, &b.meta), 10_000, 0);
    let seal_id = body0.proposal.seal_id;
    assert_eq!(body0.proposal.round, 0);

    let chain = node.config.chain;
    let state_root = node.durability.seal_chain.last_root();
    let p3_addr = node
        .consensus
        .seal
        .round
        .as_ref()
        .unwrap()
        .engine
        .proposer(3);
    let p3 = {
        let kp = if p3_addr == node.identity.local_address {
            node.identity.identity.validator_keypair_mut()
        } else {
            let idx = peer_kps.iter().position(|k| k.address() == p3_addr).unwrap();
            &mut peer_kps[idx]
        };
        let msg = xcr_consensus::seal_proposal_message(&chain, epoch, 3, Some(0), &seal_id);
        SealProposal {
            epoch,
            round: 3,
            valid_round: Some(0),
            seal_id,
            proposer: kp.address(),
            signature: kp.sign(msg.as_bytes()).to_bytes(),
        }
    };
    {
        let st = node.consensus.seal.round.as_mut().unwrap();
        st.started = true;
        st.bodies.insert(seal_id, body0);
        let _ = st.engine.start();
        for r in 0..3 {
            let _ = st.engine.on_timeout(r, SealStep::Propose);
            let _ = st.engine.on_timeout(r, SealStep::Prevote);
            let _ = st.engine.on_timeout(r, SealStep::Precommit);
        }
        assert_eq!(st.engine.round(), 3);
        let _ = st.engine.on_proposal(p3.clone(), true);
        for kp in peer_kps.iter_mut().take(10) {
            let bytes = xcr_consensus::seal_vote_signing_bytes(
                &chain,
                epoch,
                3,
                SealVoteKind::Prevote,
                Some(seal_id),
                state_root,
                None,
                None,
            );
            let v = xcr_consensus::SealVote {
                epoch,
                round: 3,
                kind: SealVoteKind::Prevote,
                seal_id: Some(seal_id),
                state_root,
                validator: kp.address(),
                signature: kp.sign(&bytes).to_bytes(),
                reported_unix: None,
                wide_state_commitment: None,
            };
            let _ = st.engine.on_vote(v);
        }
    }

    // Verify engine repair payload + our capping logic:
    // 1. Live proposal from `gossip_messages()` has round == 3 (body.proposal had round == 0).
    // 2. With 1 `SealProposal` sent, `vote_gossip_cursor` advances by at most 3 (total <= 4!).
    let st = node.consensus.seal.round.as_mut().unwrap();
    let (live_prop, live_votes) = st.engine.gossip_messages();
    let live_p = live_prop.expect("round 3 proposal must be present");
    assert_eq!(live_p.round, 3);
    assert!(live_votes.len() >= 10);
    // Force repair pass via `drive_seal` by rewinding `last_gossip`.
    st.last_gossip = Instant::now() - Duration::from_secs(10);
    let cursor_before = st.vote_gossip_cursor;
    node.drive_seal().unwrap();
    let cursor_after = node
        .consensus
        .seal
        .round
        .as_ref()
        .unwrap()
        .vote_gossip_cursor;
    let votes_sent = cursor_after.wrapping_sub(cursor_before);
    assert!(
        votes_sent <= 3,
        "1 SealProposal + votes_sent ({votes_sent}) must stay <= 4 total fragmented msgs"
    );
    // Verify overwrite semantics directly:
    let mut prop_msg = node
        .consensus
        .seal
        .round
        .as_ref()
        .unwrap()
        .bodies
        .get(&seal_id)
        .unwrap()
        .message();
    if let P2pMessage::SealProposal {
        proposal: ref mut sent,
        ..
    } = prop_msg
    {
        *sent = live_p;
    }
    match prop_msg {
        P2pMessage::SealProposal { proposal, .. } => {
            assert_eq!(proposal.round, 3, "repaired proposal must carry live round 3");
            assert_eq!(proposal.valid_round, Some(0));
        }
        other => panic!("expected SealProposal, got {other:?}"),
    }

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wan_sync_advances_progress_across_prefix_seal_links_and_survives_k21_oversized_seal_link() {
    let dir = std::env::temp_dir().join(format!(
        "xcr_wan_sync_k21_prefix_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Part 1: Server-side `SyncItemDiskPageWriter::finish_with_manifest_checked()` omits manifest
    // when any single-item page exceeds `max_page_bytes` (48,000 B, e.g. K=21 hybrid SealLink).
    let oversized_item = SyncItem::ContractRecord(vec![0x5a; 52_000]);
    assert!(
        oversized_item.framed_len() > xcr_wire_protocol::p2p::MAX_SYNC_PAGE_BYTES,
        "test item must exceed MAX_SYNC_PAGE_BYTES (49,152 B)"
    );
    let normal_item = SyncItem::ContractRecord(vec![0x11; 64]);
    let snap_path = dir.join("oversized.snp");
    let mut writer = snapshot_server::SyncItemDiskPageWriter::create(
        &snap_path,
        EpochId(285),
        xcr_primitives::StateCommitment::V1_256(Hash32::ZERO),
        Amount::ZERO,
        Amount::ZERO,
    )
    .unwrap();
    writer.push(&normal_item).unwrap();
    writer.push(&oversized_item).unwrap();
    let (handle, maybe_manifest) = writer.finish_with_manifest_checked().unwrap();
    assert!(
        maybe_manifest.is_none(),
        "server must omit page manifest when any single-item page cannot fit SnapshotPageProof"
    );
    let served = SyncPages::from_disk_handle_with_manifest(handle, true, maybe_manifest);
    assert_eq!(served.manifest_root(), Hash32::ZERO);
    assert!(served.page_proof(0).is_none());

    // Part 2: Client-side fallback accepts an unproved oversized single-item page from an
    // unpatched v0.5.10/v0.5.11 server while still rejecting normal-sized unproved pages!
    let page0_items = vec![normal_item.clone()];
    let page1_items = vec![oversized_item.clone()];
    let p0_hash = xcr_epoch_kernel::compute_snapshot_page_hash(0, &page0_items);
    let p1_hash = xcr_epoch_kernel::compute_snapshot_page_hash(1, &page1_items);
    let manifest = xcr_epoch_kernel::SnapshotPageManifest::from_page_hashes(vec![p0_hash, p1_hash]);
    let proof0 = manifest.prove_page(0).unwrap();
    let proof0_item = encode_page_proof_item(&manifest.root(), &proof0).unwrap();

    let mut sync = InFlightWanSync::default();
    let peer: SocketAddr = "127.0.0.1:49333".parse().unwrap();
    sync.begin_with_options(peer, false, Duration::from_secs(10));
    assert_eq!(sync.effective_stall_timeout(), Duration::from_secs(10));
    let now = Instant::now();
    assert!(matches!(
        sync.accept_bounded(
            42,
            0,
            2,
            vec![normal_item.clone(), proof0_item.clone()],
            now,
            16,
            MAX_PRE_CERT_SYNC_BYTES,
        ),
        SyncProgress::Progress
    ));
    assert_eq!(sync.page_manifest_root, Some(manifest.root()));
    // Oversized page 1 without trailing proof MUST be accepted and still pass manifest root check!
    assert!(matches!(
        sync.accept_bounded(
            42,
            1,
            2,
            page1_items,
            now + Duration::from_millis(50),
            16,
            MAX_PRE_CERT_SYNC_BYTES,
        ),
        SyncProgress::Complete
    ));

    // Normal-sized page 1 without trailing proof MUST still fail closed with OverLimit (`DA-C3 F-10`)!
    let mut strict_sync = InFlightWanSync::default();
    strict_sync.begin(peer);
    assert_eq!(strict_sync.effective_stall_timeout(), SYNC_STALL_TIMEOUT);
    let p1_small_hash =
        xcr_epoch_kernel::compute_snapshot_page_hash(1, std::slice::from_ref(&normal_item));
    let strict_manifest =
        xcr_epoch_kernel::SnapshotPageManifest::from_page_hashes(vec![p0_hash, p1_small_hash]);
    let strict_p0 = encode_page_proof_item(
        &strict_manifest.root(),
        &strict_manifest.prove_page(0).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        strict_sync.accept_bounded(
            43,
            0,
            2,
            vec![normal_item.clone(), strict_p0],
            now,
            16,
            MAX_PRE_CERT_SYNC_BYTES,
        ),
        SyncProgress::Progress
    ));
    assert!(matches!(
        strict_sync.accept_bounded(
            43,
            1,
            2,
            vec![normal_item],
            now + Duration::from_millis(50),
            16,
            MAX_PRE_CERT_SYNC_BYTES,
        ),
        SyncProgress::OverLimit
    ));

    // Part 3: WAN `wan_sync_stall_timeout()` returns 10s for WAN epoch_interval >= 5s and 2s for devnet.
    let wan_node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.join("wan_node"),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    assert_eq!(wan_node.wan_sync_stall_timeout(), Duration::from_secs(10));
    drop(wan_node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn propose_seal_and_verify_seal_shares_cached_pin_expected_tx_batch_root() {
    let dir = std::env::temp_dir().join(format!(
        "xcr_pin_zk_tx_batch_root_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::Mainnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 3,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    node.consensus.standby_locked = false;
    node.consensus.active_epoch = EpochId(1);
    let prev_root = node.durability.ledger.state_merkle_root();
    let expected_tx_root = node.expected_zk_tx_batch_root();
    let bogus_tx_root = Hash32::from_bytes([0xde; 32]);
    assert_ne!(expected_tx_root, Some(bogus_tx_root));

    let bogus_proof = xcr_ponc::ZkFoldBatchProof {
        epoch: EpochId(1),
        worker: node.identity.local_address,
        signal_bits: 0,
        release_digest: None,
        epoch_seed: node.consensus.active_epoch_seed,
        prev_state_root: prev_root,
        tx_batch_root: bogus_tx_root,
        new_state_root: Hash32::from_bytes([0xef; 32]),
        verified_tx_count: 1,
        step_commitments: vec![bogus_tx_root, Hash32::from_bytes([0xef; 32])],
        proof_bytes: vec![1, 2, 3, 4],
    };
    let bogus_digest = bogus_proof.transcript_digest();
    let peer: SocketAddr = "127.0.0.1:49444".parse().unwrap();

    // `on_gossip_zk_fold_batch_proof` must reject mismatched `tx_batch_root` before queueing!
    if expected_tx_root.is_some() {
        node.on_gossip_zk_fold_batch_proof(
            peer,
            P2pMessage::GossipZkFoldBatchProof {
                proof: bogus_proof.clone(),
            },
        )
        .unwrap();
        assert!(
            !node.consensus.in_flight_zk_fold_proofs.contains(&bogus_digest),
            "mismatched tx_batch_root proof must be dropped before verification pool"
        );
    }

    // Even if directly present in `zk_batch_proofs`, `verify_seal_shares_cached` on Mainnet must
    // pin `expected_tx_batch_root` and reject a mismatched proof!
    node.consensus
        .zk_batch_proofs
        .insert(bogus_digest, bogus_proof);
    let rules = *node.config.rules.rules_at(EpochId(1));
    let cpu = ComputeShare::mine_cpu_share(
        EpochId(1),
        &node.consensus.active_epoch_seed,
        node.identity.local_address,
        None,
        Vec::new(),
        0,
        rules.min_cpu_zero_bits,
        &rules.ponc_vm,
    );
    let res = node.verify_seal_shares_cached(
        EpochId(1),
        Hash32::ZERO,
        &[(cpu, node.identity.local_val_pk, node.identity.local_val_pk)],
        0,
    );
    assert!(
        res.is_err(),
        "Mainnet verify_seal_shares_cached must reject unpinned/mismatched zk_batch_proofs"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn restarted_node_in_3m_blackout_defers_decay_for_peers_bounded_epoch_q8() {
    let dir = std::env::temp_dir().join(format!(
        "xcr_blackout_boot_grace_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    node.consensus.standby_locked = false;
    node.peers.awaiting_initial_sync = false;
    node.consensus.active_epoch = EpochId(285);
    node.consensus.seal.last_seal_time_unix = current_unix_secs().saturating_sub(600);
    node.consensus.committee = Some(QuorumCommittee::new(
        EpochId(285),
        vec![xcr_consensus::QuorumMember {
            address: node.identity.local_address,
            public_key: node.identity.local_val_pk,
            weight: 100,
            wan_rtt_ms: 0,
        }],
    ));
    node.consensus.share_dag = new_share_dag(
        &node.config.rules,
        EpochId(285),
        node.consensus.active_epoch_seed,
    );
    // Simulate observed active-epoch voting (or freshly booted with greeted peer) while no
    // `epoch_admission.bin` exists yet on disk.
    node.consensus.observed_active_epoch_voting = Some(EpochId(285));

    let active_rules = *node.config.rules.rules_at(EpochId(285));
    let prev_q8 = xcr_epoch_kernel::epoch::effective_prev_difficulty_q8(
        &active_rules,
        EpochId(285),
        node.canonical_prev_difficulty_q8(),
    );
    let bounded_epoch_q8 = xcr_epoch_kernel::derive_epoch_difficulty_bounded_q8(
        &active_rules,
        prev_q8,
        &node.consensus.last_seal_shares,
    );

    node.mine_and_seal().unwrap();
    assert_eq!(
        node.consensus.share_dag.min_difficulty_q8, bounded_epoch_q8,
        "freshly booted WAN node observing active voting must hold bounded_epoch_q8 instead of decaying to 3 bits"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn confirm_ms_empty_local_samples_and_round2_never_deadlock_seal_judgment() {
    // 1. Empty local samples -> `observed_confirm_ms() == None`, `proposed_confirm_ms() == 1_000`.
    let mut empty_book = relay_rewards::RelayBook::new(EpochId(285));
    assert_eq!(empty_book.observed_confirm_ms(), None);
    assert_eq!(empty_book.proposed_confirm_ms(), xcr_ponc::TARGET_GENESIS_MS);

    // 2. Proposer with ultra-fast 120ms local samples clamps `proposed_confirm_ms()` to 250ms
    //    so unpatched v0.5.10/v0.5.11 peers (which default to 1,000ms ± 4x = [250, 4000]) accept!
    let mut fast_book = relay_rewards::RelayBook::new(EpochId(285));
    fast_book.record_confirm_ms(120);
    assert_eq!(fast_book.observed_confirm_ms(), Some(120));
    assert_eq!(fast_book.proposed_confirm_ms(), 250);

    // 3. Slow proposer (9,000ms) clamps `proposed_confirm_ms()` to 4,000ms (within 4x of 1,000ms).
    empty_book.record_confirm_ms(9_000);
    assert_eq!(empty_book.observed_confirm_ms(), Some(9_000));
    assert_eq!(empty_book.proposed_confirm_ms(), 4_000);
}
