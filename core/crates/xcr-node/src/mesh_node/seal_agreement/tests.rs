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
    assert_eq!(
        node.consensus.share_dag.upsert_best_cpu_share(share),
        Ok(true)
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
