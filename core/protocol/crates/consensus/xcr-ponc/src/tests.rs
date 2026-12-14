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

//! Crate-level tests.

use super::*;

use xcr_crypto::domain_hash;
use xcr_crypto::sha256;
use xcr_primitives::{Address, Amount, EpochId, Hash32, SecurityEndurancePool};

#[test]
fn solo_laptops_and_zk_server_earn_proportional_pool_free_rewards() {
    let seed = domain_hash("TEST.SEED", &[b"epoch-0"]);
    let mut dag = EpochShareDag::new(EpochId(0), seed, 3, PoncVmConfig::devnet_profile())
        .with_recursive_zk(true);

    let laptop_a = Address::from_bytes([1u8; 32]);
    let laptop_b = Address::from_bytes([2u8; 32]);
    let zk_server = Address::from_bytes([3u8; 32]);

    let s1 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        laptop_a,
        None,
        vec![],
        0,
        3,
        &PoncVmConfig::devnet_profile(),
    );
    dag.submit_share(s1.clone()).unwrap();
    assert_eq!(
        dag.submit_share(s1.clone()),
        Err(ShareError::DuplicateShare(s1.id))
    );

    let s2 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        laptop_b,
        None,
        vec![s1.id],
        100,
        3,
        &PoncVmConfig::devnet_profile(),
    );
    dag.submit_share(s2.clone()).unwrap();

    let s3 = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &seed,
        zk_server,
        None,
        vec![s1.id, s2.id],
        250,
        Hash32::from_bytes([0xaa; 32]),
    );
    dag.submit_share(s3).unwrap();

    let fees = Amount::from_bits(10_000); // 1 Chip total epoch fees
    let settlement = dag.settle_epoch_with_endurance(fees, Amount::from_bits(500));

    assert_eq!(settlement.payouts.len(), 3);
    let sum_paid: u64 = settlement
        .payouts
        .iter()
        .map(|(_, amt, _)| amt.bits())
        .sum();
    assert_eq!(
        sum_paid,
        settlement.minted_emission.bits()
            + settlement.worker_fee_pool.bits()
            + settlement.endurance_drip.bits()
    );
    assert_eq!(settlement.endurance_deposited.bits(), 1_500);
    assert_eq!(settlement.burned_fees.bits(), 1_500);
}

/// A seal settles the unburned parts of its epoch's fees (each fee's burn was taken when the
/// ledger charged it): the payouts and the Endurance Pool receive exactly the emission, those
/// fees and the drip, to the bit, and nothing more burns. With no work, the pool keeps them all,
/// the drip it released included.
#[test]
fn a_seal_pays_out_exactly_the_unburned_fees_it_settles() {
    let seed = domain_hash("TEST.SEED", &[b"unburned"]);
    let cfg = PoncVmConfig::devnet_profile();
    let empty = EpochShareDag::new(EpochId(0), seed, 3, cfg);
    for unburned in [0u64, 1, 2, 85, 8_499, 8_500, 1_234_567] {
        let unburned = Amount::from_bits(unburned);
        let drip = Amount::from_bits(77);
        let idle = empty.settle_epoch_unburned(unburned, drip);
        // The pool released `drip` for the workers; with none to pay it goes back in.
        assert_eq!(idle.endurance_deposited, unburned.saturating_add(drip));
        assert!(idle.burned_fees.is_zero() && idle.payouts.is_empty());
        assert!(idle.minted_emission.is_zero() && idle.endurance_drip.is_zero());
    }

    let mut dag = EpochShareDag::new(EpochId(0), seed, 3, cfg);
    let mut parents = Vec::new();
    for (i, a) in [[1u8; 32], [2u8; 32], [3u8; 32]].into_iter().enumerate() {
        let share = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            Address::from_bytes(a),
            None,
            parents.clone(),
            i as u64 * 100,
            3,
            &cfg,
        );
        parents.push(share.id);
        dag.submit_share(share).unwrap();
    }
    for unburned in [0u64, 1, 7, 8_501, 99_999_999] {
        let drip = Amount::from_bits(unburned / 3 + 5);
        let s = dag.settle_epoch_unburned(Amount::from_bits(unburned), drip);
        let paid: u64 = s.payouts.iter().map(|(_, amt, _)| amt.bits()).sum();
        assert!(s.burned_fees.is_zero());
        assert_eq!(
            s.worker_fee_pool.bits() + s.endurance_deposited.bits(),
            unburned
        );
        assert_eq!(
            paid + s.endurance_deposited.bits(),
            s.minted_emission.bits() + unburned + drip.bits()
        );
    }
}

/// An epoch nobody worked in moves no money out of the Endurance Pool: what the pool releases
/// for the workers goes back in with the fees, so the pool loses nothing and nothing vanishes.
#[test]
fn an_idle_epoch_leaves_the_endurance_pool_whole() {
    let seed = domain_hash("TEST.SEED", &[b"idle-pool"]);
    let empty = EpochShareDag::new(EpochId(0), seed, 3, PoncVmConfig::devnet_profile());
    let mut pool = SecurityEndurancePool::new();
    pool.deposit(Amount::from_bits(10_000_000_000));
    for fees in [0u64, 1, 8_500, 123_456] {
        let before = pool.balance.bits();
        let drip = pool.release_for_epoch();
        assert!(!drip.is_zero());
        let settled = empty.settle_epoch_unburned(Amount::from_bits(fees), drip);
        assert!(settled.payouts.is_empty() && settled.minted_emission.is_zero());
        pool.deposit(settled.endurance_deposited);
        assert_eq!(pool.balance.bits(), before + fees, "fees {fees}");
    }
}

/// Signal bits are part of the work: a relaying node that flips them (keeping or
/// recomputing the id) produces a share no validator accepts.
#[test]
fn signal_bits_are_bound_into_the_work_and_the_id() {
    let seed = domain_hash("TEST.SIGNAL", &[b"epoch-7"]);
    let cfg = PoncVmConfig::devnet_profile();
    let miner = Address::from_bytes([0x44; 32]);

    // A miner signalling bit 2: the digest and id are computed over the bits it chose.
    let (nonce, digest) = (0u64..)
        .map(|n| (n, execute_ponc_vm(&seed, &miner, n, 0b100, &cfg)))
        .find(|(_, d)| canonical_cpu_share_weight(d, 3) > 0)
        .unwrap();
    assert_ne!(digest, execute_ponc_vm(&seed, &miner, nonce, 0, &cfg));
    let signalling = ComputeShare {
        id: compute_share_id(EpochId(7), &miner, &[], &digest, 0b100),
        epoch: EpochId(7),
        author: miner,
        parents: vec![],
        work: WorkProof::CpuVm { nonce, digest },
        verified_weight: canonical_cpu_share_weight(&digest, 3),
        signal_bits: 0b100,
        reward: None,
    };
    let mut dag = EpochShareDag::new(EpochId(7), seed, 3, cfg);
    dag.submit_share(signalling.clone()).unwrap();

    // Flipped bits with the original id: the id no longer matches (caught BEFORE PoNC VM execution).
    let mut flipped = signalling.clone();
    flipped.signal_bits = 0b001;
    let mut dag = EpochShareDag::new(EpochId(7), seed, 3, cfg).with_recursive_zk(true);
    assert_eq!(
        dag.submit_share(flipped.clone()),
        Err(ShareError::IdMismatch)
    );
    // Flipped bits with a recomputed id: the work no longer verifies.
    flipped.id = compute_share_id(EpochId(7), &miner, &[], &digest, 0b001);
    assert_eq!(dag.submit_share(flipped), Err(ShareError::InvalidDigest));
    // Same work and bits, swapped id: rejected.
    let mut wrong_id = signalling;
    wrong_id.id = Hash32::from_bytes([9; 32]);
    assert_eq!(dag.submit_share(wrong_id), Err(ShareError::IdMismatch));

    // ZK work binds the bits the same way.
    let zk = ComputeShare::new_zk_prover_share(
        EpochId(7),
        &seed,
        miner,
        None,
        vec![],
        5,
        Hash32::from_bytes([0xab; 32]),
    );
    let mut zk_flipped = zk.clone();
    zk_flipped.signal_bits = 1;
    assert_eq!(
        dag.submit_share(zk_flipped.clone()),
        Err(ShareError::IdMismatch)
    );
    let WorkProof::RecursiveZkState { proof_digest, .. } = zk_flipped.work else {
        unreachable!();
    };
    zk_flipped.id = compute_share_id(EpochId(7), &miner, &[], &proof_digest, 1);
    assert_eq!(dag.submit_share(zk_flipped), Err(ShareError::InvalidDigest));
    dag.submit_share(zk).unwrap();
}

/// A share's reward address is part of its work: naming another reward address, with the
/// original id or a recomputed one, gives a share no validator accepts, and the same work
/// can't be passed off as paying nobody in particular either.
#[test]
fn reward_address_is_bound_into_the_work() {
    let seed = domain_hash("TEST.REWARD", &[b"epoch-3"]);
    let cfg = PoncVmConfig::devnet_profile();
    let miner = Address::from_bytes([0x51; 32]);
    let wallet = Address::from_bytes([0x52; 32]);
    let thief = Address::from_bytes([0x53; 32]);
    assert_ne!(share_worker(&miner, Some(&wallet)), miner);
    assert_ne!(
        share_worker(&miner, Some(&wallet)),
        share_worker(&miner, Some(&thief))
    );

    let cpu =
        ComputeShare::mine_cpu_share(EpochId(3), &seed, miner, Some(wallet), vec![], 0, 3, &cfg);
    let zk = ComputeShare::new_zk_prover_share(
        EpochId(3),
        &seed,
        miner,
        Some(wallet),
        vec![],
        5,
        Hash32::from_bytes([0xac; 32]),
    );
    for honest in [cpu, zk] {
        let mut swapped = honest.clone();
        swapped.reward = Some(thief);
        let mut dag = EpochShareDag::new(EpochId(3), seed, 3, cfg).with_recursive_zk(true);
        assert_eq!(
            dag.submit_share(swapped.clone()),
            Err(ShareError::InvalidDigest)
        );
        // Recomputing the id doesn't help: the digest was computed for the wallet.
        let digest = match &swapped.work {
            WorkProof::CpuVm { digest, .. } => *digest,
            WorkProof::RecursiveZkState { proof_digest, .. } => *proof_digest,
            _ => unreachable!(),
        };
        swapped.id = compute_share_id(EpochId(3), &miner, &[], &digest, 0);
        assert_eq!(dag.submit_share(swapped), Err(ShareError::InvalidDigest));
        // Dropping the reward address doesn't either.
        let mut unbound = honest.clone();
        unbound.reward = None;
        assert_eq!(dag.submit_share(unbound), Err(ShareError::InvalidDigest));
        dag.submit_share(honest).unwrap();
    }

    // Relay work binds nothing, so it may not name a reward address.
    let relay = ComputeShare {
        id: Hash32::from_bytes([7; 32]),
        epoch: EpochId(3),
        author: miner,
        parents: vec![],
        work: WorkProof::EdgeRelay {
            relayed_packets: 3,
            receipt_root: Hash32::from_bytes([8; 32]),
        },
        verified_weight: 1,
        signal_bits: 0,
        reward: Some(wallet),
    };
    let mut dag = EpochShareDag::new(EpochId(3), seed, 3, cfg);
    assert_eq!(dag.submit_share(relay), Err(ShareError::UnboundReward));

    // Forged zero-PoW EdgeRelay share with valid ID and huge claimed weight is rejected:
    let rcpt = Hash32::from_bytes([8; 32]);
    let forged_id = compute_share_id(EpochId(3), &miner, &[], &rcpt, 0);
    let forged_relay = ComputeShare {
        id: forged_id,
        epoch: EpochId(3),
        author: miner,
        parents: vec![],
        work: WorkProof::EdgeRelay {
            relayed_packets: 100,
            receipt_root: rcpt,
        },
        verified_weight: u64::MAX / 4,
        signal_bits: 0,
        reward: None,
    };
    assert_eq!(
        dag.submit_share(forged_relay.clone()),
        Err(ShareError::EdgeRelayDisabled)
    );
    assert_eq!(
        dag.upsert_best_cpu_share(forged_relay),
        Err(ShareError::EdgeRelayDisabled)
    );
}

#[test]
fn cpu_reward_scales_with_computational_work_and_rejects_forged_weight() {
    let seed = domain_hash("TEST.SCALING", &[b"epoch-scale"]);
    let cfg = PoncVmConfig::devnet_profile();
    let mut dag = EpochShareDag::new(EpochId(1), seed, 3, cfg);

    let laptop_1x = Address::from_bytes([0x11; 32]);
    let server_16x = Address::from_bytes([0x22; 32]);

    // Verify `execute_ponc_vm_with_buf`, `execute_zk_fold_from_context`, and `compute_share_id` bit-identicalness:
    let mut ext_pad = vec![0u64; cfg.scratchpad_words];
    assert_eq!(
        execute_ponc_vm(&seed, &laptop_1x, 77, 0, &cfg),
        execute_ponc_vm_with_buf(&seed, &laptop_1x, 77, 0, &cfg, &mut ext_pad)
    );
    let mut msg0 = [0u8; 40];
    msg0[..32].copy_from_slice(seed.as_bytes());
    msg0[32..40].copy_from_slice(&42u64.to_be_bytes());
    let mut ref_cur = sha256(&msg0);
    for r in 1u32..8u32 {
        let mut step = [0u8; 36];
        step[..32].copy_from_slice(&ref_cur);
        step[32..36].copy_from_slice(&r.to_be_bytes());
        ref_cur = sha256(&step);
    }
    assert_eq!(execute_zk_fold_from_context(&seed, 42), Hash32(ref_cur));

    let p_list = [Hash32([0x31; 32]), Hash32([0x32; 32])];
    let mut p_concat = Vec::new();
    for p in &p_list {
        p_concat.extend_from_slice(p.as_bytes());
    }
    let ref_id = domain_hash(
        "XCR.SHAREDAG.ID.V2",
        &[
            &1u64.to_le_bytes(),
            laptop_1x.as_bytes(),
            &p_concat,
            seed.as_bytes(),
            &0u32.to_le_bytes(),
        ],
    );
    assert_eq!(
        compute_share_id(EpochId(1), &laptop_1x, &p_list, &seed, 0),
        ref_id
    );

    // Forged/inflated `verified_weight` must be rejected by `submit_share`:
    let mut forged =
        ComputeShare::mine_cpu_share(EpochId(1), &seed, laptop_1x, None, vec![], 0, 3, &cfg);
    forged.verified_weight = forged.verified_weight.saturating_add(1);
    assert!(matches!(
        dag.submit_share(forged),
        Err(ShareError::InvalidWeight { .. })
    ));

    // A lighter copy of the same share is not stored, so it cannot fix the weight the
    // miner's own copy is paid at. The id does not cover the weight.
    let honest =
        ComputeShare::mine_cpu_share(EpochId(1), &seed, laptop_1x, None, vec![], 0, 3, &cfg);
    let mut light = honest.clone();
    light.verified_weight = 1;
    assert!(matches!(
        dag.upsert_best_cpu_share(light),
        Err(ShareError::InvalidWeight { .. })
    ));
    assert!(dag.shares().is_empty());
    assert_eq!(dag.upsert_best_cpu_share(honest.clone()), Ok(true));
    assert_eq!(dag.worker_weight(&laptop_1x), honest.verified_weight);

    // Laptop runs 64 PoNC VM evaluations; 16-core server runs 1,024 PoNC VM evaluations (16x compute):
    for n in 0..64u64 {
        if let Some(sh) = ComputeShare::try_cpu_share_at_nonce(
            EpochId(1),
            &seed,
            laptop_1x,
            None,
            vec![],
            n,
            3,
            &cfg,
        ) {
            let _ = dag.upsert_best_cpu_share(sh);
        }
    }
    for n in 0..1_024u64 {
        if let Some(sh) = ComputeShare::try_cpu_share_at_nonce(
            EpochId(1),
            &seed,
            server_16x,
            None,
            vec![],
            n,
            3,
            &cfg,
        ) {
            let _ = dag.upsert_best_cpu_share(sh);
        }
    }

    assert_eq!(
        dag.worker_weight(&laptop_1x),
        dag.shares()
            .iter()
            .filter(|s| s.author == laptop_1x)
            .map(|s| s.verified_weight)
            .sum::<u64>()
    );
    assert_eq!(
        dag.worker_weight(&server_16x),
        dag.shares()
            .iter()
            .filter(|s| s.author == server_16x)
            .map(|s| s.verified_weight)
            .sum::<u64>()
    );

    let settlement = dag.settle_epoch_with_endurance(Amount::ZERO, Amount::ZERO);
    let laptop_reward = settlement
        .payouts
        .iter()
        .find(|(a, _, _)| *a == laptop_1x)
        .unwrap()
        .1;
    let server_reward = settlement
        .payouts
        .iter()
        .find(|(a, _, _)| *a == server_16x)
        .unwrap()
        .1;

    // Both earn pool-free L1 payouts, and the 16x-compute server earns substantially more:
    assert!(!laptop_reward.is_zero());
    assert!(server_reward > laptop_reward);
    assert_eq!(
        laptop_reward.saturating_add(server_reward),
        settlement.minted_emission
    );
}

/// Genuine earn-only work, as phones once mined it: the VM run for a worker address derived
/// from the author. Even valid work of this kind is refused, on every path into a Share-DAG.
#[test]
fn earn_only_work_is_refused_even_when_genuine() {
    let seed = domain_hash("TEST.SEED", &[b"earn-only"]);
    let cfg = PoncVmConfig::devnet_profile();
    let phone = Address::from_bytes([7u8; 32]);
    let worker =
        Address::from_bytes(domain_hash("XCR.PONC.EARN_ONLY_WORKER.V1", &[phone.as_bytes()]).0);
    let (nonce, digest) = (0u64..10_000)
        .map(|n| (n, execute_ponc_vm(&seed, &worker, n, 0, &cfg)))
        .find(|(_, d)| canonical_cpu_share_weight(d, 3) > 0)
        .expect("a share within 10,000 nonces at 3 zero bits");
    let earn = ComputeShare {
        id: compute_share_id(EpochId(0), &phone, &[], &digest, 0),
        epoch: EpochId(0),
        author: phone,
        parents: vec![],
        work: WorkProof::EarnOnlyCpu { nonce, digest },
        verified_weight: canonical_cpu_share_weight(&digest, 3),
        signal_bits: 0,
        reward: None,
    };
    let mut dag = EpochShareDag::new(EpochId(0), seed, 3, cfg);
    assert!(!earn.has_canonical_id());
    assert_eq!(
        dag.precheck_share_header(&earn),
        Err(ShareError::EarnOnlyRefused)
    );
    assert_eq!(
        dag.upsert_best_cpu_share(earn.clone()),
        Err(ShareError::EarnOnlyRefused)
    );
    assert_eq!(
        dag.submit_share(earn.clone()),
        Err(ShareError::EarnOnlyRefused)
    );

    // Ordinary CPU work relabelled as earn-only is refused the same way.
    let cpu = ComputeShare::mine_cpu_share(EpochId(0), &seed, phone, None, vec![], 0, 3, &cfg);
    let WorkProof::CpuVm { nonce, digest } = cpu.work else {
        panic!("cpu work")
    };
    let mut relabelled = cpu.clone();
    relabelled.work = WorkProof::EarnOnlyCpu { nonce, digest };
    assert_eq!(
        dag.submit_share(relabelled),
        Err(ShareError::EarnOnlyRefused)
    );

    // Nothing was credited or paid.
    assert_eq!(dag.worker_weight(&phone), 0);
    assert!(dag.shares().is_empty());
    assert!(dag.settle_epoch(Amount::ZERO).payouts.is_empty());
}

#[test]
fn low_difficulty_precheck_and_work_gates_reject_spam_without_2mib_vm() {
    let seed = domain_hash("TEST.PRECHECK", &[b"epoch-precheck"]);
    let l3 = PoncVmConfig::laptop_l3_profile();
    let mut dag = EpochShareDag::new(EpochId(9), seed, 10, l3).with_recursive_zk(false);
    let spammer = Address::from_bytes([0x77; 32]);

    // 500 low-difficulty shares on the 2 MiB VM profile would take ~1s if `execute_ponc_vm`
    // ran; header pre-filtering rejects all 500 in microseconds.
    for n in 0..500u64 {
        let low_digest = Hash32::from_bytes([0b0010_0000; 32]); // 2 zero bits < 10 required
        let id = compute_share_id(EpochId(9), &spammer, &[], &low_digest, 0);
        let spam = ComputeShare {
            id,
            epoch: EpochId(9),
            author: spammer,
            parents: vec![],
            work: WorkProof::CpuVm {
                nonce: n,
                digest: low_digest,
            },
            verified_weight: 500,
            signal_bits: 0,
            reward: None,
        };
        assert_eq!(
            dag.precheck_share_header(&spam),
            Err(ShareError::InsufficientDifficulty {
                required_zeros: 10,
                actual_zeros: 2,
            })
        );
        assert_eq!(
            dag.submit_share(spam),
            Err(ShareError::InsufficientDifficulty {
                required_zeros: 10,
                actual_zeros: 2,
            })
        );
    }

    // Retired `EarnOnlyCpu` work and a disabled `RecursiveZkState` gate reject immediately:
    let earn = ComputeShare {
        id: Hash32::from_bytes([0x11; 32]),
        epoch: EpochId(9),
        author: spammer,
        parents: vec![],
        work: WorkProof::EarnOnlyCpu {
            nonce: 0,
            digest: Hash32::ZERO,
        },
        verified_weight: 1_000,
        signal_bits: 0,
        reward: None,
    };
    assert_eq!(
        dag.precheck_share_header(&earn),
        Err(ShareError::EarnOnlyRefused)
    );
    assert_eq!(
        dag.upsert_best_cpu_share(earn.clone()),
        Err(ShareError::EarnOnlyRefused)
    );
    assert_eq!(dag.submit_share(earn), Err(ShareError::EarnOnlyRefused));

    let zk = ComputeShare::new_zk_prover_share(
        EpochId(9),
        &seed,
        spammer,
        None,
        vec![],
        10,
        Hash32::from_bytes([0xcc; 32]),
    );
    assert_eq!(
        dag.precheck_share_header(&zk),
        Err(ShareError::RecursiveZkDisabled)
    );
    assert_eq!(
        dag.upsert_best_cpu_share(zk.clone()),
        Err(ShareError::RecursiveZkDisabled)
    );
    assert_eq!(dag.submit_share(zk), Err(ShareError::RecursiveZkDisabled));
}

#[test]
fn referenced_upgrades_and_nonce_dedup() {
    let seed = domain_hash("TEST.UPGRADE", &[b"epoch-upgrade"]);
    let cfg = PoncVmConfig::devnet_profile();
    let mut dag = EpochShareDag::new(EpochId(0), seed, 2, cfg);
    let miner_a = Address::from_bytes([0x31; 32]);
    let miner_b = Address::from_bytes([0x32; 32]);

    // Collect 4 distinct valid CPU shares for `miner_a`, sorted ascending by weight:
    let mut cpu_shares: Vec<ComputeShare> = (0u64..2_000)
        .filter_map(|n| {
            ComputeShare::try_cpu_share_at_nonce(
                EpochId(0),
                &seed,
                miner_a,
                None,
                vec![],
                n,
                2,
                &cfg,
            )
        })
        .take(8)
        .collect();
    cpu_shares.sort_by_key(|s| s.verified_weight);
    let weak_0 = cpu_shares[0].clone();
    let weak_1 = cpu_shares[1].clone();
    let strong_2 = cpu_shares[cpu_shares.len() - 2].clone();
    let strong_3 = cpu_shares[cpu_shares.len() - 1].clone();
    assert!(strong_2.verified_weight > weak_1.verified_weight);

    // Insert 2 CpuVm shares for `miner_a`: both fill its slots.
    assert_eq!(dag.upsert_best_cpu_share(weak_0.clone()), Ok(true));
    assert_eq!(dag.upsert_best_cpu_share(weak_1.clone()), Ok(true));

    // Same `(author, kind_tag, nonce)` with different parents (hence different `share.id`) is rejected:
    let WorkProof::CpuVm {
        nonce: dup_nonce,
        digest: dup_digest,
    } = weak_0.work
    else {
        unreachable!()
    };
    let alt_parents = vec![weak_1.id];
    let dup_nonce_share = ComputeShare {
        id: compute_share_id(EpochId(0), &miner_a, &alt_parents, &dup_digest, 0),
        epoch: EpochId(0),
        author: miner_a,
        parents: alt_parents,
        work: WorkProof::CpuVm {
            nonce: dup_nonce,
            digest: dup_digest,
        },
        verified_weight: weak_0.verified_weight,
        signal_bits: 0,
        reward: None,
    };
    assert_ne!(dup_nonce_share.id, weak_0.id);
    assert_eq!(
        dag.upsert_best_cpu_share(dup_nonce_share.clone()),
        Ok(false)
    );
    assert_eq!(
        dag.submit_share(dup_nonce_share.clone()),
        Err(ShareError::DuplicateShare(dup_nonce_share.id))
    );

    // `miner_b` references `weak_0` as parent (`refs > 0` on `weak_0`, `refs == 0` on `weak_1`):
    let b_child = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        miner_b,
        None,
        vec![weak_0.id],
        0,
        2,
        &cfg,
    );
    dag.submit_share(b_child.clone()).unwrap();

    // CONS-01: `miner_a` upgrading with `strong_2` evicts ONLY the childless leaf `weak_1`,
    // preserving `weak_0` so `b_child` is never cascade-orphaned!
    assert_eq!(dag.upsert_best_cpu_share(strong_2.clone()), Ok(true));
    assert_eq!(
        dag.worker_weight(&miner_a),
        weak_0.verified_weight + strong_2.verified_weight
    );
    assert!(dag.shares().iter().any(|s| s.id == weak_0.id));
    assert!(!dag.shares().iter().any(|s| s.id == weak_1.id));

    // Once `strong_2` is ALSO referenced by a child, all of `miner_a`'s slots have children, so
    // `strong_3` is refused (`Ok(false)`) rather than evicting a parent share:
    let b_child2 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        miner_b,
        None,
        vec![strong_2.id],
        500,
        2,
        &cfg,
    );
    dag.submit_share(b_child2).unwrap();
    assert_eq!(dag.upsert_best_cpu_share(strong_3.clone()), Ok(false));

    // A share referencing evicted `weak_1.id` is rejected as `UnknownParent` so no unsealable
    // orphan can enter `dag.shares()`:
    let orphan_on_evicted = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        miner_b,
        None,
        vec![weak_1.id],
        900,
        2,
        &cfg,
    );
    assert_eq!(
        dag.submit_share(orphan_on_evicted),
        Err(ShareError::UnknownParent(weak_1.id))
    );
}

#[test]
fn q8_dynamic_difficulty_dead_man_decay_relative_z_and_zk_cap_invariants() {
    // 1. Exact integer boundary compatibility & strict monotonicity of `digest_difficulty_q8`:
    for k in 0..40usize {
        let mut easiest_k = [0xffu8; 32];
        for bit in 0..k {
            easiest_k[bit >> 3] &= !(1u8 << (7 - (bit & 7)));
        }
        let h_easy = Hash32(easiest_k);
        assert_eq!(h_easy.leading_zeros(), k as u32);
        assert_eq!(digest_difficulty_q8(&h_easy), (k as u32) * 256);

        let mut hardest_k = [0u8; 32];
        hardest_k[k >> 3] = 1u8 << (7 - (k & 7));
        let h_hard = Hash32(hardest_k);
        assert_eq!(h_hard.leading_zeros(), k as u32);
        assert_eq!(digest_difficulty_q8(&h_hard), (k as u32) * 256 + 255);
    }

    // 2. Baseline-relative share weight scales cleanly past 60 zero bits without u64 overflow:
    let mut z62 = [0u8; 32];
    z62[7] = 0b0000_0010; // 62 leading zero bits
    let mut z65 = [0u8; 32];
    z65[8] = 0b0100_0000; // 65 leading zero bits
    let floor_60_q8 = 60 * DIFFICULTY_Q8_ONE_BIT;
    let w62 = canonical_cpu_share_weight_at_q8(&Hash32(z62), floor_60_q8);
    let w65 = canonical_cpu_share_weight_at_q8(&Hash32(z65), floor_60_q8);
    assert!(
        w65 > w62 * 4,
        "65-bit hash must outweigh 62-bit hash above 60-bit floor"
    );

    // 3. DynamicDifficultyController escalates on over-mining, damps down, and decays on silence:
    let mut ctrl = DynamicDifficultyController::new(10, 192);
    assert_eq!(ctrl.current_q8(), 10 * 256);
    let up = ctrl.observe_sealed_epoch(512); // saturated seal -> steps up (+8 Q8)
    assert_eq!(up, 10 * 256 + 8);
    let down = ctrl.observe_sealed_epoch(10); // quiet epoch -> damped step down (-5 Q8)
    assert!(down < up && down >= 10 * 256);
    // Dead-Man silence rescue drops 1.00 bit per silent extra interval down to emergency floor:
    assert_eq!(ctrl.effective_q8_for_elapsed_intervals(8), 3 * 256);

    // 4. `max_zk_share_bps = 3_000` (30% cap) protects a solo laptop against a massive ZK farm:
    let seed = domain_hash("TEST.ZK.CAP", &[b"ep0"]);
    let mut dag = EpochShareDag::new(EpochId(0), seed, 2, PoncVmConfig::devnet_profile())
        .with_recursive_zk(true)
        .with_max_zk_share_bps(3_000);
    let laptop = Address::from_bytes([0x11; 32]);
    let zk_farm = Address::from_bytes([0x22; 32]);

    let cpu_sh = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        laptop,
        None,
        vec![],
        0,
        2,
        &PoncVmConfig::devnet_profile(),
    );
    dag.submit_share(cpu_sh).unwrap();
    let zk_sh = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &seed,
        zk_farm,
        None,
        vec![],
        10_000, // huge tx_factor = 80,150
        Hash32::from_bytes([0xcc; 32]),
    );
    dag.submit_share(zk_sh).unwrap();

    let settlement = dag.settle_epoch(Amount::ZERO);
    let laptop_paid = settlement
        .payouts
        .iter()
        .find(|(a, _, _)| *a == laptop)
        .unwrap()
        .1
        .bits();
    let total_paid: u64 = settlement
        .payouts
        .iter()
        .map(|(_, amt, _)| amt.bits())
        .sum();
    assert!(
        laptop_paid * 100 >= total_paid * 69,
        "CPU workers must retain >= ~70% share under 30% ZK cap (got {laptop_paid} / {total_paid})"
    );
}

#[test]
fn duplicate_parents_sybil_zk_cap_and_reward_account_slot_bounds() {
    let seed = domain_hash("TEST.CONS10.15", &[b"ep0"]);
    let cfg = PoncVmConfig::devnet_profile();
    let mut dag = EpochShareDag::new(EpochId(0), seed, 2, cfg)
        .with_recursive_zk(true)
        .with_max_zk_share_bps(3_000);
    let laptop = Address::from_bytes([0x11; 32]);
    let miner_b = Address::from_bytes([0x12; 32]);

    let root_sh = ComputeShare::mine_cpu_share(EpochId(0), &seed, laptop, None, vec![], 0, 2, &cfg);
    dag.submit_share(root_sh.clone()).unwrap();

    // CONS-15: Duplicate parent hash in `ComputeShare.parents` is rejected:
    let dup_parent_sh = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        miner_b,
        None,
        vec![root_sh.id, root_sh.id],
        0,
        2,
        &cfg,
    );
    assert_eq!(
        dag.precheck_share_header(&dup_parent_sh),
        Err(ShareError::DuplicateParent(root_sh.id))
    );
    assert_eq!(
        dag.submit_share(dup_parent_sh),
        Err(ShareError::DuplicateParent(root_sh.id))
    );

    // CONS-10: 200 Sybil ZK authors cannot bypass `max_zk_share_bps = 3_000` via `.max(1)` floor!
    let state_root = Hash32::from_bytes([0xab; 32]);
    for i in 0..200u16 {
        let mut sybil = [0x80u8; 32];
        sybil[0..2].copy_from_slice(&i.to_le_bytes());
        let zk = ComputeShare::new_zk_prover_share(
            EpochId(0),
            &seed,
            Address::from_bytes(sybil),
            None,
            vec![],
            1,
            state_root,
        );
        dag.submit_share(zk).unwrap();
    }
    let settlement = dag.settle_epoch(Amount::ZERO);
    let laptop_paid = settlement
        .payouts
        .iter()
        .find(|(a, _, _)| *a == laptop)
        .unwrap()
        .1
        .bits();
    let total_paid: u64 = settlement
        .payouts
        .iter()
        .map(|(_, amt, _)| amt.bits())
        .sum();
    assert!(
        laptop_paid * 100 >= total_paid * 69,
        "200 Sybil ZK authors must not breach 30% ZK cap (laptop got {laptop_paid} / {total_paid})"
    );

    // CONS-10: Sybil `author` keys paying the same `reward` Account cannot exceed `MAX_CPU_SHARES_PER_WORKER`:
    let shared_account = Address::from_bytes([0xee; 32]);
    let mut reward_dag = EpochShareDag::new(EpochId(0), seed, 2, cfg);
    for idx in 0..4u8 {
        let sybil_author = Address::from_bytes([0x90 + idx; 32]);
        let sh = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            sybil_author,
            Some(shared_account),
            vec![],
            idx as u64 * 50,
            2,
            &cfg,
        );
        let _ = reward_dag.upsert_best_cpu_share(sh).unwrap();
        assert!(reward_dag.shares().len() <= MAX_CPU_SHARES_PER_WORKER);
    }
    assert_eq!(reward_dag.shares().len(), MAX_CPU_SHARES_PER_WORKER);
}

#[test]
fn c3_reward_beneficiary_griefing_is_evicted_by_victims_stronger_share() {
    let seed = domain_hash("TEST.C3.GRIEF", &[b"ep0"]);
    let cfg = PoncVmConfig::devnet_profile();
    let victim = Address::from_bytes([0xaa; 32]);
    let eve1 = Address::from_bytes([0xe1; 32]);
    let eve2 = Address::from_bytes([0xe2; 32]);

    // Helper: mine a CPU share with exact leading zeros in `[min_z, max_z]`.
    let mine_in_band = |author: Address, reward: Option<Address>, min_z: u32, max_z: u32| {
        let mut nonce = 0u64;
        loop {
            let sh = ComputeShare::mine_cpu_share(
                EpochId(0),
                &seed,
                author,
                reward,
                vec![],
                nonce,
                min_z,
                &cfg,
            );
            let WorkProof::CpuVm {
                nonce: found_nonce,
                digest,
            } = sh.work
            else {
                unreachable!()
            };
            if digest.leading_zeros() <= max_z {
                return sh;
            }
            nonce = found_nonce.wrapping_add(1);
        }
    };

    let mut dag = EpochShareDag::new(EpochId(0), seed, 2, cfg);
    // Attacker Eve fills both beneficiary slots for `victim` with minimum-difficulty (2-bit) shares
    // from throwaway author keys `eve1` and `eve2`:
    let weak1 = mine_in_band(eve1, Some(victim), 2, 2);
    let weak2 = mine_in_band(eve2, Some(victim), 2, 2);
    assert_eq!(dag.upsert_best_cpu_share(weak1.clone()), Ok(true));
    assert_eq!(dag.upsert_best_cpu_share(weak2.clone()), Ok(true));
    assert_eq!(dag.shares().len(), MAX_CPU_SHARES_PER_WORKER);

    // Victim submits a strictly stronger (>= 6-bit) share paying `victim` (`reward = None` or `Some(victim)`):
    let strong_victim = mine_in_band(victim, None, 6, 32);
    assert!(strong_victim.verified_weight > weak1.verified_weight);
    assert!(strong_victim.verified_weight > weak2.verified_weight);
    assert_eq!(dag.upsert_best_cpu_share(strong_victim.clone()), Ok(true));
    assert_eq!(dag.shares().len(), MAX_CPU_SHARES_PER_WORKER);
    assert_eq!(dag.worker_weight(&victim), strong_victim.verified_weight);

    // The weakest of Eve's two throwaway authors was cleanly evicted (`worker_weight == 0`).
    let (evicted_eve, surviving_eve) = if weak1.verified_weight <= weak2.verified_weight {
        (eve1, eve2)
    } else {
        (eve2, eve1)
    };
    assert_eq!(dag.worker_weight(&evicted_eve), 0);
    assert!(dag.worker_weight(&surviving_eve) > 0);

    // Victim's second strong share evicts Eve's remaining weak share as well!
    let strong_victim2 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        victim,
        None,
        vec![],
        match strong_victim.work {
            WorkProof::CpuVm { nonce, .. } => nonce + 1,
            _ => 1,
        },
        6,
        &cfg,
    );
    assert_eq!(dag.upsert_best_cpu_share(strong_victim2.clone()), Ok(true));
    assert_eq!(dag.worker_weight(&eve1), 0);
    assert_eq!(dag.worker_weight(&eve2), 0);
    assert_eq!(
        dag.worker_weight(&victim),
        strong_victim.verified_weight + strong_victim2.verified_weight
    );
    assert_eq!(dag.shares().len(), MAX_CPU_SHARES_PER_WORKER);

    // Same cross-author eviction works for ZK shares when recursive ZK is enabled:
    let mut zk_dag = EpochShareDag::new(EpochId(0), seed, 2, cfg).with_recursive_zk(true);
    let weak_zk = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &seed,
        eve1,
        Some(victim),
        vec![],
        1,
        Hash32([0x11; 32]),
    );
    let strong_zk = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &seed,
        victim,
        None,
        vec![],
        5_000,
        Hash32([0x22; 32]),
    );
    assert!(strong_zk.verified_weight > weak_zk.verified_weight);
    assert_eq!(zk_dag.upsert_best_zk_share(weak_zk), Ok(true));
    assert_eq!(zk_dag.upsert_best_zk_share(strong_zk.clone()), Ok(true));
    assert_eq!(zk_dag.worker_weight(&eve1), 0);
    assert_eq!(zk_dag.worker_weight(&victim), strong_zk.verified_weight);
}

#[test]
fn c4_silence_decay_keeps_weight_baseline_invariant_across_pre_and_post_decay_shares() {
    let seed = domain_hash("TEST.C4.DECAY", &[b"ep1"]);
    let cfg = PoncVmConfig {
        scratchpad_words: 64,
        rounds: 64,
    };
    let base_q8 = 13 * DIFFICULTY_Q8_ONE_BIT;
    let decayed_q8 = 12 * DIFFICULTY_Q8_ONE_BIT;
    let alice = Address::from_bytes([0xa1; 32]);
    let bob = Address::from_bytes([0xb2; 32]);

    // Pre-decay share meets 13-bit baseline:
    let pre_share = ComputeShare::mine_cpu_share_with_baseline(
        EpochId(1),
        &seed,
        alice,
        None,
        vec![],
        0,
        0,
        base_q8,
        base_q8,
        &cfg,
    );
    // Post-decay share meets 12-bit decayed floor (< 13 bits) with weight still normalized to base_q8:
    let mut nonce = 0u64;
    let post_share = loop {
        let sh = ComputeShare::mine_cpu_share_with_baseline(
            EpochId(1),
            &seed,
            bob,
            None,
            vec![],
            nonce,
            0,
            decayed_q8,
            base_q8,
            &cfg,
        );
        let WorkProof::CpuVm {
            nonce: found_nonce,
            digest,
        } = sh.work
        else {
            unreachable!()
        };
        if digest_difficulty_q8(&digest) < base_q8 {
            break sh;
        }
        nonce = found_nonce.wrapping_add(1);
    };

    let mut dag = EpochShareDag::new(EpochId(1), seed, 13, cfg);
    dag.submit_share(pre_share.clone()).unwrap();
    // Before decay, the 12-bit share is rejected:
    assert!(matches!(
        dag.submit_share(post_share.clone()),
        Err(ShareError::InsufficientDifficulty { .. })
    ));
    // Mid-epoch silence decay lowers admission floor without altering `weight_base_q8`:
    dag.set_min_difficulty_q8(decayed_q8);
    assert_eq!(dag.weight_base_q8, base_q8);
    assert_eq!(dag.min_difficulty_q8, decayed_q8);
    dag.submit_share(post_share.clone()).unwrap();
    // Pre-decay share still verifies identically on a fresh decayed DAG with the same baseline:
    let mut verify_dag = EpochShareDag::new(EpochId(1), seed, 13, cfg)
        .with_min_difficulty_q8(decayed_q8)
        .with_weight_base_q8(base_q8);
    verify_dag.submit_share(pre_share.clone()).unwrap();
    verify_dag.submit_share(post_share.clone()).unwrap();
    assert!(pre_share.verified_weight > post_share.verified_weight);
}

#[test]
fn edge_relay_dag_gate_defaults_closed_and_opt_in_binds_receipt_root_without_committee_weight() {
    const {
        assert!(!EDGE_RELAY_ACTIVATED);
    }
    assert!(!edge_relay_accepted());

    let seed = domain_hash("TEST.EDGE_RELAY.DAG", &[b"ep4"]);
    let cfg = PoncVmConfig::devnet_profile();
    let epoch = EpochId(4);
    let miner = Address::from_bytes([0x11; 32]);
    let relay_only = Address::from_bytes([0x22; 32]);
    let root1 = Hash32([0xa1; 32]);
    let root2 = Hash32([0xa2; 32]);
    let root3 = Hash32([0xa3; 32]);

    // Constructor rejects zero packets or zero receipt root.
    assert!(ComputeShare::new_edge_relay_share(epoch, relay_only, vec![], 0, root1).is_none());
    assert!(
        ComputeShare::new_edge_relay_share(epoch, relay_only, vec![], 10, Hash32::ZERO).is_none()
    );

    let edge1 = ComputeShare::new_edge_relay_share(epoch, relay_only, vec![], 10, root1)
        .expect("canonical edge relay share");
    assert_eq!(edge1.verified_weight, 0);
    // Genesis pin: `has_canonical_id` remains false for EdgeRelay; explicit helper checks EdgeRelay ID.
    assert!(!edge1.has_canonical_id());
    assert!(edge1.has_canonical_edge_relay_id());
    assert!(!edge1.has_canonical_id_allowing_edge_relay(false));
    assert!(edge1.has_canonical_id_allowing_edge_relay(true));

    // Default DAG has `allow_edge_relay == false` and refuses EdgeRelay on all paths.
    let mut default_dag = EpochShareDag::new(epoch, seed, 2, cfg);
    assert!(!default_dag.allow_edge_relay);
    assert_eq!(
        default_dag.precheck_share_header(&edge1),
        Err(ShareError::EdgeRelayDisabled)
    );
    assert_eq!(
        default_dag.submit_share(edge1.clone()),
        Err(ShareError::EdgeRelayDisabled)
    );
    assert_eq!(
        default_dag.upsert_best_cpu_share(edge1.clone()),
        Err(ShareError::EdgeRelayDisabled)
    );

    // Opt-in DAG accepts canonical zero-weight EdgeRelay shares and rejects forged non-zero weight.
    let mut dag = EpochShareDag::new(epoch, seed, 2, cfg).with_edge_relay(true);
    assert!(dag.allow_edge_relay);

    let mut inflated = edge1.clone();
    inflated.verified_weight = 1;
    assert_eq!(
        dag.precheck_share_header(&inflated),
        Err(ShareError::InvalidWeight {
            claimed: 1,
            max_allowed: 0,
        })
    );
    assert_eq!(
        dag.submit_share(inflated),
        Err(ShareError::InvalidWeight {
            claimed: 1,
            max_allowed: 0,
        })
    );

    assert_eq!(dag.precheck_share_header(&edge1), Ok(()));
    assert_eq!(dag.upsert_best_cpu_share(edge1.clone()), Ok(true));
    assert_eq!(dag.worker_weight(&relay_only), 0);
    assert_eq!(dag.edge_relay_commitments(), vec![(relay_only, 10, root1)]);

    // Upgrading with equal or fewer packets is ignored; strictly more packets upgrades in-place.
    let edge_same =
        ComputeShare::new_edge_relay_share(epoch, relay_only, vec![], 10, root2).unwrap();
    assert_eq!(dag.upsert_best_edge_relay_share(edge_same), Ok(false));

    let edge2 = ComputeShare::new_edge_relay_share(epoch, relay_only, vec![], 25, root2).unwrap();
    assert_eq!(dag.upsert_best_edge_relay_share(edge2.clone()), Ok(true));
    assert_eq!(dag.edge_relay_commitments(), vec![(relay_only, 25, root2)]);
    assert_eq!(dag.worker_weight(&relay_only), 0);
    // Evicted `edge1` remains retired so it cannot be re-submitted.
    assert_eq!(
        dag.submit_share(edge1),
        Err(ShareError::DuplicateShare(compute_share_id(
            epoch,
            &relay_only,
            &[],
            &root1,
            0
        )))
    );

    // A CPU share referencing `edge2` as parent prevents evicting `edge2` (`CONS-01`), and an
    // `EdgeRelay` share from `miner` never inflates `miner`'s PoNC compute weight.
    let cpu = ComputeShare::mine_cpu_share(epoch, &seed, miner, None, vec![edge2.id], 0, 2, &cfg);
    let cpu_w = cpu.verified_weight;
    dag.submit_share(cpu).unwrap();
    assert_eq!(dag.worker_weight(&miner), cpu_w);

    let miner_edge =
        ComputeShare::new_edge_relay_share(epoch, miner, vec![], 16, Hash32([0xb1; 32])).unwrap();
    dag.submit_share(miner_edge).unwrap();
    assert_eq!(dag.worker_weight(&miner), cpu_w);

    let edge3 = ComputeShare::new_edge_relay_share(epoch, relay_only, vec![], 50, root3).unwrap();
    assert_eq!(dag.upsert_best_edge_relay_share(edge3), Ok(false));

    // Work-only settlement ignores relay-only nodes and pays strictly by PoNC compute weight.
    let work_only = dag.settle_epoch(Amount::from_bits(10_000));
    assert_eq!(work_only.payouts.len(), 1);
    assert_eq!(work_only.payouts[0].0, miner);
    assert_eq!(work_only.payouts[0].2, cpu_w);
}

#[test]
fn two_pool_forwarding_settlement_conserves_to_exact_bit_caps_at_half_and_never_inflates_committee_weight()
 {
    use std::collections::BTreeMap;
    use xcr_crypto::{HybridKeyBundle, Keypair, SignatureScheme};
    use xcr_primitives::{ChainDomain, FeeSplit};

    let chain = ChainDomain::new("xcr-test-settle-fwd", Hash32([0x99; 32]));
    let seed = domain_hash("TEST.FWD.SETTLE", &[b"ep5"]);
    let cfg = PoncVmConfig::devnet_profile();
    let epoch = EpochId(5);

    // 4 hybrid PoNC CPU miners (`m0..m3`) + 2 relay-only nodes (`relay_1x`, `relay_4x`).
    // `m0` is BOTH a PoNC miner AND a relay (earns from both pools, committee weight unchanged).
    let mut miners: Vec<Keypair> = (10u8..14)
        .map(|b| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [b; 32]))
        .collect();
    let mut eligible: BTreeMap<Address, HybridKeyBundle> = BTreeMap::new();
    for kp in &miners {
        eligible.insert(kp.address(), kp.hybrid_key_bundle().unwrap().clone());
    }

    let relay_1x = Address::from_bytes([0xd1; 32]);
    let relay_4x = Address::from_bytes([0xd2; 32]);
    let miner_relay = miners[0].address();

    let mut dag = EpochShareDag::new(epoch, seed, 2, cfg).with_edge_relay(true);
    let mut expected_work_weights: BTreeMap<Address, u64> = BTreeMap::new();
    for (i, kp) in miners.iter().enumerate() {
        let sh = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            kp.address(),
            None,
            vec![],
            (i as u64) * 50,
            2,
            &cfg,
        );
        expected_work_weights.insert(kp.address(), sh.verified_weight);
        dag.submit_share(sh).unwrap();
    }

    // Issue verified hybrid receipts:
    // - `relay_1x`: 3 peers × 3 packets = 9 credits => weight = √9 = 3
    // - `relay_4x`: 3 peers × 12 packets = 36 credits => weight = √36 = 6 (4× credit => 2× weight!)
    // - `miner_relay` (`miners[0]`): 3 other peers (`miners[1..4]`) × 3 packets = 9 credits => weight = √9 = 3
    let mut receipts = Vec::new();
    let mut next_pkt = 0u64;
    let mut push_receipts = |relay: Address, rx: &mut Keypair, count: usize| {
        for _ in 0..count {
            let d = domain_hash("TEST.SETTLE.PKT", &[&next_pkt.to_le_bytes()]);
            next_pkt += 1;
            receipts.push(
                SignedRelayReceipt::sign_with_hybrid(
                    chain,
                    epoch,
                    relay,
                    RelayTrafficKind::FastPayment,
                    d,
                    rx,
                )
                .unwrap(),
            );
        }
    };
    for miner in miners.iter_mut().take(3) {
        push_receipts(relay_1x, miner, 3);
        push_receipts(relay_4x, miner, 12);
    }
    for miner in miners.iter_mut().skip(1).take(3) {
        push_receipts(miner_relay, miner, 3);
    }

    let relay_credits = score_relay_receipts(
        &chain,
        epoch,
        &receipts,
        &eligible,
        MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
        MIN_DISTINCT_RELAY_PEERS_MAINNET,
    );
    assert_eq!(relay_credits.get(&relay_1x), Some(&9));
    assert_eq!(relay_credits.get(&relay_4x), Some(&36));
    assert_eq!(relay_credits.get(&miner_relay), Some(&9));

    // Commit relay receipt roots into the Share-DAG and verify zero PoNC weight inflation.
    let r1_root = compute_receipt_root(epoch, relay_1x, &receipts);
    dag.submit_share(
        ComputeShare::new_edge_relay_share(epoch, relay_1x, vec![], 9, r1_root).unwrap(),
    )
    .unwrap();
    assert_eq!(dag.worker_weight(&relay_1x), 0);
    assert_eq!(
        dag.worker_weight(&miner_relay),
        expected_work_weights[&miner_relay]
    );

    // 1. Inactive (`phi_bps == 0` or empty/zero credits) is bit-identical to `settle_epoch_with_split`.
    let split = FeeSplit::compute(Amount::from_bits(123_457));
    let drip = Amount::from_bits(777);
    let baseline = dag.settle_epoch_with_split(split, drip);
    assert_eq!(
        dag.settle_split_with_forwarding(split, drip, 0, &relay_credits),
        baseline
    );
    assert_eq!(
        dag.settle_split_with_forwarding(split, drip, PHI_GENESIS_BPS, &BTreeMap::new()),
        baseline
    );
    let mut zero_credits = BTreeMap::new();
    zero_credits.insert(relay_1x, 0u128);
    assert_eq!(
        dag.settle_split_with_forwarding(split, drip, PHI_GENESIS_BPS, &zero_credits),
        baseline
    );

    // 2. Active settlement across varied `phi_bps` including > 50% hard cap and odd/prime fee bits.
    for (fee_bits, drip_bits, phi_bps) in [
        (0u64, 0u64, 1u16),
        (10_000, 500, PHI_GENESIS_BPS),
        (123_457, 777, PHI_CEILING_GENESIS_BPS),
        (99_999, 13, PHI_HARD_CAP_BPS),
        (1, 3, 7_500),
        (7, 11, u16::MAX),
    ] {
        let sp = FeeSplit::compute(Amount::from_bits(fee_bits));
        let dr = Amount::from_bits(drip_bits);
        let breakdown = dag.settle_split_with_forwarding_breakdown(sp, dr, phi_bps, &relay_credits);
        let s = &breakdown.settlement;
        assert_eq!(
            dag.settle_split_with_forwarding(sp, dr, phi_bps, &relay_credits),
            *s
        );

        let distributable =
            s.minted_emission.bits() + s.worker_fee_pool.bits() + s.endurance_drip.bits();
        let total_paid: u64 = s.payouts.iter().map(|(_, amt, _)| amt.bits()).sum();
        let relay_sum: u64 = breakdown.relay_payouts.values().map(|a| a.bits()).sum();

        // Exact 1-bit conservation.
        assert_eq!(
            total_paid, distributable,
            "phi={phi_bps} must conserve exact bits"
        );
        assert_eq!(
            breakdown.work_pool_paid.bits() + breakdown.forwarding_pool_paid.bits(),
            distributable
        );
        assert_eq!(relay_sum, breakdown.forwarding_pool_paid.bits());

        // Hard cap: forwarding pool NEVER exceeds half of distributable bits.
        assert!(
            breakdown.forwarding_pool_paid.bits() * 2 <= distributable,
            "phi={phi_bps} exceeded 50% hard cap"
        );
        if phi_bps >= PHI_HARD_CAP_BPS {
            assert_eq!(breakdown.forwarding_pool_paid.bits(), distributable / 2);
        }

        // Strict canonical `Address` ordering without duplicates.
        assert!(s.payouts.windows(2).all(|w| w[0].0 < w[1].0));

        // Zero committee-weight inflation: relay-only nodes have weight 0, miners keep exact PoNC weight.
        for &(addr, amt, weight) in &s.payouts {
            if let Some(&expected_w) = expected_work_weights.get(&addr) {
                assert_eq!(
                    weight, expected_w,
                    "miner committee weight must not be inflated"
                );
            } else {
                assert_eq!(weight, 0, "relay-only node must carry 0 committee weight");
                assert!(amt.bits() > 0);
            }
        }

        // √-credit ratio check: weights 3 : 6 : 3 (total 12) give `relay_1x = miner_relay = F/4`
        // and `relay_4x = F - 2*(F/4) = 2*(F/4) + (F % 4)` (exact to the single bit!).
        let p_1x = breakdown.relay_payouts[&relay_1x].bits();
        let p_4x = breakdown.relay_payouts[&relay_4x].bits();
        let p_miner_relay = breakdown.relay_payouts[&miner_relay].bits();
        assert_eq!(p_1x, p_miner_relay);
        assert_eq!(p_4x, p_1x * 2 + (breakdown.forwarding_pool_paid.bits() % 4));
    }

    // 3. Empty DAG (zero PoNC compute work) mints 0 and pays 0 even with non-empty relay_credits.
    let empty_dag = EpochShareDag::new(epoch, seed, 2, cfg).with_edge_relay(true);
    let empty_settled =
        empty_dag.settle_split_with_forwarding(split, drip, PHI_GENESIS_BPS, &relay_credits);
    assert_eq!(empty_settled.minted_emission, Amount::ZERO);
    assert!(empty_settled.payouts.is_empty());
    assert_eq!(
        empty_settled.endurance_deposited,
        split
            .endurance_deposit
            .saturating_add(split.worker_reward)
            .saturating_add(drip)
    );
}
