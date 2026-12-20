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

use std::sync::Arc;

use super::*;

use xcr_crypto::domain_hash;
use xcr_crypto::sha256;
use xcr_primitives::{Address, Amount, EpochId, Hash32, SecurityEndurancePool};

struct AcceptAllTestZkVerifier;

impl ZkStateVerifier for AcceptAllTestZkVerifier {
    fn verify_state_proof(
        &self,
        _epoch: EpochId,
        _state_root: &Hash32,
        _verified_tx_count: u32,
        _proof_digest: &Hash32,
    ) -> bool {
        true
    }
}

fn accept_all_zk() -> Arc<dyn ZkStateVerifier> {
    Arc::new(AcceptAllTestZkVerifier)
}

#[test]
fn solo_laptops_and_zk_server_earn_proportional_pool_free_rewards() {
    let seed = domain_hash("TEST.SEED", &[b"epoch-0"]);
    let mut dag = EpochShareDag::new(EpochId(0), seed, 3, PoncVmConfig::devnet_profile())
        .with_recursive_zk(true)
        .with_zk_verifier(accept_all_zk());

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
    assert_eq!(
        settlement.vesting_epoch,
        EpochId(DEFAULT_REWARD_VESTING_EPOCHS)
    );
    let sum_paid: u128 = settlement
        .payouts
        .iter()
        .map(|(_, amt, _)| amt.bits())
        .sum();
    let distributable = settlement.minted_emission.bits()
        + settlement.worker_fee_pool.bits()
        + settlement.endurance_drip.bits();
    let remainder = distributable - sum_paid;
    assert!(remainder < settlement.payouts.len() as u128);
    assert_eq!(settlement.endurance_deposited.bits(), 1_500 + remainder);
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
    for unburned in [0u128, 1, 2, 85, 8_499, 8_500, 1_234_567] {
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
    for unburned in [0u128, 1, 7, 8_501, 99_999_999] {
        let drip = Amount::from_bits(unburned / 3 + 5);
        let s = dag.settle_epoch_unburned(Amount::from_bits(unburned), drip);
        let paid: u128 = s.payouts.iter().map(|(_, amt, _)| amt.bits()).sum();
        assert!(s.burned_fees.is_zero());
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
    pool.deposit(Amount::from_bits(10_000_000_000)).unwrap();
    for fees in [0u128, 1, 8_500, 123_456] {
        let before = pool.balance.bits();
        let drip = pool.release_for_epoch();
        assert!(!drip.is_zero());
        let settled = empty.settle_epoch_unburned(Amount::from_bits(fees), drip);
        assert!(settled.payouts.is_empty() && settled.minted_emission.is_zero());
        pool.deposit(settled.endurance_deposited).unwrap();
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
        vrf_anchor: [0u8; 32],
        shard_id: 0,
    };
    let mut dag = EpochShareDag::new(EpochId(7), seed, 3, cfg);
    dag.submit_share(signalling.clone()).unwrap();

    // Flipped bits with the original id: the id no longer matches (caught BEFORE PoNC VM execution).
    let mut flipped = signalling.clone();
    flipped.signal_bits = 0b001;
    let mut dag = EpochShareDag::new(EpochId(7), seed, 3, cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(accept_all_zk());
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
        let mut dag = EpochShareDag::new(EpochId(3), seed, 3, cfg)
            .with_recursive_zk(true)
            .with_zk_verifier(accept_all_zk());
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
        vrf_anchor: [0u8; 32],
        shard_id: 0,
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
        vrf_anchor: [0u8; 32],
        shard_id: 0,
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
        "XCR.SHAREDAG.ID.V3",
        &[
            &1u64.to_le_bytes(),
            laptop_1x.as_bytes(),
            &p_concat,
            seed.as_bytes(),
            &0u32.to_le_bytes(),
            &[0u8; 32],
            &0u16.to_le_bytes(),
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

    // Both earn pool-free L1 payouts, and the 16x-compute server earns substantially more.
    // Integer-division remainder (if any) is routed to `endurance_deposited`.
    assert!(!laptop_reward.is_zero());
    assert!(server_reward > laptop_reward);
    assert_eq!(
        laptop_reward
            .saturating_add(server_reward)
            .saturating_add(settlement.endurance_deposited),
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
        vrf_anchor: [0u8; 32],
        shard_id: 0,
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
            vrf_anchor: [0u8; 32],
            shard_id: 0,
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
        vrf_anchor: [0u8; 32],
        shard_id: 0,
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
        vrf_anchor: [0u8; 32],
        shard_id: 0,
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

    // Wave 3B slot-pinning fix: even though `b_child` references `weak_0` as parent, `strong_2`
    // evicts the strictly weakest share `weak_0` (moving `weak_0.id` to `retired_ids`), so an
    // attacker cannot pin a victim's weak slot by attaching a child share.
    assert_eq!(dag.upsert_best_cpu_share(strong_2.clone()), Ok(true));
    assert_eq!(
        dag.worker_weight(&miner_a),
        weak_1.verified_weight + strong_2.verified_weight
    );
    assert!(!dag.shares().iter().any(|s| s.id == weak_0.id));
    assert!(dag.is_retired(&weak_0.id));
    assert!(dag.shares().iter().any(|s| s.id == weak_1.id));

    // Even when `strong_2` is ALSO referenced by a child, `strong_3` still upgrades `weak_1`:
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
    assert_eq!(dag.upsert_best_cpu_share(strong_3.clone()), Ok(true));
    assert!(dag.is_retired(&weak_1.id));
    assert_eq!(
        dag.worker_weight(&miner_a),
        strong_2.verified_weight + strong_3.verified_weight
    );

    // Wave 3B `retired_ids` fix: a share referencing retired `weak_1.id` is accepted as a valid
    // historical DAG parent (matching `retired_ids`'s doc comment), while a never-seen parent is
    // still rejected as `UnknownParent`.
    let on_retired = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        miner_b,
        None,
        vec![weak_1.id],
        900,
        2,
        &cfg,
    );
    assert_eq!(dag.submit_share(on_retired), Ok(()));
    let on_unknown = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        miner_b,
        None,
        vec![Hash32([0xee; 32])],
        1_200,
        2,
        &cfg,
    );
    assert_eq!(
        dag.submit_share(on_unknown),
        Err(ShareError::UnknownParent(Hash32([0xee; 32])))
    );
}

#[test]
#[allow(deprecated)]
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
        .with_zk_verifier(accept_all_zk())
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
    let total_paid: u128 = settlement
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
        .with_zk_verifier(accept_all_zk())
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
    let total_paid: u128 = settlement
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
    let mut zk_dag = EpochShareDag::new(EpochId(0), seed, 2, cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(accept_all_zk());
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
        assert!(EDGE_RELAY_ACTIVATED);
    }
    assert!(edge_relay_accepted());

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

    // Opt-in DAG rejects unauthenticated EdgeRelay shares until backed by PoNC eligibility + PoW
    // or a registered verified receipt bundle (`C-07`), and rejects forged non-zero weight.
    let mut dag = EpochShareDag::new(epoch, seed, 2, cfg)
        .with_edge_relay(true)
        .with_eligible_edge_relays([relay_only]);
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
    // Unauthenticated zero-PoW EdgeRelay share (vrf_anchor == 0, unregistered) is refused (`C-07`).
    assert_eq!(
        dag.precheck_share_header(&edge1),
        Err(ShareError::UnauthenticatedEdgeRelay)
    );

    let pow_bits = dag.effective_edge_relay_pow_bits();
    let edge1 =
        ComputeShare::mine_edge_relay_share(epoch, &seed, relay_only, vec![], 10, root1, pow_bits)
            .expect("PoW-authenticated edge relay share");
    assert_eq!(dag.precheck_share_header(&edge1), Ok(()));
    assert_eq!(dag.upsert_best_cpu_share(edge1.clone()), Ok(true));
    assert_eq!(dag.worker_weight(&relay_only), 0);
    assert_eq!(dag.edge_relay_commitments(), vec![(relay_only, 10, root1)]);

    // Upgrading with equal or fewer packets is ignored; strictly more packets upgrades in-place.
    let edge_same =
        ComputeShare::mine_edge_relay_share(epoch, &seed, relay_only, vec![], 10, root2, pow_bits)
            .unwrap();
    assert_eq!(dag.upsert_best_edge_relay_share(edge_same), Ok(false));

    let edge2 =
        ComputeShare::mine_edge_relay_share(epoch, &seed, relay_only, vec![], 25, root2, pow_bits)
            .unwrap();
    assert_eq!(dag.upsert_best_edge_relay_share(edge2.clone()), Ok(true));
    assert_eq!(dag.edge_relay_commitments(), vec![(relay_only, 25, root2)]);
    assert_eq!(dag.worker_weight(&relay_only), 0);
    // Evicted `edge1` remains retired so it cannot be re-submitted.
    let edge1_id = edge1.id;
    assert_eq!(
        dag.submit_share(edge1),
        Err(ShareError::DuplicateShare(edge1_id))
    );

    // A CPU share referencing `edge2` as parent does NOT pin `edge2` against a strictly higher
    // packet-count relay commitment (`edge2` moves to `retired_ids`), and an `EdgeRelay` share
    // from `miner` never inflates `miner`'s PoNC compute weight.
    let cpu = ComputeShare::mine_cpu_share(epoch, &seed, miner, None, vec![edge2.id], 0, 2, &cfg);
    let cpu_w = cpu.verified_weight;
    dag.submit_share(cpu).unwrap();
    assert_eq!(dag.worker_weight(&miner), cpu_w);

    let miner_edge = ComputeShare::mine_edge_relay_share(
        epoch,
        &seed,
        miner,
        vec![],
        16,
        Hash32([0xb1; 32]),
        pow_bits,
    )
    .unwrap();
    dag.submit_share(miner_edge).unwrap();
    assert_eq!(dag.worker_weight(&miner), cpu_w);

    let edge3 =
        ComputeShare::mine_edge_relay_share(epoch, &seed, relay_only, vec![], 50, root3, pow_bits)
            .unwrap();
    assert_eq!(dag.upsert_best_edge_relay_share(edge3), Ok(true));
    assert!(dag.is_retired(&edge2.id));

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

    // 4 hybrid PoNC CPU miners (`m0..m3`) + 2 eligible relay nodes (`relay_1x`, `relay_4x`,
    // registered in `eligible` so they pass the Wave 3B anti-Sybil check, though carrying no
    // active PoNC share in `dag` so their committee weight remains 0).
    // `m0` is BOTH a PoNC miner AND a relay (earns from both pools, committee weight unchanged).
    let mut miners: Vec<Keypair> = (10u8..14)
        .map(|b| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [b; 32]))
        .collect();
    let relay_1x_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xd1; 32]);
    let relay_4x_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xd2; 32]);
    let mut eligible: BTreeMap<Address, HybridKeyBundle> = BTreeMap::new();
    for kp in miners.iter().chain([&relay_1x_kp, &relay_4x_kp]) {
        eligible.insert(kp.address(), kp.hybrid_key_bundle().unwrap().clone());
    }

    let relay_1x = relay_1x_kp.address();
    let relay_4x = relay_4x_kp.address();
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

    // Commit verified relay receipt bundle into the Share-DAG and verify zero PoNC weight inflation.
    let r1_receipts: Vec<SignedRelayReceipt> = receipts
        .iter()
        .filter(|r| r.relay_node == relay_1x)
        .cloned()
        .collect();
    let r1_root = compute_receipt_root(epoch, relay_1x, &r1_receipts);
    dag.submit_verified_edge_relay_share(
        ComputeShare::new_edge_relay_share(epoch, relay_1x, vec![], 9, r1_root).unwrap(),
        &chain,
        &r1_receipts,
        &eligible,
        MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
        MIN_DISTINCT_RELAY_PEERS_MAINNET,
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
        (0u128, 0u128, 1u16),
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
        assert_eq!(
            s.vesting_epoch,
            EpochId(epoch.0 + DEFAULT_REWARD_VESTING_EPOCHS)
        );

        let distributable =
            s.minted_emission.bits() + s.worker_fee_pool.bits() + s.endurance_drip.bits();
        let total_paid: u128 = s.payouts.iter().map(|(_, amt, _)| amt.bits()).sum();
        let relay_sum: u128 = breakdown.relay_payouts.values().map(|a| a.bits()).sum();
        let remainder_to_endurance = s
            .endurance_deposited
            .bits()
            .checked_sub(sp.endurance_deposit.bits())
            .expect("endurance_deposited must be >= split.endurance_deposit");

        // Exact 1-bit conservation with remainder routed to `endurance_deposited`.
        assert_eq!(
            total_paid + remainder_to_endurance,
            distributable,
            "phi={phi_bps} must conserve exact bits"
        );
        assert_eq!(
            breakdown.work_pool_paid.bits() + breakdown.forwarding_pool_paid.bits(),
            total_paid
        );
        assert_eq!(relay_sum, breakdown.forwarding_pool_paid.bits());

        // Hard cap: forwarding pool NEVER exceeds half of distributable bits.
        assert!(
            breakdown.forwarding_pool_paid.bits() * 2 <= distributable,
            "phi={phi_bps} exceeded 50% hard cap"
        );
        let (expected_fwd_pool, _) = split_reward_pools(distributable, phi_bps);
        if phi_bps >= PHI_HARD_CAP_BPS {
            assert_eq!(expected_fwd_pool, distributable / 2);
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
        // and `relay_4x = (F * 6) / 12 = F/2` (no remainder dumped onto top relay).
        let p_1x = breakdown.relay_payouts[&relay_1x].bits();
        let p_4x = breakdown.relay_payouts[&relay_4x].bits();
        let p_miner_relay = breakdown.relay_payouts[&miner_relay].bits();
        assert_eq!(p_1x, expected_fwd_pool * 3 / 12);
        assert_eq!(p_miner_relay, expected_fwd_pool * 3 / 12);
        assert_eq!(p_4x, expected_fwd_pool * 6 / 12);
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

#[test]
fn payout_merkle_root_promotes_odd_nodes_is_order_independent_and_enforces_vesting() {
    assert_eq!(compute_payout_merkle_root(&[]), Hash32::ZERO);
    let empty_root = PayoutMerkleRoot::from_payouts(EpochId(10), &[]);
    assert_eq!(empty_root.root, Hash32::ZERO);
    assert_eq!(empty_root.leaf_count, 0);
    assert_eq!(empty_root.total_bits, 0);
    assert_eq!(empty_root.vesting_epoch, EpochId(70));
    assert!(!empty_root.is_vested_at(EpochId(69)));
    assert!(empty_root.is_vested_at(EpochId(70)));

    for count in [1usize, 2, 3, 4, 5, 7, 9, 16, 17] {
        let payouts: Vec<(Address, Amount)> = (0..count)
            .map(|i| {
                let mut b = [0u8; 32];
                b[0] = (count - i) as u8; // intentionally reversed
                b[31] = i as u8;
                (
                    Address::from_bytes(b),
                    Amount::from_bits((i as u128 + 1) * 1_000_000_000_000),
                )
            })
            .collect();
        let mut reversed = payouts.clone();
        reversed.reverse();
        let r1 = compute_payout_merkle_root(&payouts);
        let r2 = compute_payout_merkle_root(&reversed);
        assert_ne!(r1, Hash32::ZERO);
        assert_eq!(r1, r2, "count={count} must be order-independent");

        let meta = PayoutMerkleRoot::from_payouts(EpochId(5), &payouts);
        assert_eq!(meta.root, r1);
        assert_eq!(meta.leaf_count, count as u64);
        assert_eq!(
            meta.vesting_epoch,
            EpochId(5 + DEFAULT_REWARD_VESTING_EPOCHS)
        );

        for &(addr, amt) in &payouts {
            let proof = prove_payout(&payouts, &addr).expect("proof exists");
            assert!(verify_payout(&r1, &addr, amt, &proof));
            assert!(!meta.verify_at(EpochId(64), &addr, amt, &proof));
            assert!(meta.verify_at(EpochId(65), &addr, amt, &proof));
            // Tampered amount rejected.
            assert!(!verify_payout(
                &r1,
                &addr,
                Amount::from_bits(amt.bits() + 1),
                &proof
            ));
            // CVE-2012-2459: extra trailing sibling or flipped direction rejected.
            let mut bad_extra = proof.clone();
            bad_extra.siblings.push((Hash32::ZERO, true));
            assert!(!verify_payout(&r1, &addr, amt, &bad_extra));
            if let Some(first) = proof.siblings.first() {
                let mut bad_dir = proof.clone();
                bad_dir.siblings[0].1 = !first.1;
                assert!(!verify_payout(&r1, &addr, amt, &bad_dir));
            }
        }
        assert!(prove_payout(&payouts, &Address::from_bytes([0xff; 32])).is_none());
    }

    // Odd 3-leaf tree must promote leaf[2], NOT equal a 4-leaf tree with duplicated leaf[2].
    let a = Address::from_bytes([1; 32]);
    let b = Address::from_bytes([2; 32]);
    let c = Address::from_bytes([3; 32]);
    let l0 = payout_leaf_hash(&a, Amount::from_bits(10));
    let l1 = payout_leaf_hash(&b, Amount::from_bits(20));
    let l2 = payout_leaf_hash(&c, Amount::from_bits(30));
    let expected_raw = payout_node_hash(&payout_node_hash(&l0, &l1), &l2);
    let expected_promoted = domain_hash(
        PAYOUT_ROOT_DOMAIN,
        &[&3u64.to_le_bytes(), expected_raw.as_bytes()],
    );
    let root_3 = compute_payout_merkle_root(&[
        (a, Amount::from_bits(10)),
        (b, Amount::from_bits(20)),
        (c, Amount::from_bits(30)),
    ]);
    assert_eq!(root_3, expected_promoted);
    // Forged `leaf_count` proof for a promoted trailing leaf must be rejected by bare `verify_payout`.
    let proof_c = prove_payout(
        &[
            (a, Amount::from_bits(10)),
            (b, Amount::from_bits(20)),
            (c, Amount::from_bits(30)),
        ],
        &c,
    )
    .unwrap();
    let forged_count = PayoutInclusionProof {
        leaf_index: proof_c.leaf_index,
        leaf_count: 5,
        siblings: proof_c.siblings.clone(),
    };
    assert!(!verify_payout(
        &root_3,
        &c,
        Amount::from_bits(30),
        &forged_count
    ));
}

#[test]
fn dag_bounded_top_k_eviction_and_cumulative_work() {
    let seed = domain_hash("TEST.TOPK", &[b"ep0"]);
    let cfg = PoncVmConfig {
        scratchpad_words: 64,
        rounds: 32,
    };
    let cap = 8usize;
    let mut dag = EpochShareDag::new(EpochId(0), seed, 1, cfg).with_max_shares(cap);

    let mut all_shares = Vec::new();
    for i in 0..32u8 {
        let author = Address::from_bytes([i + 1; 32]);
        let sh = ComputeShare::mine_cpu_share(EpochId(0), &seed, author, None, vec![], 0, 1, &cfg);
        all_shares.push(sh.clone());
        let _ = dag.submit_share(sh);
        assert!(dag.shares().len() <= cap);
    }
    assert_eq!(dag.shares().len(), cap);

    // Exactly the top `cap` shares ordered by `(verified_weight, id)` must be retained.
    all_shares.sort_by_key(|s| (s.verified_weight, s.id));
    let expected_top: Vec<Hash32> = all_shares.iter().rev().take(cap).map(|s| s.id).collect();
    for id in &expected_top {
        assert!(dag.shares().iter().any(|s| s.id == *id));
    }
    let expected_work: u128 = dag
        .shares()
        .iter()
        .map(|s| u128::from(s.verified_weight))
        .sum();
    assert_eq!(dag.cumulative_work_u128(), expected_work);

    // Submitting the weakest share again returns `DagFull` or `DuplicateShare` (if retired).
    let weakest = &all_shares[0];
    assert!(
        dag.is_retired(&weakest.id)
            || matches!(
                dag.submit_share(weakest.clone()),
                Err(ShareError::DagFull { .. })
            )
    );

    // A share referencing a weaker share evicted by top-K cap is rejected? No, retired parent is accepted!
    let evicted = all_shares
        .iter()
        .find(|s| dag.is_retired(&s.id))
        .expect("some share retired");
    let strong_author = Address::from_bytes([0xfe; 32]);
    let strong_on_evicted = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        strong_author,
        None,
        vec![evicted.id],
        0,
        10,
        &cfg,
    );
    assert_eq!(dag.submit_share(strong_on_evicted), Ok(()));
    assert_eq!(dag.shares().len(), cap);
}

#[test]
fn beneficiary_slot_pinning_with_child_is_defeated_by_heavier_victim_share() {
    let seed = domain_hash("TEST.PIN.GRIEF", &[b"ep0"]);
    let cfg = PoncVmConfig {
        scratchpad_words: 64,
        rounds: 32,
    };
    let victim = Address::from_bytes([0xaa; 32]);
    let eve1 = Address::from_bytes([0xe1; 32]);
    let eve2 = Address::from_bytes([0xe2; 32]);
    let pinner = Address::from_bytes([0xe3; 32]);

    let mut dag = EpochShareDag::new(EpochId(0), seed, 2, cfg);
    let weak1 =
        ComputeShare::mine_cpu_share(EpochId(0), &seed, eve1, Some(victim), vec![], 0, 2, &cfg);
    let weak2 =
        ComputeShare::mine_cpu_share(EpochId(0), &seed, eve2, Some(victim), vec![], 0, 2, &cfg);
    assert_eq!(dag.upsert_best_cpu_share(weak1.clone()), Ok(true));
    assert_eq!(dag.upsert_best_cpu_share(weak2.clone()), Ok(true));

    // Eve pins BOTH weak shares as parents of a child share.
    let pin_child = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        pinner,
        None,
        vec![weak1.id, weak2.id],
        0,
        2,
        &cfg,
    );
    dag.submit_share(pin_child).unwrap();
    assert_eq!(dag.parent_refcount(&weak1.id), 1);
    assert_eq!(dag.parent_refcount(&weak2.id), 1);

    // Victim submits a strictly heavier share and STILL evicts Eve's weakest pinned share!
    let mut nonce = 0u64;
    let strong = loop {
        let sh =
            ComputeShare::mine_cpu_share(EpochId(0), &seed, victim, None, vec![], nonce, 4, &cfg);
        if sh.verified_weight > weak1.verified_weight.max(weak2.verified_weight) {
            break sh;
        }
        nonce = match sh.work {
            WorkProof::CpuVm { nonce, .. } => nonce + 1,
            _ => nonce + 1,
        };
    };
    assert_eq!(dag.upsert_best_cpu_share(strong.clone()), Ok(true));
    assert_eq!(dag.worker_weight(&victim), strong.verified_weight);
    assert!(dag.is_retired(&weak1.id) || dag.is_retired(&weak2.id));
}

#[test]
fn vrf_anchor_shard_id_and_compact_parent_bitfield() {
    let seed = domain_hash("TEST.VRF.SHARD", &[b"ep0"]);
    let cfg = PoncVmConfig::devnet_profile();
    let author = Address::from_bytes([0x12; 32]);
    let base = ComputeShare::mine_cpu_share(EpochId(2), &seed, author, None, vec![], 0, 1, &cfg);
    assert_eq!(base.vrf_anchor, [0u8; 32]);
    assert_eq!(base.shard_id, 0);
    assert!(base.has_canonical_id());

    let anchored = base.clone().with_vrf_anchor_and_shard([0x77; 32], 3);
    assert_ne!(anchored.id, base.id);
    assert!(anchored.has_canonical_id());

    let mut tampered_shard = anchored.clone();
    tampered_shard.shard_id = 4;
    assert!(!tampered_shard.has_canonical_id());
    let mut tampered_vrf = anchored.clone();
    tampered_vrf.vrf_anchor[0] ^= 1;
    assert!(!tampered_vrf.has_canonical_id());

    let mut dag = EpochShareDag::new(EpochId(2), seed, 1, cfg);
    assert_eq!(
        dag.submit_share(tampered_shard),
        Err(ShareError::IdMismatch)
    );
    assert_eq!(dag.submit_share(tampered_vrf), Err(ShareError::IdMismatch));
    assert_eq!(dag.submit_share(anchored), Ok(()));

    // Parent bitfield: 512 shares = 64 bytes (vs 2,048 bytes for 64 x 32-byte hashes).
    let indices: Vec<u16> = vec![511, 0, 7, 8, 63, 255, 7, 512]; // dup 7 + out-of-range 512
    let bf = encode_parent_bitfield(&indices, 512);
    assert_eq!(bf.len(), 64);
    assert_eq!(
        decode_parent_bitfield(&bf, 512),
        Some(vec![0, 7, 8, 63, 255, 511])
    );
    // Empty & non-multiple-of-8 cases + non-canonical padding rejection.
    assert_eq!(encode_parent_bitfield(&[], 0), Vec::<u8>::new());
    assert_eq!(decode_parent_bitfield(&[], 0), Some(vec![]));
    let mut bf10 = encode_parent_bitfield(&[0, 9], 10);
    assert_eq!(bf10.len(), 2);
    assert_eq!(decode_parent_bitfield(&bf10, 10), Some(vec![0, 9]));
    bf10[1] |= 0b0000_0100; // bit 10 is padding for num_shares=10
    assert_eq!(decode_parent_bitfield(&bf10, 10), None);
    assert_eq!(decode_parent_bitfield(&bf10, 16), Some(vec![0, 9, 10]));
    assert_eq!(decode_parent_bitfield(&[0u8; 1], 10), None);
}

#[test]
fn zk_state_requires_real_verifier_and_pousw_hook_defaults_disabled() {
    let seed = domain_hash("TEST.ZK.VERIFIER", &[b"ep0"]);
    let cfg = PoncVmConfig::devnet_profile();
    let prover = Address::from_bytes([0x44; 32]);
    let zk = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &seed,
        prover,
        None,
        vec![],
        9_999,
        Hash32([0xde; 32]),
    );

    // [E-01] Default CanonicalZkFoldVerifier fails closed until explicitly bound to a real
    // cryptographic STARK state-transition proof commitment + expected_state_root.
    let mut default_zk = EpochShareDag::new(EpochId(0), seed, 1, cfg).with_recursive_zk(true);
    assert!(default_zk.has_zk_verifier());
    assert_eq!(default_zk.precheck_share_header(&zk), Ok(()));
    assert_eq!(
        default_zk.submit_share(zk.clone()),
        Err(ShareError::InvalidZkProof)
    );

    // Binding only expected_state_root without a real proof commitment STILL fails closed:
    let mut root_only_zk = EpochShareDag::new(EpochId(0), seed, 1, cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(Arc::new(CanonicalZkFoldVerifier::with_expected_state_root(
            Hash32([0xde; 32]),
        )));
    assert_eq!(
        root_only_zk.submit_share(zk.clone()),
        Err(ShareError::InvalidZkProof)
    );

    // Binding a real verified state-transition proof commitment rejects low-work 6-bit 9,999-tx
    // claims (`C-01`: tx-count-scaled work requires 12 leading zero bits for 9,999 txs), and
    // accepts ONLY a share that satisfies the scaled difficulty and exact transition binding:
    let mut bound_zk = EpochShareDag::new(EpochId(0), seed, 1, cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(Arc::new(CanonicalZkFoldVerifier::with_verified_transition(
            EpochId(0),
            Hash32([0x11; 32]),
            Hash32([0xde; 32]),
            9_999,
            seed,
            Hash32([0xaa; 32]),
        )));
    if match &zk.work {
        WorkProof::RecursiveZkState { proof_digest, .. } => {
            proof_digest.leading_zeros() < min_zk_zero_bits_for_tx_count(9_999)
        }
        _ => false,
    } {
        assert_eq!(
            bound_zk.submit_share(zk.clone()),
            Err(ShareError::InvalidZkProof)
        );
    }
    let scaled_zk = ComputeShare::new_zk_prover_share_with_difficulty(
        EpochId(0),
        &seed,
        prover,
        None,
        vec![],
        9_999,
        Hash32([0xde; 32]),
        min_zk_zero_bits_for_tx_count(9_999),
    );
    // Keep share weight canonical against the DAG's epoch floor (`effective_zk_min_zero_bits`):
    let mut scaled_zk_canonical = scaled_zk;
    if let WorkProof::RecursiveZkState { proof_digest, .. } = scaled_zk_canonical.work {
        scaled_zk_canonical.verified_weight =
            canonical_zk_share_weight(&proof_digest, 9_999, bound_zk.effective_zk_min_zero_bits());
    }
    assert_eq!(bound_zk.submit_share(scaled_zk_canonical), Ok(()));

    let zero_root_zk = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &seed,
        Address::from_bytes([0x45; 32]),
        None,
        vec![],
        10,
        Hash32::ZERO,
    );
    assert_eq!(
        bound_zk.submit_share(zero_root_zk),
        Err(ShareError::InvalidZkProof)
    );

    // Explicitly clearing the verifier still unconditionally rejects RecursiveZkState shares!
    let mut no_v = EpochShareDag::new(EpochId(0), seed, 1, cfg).with_recursive_zk(true);
    no_v.set_zk_verifier(None);
    assert!(!no_v.has_zk_verifier());
    assert_eq!(
        no_v.precheck_share_header(&zk),
        Err(ShareError::RecursiveZkDisabled)
    );
    assert_eq!(
        no_v.submit_share(zk.clone()),
        Err(ShareError::RecursiveZkDisabled)
    );
    assert_eq!(
        no_v.upsert_best_zk_share(zk.clone()),
        Err(ShareError::RecursiveZkDisabled)
    );

    // With RejectAllZkStateVerifier installed => rejected with InvalidZkProof in validate_work.
    let mut rej = EpochShareDag::new(EpochId(0), seed, 1, cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(Arc::new(RejectAllZkStateVerifier));
    assert!(rej.has_zk_verifier());
    assert_eq!(rej.precheck_share_header(&zk), Ok(()));
    assert_eq!(
        rej.submit_share(zk.clone()),
        Err(ShareError::InvalidZkProof)
    );

    // W-02 PoUSW hook defaults to reject-all and caps bonus at 20%.
    let claim = StarkJobClaim {
        job_id: Hash32([1; 32]),
        inputs_root: Hash32([2; 32]),
        suite_id: 1,
        proof_digest: Hash32([3; 32]),
        worker: prover,
    };
    assert!(!DisabledZkJobVerifier.verify_job(&claim, b"proof"));
    assert_eq!(MAX_POUSW_EMISSION_BONUS_BPS, 2_000);
    assert_eq!(
        split_pousw_emission_bonus(INITIAL_EPOCH_EMISSION_BITS, 5_000),
        (
            INITIAL_EPOCH_EMISSION_BITS / 5,
            INITIAL_EPOCH_EMISSION_BITS - INITIAL_EPOCH_EMISSION_BITS / 5
        )
    );
    assert_eq!(
        split_pousw_emission_bonus(u128::MAX, 2_000).0
            + split_pousw_emission_bonus(u128::MAX, 2_000).1,
        u128::MAX
    );
}

#[test]
fn v2_light_matches_full_and_mainnet_growth_schedule() {
    // Growth schedule checks: 16 MiB cache, 256 MiB base dataset, +5% every 51,200 epochs, 8 GiB cap.
    let p0 = CpuVmProfile::mainnet_v2(EpochId(0));
    assert_eq!(p0.cache_items, 262_144);
    assert_eq!(p0.cache_bytes(), 16 * 1024 * 1024);
    assert_eq!(p0.dataset_items, 4_194_304);
    assert_eq!(p0.dataset_bytes(), 256 * 1024 * 1024);
    assert_eq!(p0.accesses, 32);

    let p_before = CpuVmProfile::mainnet_v2(EpochId(51_199));
    assert_eq!(p_before.dataset_items, p0.dataset_items);
    let p1 = CpuVmProfile::mainnet_v2(EpochId(51_200));
    assert_eq!(p1.dataset_items, p0.dataset_items + p0.dataset_items / 20);
    let p_far = CpuVmProfile::mainnet_v2(EpochId(u64::MAX));
    assert_eq!(p_far.dataset_items, CPU_VM_V2_MAINNET_MAX_DATASET_ITEMS);
    assert_eq!(p_far.dataset_bytes(), 8 * 1024 * 1024 * 1024);

    // Devnet profile: 4 KiB cache, 32 KiB dataset, K = 8.
    let dev = CpuVmProfile::devnet_profile();
    assert_eq!(dev.cache_bytes(), 4 * 1024);
    assert_eq!(dev.dataset_bytes(), 32 * 1024);
    assert_eq!(dev.accesses, 8);

    let seed = domain_hash("TEST.VM.V2", &[b"epoch-0"]);
    let cache = compute_epoch_cache(&seed, dev.cache_items);
    assert_eq!(cache.len(), dev.cache_items);
    let dataset: Vec<[u8; 64]> = (0..dev.dataset_items)
        .map(|i| compute_dataset_item(&cache, i))
        .collect();

    let worker = Address::from_bytes([0x55; 32]);
    for nonce in 0..8u64 {
        for signal in [0u32, 1, 0xdead_beef] {
            let light = hash_v2_light(&cache, &dev, &worker, nonce, signal);
            let full = hash_v2_full(&dataset, &dev, &worker, nonce, signal);
            assert_eq!(light, full, "mismatch at nonce={nonce} signal={signal}");
            assert!(verify_light(&cache, &dev, &worker, nonce, signal, &full));
            let mut bad = full;
            bad.0[0] ^= 1;
            assert!(!verify_light(&cache, &dev, &worker, nonce, signal, &bad));
        }
    }
    // Truncated cache is rejected by verify_light.
    let d0 = hash_v2_light(&cache, &dev, &worker, 0, 0);
    assert!(!verify_light(
        &cache[..dev.cache_items - 1],
        &dev,
        &worker,
        0,
        0,
        &d0
    ));
    assert_ne!(d0, hash_v2_light(&cache, &dev, &worker, 1, 0));
    assert_ne!(d0, hash_v2_light(&cache, &dev, &worker, 0, 1));
}

#[test]
fn edge_relay_dedicated_dag_quota_prevents_cpu_eviction_and_caps_relay_flood() {
    let seed = domain_hash("TEST.EDGE_RELAY.QUOTA", &[b"ep7"]);
    let cfg = PoncVmConfig::devnet_profile();
    let epoch = EpochId(7);

    // max_shares = 20 -> 15% reserved for EdgeRelay = 3 slots.
    let mut dag = EpochShareDag::new(epoch, seed, 1, cfg)
        .with_max_shares(20)
        .with_edge_relay(true);
    assert_eq!(dag.reserved_edge_relay_slots(), 3);

    // Fill the entire 20-slot DAG with CPU shares first.
    for i in 0u8..20 {
        let author = Address::from_bytes([0x10 + i; 32]);
        let cpu = ComputeShare::mine_cpu_share(epoch, &seed, author, None, vec![], 0, 1, &cfg);
        dag.submit_share(cpu).expect("initial cpu fills dag");
    }
    assert_eq!(dag.shares().len(), 20);
    assert!(dag.edge_relay_commitments().is_empty());

    // Now submit 5 PoNC-eligible, PoW-authenticated weight-0 EdgeRelay shares with packets
    // 10, 20, 30, 40, 50. The first 3 MUST reclaim reserved slots from the weakest CPU shares
    // (staying >= reserved_cpu_dag_slots = 14); #4 and #5 evict the weakest EdgeRelay shares
    // (10, 20) so exactly top-3 relays (30, 40, 50) stay active!
    let pow_bits = dag.effective_edge_relay_pow_bits();
    let mut relay_addrs = Vec::new();
    for i in 0u8..5 {
        let addr = Address::from_bytes([0x80 + i; 32]);
        dag.add_eligible_edge_relay(addr);
        relay_addrs.push(addr);
        let pkts = u32::from(i + 1) * 10;
        let relay = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            addr,
            vec![],
            pkts,
            Hash32([0xa0 + i; 32]),
            pow_bits,
        )
        .unwrap();
        dag.submit_share(relay)
            .expect("stronger relay enters reserved quota");
    }
    assert_eq!(dag.shares().len(), 20);
    let commitments = dag.edge_relay_commitments();
    assert_eq!(commitments.len(), 3);
    let kept_pkts: alloc::collections::BTreeSet<u32> =
        commitments.iter().map(|&(_, p, _)| p).collect();
    assert_eq!(kept_pkts, alloc::collections::BTreeSet::from([30, 40, 50]));
    let kept_addrs: alloc::collections::BTreeSet<Address> =
        commitments.iter().map(|&(a, _, _)| a).collect();
    assert_eq!(
        kept_addrs,
        alloc::collections::BTreeSet::from([relay_addrs[2], relay_addrs[3], relay_addrs[4]])
    );

    // A weaker authenticated relay (packets = 5) is rejected with DagFull without touching CPU shares.
    let weak_addr = Address::from_bytes([0x99; 32]);
    dag.add_eligible_edge_relay(weak_addr);
    let weak_relay = ComputeShare::mine_edge_relay_share(
        epoch,
        &seed,
        weak_addr,
        vec![],
        5,
        Hash32([0xee; 32]),
        pow_bits,
    )
    .unwrap();
    assert!(matches!(
        dag.submit_share(weak_relay),
        Err(ShareError::DagFull { .. })
    ));

    // Flooding 10 heavy CPU shares (min_zero_bits = 6) MUST NEVER evict any of the 3 EdgeRelay shares!
    for i in 0u8..10 {
        let heavy_author = Address::from_bytes([0x40 + i; 32]);
        let heavy_cpu =
            ComputeShare::mine_cpu_share(epoch, &seed, heavy_author, None, vec![], 0, 6, &cfg);
        let _ = dag.submit_share(heavy_cpu);
    }
    assert_eq!(dag.shares().len(), 20);
    let after_commitments = dag.edge_relay_commitments();
    assert_eq!(after_commitments.len(), 3);
    let after_pkts: alloc::collections::BTreeSet<u32> =
        after_commitments.iter().map(|&(_, p, _)| p).collect();
    assert_eq!(after_pkts, alloc::collections::BTreeSet::from([30, 40, 50]));
}

#[test]
fn zk_min_difficulty_scales_with_epoch_difficulty_and_rejects_fixed_6bit_spam() {
    // Low/devnet difficulties <= 10 CPU bits stay at MIN_ZK_ZERO_BITS (6).
    assert_eq!(effective_zk_min_zero_bits(0), MIN_ZK_ZERO_BITS);
    assert_eq!(
        effective_zk_min_zero_bits(10 * DIFFICULTY_Q8_ONE_BIT),
        MIN_ZK_ZERO_BITS
    );
    // Mainnet genesis (13 CPU bits) -> 9 ZK bits.
    assert_eq!(effective_zk_min_zero_bits(13 * DIFFICULTY_Q8_ONE_BIT), 9);
    // 1M nodes (~18 CPU bits) -> 14 ZK bits; 1B nodes (~28 CPU bits) -> 24 ZK bits.
    assert_eq!(effective_zk_min_zero_bits(18 * DIFFICULTY_Q8_ONE_BIT), 14);
    assert_eq!(effective_zk_min_zero_bits(28 * DIFFICULTY_Q8_ONE_BIT), 24);

    let seed = domain_hash("TEST.ZK.SCALE", &[b"ep1"]);
    let cfg = PoncVmConfig::devnet_profile();
    let prover = Address::from_bytes([0x77; 32]);
    let root = Hash32([0x55; 32]);

    // Mainnet-genesis difficulty DAG (13 CPU bits => 9 ZK bits required).
    let mut dag = EpochShareDag::new(EpochId(1), seed, 13, cfg).with_recursive_zk(true);
    assert_eq!(dag.effective_zk_min_zero_bits(), 9);

    // Find a 6..8-bit ZK share (valid at fixed 6-bit devnet, MUST be rejected at 13-bit Mainnet!).
    let mut nonce = 0u64;
    let spam_6bit = loop {
        if let Some(sh) = ComputeShare::try_zk_prover_share_at_nonce(
            EpochId(1),
            &seed,
            prover,
            None,
            vec![],
            100,
            root,
            nonce,
        ) {
            let zeros = match &sh.work {
                WorkProof::RecursiveZkState { proof_digest, .. } => proof_digest.leading_zeros(),
                _ => 0,
            };
            if zeros < 9 {
                break sh;
            }
        }
        nonce += 1;
    };
    assert!(matches!(
        dag.precheck_share_header(&spam_6bit),
        Err(ShareError::InsufficientDifficulty {
            required_zeros: 9,
            ..
        })
    ));
    assert!(matches!(
        dag.submit_share(spam_6bit),
        Err(ShareError::InsufficientDifficulty {
            required_zeros: 9,
            ..
        })
    ));

    // A share mined at the scaled 9-bit difficulty is rejected by the unbound fail-closed
    // default verifier ([E-01]), and accepted once bound to a verified proof commitment.
    let valid_9bit = ComputeShare::new_zk_prover_share_with_difficulty(
        EpochId(1),
        &seed,
        prover,
        None,
        vec![],
        100,
        root,
        dag.effective_zk_min_zero_bits(),
    );
    assert_eq!(
        dag.submit_share(valid_9bit.clone()),
        Err(ShareError::InvalidZkProof)
    );
    dag.set_zk_verifier(Some(Arc::new(
        CanonicalZkFoldVerifier::with_verified_transition(
            EpochId(1),
            Hash32([0x01; 32]),
            root,
            100,
            seed,
            Hash32([0x99; 32]),
        ),
    )));
    assert_eq!(dag.submit_share(valid_9bit), Ok(()));
}

#[test]
fn e01_zk_shares_cannot_evict_honest_cpu_shares_and_zero_cpu_grants_zero_zk_credit() {
    let seed = domain_hash("TEST.E01.PARTITION", &[b"ep0"]);
    let cfg = PoncVmConfig::devnet_profile();

    // 1. Pre-flooding a max_shares=10 DAG with 12 massive-weight ZK shares admits strictly <= 3
    //    (<= 30%) ZK shares and preserves >= 7 (>= 70%) slots for honest low-weight CPU miners!
    let mut dag = EpochShareDag::new(EpochId(0), seed, 1, cfg)
        .with_max_shares(10)
        .with_recursive_zk(true)
        .with_zk_verifier(accept_all_zk())
        .with_max_zk_share_bps(3_000);
    assert_eq!(dag.reserved_cpu_dag_slots(), 7);
    assert_eq!(dag.max_zk_dag_slots(), 3);

    for i in 0..12u8 {
        let zk = ComputeShare::new_zk_prover_share(
            EpochId(0),
            &seed,
            Address::from_bytes([0xa0 + i; 32]),
            None,
            vec![],
            10_000, // maximum ZK weight
            Hash32([0x55; 32]),
        );
        let _ = dag.submit_share(zk);
    }
    assert_eq!(dag.zk_share_count(), 3);
    assert_eq!(dag.cpu_share_count(), 0);

    // Zero CPU shares -> ZK credit MUST be strictly 0 (NO uncapped ZK takeover!).
    let zero_cpu_settlement = dag.settle_epoch(Amount::from_bits(1_000_000));
    assert!(
        zero_cpu_settlement.payouts.is_empty(),
        "ZK-only epoch with raw_cpu_total == 0 must receive zero payouts"
    );
    assert_eq!(zero_cpu_settlement.minted_emission, Amount::ZERO);

    // Even if max_zk_share_bps == 10_000, raw_cpu_total == 0 STILL caps ZK credit strictly to 0!
    let uncapped_cfg_dag = dag.clone().with_max_zk_share_bps(10_000);
    let zero_cpu_even_at_10k = uncapped_cfg_dag.settle_epoch(Amount::from_bits(1_000_000));
    assert!(zero_cpu_even_at_10k.payouts.is_empty());
    assert_eq!(zero_cpu_even_at_10k.minted_emission, Amount::ZERO);

    // All 7 honest low-weight CPU miners enter cleanly into their reserved 70% slots!
    let mut honest_cpu_ids = Vec::new();
    for i in 0..7u8 {
        let cpu = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            Address::from_bytes([0x10 + i; 32]),
            None,
            vec![],
            0,
            1,
            &cfg,
        );
        honest_cpu_ids.push(cpu.id);
        dag.submit_share(cpu)
            .expect("honest CPU miner must enter reserved >= 70% DAG slot");
    }
    assert_eq!(dag.cpu_share_count(), 7);
    assert_eq!(dag.zk_share_count(), 3);

    // Additional ultra-heavy ZK flood CANNOT evict a single honest CPU share!
    for i in 20..35u8 {
        let zk = ComputeShare::new_zk_prover_share(
            EpochId(0),
            &seed,
            Address::from_bytes([0xa0 + i; 32]),
            None,
            vec![],
            10_000,
            Hash32([0x66; 32]),
        );
        let _ = dag.submit_share(zk);
    }
    assert_eq!(dag.cpu_share_count(), 7);
    assert_eq!(dag.zk_share_count(), 3);
    for id in &honest_cpu_ids {
        assert!(
            dag.shares().iter().any(|s| &s.id == id),
            "ZK flood must NEVER evict an honest CpuVm share"
        );
    }

    // 2. [P-C09] + [E-01]: When 10 honest CPU shares fill 100% of max_shares=10 (7 reserved +
    //    3 unreserved overflow slots), incoming ZK shares may reclaim strictly up to their 3
    //    quota slots (`max_zk_dag_slots() == 3`), bringing CPU to its 7-slot reserved floor;
    //    further ZK shares can NEVER drop CPU below its reserved 7-slot floor!
    let mut full_cpu_dag = EpochShareDag::new(EpochId(0), seed, 1, cfg)
        .with_max_shares(10)
        .with_recursive_zk(true)
        .with_zk_verifier(accept_all_zk())
        .with_max_zk_share_bps(3_000);
    for i in 0..10u8 {
        let cpu = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            Address::from_bytes([0x30 + i; 32]),
            None,
            vec![],
            0,
            1,
            &cfg,
        );
        full_cpu_dag.submit_share(cpu).unwrap();
    }
    for i in 0..3u8 {
        let zk = ComputeShare::new_zk_prover_share(
            EpochId(0),
            &seed,
            Address::from_bytes([0xe0 + i; 32]),
            None,
            vec![],
            10_000,
            Hash32([0x77 + i; 32]),
        );
        full_cpu_dag
            .submit_share(zk)
            .expect("below-quota ZK share reclaims unreserved CPU overflow slot");
    }
    assert_eq!(full_cpu_dag.cpu_share_count(), 7);
    assert_eq!(full_cpu_dag.zk_share_count(), 3);

    // A 4th weaker ZK share is rejected (`DagFull`) and even stronger ZK shares cannot drop CPU
    // below its 7-slot (70%) reserved floor.
    let weaker_zk = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &seed,
        Address::from_bytes([0xee; 32]),
        None,
        vec![],
        1,
        Hash32([0x88; 32]),
    );
    assert!(matches!(
        full_cpu_dag.submit_share(weaker_zk),
        Err(ShareError::DagFull { .. })
    ));
    assert_eq!(full_cpu_dag.cpu_share_count(), 7);
    assert_eq!(full_cpu_dag.zk_share_count(), 3);
}

#[test]
fn c03_physical_share_work_scales_exponentially_without_base_z_renormalization() {
    let mainnet_vm = PoncVmConfig::laptop_l3_profile(); // 2 MiB scratchpad
    // Construct two exact digests with identical mantissa (`1.0`):
    // z = 28 leading zeros (honest Mainnet) vs z = 14 (decayed fork).
    let mut honest_bytes = [0x00u8; 32];
    honest_bytes[3] = 0x08; // 28 leading zero bits, trailing bits 0 -> exact mantissa 1.0
    let honest_digest = Hash32(honest_bytes);
    assert_eq!(honest_digest.leading_zeros(), 28);

    let mut decayed_bytes = [0x00u8; 32];
    decayed_bytes[1] = 0x02; // 14 leading zero bits, trailing bits 0 -> exact mantissa 1.0
    let decayed_digest = Hash32(decayed_bytes);
    assert_eq!(decayed_digest.leading_zeros(), 14);

    let honest_phys = physical_cpu_digest_work_u128(&honest_digest, &mainnet_vm);
    let decayed_phys = physical_cpu_digest_work_u128(&decayed_digest, &mainnet_vm);
    assert!(honest_phys > 0 && decayed_phys > 0);
    // Exact 2^(28-14) = 16,384x physical compute ratio!
    assert_eq!(honest_phys / decayed_phys, 16_384);

    // Non-CPU work proofs contribute strictly 0 physical PoNC fork-choice work.
    let seed = domain_hash("TEST.C03.PHYS", &[b"ep0"]);
    let cfg = PoncVmConfig::devnet_profile();
    let zk = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &seed,
        Address::from_bytes([0x41; 32]),
        None,
        vec![],
        500,
        Hash32([0x99; 32]),
    );
    assert_eq!(physical_share_work_u128(&zk, &cfg), 0);

    let cpu = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        Address::from_bytes([0x42; 32]),
        None,
        vec![],
        0,
        3,
        &cfg,
    );
    let cpu_phys = physical_share_work_u128(&cpu, &cfg);
    assert!(cpu_phys >= (1u128 << 3));

    let mut dag = EpochShareDag::new(EpochId(0), seed, 3, cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(accept_all_zk());
    dag.submit_share(cpu).unwrap();
    dag.submit_share(zk).unwrap();
    assert_eq!(dag.cumulative_physical_work_u128(), cpu_phys);
}

#[test]
fn c01_canonical_zk_fold_verifier_verifies_real_batch_proofs_and_rejects_forgeries() {
    use xcr_stark::field::Fp;
    use xcr_stark::rpo_merkle::{digest_from_bytes, digest_to_bytes};
    use xcr_stark::{PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, ProofEnvelope};

    let epoch = EpochId(11);
    let seed = domain_hash("TEST.C01.REAL_ZK", &[b"ep11"]);
    let prev_root = domain_hash("TEST.C01.PREV", &[b"genesis"]);
    let prover = Address::from_bytes([0x51; 32]);
    let cfg = PoncVmConfig::devnet_profile();

    // Build 5 real transaction digests (non-power-of-two batch) and prove the full-trace
    // Suite-0x02 Goldilocks + RPO-256 DEEP-ALI/FRI STARK transition (zero spot-checking).
    let tx_digests: Vec<Hash32> = (0u32..5)
        .map(|i| domain_hash("TEST.C01.TX", &[&i.to_le_bytes()]))
        .collect();
    let batch_proof = ZkFoldBatchProof::prove(epoch, seed, prev_root, &tx_digests)
        .expect("real Suite-0x02 STARK batch proof generation must succeed");
    assert!(batch_proof.verify());
    assert_eq!(batch_proof.verified_tx_count, 5);
    assert_eq!(
        batch_proof.tx_batch_root,
        compute_zk_tx_batch_root_for_epoch(epoch, &seed, &tx_digests)
    );
    assert_eq!(
        batch_proof.new_state_root,
        compute_zk_fold_final_state_for_epoch(epoch, &seed, &prev_root, &tx_digests)
    );
    assert_eq!(
        batch_proof.step_commitments,
        vec![batch_proof.tx_batch_root, batch_proof.new_state_root]
    );
    assert_ne!(batch_proof.new_state_root, Hash32::ZERO);
    assert_ne!(batch_proof.new_state_root, prev_root);
    let envelope =
        ProofEnvelope::decode(&batch_proof.proof_bytes).expect("canonical STARK ProofEnvelope");
    assert_eq!(envelope.suite_id, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1);

    // 1. Flipping ANY single tx digest (middle step k = 2 of 5) changes BOTH roots and the
    //    original STARK proof MUST fail against mutated tx_batch_root, new_state_root, or both.
    let mut flipped_txs = tx_digests.clone();
    flipped_txs[2].0[11] ^= 0x01;
    let flipped_tx_root = compute_zk_tx_batch_root_for_epoch(epoch, &seed, &flipped_txs);
    let flipped_state_root =
        compute_zk_fold_final_state_for_epoch(epoch, &seed, &prev_root, &flipped_txs);
    assert_ne!(flipped_tx_root, batch_proof.tx_batch_root);
    assert_ne!(flipped_state_root, batch_proof.new_state_root);

    let mut bad_tx_root = batch_proof.clone();
    bad_tx_root.tx_batch_root = flipped_tx_root;
    bad_tx_root.step_commitments[0] = flipped_tx_root;
    assert!(!bad_tx_root.verify());

    let mut bad_root = batch_proof.clone();
    bad_root.new_state_root = flipped_state_root;
    bad_root.step_commitments[1] = flipped_state_root;
    assert!(!bad_root.verify());

    let mut bad_both = batch_proof.clone();
    bad_both.tx_batch_root = flipped_tx_root;
    bad_both.new_state_root = flipped_state_root;
    bad_both.step_commitments = vec![flipped_tx_root, flipped_state_root];
    assert!(!bad_both.verify());

    // Canonical limb +1 tampering (still valid Goldilocks field element, not just limb overflow!)
    let mut bumped_state = digest_from_bytes(batch_proof.new_state_root.as_bytes()).unwrap();
    bumped_state[0] += Fp::ONE;
    let bumped_state_hash = Hash32::from_bytes(digest_to_bytes(&bumped_state));
    let mut bad_canonical_state = batch_proof.clone();
    bad_canonical_state.new_state_root = bumped_state_hash;
    bad_canonical_state.step_commitments[1] = bumped_state_hash;
    assert!(!bad_canonical_state.verify());

    // Non-canonical Goldilocks limbs (`0xff..ff >= P`) MUST fail closed immediately.
    let mut bad_noncanonical = batch_proof.clone();
    bad_noncanonical.new_state_root = Hash32([0xff; 32]);
    bad_noncanonical.step_commitments[1] = Hash32([0xff; 32]);
    assert!(!bad_noncanonical.verify());

    // Tampering proof bytes / step_commitments / verified_tx_count / epoch / seed / prev_root MUST fail.
    let mut bad_bytes = batch_proof.clone();
    let mid = bad_bytes.proof_bytes.len() / 2;
    bad_bytes.proof_bytes[mid] ^= 0x40;
    assert!(!bad_bytes.verify());

    let mut bad_step = batch_proof.clone();
    bad_step.step_commitments[0].0[3] ^= 0x20;
    assert!(!bad_step.verify());

    let mut bad_step_len = batch_proof.clone();
    bad_step_len.step_commitments.push(Hash32([0x99; 32]));
    assert!(!bad_step_len.verify());

    let mut bad_count = batch_proof.clone();
    bad_count.verified_tx_count = 10_000;
    assert!(!bad_count.verify());

    let mut bad_count_plus1 = batch_proof.clone();
    bad_count_plus1.verified_tx_count = 6;
    assert!(!bad_count_plus1.verify());

    let mut bad_epoch = batch_proof.clone();
    bad_epoch.epoch = EpochId(12);
    assert!(!bad_epoch.verify());

    let mut bad_seed = batch_proof.clone();
    bad_seed.epoch_seed.0[0] ^= 0x01;
    assert!(!bad_seed.verify());

    let mut bad_prev = batch_proof.clone();
    bad_prev.prev_state_root.0[31] ^= 0x01;
    assert!(!bad_prev.verify());

    // 2. `with_proof_commitment` strictly checks BOTH `expected_state_root` AND
    //    `proof_digest == commitment` (no arbitrary 20us forgery!).
    let commit_verifier =
        CanonicalZkFoldVerifier::with_expected_state_root(batch_proof.new_state_root)
            .with_proof_commitment(Hash32([0xab; 32]));
    let fake_digest = Hash32([
        0x00, 0x00, 0x11, 0x22, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 1,
    ]);
    assert!(!commit_verifier.verify_state_proof(
        epoch,
        &batch_proof.new_state_root,
        5,
        &fake_digest,
    ));
    let zero_leading_commit = Hash32([
        0x00, 0x00, 0x11, 0x22, 0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 1,
    ]);
    // Without `expected_state_root`, even a matching commitment fails closed:
    assert!(
        !CanonicalZkFoldVerifier::new()
            .with_proof_commitment(zero_leading_commit)
            .verify_state_proof(epoch, &batch_proof.new_state_root, 5, &zero_leading_commit)
    );
    let exact_commit_verifier =
        CanonicalZkFoldVerifier::with_expected_state_root(batch_proof.new_state_root)
            .with_proof_commitment(zero_leading_commit);
    assert!(exact_commit_verifier.verify_state_proof(
        epoch,
        &batch_proof.new_state_root,
        5,
        &zero_leading_commit,
    ));
    // Unbacked `verified_tx_count = 10_000` with insufficient zero bits fails even with exact commitment.
    let low_bits_commit = Hash32([
        0x01, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 1,
    ]);
    let low_commit_verifier =
        CanonicalZkFoldVerifier::with_expected_state_root(batch_proof.new_state_root)
            .with_proof_commitment(low_bits_commit);
    assert!(!low_commit_verifier.verify_state_proof(
        epoch,
        &batch_proof.new_state_root,
        10_000,
        &low_bits_commit,
    ));

    // 3. Real `ZkFoldShareProof` + `EpochShareDag::submit_verified_zk_share` succeeds end-to-end!
    let share_proof = ZkFoldShareProof::prove_and_mine(
        batch_proof.clone(),
        prover,
        0,
        min_zk_zero_bits_for_tx_count(5),
    )
    .expect("share proof mining succeeds");
    assert!(share_proof.verify(MIN_ZK_ZERO_BITS));

    let verifier = CanonicalZkFoldVerifier::from_share_proof(share_proof.clone()).expect("valid");
    assert!(verifier.verify_state_proof(
        epoch,
        &share_proof.batch_proof.new_state_root,
        5,
        &share_proof.proof_digest,
    ));

    let mut dag = EpochShareDag::new(epoch, seed, 1, cfg).with_recursive_zk(true);
    let real_share = ComputeShare {
        id: compute_share_id(epoch, &prover, &[], &share_proof.proof_digest, 0),
        epoch,
        author: prover,
        parents: vec![],
        work: WorkProof::RecursiveZkState {
            verified_tx_count: 5,
            zk_nonce: share_proof.zk_nonce,
            state_root: share_proof.batch_proof.new_state_root,
            proof_digest: share_proof.proof_digest,
        },
        verified_weight: canonical_zk_share_weight(
            &share_proof.proof_digest,
            5,
            dag.effective_zk_min_zero_bits(),
        ),
        signal_bits: 0,
        reward: None,
        vrf_anchor: [0u8; 32],
        shard_id: 0,
    };

    // Default verifier rejects bare share without real STARK batch proof, while
    // `submit_verified_zk_share` verifies the full Suite-0x02 STARK proof and accepts it!
    assert_eq!(
        dag.submit_share(real_share.clone()),
        Err(ShareError::InvalidZkProof)
    );
    assert_eq!(
        dag.submit_verified_zk_share(real_share.clone(), &bad_root),
        Err(ShareError::InvalidZkProof)
    );
    assert_eq!(
        dag.submit_verified_zk_share(real_share.clone(), &bad_bytes),
        Err(ShareError::InvalidZkProof)
    );
    assert_eq!(
        dag.submit_verified_zk_share(real_share, &batch_proof),
        Ok(())
    );
    assert_eq!(dag.zk_share_count(), 1);
}

#[test]
fn c07_unauthenticated_edge_relay_flood_and_u32_max_spam_are_rejected() {
    let epoch = EpochId(9);
    let seed = domain_hash("TEST.C07.RELAY", &[b"ep9"]);
    let cfg = PoncVmConfig::devnet_profile();

    // Constructor rejects `relayed_packets > MAX_EDGE_RELAY_PACKETS_PER_SHARE` (including `u32::MAX`).
    let spammer = Address::from_bytes([0xde; 32]);
    assert!(
        ComputeShare::new_edge_relay_share(epoch, spammer, vec![], u32::MAX, Hash32([0xaa; 32]))
            .is_none()
    );
    assert!(
        ComputeShare::new_edge_relay_share(
            epoch,
            spammer,
            vec![],
            MAX_EDGE_RELAY_PACKETS_PER_SHARE + 1,
            Hash32([0xaa; 32]),
        )
        .is_none()
    );

    // Manually crafted raw `ComputeShare` with `relayed_packets = u32::MAX` is rejected with `InvalidDigest`.
    let forged_max_root = Hash32([0xab; 32]);
    let forged_max = ComputeShare {
        id: compute_share_id(epoch, &spammer, &[], &forged_max_root, 0),
        epoch,
        author: spammer,
        parents: vec![],
        work: WorkProof::EdgeRelay {
            relayed_packets: u32::MAX,
            receipt_root: forged_max_root,
        },
        verified_weight: 0,
        signal_bits: 0,
        reward: None,
        vrf_anchor: [0u8; 32],
        shard_id: 0,
    };
    assert!(!forged_max.has_canonical_edge_relay_id());

    let mut dag = EpochShareDag::new(epoch, seed, 1, cfg)
        .with_max_shares(10)
        .with_edge_relay(true);
    assert_eq!(dag.submit_share(forged_max), Err(ShareError::InvalidDigest));

    // Unauthenticated random-key flood (both zero-PoW and PoW-mined without PoNC eligibility) fails closed.
    let zero_pow = ComputeShare::new_edge_relay_share(
        epoch,
        spammer,
        vec![],
        MAX_EDGE_RELAY_PACKETS_PER_SHARE,
        Hash32([0xbc; 32]),
    )
    .unwrap();
    assert_eq!(
        dag.submit_share(zero_pow),
        Err(ShareError::UnauthenticatedEdgeRelay)
    );

    let sybil_with_pow = ComputeShare::mine_edge_relay_share(
        epoch,
        &seed,
        spammer,
        vec![],
        MAX_EDGE_RELAY_PACKETS_PER_SHARE,
        Hash32([0xbd; 32]),
        dag.effective_edge_relay_pow_bits(),
    )
    .unwrap();
    assert_eq!(
        dag.submit_share(sybil_with_pow),
        Err(ShareError::UnauthenticatedEdgeRelay)
    );

    // Verified receipt bundle ALWAYS outranks unverified PoW-only relay commitments!
    let honest_verified = Address::from_bytes([0x11; 32]);
    let honest_pow_only = Address::from_bytes([0x22; 32]);
    dag.add_eligible_edge_relay(honest_pow_only);
    let verified_root = Hash32([0x51; 32]);
    assert!(dag.register_verified_relay_bundle(honest_verified, verified_root, 5));
    let verified_share =
        ComputeShare::new_edge_relay_share(epoch, honest_verified, vec![], 5, verified_root)
            .unwrap();
    assert_eq!(dag.submit_share(verified_share), Ok(()));

    // With max_shares=10 -> reserved_edge_relay_slots = 1; an unverified PoW-only relay claiming
    // 256 packets CANNOT evict the verified 5-packet receipt-bundle relay!
    assert_eq!(dag.reserved_edge_relay_slots(), 1);
    let pow_only_256 = ComputeShare::mine_edge_relay_share(
        epoch,
        &seed,
        honest_pow_only,
        vec![],
        MAX_EDGE_RELAY_PACKETS_PER_SHARE,
        Hash32([0x52; 32]),
        dag.effective_edge_relay_pow_bits(),
    )
    .unwrap();
    assert!(matches!(
        dag.submit_share(pow_only_256),
        Err(ShareError::DagFull { .. })
    ));
    assert_eq!(
        dag.edge_relay_commitments(),
        vec![(honest_verified, 5, verified_root)]
    );
}

#[test]
fn high07_forwarding_pay_cartel_amplification_mutual_pairs_and_aliases_are_bounded() {
    use std::collections::{BTreeMap, BTreeSet};
    use xcr_crypto::{HybridKeyBundle, Keypair, SignatureScheme};
    use xcr_primitives::ChainDomain;

    let chain = ChainDomain::new("xcr-test-high07", Hash32([0x71; 32]));
    let epoch = EpochId(14);
    let mut keys: Vec<Keypair> = (0u8..16)
        .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x40 + i; 32]))
        .collect();
    let mut eligible: BTreeMap<Address, HybridKeyBundle> = BTreeMap::new();
    for kp in &keys {
        eligible.insert(kp.address(), kp.hybrid_key_bundle().unwrap().clone());
    }

    // 1. 16-node fully-connected cross-signing cartel trying to earn `15 * 16 = 240` credit each
    //    (`O(M^1.5)` amplification). Per-receiver issuance cap (`4 * pair_cap = 64`) + undirected
    //    mutual pair cap (`pair_cap = 16`) strictly bound total cartel credits <= M * 64 and
    //    total `sqrt` weight <= 8 * M = O(M) (linear, zero superlinear amplification!).
    let mut cartel_receipts = Vec::new();
    let mut pkt_ctr = 1u64;
    for i in 0..16usize {
        for j in 0..16usize {
            if i == j {
                continue;
            }
            let relay_addr = keys[i].address();
            for _ in 0..MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH {
                let d = domain_hash("TEST.HIGH07.PKT", &[&pkt_ctr.to_le_bytes()]);
                pkt_ctr += 1;
                cartel_receipts.push(
                    SignedRelayReceipt::sign_with_hybrid(
                        chain,
                        epoch,
                        relay_addr,
                        RelayTrafficKind::FastPayment,
                        d,
                        &mut keys[j],
                    )
                    .unwrap(),
                );
            }
        }
    }
    let opts = RelayScoringOptions {
        preverified: true,
        ..Default::default()
    };
    let scores = score_relay_receipts_with_options(
        &chain,
        epoch,
        &cartel_receipts,
        &eligible,
        MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
        MIN_DISTINCT_RELAY_PEERS_MAINNET,
        &opts,
    );
    let total_credits: u128 = scores.values().copied().sum();
    let max_linear_credits = 16u128
        * u128::from(
            MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH * MAX_RELAY_ISSUED_PER_RECEIVER_MULTIPLIER,
        );
    assert!(
        total_credits <= max_linear_credits,
        "total cartel credits {total_credits} exceeded O(M) cap {max_linear_credits}"
    );
    let total_sqrt_weight: u128 = scores
        .values()
        .map(|&c| u128::from(forwarding_weight(c)))
        .sum();
    assert!(
        total_sqrt_weight <= 16 * 8,
        "total cartel sqrt weight {total_sqrt_weight} must be O(M) <= 128"
    );

    // 2. Reciprocal 2-node pair `{A, B}` cannot double-sign beyond `pair_cap` combined.
    let mut reciprocal = Vec::new();
    let a = keys[0].address();
    let b = keys[1].address();
    for k in 0..16u64 {
        let d1 = domain_hash("TEST.HIGH07.RECIP1", &[&k.to_le_bytes()]);
        let d2 = domain_hash("TEST.HIGH07.RECIP2", &[&k.to_le_bytes()]);
        reciprocal.push(
            SignedRelayReceipt::sign_with_hybrid(
                chain,
                epoch,
                a,
                RelayTrafficKind::FastPayment,
                d1,
                &mut keys[1],
            )
            .unwrap(),
        );
        reciprocal.push(
            SignedRelayReceipt::sign_with_hybrid(
                chain,
                epoch,
                b,
                RelayTrafficKind::FastPayment,
                d2,
                &mut keys[0],
            )
            .unwrap(),
        );
    }
    let recip_scores = score_relay_receipts_with_options(
        &chain,
        epoch,
        &reciprocal,
        &eligible,
        MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
        1,
        &opts,
    );
    let combined_ab: u128 = recip_scores.values().copied().sum();
    assert!(
        combined_ab <= u128::from(MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH),
        "reciprocal pair combined credit {combined_ab} exceeded pair_cap"
    );

    // 3. Shared-beneficiary (`author -> reward`) self-receipts & synthetic unbound packets fail closed.
    let mut ben_map = BTreeMap::new();
    let shared_ben = Address::from_bytes([0xee; 32]);
    ben_map.insert(a, shared_ben);
    ben_map.insert(b, shared_ben);
    let policy_alias = RelayAntiCartelPolicy {
        beneficiary_of: Some(&ben_map),
        ..Default::default()
    };
    let alias_scores = score_relay_receipts_hardened(
        &chain,
        epoch,
        &reciprocal,
        &eligible,
        &BTreeMap::new(),
        &BTreeMap::new(),
        MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
        1,
        &opts,
        &policy_alias,
    );
    assert!(
        alias_scores.is_empty(),
        "shared-beneficiary author/reward alias receipts must be rejected"
    );

    let mut allowed_packets = BTreeSet::new();
    allowed_packets.insert(reciprocal[0].packet_digest);
    let policy_pkts = RelayAntiCartelPolicy {
        valid_packet_digests: Some(&allowed_packets),
        ..Default::default()
    };
    let pkt_bound_scores = score_relay_receipts_hardened(
        &chain,
        epoch,
        &reciprocal,
        &eligible,
        &BTreeMap::new(),
        &BTreeMap::new(),
        MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
        1,
        &opts,
        &policy_pkts,
    );
    assert_eq!(pkt_bound_scores.values().copied().sum::<u128>(), 1);
}

#[test]
fn med05_and_med06_cpuv2_fail_closed_and_share_weight_precision_and_silence_decay() {
    // MED-05: `hash_v2_light` and `hash_v2_full` MUST fail closed to 0 leading zeros (`0xff..ff`),
    // NEVER `Hash32::ZERO` (256 leading zeros), on empty or wrong-length cache/dataset.
    let dev = CpuVmProfile::devnet_profile();
    let worker = Address::from_bytes([0x33; 32]);
    let bad_light = hash_v2_light(&[], &dev, &worker, 0, 0);
    let bad_full = hash_v2_full(&[], &dev, &worker, 0, 0);
    assert_eq!(bad_light, CPU_VM_V2_FAIL_CLOSED_DIGEST);
    assert_eq!(bad_full, CPU_VM_V2_FAIL_CLOSED_DIGEST);
    assert_eq!(bad_light.leading_zeros(), 0);
    assert_eq!(bad_full.leading_zeros(), 0);
    assert!(try_hash_v2_light(&[], &dev, &worker, 0, 0).is_none());
    assert!(try_hash_v2_full(&[], &dev, &worker, 0, 0).is_none());
    assert!(!verify_light(&[], &dev, &worker, 0, 0, &Hash32::ZERO));
    assert!(!verify_light(
        &[],
        &dev,
        &worker,
        0,
        0,
        &CPU_VM_V2_FAIL_CLOSED_DIGEST
    ));

    // MED-06 (a): `z in 56..=63` must read exact post-one bits from `digest.0[8]`, keeping
    // sub-bit mantissa strictly monotonic (no zero-padding truncation!).
    let mut hi_mantissa = [0u8; 32];
    hi_mantissa[7] = 0x01; // z = 63 (leading 63 zeros, bit 63 = 1)
    hi_mantissa[8] = 0xff; // post-one 8 bits = 0xff => denom = 511 (easiest z=63 digest)
    let mut lo_mantissa = [0u8; 32];
    lo_mantissa[7] = 0x01; // z = 63
    lo_mantissa[8] = 0x00; // post-one 8 bits = 0x00 => denom = 256 (hardest z=63 digest)
    let cfg = PoncVmConfig::laptop_l3_profile();
    let w_hi = physical_cpu_digest_work_u128(&Hash32(hi_mantissa), &cfg);
    let w_lo = physical_cpu_digest_work_u128(&Hash32(lo_mantissa), &cfg);
    assert!(
        w_lo > w_hi,
        "harder z=63 digest ({w_lo}) must strictly outweigh easier z=63 digest ({w_hi})"
    );
    let zk_hi = canonical_zk_share_weight(&Hash32(hi_mantissa), 10, 6);
    let zk_lo = canonical_zk_share_weight(&Hash32(lo_mantissa), 10, 6);
    assert!(zk_lo > zk_hi);

    // MED-06 (b): Silence-decay admitted shares with `z < base_z` must scale strictly with `2^z`
    // instead of collapsing to the same `rel_z = 0` weight!
    let weight_base_q8 = 20 * DIFFICULTY_Q8_ONE_BIT; // base_z = 10
    let decayed_floor_q8 = 4 * DIFFICULTY_Q8_ONE_BIT;
    let make_exact_z = |z: u32| {
        let mut b = [0u8; 32];
        b[(z / 8) as usize] = 0x80 >> (z % 8);
        Hash32(b)
    };
    let w6 = canonical_cpu_share_weight_at_q8_with_baseline(
        &make_exact_z(6),
        decayed_floor_q8,
        weight_base_q8,
    );
    let w8 = canonical_cpu_share_weight_at_q8_with_baseline(
        &make_exact_z(8),
        decayed_floor_q8,
        weight_base_q8,
    );
    let w9 = canonical_cpu_share_weight_at_q8_with_baseline(
        &make_exact_z(9),
        decayed_floor_q8,
        weight_base_q8,
    );
    let w10 = canonical_cpu_share_weight_at_q8_with_baseline(
        &make_exact_z(10),
        decayed_floor_q8,
        weight_base_q8,
    );
    assert!(
        w6 < w8 && w8 < w9 && w9 < w10,
        "w6={w6} w8={w8} w9={w9} w10={w10}"
    );
    assert_eq!(w10, 100);
    assert_eq!(w9, 50);
    assert_eq!(w8, 25);
}

#[test]
fn pc09_and_a2_low03_zk_reclaims_unreserved_cpu_slots_and_zero_bps_grants_zero_slots() {
    let seed = domain_hash("TEST.PC09.ZK_RECLAIM", &[b"ep1"]);
    let cfg = PoncVmConfig::devnet_profile();

    // 1. A2-LOW-03: max_zk_share_bps == 0 MUST yield 0 ZK slots (NOT 30% fallback!).
    let mut zero_bps_dag = EpochShareDag::new(EpochId(1), seed, 1, cfg)
        .with_max_shares(10)
        .with_recursive_zk(true)
        .with_zk_verifier(accept_all_zk())
        .with_max_zk_share_bps(0);
    assert_eq!(zero_bps_dag.max_zk_dag_slots(), 0);
    let zk0 = ComputeShare::new_zk_prover_share(
        EpochId(1),
        &seed,
        Address::from_bytes([0xb0; 32]),
        None,
        vec![],
        10,
        Hash32([0x55; 32]),
    );
    assert!(matches!(
        zero_bps_dag.submit_share(zk0),
        Err(ShareError::DagFull { .. })
    ));

    // 2. P-C09: When CPU fills 100% (10/10) of the DAG first, ZK shares with zk_count < 3
    //    MUST reclaim the 3 unreserved CPU slots (reducing CPU 10 -> 7 == reserved floor)
    //    without EVER evicting a reserved CPU share!
    let mut dag = EpochShareDag::new(EpochId(1), seed, 1, cfg)
        .with_max_shares(10)
        .with_recursive_zk(true)
        .with_zk_verifier(accept_all_zk())
        .with_max_zk_share_bps(3_000);
    assert_eq!(dag.reserved_cpu_dag_slots(), 7);
    assert_eq!(dag.max_zk_dag_slots(), 3);

    for i in 0..10u8 {
        let cpu = ComputeShare::mine_cpu_share(
            EpochId(1),
            &seed,
            Address::from_bytes([0x20 + i; 32]),
            None,
            vec![],
            0,
            1,
            &cfg,
        );
        dag.submit_share(cpu).expect("cpu fills DAG to 10/10");
    }
    assert_eq!(dag.cpu_share_count(), 10);
    assert_eq!(dag.zk_share_count(), 0);

    for i in 0..3u8 {
        let zk = ComputeShare::new_zk_prover_share(
            EpochId(1),
            &seed,
            Address::from_bytes([0xc0 + i; 32]),
            None,
            vec![],
            100 + u32::from(i),
            Hash32([0x55; 32]),
        );
        dag.submit_share(zk)
            .expect("ZK share below quota must reclaim unreserved CPU slot");
    }
    assert_eq!(dag.zk_share_count(), 3);
    assert_eq!(
        dag.cpu_share_count(),
        7,
        "CPU share count must stay at >= 70% reserved floor"
    );

    // A 4th weaker ZK share cannot evict any of the 7 reserved CPU shares or stronger ZK shares.
    let weak_zk = ComputeShare::new_zk_prover_share(
        EpochId(1),
        &seed,
        Address::from_bytes([0xc9; 32]),
        None,
        vec![],
        1,
        Hash32([0x55; 32]),
    );
    let _ = dag.submit_share(weak_zk);
    assert_eq!(dag.cpu_share_count(), 7);
    assert_eq!(dag.zk_share_count(), 3);

    // 3. PoncScratchpad parity with execute_ponc_vm (zero thread_local!).
    let worker = Address::from_bytes([0x42; 32]);
    let mut pad = PoncScratchpad::for_config(&cfg);
    assert_eq!(
        execute_ponc_vm(&seed, &worker, 123, 7, &cfg),
        execute_ponc_vm_with_scratchpad(&seed, &worker, 123, 7, &cfg, &mut pad)
    );
}

#[test]
fn canonical_zk_fold_verifier_registers_multiple_distinct_batch_proofs() {
    let epoch = EpochId(2);
    let seed = domain_hash("TEST.MULTI_ZK", &[b"seed"]);
    let bp_a = ZkFoldBatchProof::prove(
        epoch,
        seed,
        Hash32([0x11; 32]),
        &[Hash32([0xa1; 32]), Hash32([0xa2; 32])],
    )
    .expect("batch proof A");
    let bp_b = ZkFoldBatchProof::prove(
        epoch,
        seed,
        Hash32([0x22; 32]),
        &[Hash32([0xb1; 32]), Hash32([0xb2; 32]), Hash32([0xb3; 32])],
    )
    .expect("batch proof B");

    let mut verifier = CanonicalZkFoldVerifier::new();
    verifier.expected_epoch = Some(epoch);
    assert!(verifier.register_verified_batch_proof(bp_a.clone()));
    assert!(verifier.register_verified_batch_proof(bp_b.clone()));

    let mut dag = EpochShareDag::new(epoch, seed, 1, PoncVmConfig::devnet_profile())
        .with_recursive_zk(true)
        .with_zk_verifier(alloc::sync::Arc::new(verifier));

    let sh_a = ComputeShare::new_zk_prover_share_with_difficulty(
        epoch,
        &seed,
        Address::from_bytes([0x31; 32]),
        None,
        vec![],
        bp_a.verified_tx_count,
        bp_a.new_state_root,
        min_zk_zero_bits_for_tx_count(bp_a.verified_tx_count),
    );
    let sh_b = ComputeShare::new_zk_prover_share_with_difficulty(
        epoch,
        &seed,
        Address::from_bytes([0x32; 32]),
        None,
        vec![],
        bp_b.verified_tx_count,
        bp_b.new_state_root,
        min_zk_zero_bits_for_tx_count(bp_b.verified_tx_count),
    );
    dag.submit_share(sh_a).expect("share A verifies");
    dag.submit_share(sh_b).expect("share B verifies");
    assert_eq!(dag.zk_share_count(), 2);
}

#[test]
fn ra1_h1_submit_verified_zk_share_enforces_epoch_seed_custom_verifier_and_pinning() {
    let epoch = EpochId(11);
    let real_seed = domain_hash("TEST.RA1_H1.SEED", &[b"real-ep11"]);
    let wrong_seed = domain_hash("TEST.RA1_H1.SEED", &[b"precomputed-future"]);
    let prev_a = Hash32([0x1a; 32]);
    let prev_b = Hash32([0x2b; 32]);
    let txs_a = vec![Hash32([0xa1; 32]), Hash32([0xa2; 32]), Hash32([0xa3; 32])];
    let txs_b = vec![Hash32([0xb1; 32]), Hash32([0xb2; 32]), Hash32([0xb3; 32])];
    let prover = Address::from_bytes([0x61; 32]);
    let cfg = PoncVmConfig::devnet_profile();

    let batch_real = ZkFoldBatchProof::prove(epoch, real_seed, prev_a, &txs_a).expect("real batch");
    let batch_wrong_seed =
        ZkFoldBatchProof::prove(epoch, wrong_seed, prev_a, &txs_a).expect("wrong-seed batch");
    let batch_other_prev =
        ZkFoldBatchProof::prove(epoch, real_seed, prev_b, &txs_a).expect("other-prev batch");
    let batch_other_txs =
        ZkFoldBatchProof::prove(epoch, real_seed, prev_a, &txs_b).expect("other-txs batch");

    let build_share = |seed: &Hash32, bp: &ZkFoldBatchProof, author_tag: u8| {
        ComputeShare::new_zk_prover_share_with_difficulty(
            epoch,
            seed,
            Address::from_bytes([author_tag; 32]),
            None,
            vec![],
            bp.verified_tx_count,
            bp.new_state_root,
            MIN_ZK_ZERO_BITS,
        )
    };

    // (i) Precomputed ZkFoldBatchProof built under a different epoch_seed MUST be rejected!
    let mut dag = EpochShareDag::new(epoch, real_seed, 1, cfg).with_recursive_zk(true);
    let share_for_wrong_seed_batch = build_share(&real_seed, &batch_wrong_seed, 0x62);
    assert_eq!(
        dag.submit_verified_zk_share(share_for_wrong_seed_batch, &batch_wrong_seed),
        Err(ShareError::InvalidZkProof),
        "precomputed ZkFoldBatchProof with mismatched epoch_seed must be rejected"
    );
    assert_eq!(dag.zk_share_count(), 0);

    // (ii) Explicitly installed RejectAllZkStateVerifier (via with_zk_verifier OR set_zk_verifier)
    //      MUST NOT be silently bypassed by submit_verified_zk_share!
    let real_share = build_share(&real_seed, &batch_real, 0x61);
    let mut reject_dag = EpochShareDag::new(epoch, real_seed, 1, cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(Arc::new(RejectAllZkStateVerifier));
    assert_eq!(
        reject_dag.submit_verified_zk_share(real_share.clone(), &batch_real),
        Err(ShareError::InvalidZkProof),
        "with_zk_verifier(RejectAllZkStateVerifier) must never be bypassed"
    );
    assert_eq!(reject_dag.zk_share_count(), 0);

    let mut reject_set_dag = EpochShareDag::new(epoch, real_seed, 1, cfg).with_recursive_zk(true);
    reject_set_dag.set_zk_verifier(Some(Arc::new(RejectAllZkStateVerifier)));
    assert_eq!(
        reject_set_dag.submit_verified_zk_share(real_share.clone(), &batch_real),
        Err(ShareError::InvalidZkProof),
        "set_zk_verifier(RejectAllZkStateVerifier) must never be bypassed"
    );

    // An explicitly installed custom CanonicalZkFoldVerifier pinned to a DIFFERENT root is ALSO
    // respected (not bypassed) by submit_verified_zk_share!
    let other_custom = CanonicalZkFoldVerifier::from_batch_proof(batch_other_prev.clone()).unwrap();
    let mut custom_pinned_dag = EpochShareDag::new(epoch, real_seed, 1, cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(Arc::new(other_custom));
    assert_eq!(
        custom_pinned_dag.submit_verified_zk_share(real_share.clone(), &batch_real),
        Err(ShareError::InvalidZkProof),
        "explicitly installed pinned CanonicalZkFoldVerifier must not be bypassed"
    );

    // (iii) EpochShareDag optional pinning of expected_prev_state_root / expected_tx_batch_root!
    let mut dag_pinned = EpochShareDag::new(epoch, real_seed, 1, cfg)
        .with_recursive_zk(true)
        .with_expected_prev_state_root(prev_a)
        .with_expected_tx_batch_root(batch_real.tx_batch_root);
    let share_other_prev = build_share(&real_seed, &batch_other_prev, 0x63);
    let share_other_txs = build_share(&real_seed, &batch_other_txs, 0x64);
    assert_eq!(
        dag_pinned.submit_verified_zk_share(share_other_prev, &batch_other_prev),
        Err(ShareError::InvalidZkProof),
        "mismatched prev_state_root must be rejected when expected_prev_state_root is pinned"
    );
    assert_eq!(
        dag_pinned.submit_verified_zk_share(share_other_txs, &batch_other_txs),
        Err(ShareError::InvalidZkProof),
        "mismatched tx_batch_root must be rejected when expected_tx_batch_root is pinned"
    );
    assert_eq!(
        dag_pinned.submit_verified_zk_share(real_share.clone(), &batch_real),
        Ok(()),
        "matching epoch_seed + prev_state_root + tx_batch_root must succeed"
    );
    assert_eq!(dag_pinned.zk_share_count(), 1);

    // Default fail-closed verifier is restored after submit_verified_zk_share: bare unverified
    // share for another author still fails closed!
    let unverified_share = build_share(&real_seed, &batch_real, 0x65);
    assert_eq!(
        dag_pinned.submit_share(unverified_share),
        Err(ShareError::InvalidZkProof)
    );

    // (iv) CanonicalZkFoldVerifier pinning of expected_epoch_seed, expected_prev_state_root,
    //      and expected_tx_batch_root enforced across register_batch_proof,
    //      register_verified_batch_proof, register_share_proof, AND verify_state_proof!
    let mut v_seed = CanonicalZkFoldVerifier::new()
        .with_expected_epoch(epoch)
        .with_expected_epoch_seed(real_seed)
        .with_expected_prev_state_root(prev_a)
        .with_expected_tx_batch_root(batch_real.tx_batch_root);
    assert!(!v_seed.register_batch_proof(batch_wrong_seed.clone()));
    assert!(!v_seed.register_batch_proof(batch_other_prev.clone()));
    assert!(!v_seed.register_batch_proof(batch_other_txs.clone()));
    assert!(!v_seed.register_verified_batch_proof(batch_wrong_seed.clone()));
    assert!(!v_seed.register_verified_batch_proof(batch_other_prev.clone()));
    assert!(!v_seed.register_verified_batch_proof(batch_other_txs.clone()));

    let share_proof_wrong_seed =
        ZkFoldShareProof::prove_and_mine(batch_wrong_seed, prover, 0, MIN_ZK_ZERO_BITS).unwrap();
    assert!(!v_seed.register_share_proof(share_proof_wrong_seed));

    assert!(v_seed.register_verified_batch_proof(batch_real.clone()));
    let share_digest = match real_share.work {
        WorkProof::RecursiveZkState { proof_digest, .. } => proof_digest,
        _ => unreachable!(),
    };
    assert!(v_seed.verify_state_proof(
        epoch,
        &batch_real.new_state_root,
        batch_real.verified_tx_count,
        &share_digest,
    ));

    // Tightening pins AFTER registration MUST also cause verify_state_proof to reject!
    let mut v_tightened = v_seed.clone();
    v_tightened.expected_epoch_seed = Some(wrong_seed);
    assert!(!v_tightened.verify_state_proof(
        epoch,
        &batch_real.new_state_root,
        batch_real.verified_tx_count,
        &share_digest,
    ));
    let mut v_tightened_prev = v_seed.clone();
    v_tightened_prev.expected_prev_state_root = Some(prev_b);
    assert!(!v_tightened_prev.verify_state_proof(
        epoch,
        &batch_real.new_state_root,
        batch_real.verified_tx_count,
        &share_digest,
    ));
    let mut v_tightened_tx = v_seed;
    v_tightened_tx.expected_tx_batch_root = Some(batch_other_txs.tx_batch_root);
    assert!(!v_tightened_tx.verify_state_proof(
        epoch,
        &batch_real.new_state_root,
        batch_real.verified_tx_count,
        &share_digest,
    ));
}

#[test]
fn ra1_l1_precheck_share_header_enforces_max_tx_count_and_tx_scaled_difficulty() {
    let epoch = EpochId(12);
    let seed = domain_hash("TEST.RA1_L1", &[b"ep12"]);
    let cfg = PoncVmConfig::devnet_profile();
    let prover = Address::from_bytes([0x71; 32]);
    let state_root = Hash32([0x72; 32]);
    let mut dag = EpochShareDag::new(epoch, seed, 1, cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(accept_all_zk());

    // 1. verified_tx_count > MAX_ZK_VERIFIED_TX_COUNT MUST be rejected in precheck_share_header!
    let over_max_txs = MAX_ZK_VERIFIED_TX_COUNT + 1;
    assert!(
        ComputeShare::try_zk_prover_share_at_nonce(
            epoch,
            &seed,
            prover,
            None,
            vec![],
            over_max_txs,
            state_root,
            0,
        )
        .is_none()
    );
    let digest_over = execute_zk_fold_vm(epoch, &seed, &prover, &state_root, over_max_txs, 0, 0);
    let share_over = ComputeShare {
        id: compute_share_id(epoch, &prover, &[], &digest_over, 0),
        epoch,
        author: prover,
        parents: vec![],
        work: WorkProof::RecursiveZkState {
            verified_tx_count: over_max_txs,
            zk_nonce: 0,
            state_root,
            proof_digest: digest_over,
        },
        verified_weight: 1,
        signal_bits: 0,
        reward: None,
        vrf_anchor: [0u8; 32],
        shard_id: 0,
    };
    assert_eq!(
        dag.precheck_share_header(&share_over),
        Err(ShareError::InvalidDigest)
    );
    assert_eq!(dag.submit_share(share_over), Err(ShareError::InvalidDigest));

    // 2. Low-difficulty (6..11-bit) share claiming 9,999 txs (requires 12 leading zero bits!)
    //    MUST be rejected early inside precheck_share_header with InsufficientDifficulty!
    let mut nonce = 0u64;
    let low_diff_high_tx = loop {
        if let Some(sh) = ComputeShare::try_zk_prover_share_at_nonce(
            epoch,
            &seed,
            prover,
            None,
            vec![],
            9_999,
            state_root,
            nonce,
        ) {
            let z = match &sh.work {
                WorkProof::RecursiveZkState { proof_digest, .. } => proof_digest.leading_zeros(),
                _ => 0,
            };
            if z < min_zk_zero_bits_for_tx_count(9_999) {
                break sh;
            }
        }
        nonce += 1;
    };
    assert!(matches!(
        dag.precheck_share_header(&low_diff_high_tx),
        Err(ShareError::InsufficientDifficulty {
            required_zeros: 12,
            ..
        })
    ));
    assert!(matches!(
        dag.submit_share(low_diff_high_tx),
        Err(ShareError::InsufficientDifficulty {
            required_zeros: 12,
            ..
        })
    ));
}

#[test]
fn ra1_l2_submit_verified_edge_relay_share_rolls_back_commitment_on_submit_error() {
    use std::collections::BTreeMap;
    use xcr_crypto::{HybridKeyBundle, Keypair, SignatureScheme};
    use xcr_primitives::ChainDomain;

    let chain = ChainDomain::new("xcr-test-ra1-l2", Hash32([0x81; 32]));
    let epoch = EpochId(15);
    let seed = domain_hash("TEST.RA1_L2", &[b"ep15"]);
    let cfg = PoncVmConfig::devnet_profile();

    let relay_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x90; 32]);
    let relay_addr = relay_kp.address();
    let mut rx1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x91; 32]);
    let mut rx2 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x92; 32]);
    let mut eligible: BTreeMap<Address, HybridKeyBundle> = BTreeMap::new();
    eligible.insert(relay_addr, relay_kp.hybrid_key_bundle().unwrap().clone());
    eligible.insert(rx1.address(), rx1.hybrid_key_bundle().unwrap().clone());
    eligible.insert(rx2.address(), rx2.hybrid_key_bundle().unwrap().clone());

    let receipts_1 = vec![
        SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_addr,
            RelayTrafficKind::FastPayment,
            Hash32([0x01; 32]),
            &mut rx1,
        )
        .unwrap(),
        SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_addr,
            RelayTrafficKind::FastPayment,
            Hash32([0x02; 32]),
            &mut rx2,
        )
        .unwrap(),
    ];
    let root_1 = compute_receipt_root(epoch, relay_addr, &receipts_1);

    let mut dag = EpochShareDag::new(epoch, seed, 1, cfg)
        .with_max_shares(10)
        .with_edge_relay(true);

    // Case A: submit_share fails (UnknownParent) with no prior verified commitment ->
    // verified_relay_commitments MUST be rolled back cleanly!
    let bad_parent = Hash32([0xfe; 32]);
    let failing_share =
        ComputeShare::new_edge_relay_share(epoch, relay_addr, vec![bad_parent], 2, root_1).unwrap();
    assert_eq!(
        dag.submit_verified_edge_relay_share(
            failing_share,
            &chain,
            &receipts_1,
            &eligible,
            MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
            2,
        ),
        Err(ShareError::UnknownParent(bad_parent))
    );

    // If rollback had NOT happened, a raw zero-PoW share with `root_1` would bypass auth!
    let raw_zero_pow =
        ComputeShare::new_edge_relay_share(epoch, relay_addr, vec![], 2, root_1).unwrap();
    assert_eq!(
        dag.submit_share(raw_zero_pow.clone()),
        Err(ShareError::UnauthenticatedEdgeRelay),
        "failed submit_verified_edge_relay_share must roll back verified_relay_commitments"
    );

    // Case B: accept valid root_1 first, then fail a newer root_2 -> root_2 must NOT linger and
    // prior root_1 commitment must be preserved!
    assert_eq!(
        dag.submit_verified_edge_relay_share(
            raw_zero_pow,
            &chain,
            &receipts_1,
            &eligible,
            MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
            2,
        ),
        Ok(())
    );
    let mut receipts_2 = receipts_1.clone();
    receipts_2.push(
        SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_addr,
            RelayTrafficKind::FastPayment,
            Hash32([0x03; 32]),
            &mut rx1,
        )
        .unwrap(),
    );
    let root_2 = compute_receipt_root(epoch, relay_addr, &receipts_2);
    let failing_upgrade =
        ComputeShare::new_edge_relay_share(epoch, relay_addr, vec![bad_parent], 3, root_2).unwrap();
    assert_eq!(
        dag.submit_verified_edge_relay_share(
            failing_upgrade,
            &chain,
            &receipts_2,
            &eligible,
            MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
            2,
        ),
        Err(ShareError::UnknownParent(bad_parent))
    );
    // Raw zero-PoW share for `root_2` must STILL fail authentication (rolled back to `root_1`)!
    let raw_root_2 =
        ComputeShare::new_edge_relay_share(epoch, relay_addr, vec![], 3, root_2).unwrap();
    assert_eq!(
        dag.submit_share(raw_root_2),
        Err(ShareError::UnauthenticatedEdgeRelay)
    );
    assert_eq!(dag.edge_relay_commitments(), vec![(relay_addr, 2, root_1)]);
}
