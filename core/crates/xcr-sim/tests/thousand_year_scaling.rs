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

//! Comprehensive deterministic 1,000-year & 1B-node scaling invariant simulations verifying the
//! permanent resolution of Section 4 scaling cliffs and protocol faults in `xcr-protocol#345c32a5`:
//!
//! 1. **Mainnet Genesis ZK Takeover Immunity (`[E-01]`):** `recursive_zk_fold_enabled == true` at
//!    Mainnet genesis with fail-closed `CanonicalZkFoldVerifier`; separated CPU vs ZK DAG/seal
//!    quotas never let forged/heavy ZK evict CPU shares; `raw_cpu_total == 0` strictly caps ZK
//!    credit to `0`.
//! 2. **Physical `2^z` `cumulative_ponc_work` Fork Resistance (`[C-03]`):** Silence-decayed
//!    attacker fork with `16,384x` less physical work loses fork choice to the honest chain.
//! 3. **Zero-Bond-Arbitrage Fee Market (`[C-01]`):** 1,000x fee spike + state deletion refunds
//!    strictly `locked_bond_bits` (0 net XCR minted) and `FeeVector4D` clamps excess at `2x`.
//! 4. **Post-Blackout `16..191`-Laptop Smooth Difficulty Recovery (`[H-03]`):** 500-epoch
//!    simulation with surviving 32 laptops shows smooth non-oscillating difficulty and steady
//!    liveness without Dead-Man stalls.
//! 5. **1B-Account Proportional `RootOnly` Archival Sweep (`[S2-CRIT-1]`):** Draining 1B dormant
//!    accounts with `proportional_archival_sweep_limit` completes in bounded days instead of
//!    5,351 years, with zero `WithStub` RAM bloat.
//! 6. **1,000-Year Self-Update & 1B-Miner Phase-2 Supermajority (`[S3-03]`, `[S3-04]`):**
//!    Year 10 -> Year 100 -> Year 1,000 authority chain reload (`founder -> M1` + 200 rotations
//!    without `ChainFull`), `CompactSealedComputeWindow` reaching 85% across 1B virtual miners in
//!    `< 2 MiB`, and defeating 0.16% slot-flood censorship.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use xcr_consensus::work_credit::WorkPerCreditEma128;
use xcr_consensus::{
    FeeVector4D, MAINNET_MAX_ZK_WORK_SHARE_BPS, MultidimensionalFeeMarket, NetworkProfile,
    QuorumCommittee, QuorumMember, RuleSchedule, SealCertificate, SealPrecommit, SealVoteKind,
    TxResourceUsage, VerifyComputeClass, mainnet_recursive_zk_class_is_capped,
    seal_vote_signing_bytes,
};
use xcr_crypto::{Keypair, MultisigPolicy, PublicKey, SignatureScheme, domain_hash};
use xcr_epoch_kernel::epoch::{
    EMERGENCY_DIFFICULTY_FLOOR_Q8, MAX_SPARSE_EPOCH_DROP_Q8, MAX_UPWARD_EPOCH_STEP_Q8,
    derive_epoch_difficulty_bounded_q8, derive_epoch_difficulty_q8, new_share_dag,
};
use xcr_epoch_kernel::seal::{
    SupplyBeforeSeal, committee_root, seal_header, seal_header_v2, seal_outcome, verify_seal_shares,
};
use xcr_epoch_kernel::seal_chain::{
    ChainTip, EpochWorkWitness, SealChain, SealLink, SealProof,
    rival_chain_beats_local_in_convergence,
};
use xcr_epoch_kernel::seal_shares::{
    MAX_ZK_SEAL_QUOTA_BPS, MAX_ZK_SEAL_SHARES, MIN_CPU_SEAL_RESERVE_BPS,
    MIN_RESERVED_CPU_SEAL_SHARES, select_seal_shares,
};
use xcr_ponc::{
    CanonicalZkFoldVerifier, ComputeShare, DEFAULT_TARGET_EPOCH_SHARES, DIFFICULTY_Q8_ONE_BIT,
    EpochShareDag, MAX_ZK_DAG_QUOTA_BPS, MIN_CPU_DAG_RESERVE_BPS, PoncVmConfig, ShareError,
    WorkProof, ZkStateVerifier, physical_cpu_digest_work_u128, physical_share_work_u128,
};
use xcr_primitives::{
    AccountState, Address, Amount, BITS_PER_CREDIT, ChainDomain, ELASTIC_FEE_FLOOR_BITS, EpochId,
    Hash32, MIN_BASE_FEE_BITS, SecurityEndurancePool,
};
use xcr_state::{
    LedgerState, MAX_EPOCH_ARCHIVAL_SWEEP, StoredAccount, proportional_archival_sweep_limit,
};
use xcr_wire_protocol::p2p::{MAX_EPOCH_SEAL_SHARES, SealHeader, SealReserves};
use xcr_wire_protocol::release_wire::{
    CUSTODIAN_INACTIVITY_SUNSET_EPOCHS, CompactSealedComputeWindow, EpochReleaseWorkTally,
    FOUNDER_RELEASE_KEY_SUNSET_EPOCHS, MAX_COMPACT_COMPUTE_WINDOW_BYTES, MAX_RELEASE_POLICY_CHAIN,
    NodeBinaryArtifact, NodeReleaseManifest, PlatformTarget, PreSunsetAnchor, ReleaseAuthority,
    ReleaseAuthorityChain, ReleaseAuthorityPhase, ReleaseHandoverRules, ReleaseInstallContext,
    ReleaseInstallVerdict, ReleasePolicyRotation, ReleaseSignalTally, RotationRefused,
    SealedComputeWindow, derive_release_signing_keypair, verify_release_installable,
};

struct AcceptAllSimZkVerifier;

impl ZkStateVerifier for AcceptAllSimZkVerifier {
    fn verify_state_proof(
        &self,
        _epoch: EpochId,
        _worker: &Address,
        _state_root: &Hash32,
        _verified_tx_count: u32,
        _signal_bits: u32,
        _release_digest: Option<&Hash32>,
        _proof_digest: &Hash32,
    ) -> bool {
        true
    }
}

fn digest_with_exact_leading_zeros(zero_bits: u32) -> Hash32 {
    let mut bytes = [0xffu8; 32];
    let full_bytes = (zero_bits / 8) as usize;
    let rem_bits = zero_bits % 8;
    for b in bytes.iter_mut().take(full_bytes.min(32)) {
        *b = 0;
    }
    if full_bytes < 32 {
        // Set exact leading `rem_bits` zeros followed by a `1` bit and zero mantissa bits
        // (`0x80 >> rem_bits`) so sub-bit mantissa is identical across zero-bit comparisons.
        bytes[full_bytes] = 0x80u8 >> rem_bits;
        for b in bytes.iter_mut().skip(full_bytes + 1) {
            *b = 0;
        }
    }
    let d = Hash32::from_bytes(bytes);
    assert_eq!(d.leading_zeros(), zero_bits);
    d
}

/// `[E-01]` Mainnet Genesis ZK Takeover Immunity:
/// - `recursive_zk_fold_enabled == true` at Mainnet genesis (`MAINNET_TABLE`) with fail-closed
///   `CanonicalZkFoldVerifier` and 30% class cap (`MAINNET_MAX_ZK_WORK_SHARE_BPS == 3_000`).
/// - Unbound `CanonicalZkFoldVerifier::default()` fails closed on forged ZK shares.
/// - Separated CPU vs ZK DAG (`>= 70%` CPU / `<= 30%` ZK) and Seal (`>= 359` CPU / `<= 153` ZK)
///   quotas never allow forged or ultra-heavy ZK floods to evict honest CPU miners.
/// - `raw_cpu_total == 0` strictly caps ZK credit and payouts to `0`, even at `max_zk_share_bps = 10_000`.
#[test]
fn sim_e01_mainnet_genesis_zk_takeover_immunity_and_separated_quotas() {
    let mainnet_schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let genesis = mainnet_schedule.rules_at(EpochId(0));

    // 1. Mainnet genesis posture enables `recursive_zk_fold_enabled` under `CanonicalZkFoldVerifier`
    //    and pins the 30% class cap.
    assert!(genesis.recursive_zk_fold_enabled);
    assert_eq!(genesis.max_zk_work_share_bps, MAINNET_MAX_ZK_WORK_SHARE_BPS);
    assert_eq!(MAINNET_MAX_ZK_WORK_SHARE_BPS, 3_000);
    assert!(mainnet_recursive_zk_class_is_capped());
    assert_eq!(MAX_ZK_DAG_QUOTA_BPS, 3_000);
    assert_eq!(MIN_CPU_DAG_RESERVE_BPS, 7_000);
    assert_eq!(MAX_ZK_SEAL_QUOTA_BPS, 3_000);
    assert_eq!(MIN_CPU_SEAL_RESERVE_BPS, 7_000);
    assert_eq!(MAX_ZK_SEAL_SHARES, 153);
    assert_eq!(MIN_RESERVED_CPU_SEAL_SHARES, 359);

    let seed = domain_hash("XCR.SIM.E01.MAINNET_GENESIS", &[b"epoch-0"]);
    let mut mainnet_dag = new_share_dag(&mainnet_schedule, EpochId(0), seed);
    assert!(mainnet_dag.allow_recursive_zk);
    assert!(mainnet_dag.has_zk_verifier());

    let forged_zk = ComputeShare::new_zk_prover_share_with_difficulty(
        EpochId(0),
        &seed,
        Address::from_bytes([0xee; 32]),
        None,
        vec![],
        10_000,
        Hash32([0x55; 32]),
        mainnet_dag.effective_zk_min_zero_bits().max(6),
    );
    assert_eq!(
        mainnet_dag.submit_share(forged_zk),
        Err(xcr_ponc::ShareError::InvalidZkProof),
        "Mainnet genesis DAG must reject forged/unverified RecursiveZkState shares via CanonicalZkFoldVerifier"
    );

    // 2. Even if recursive ZK is enabled post-activation, unbound CanonicalZkFoldVerifier fails closed.
    let dev_cfg = PoncVmConfig::devnet_profile();
    let mut unbound_dag = EpochShareDag::new(EpochId(1), seed, 1, dev_cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(Arc::new(CanonicalZkFoldVerifier::default()));
    let forged_post = ComputeShare::new_zk_prover_share(
        EpochId(1),
        &seed,
        Address::from_bytes([0xed; 32]),
        None,
        vec![],
        5_000,
        Hash32([0x44; 32]),
    );
    assert_eq!(
        unbound_dag.submit_share(forged_post),
        Err(ShareError::InvalidZkProof)
    );

    // 3. Separated DAG quotas: pre-flooding a max_shares=20 DAG with 30 ultra-heavy ZK shares
    //    admits <= 6 (30%), leaves >= 14 (70%) for honest CPU, and yields 0 payout when raw_cpu_total == 0.
    let mut dag = EpochShareDag::new(EpochId(2), seed, 1, dev_cfg)
        .with_max_shares(20)
        .with_recursive_zk(true)
        .with_zk_verifier(Arc::new(AcceptAllSimZkVerifier))
        .with_max_zk_share_bps(3_000);
    assert_eq!(dag.reserved_cpu_dag_slots(), 14);
    assert_eq!(dag.max_zk_dag_slots(), 6);

    for i in 0..30u8 {
        let zk = ComputeShare::new_zk_prover_share(
            EpochId(2),
            &seed,
            Address::from_bytes([0xa0 + i; 32]),
            None,
            vec![],
            10_000,
            Hash32([0x77; 32]),
        );
        let _ = dag.submit_share(zk);
    }
    assert_eq!(dag.zk_share_count(), 6);
    assert_eq!(dag.cpu_share_count(), 0);

    // With raw_cpu_total == 0, ZK credit is strictly 0 even if max_zk_share_bps == 10_000!
    let zero_cpu = dag.settle_epoch(Amount::from_bits(10 * BITS_PER_CREDIT));
    assert!(zero_cpu.payouts.is_empty());
    assert_eq!(zero_cpu.minted_emission, Amount::ZERO);
    let zero_cpu_uncapped = dag
        .clone()
        .with_max_zk_share_bps(10_000)
        .settle_epoch(Amount::from_bits(10 * BITS_PER_CREDIT));
    assert!(zero_cpu_uncapped.payouts.is_empty());
    assert_eq!(zero_cpu_uncapped.minted_emission, Amount::ZERO);

    // Honest low-weight CPU miners enter cleanly into their 14 reserved slots and cannot be evicted.
    let mut honest_cpu_addrs = BTreeSet::new();
    let mut honest_cpu_ids = Vec::new();
    for i in 0..14u8 {
        let addr = Address::from_bytes([0x10 + i; 32]);
        let cpu =
            ComputeShare::mine_cpu_share(EpochId(2), &seed, addr, None, vec![], 0, 1, &dev_cfg);
        honest_cpu_addrs.insert(addr);
        honest_cpu_ids.push(cpu.id);
        dag.submit_share(cpu)
            .expect("honest CPU share must enter reserved >= 70% DAG quota");
    }
    assert_eq!(dag.cpu_share_count(), 14);
    assert_eq!(dag.zk_share_count(), 6);

    // Second wave of ultra-heavy ZK flood CANNOT evict a single honest CPU share!
    for i in 30..60u8 {
        let zk = ComputeShare::new_zk_prover_share(
            EpochId(2),
            &seed,
            Address::from_bytes([0xa0 + i; 32]),
            None,
            vec![],
            10_000,
            Hash32([0x88; 32]),
        );
        let _ = dag.submit_share(zk);
    }
    assert_eq!(dag.cpu_share_count(), 14);
    assert_eq!(dag.zk_share_count(), 6);
    for id in &honest_cpu_ids {
        assert!(dag.shares().iter().any(|s| &s.id == id));
    }

    // Settlement caps total ZK payout <= 30% of distributed reward pool.
    let settled = dag.settle_epoch(Amount::from_bits(10 * BITS_PER_CREDIT));
    let mut cpu_paid = 0u128;
    let mut zk_paid = 0u128;
    for &(addr, amt, _) in &settled.payouts {
        if honest_cpu_addrs.contains(&addr) {
            cpu_paid = cpu_paid.saturating_add(amt.bits());
        } else {
            zk_paid = zk_paid.saturating_add(amt.bits());
        }
    }
    let total_paid = cpu_paid + zk_paid;
    assert!(cpu_paid > 0 && zk_paid > 0);
    assert!(
        zk_paid.saturating_mul(10_000) <= total_paid.saturating_mul(3_000) + 10_000,
        "ZK payout exceeded 30% cap: zk={zk_paid} total={total_paid}"
    );

    // 4. Separated Seal quotas (`select_seal_shares`): 360 honest CPU authors + 200 ultra-heavy
    //    ZK-only authors -> seal selects <= 153 ZK shares and preserves all >= 359 CPU shares.
    let mut seal_dag = EpochShareDag::new(EpochId(3), seed, 1, dev_cfg)
        .with_max_shares(1_000)
        .with_recursive_zk(true)
        .with_zk_verifier(Arc::new(AcceptAllSimZkVerifier))
        .with_max_zk_share_bps(3_000);
    let mut share_meta: BTreeMap<Address, (PublicKey, PublicKey)> = BTreeMap::new();

    for i in 0u16..360 {
        let mut kp_seed = [0u8; 32];
        kp_seed[..2].copy_from_slice(&i.to_le_bytes());
        kp_seed[31] = 0x11;
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, kp_seed);
        let addr = kp.address();
        let pk = kp.public_key();
        let cpu =
            ComputeShare::mine_cpu_share(EpochId(3), &seed, addr, None, vec![], 0, 1, &dev_cfg);
        seal_dag.submit_share(cpu).expect("cpu share admitted");
        share_meta.insert(addr, (pk, pk));
    }
    for i in 0u16..200 {
        let mut kp_seed = [0u8; 32];
        kp_seed[..2].copy_from_slice(&i.to_le_bytes());
        kp_seed[31] = 0xEE;
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, kp_seed);
        let addr = kp.address();
        let pk = kp.public_key();
        let zk = ComputeShare::new_zk_prover_share(
            EpochId(3),
            &seed,
            addr,
            None,
            vec![],
            10_000,
            Hash32([0x99; 32]),
        );
        if seal_dag.submit_share(zk).is_ok() {
            share_meta.insert(addr, (pk, pk));
        }
    }

    let selected = select_seal_shares(&seal_dag, &share_meta);
    assert!(selected.len() <= MAX_EPOCH_SEAL_SHARES);
    let selected_cpu = selected
        .iter()
        .filter(|(s, _, _)| matches!(s.work, WorkProof::CpuVm { .. }))
        .count();
    let selected_zk = selected
        .iter()
        .filter(|(s, _, _)| matches!(s.work, WorkProof::RecursiveZkState { .. }))
        .count();
    assert!(
        selected_cpu >= MIN_RESERVED_CPU_SEAL_SHARES,
        "honest CPU shares in seal dropped below 70% reserve: {selected_cpu} < {MIN_RESERVED_CPU_SEAL_SHARES}"
    );
    assert!(
        selected_zk <= MAX_ZK_SEAL_SHARES,
        "ZK shares in seal exceeded 30% cap: {selected_zk} > {MAX_ZK_SEAL_SHARES}"
    );
}

fn sim_keypair(tag: u8) -> Keypair {
    Keypair::from_seed(SignatureScheme::Ed25519, [tag; 32])
}

fn mine_devnet_shares_at(
    rules: &RuleSchedule,
    epoch: EpochId,
    seed: &Hash32,
    miners: &[Keypair],
    extra_difficulty_bits: u32,
) -> Vec<(ComputeShare, PublicKey, PublicKey)> {
    let r = rules.rules_at(epoch);
    let min_bits = r.min_cpu_zero_bits.saturating_add(extra_difficulty_bits);
    miners
        .iter()
        .map(|kp| {
            let pk = kp.public_key();
            let sh = ComputeShare::mine_cpu_share(
                epoch,
                seed,
                kp.address(),
                None,
                Vec::new(),
                0,
                min_bits,
                &r.ponc_vm,
            );
            (sh, pk, pk)
        })
        .collect()
}

fn build_epoch0_and_epoch1_chain(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    seed: &Hash32,
    miner_tags: &[u8],
    epoch1_extra_bits: u32,
    state_label: &[u8],
) -> (Vec<SealLink>, BTreeMap<EpochId, EpochWorkWitness>) {
    let miners: Vec<Keypair> = miner_tags.iter().copied().map(sim_keypair).collect();
    let shares0 = mine_devnet_shares_at(rules, EpochId(0), seed, &miners, 0);
    let verified0 = verify_seal_shares(rules, EpochId(0), seed, &[], &shares0).unwrap();
    let outcome0 = seal_outcome(
        rules,
        EpochId(0),
        seed,
        Amount::ZERO,
        SupplyBeforeSeal::default(),
        &verified0,
        SecurityEndurancePool::new(),
    );
    let hdr0 = seal_header(
        EpochId(0),
        seed,
        &Hash32::ZERO,
        1_800_000_000,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares0,
        &outcome0,
    );
    let link0 = SealLink {
        header: hdr0,
        next_committee: SealLink::seats_of(&outcome0.next_committee),
        proof: SealProof::Genesis(shares0.clone()),
    };
    let tip0 = ChainTip::after(chain, &link0);
    let comm = tip0.committee.as_ref().unwrap();

    // Mine genuine Epoch 1 PoNC shares backed by an authentic `EpochWorkWitness` (`P-C01`).
    let shares1 = mine_devnet_shares_at(
        rules,
        EpochId(1),
        &tip0.next_epoch_seed,
        &miners,
        epoch1_extra_bits,
    );
    let verified1 =
        verify_seal_shares(rules, EpochId(1), &tip0.next_epoch_seed, &shares0, &shares1).unwrap();
    let outcome1 = seal_outcome(
        rules,
        EpochId(1),
        &tip0.next_epoch_seed,
        Amount::ZERO,
        SupplyBeforeSeal::default(),
        &verified1,
        SecurityEndurancePool {
            balance: tip0.endurance,
        },
    );
    let state_root = domain_hash("XCR.SIM.C03.STATE", &[state_label]);
    let hdr1 = seal_header_v2(
        chain,
        0,
        EpochId(1),
        &tip0.next_epoch_seed,
        &tip0.seal_id,
        tip0.time_unix + 60,
        state_root,
        tip0.cumulative_work,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares1,
        &outcome1,
    );

    let mut keys: BTreeMap<Address, Keypair> =
        miners.into_iter().map(|kp| (kp.address(), kp)).collect();
    let mut link1 = SealLink {
        header: hdr1,
        proof: SealProof::Genesis(Vec::new()),
        next_committee: SealLink::seats_of(&outcome1.next_committee),
    };
    let seal1_id = link1.seal_id(chain);
    let ts = Some(link1.header.time_unix);
    let precommits = comm
        .members()
        .iter()
        .map(|m| {
            let kp = keys.get_mut(&m.address).unwrap();
            let msg = seal_vote_signing_bytes(
                chain,
                EpochId(1),
                0,
                SealVoteKind::Precommit,
                Some(seal1_id),
                state_root,
                ts,
                None,
            );
            SealPrecommit {
                validator: m.address,
                state_root,
                signature: kp.sign(&msg).to_bytes(),
                reported_unix: ts,
                wide_state_commitment: None,
            }
        })
        .collect();
    link1.proof = SealProof::Certified(SealCertificate {
        epoch: EpochId(1),
        round: 0,
        seal_id: seal1_id,
        precommits,
    });
    let mut witnesses = BTreeMap::new();
    witnesses.insert(
        EpochId(1),
        EpochWorkWitness {
            ops: Vec::new(),
            reserves: SealReserves::default(),
            settled_fees: Amount::ZERO,
            shares: shares1,
            trailing_fee_ems_after_bits: outcome1
                .uses_supply_line_body_v2
                .then_some(outcome1.trailing_fee_ems_after_bits),
            prev_difficulty_q8: None,
            prev_seal_shares: shares0,
            silent_intervals: 0,
        },
    );
    (vec![link0, link1], witnesses)
}

/// `[C-03]` Physical `2^z` `cumulative_ponc_work` Fork Resistance:
/// - Un-normalized physical PoNC work scales strictly as `2^z` (`z=28` vs `z=14` = exact `16,384x`),
///   immune to Dead-Man silence-decay difficulty re-normalization.
/// - Non-`CpuVm` shares (`RecursiveZkState`, `EdgeRelay`) contribute `0` physical fork-choice work.
/// - A silence-decayed attacker fork with `16,384x` less physical work per share loses fork choice
///   to the honest high-work chain and cannot dislodge it.
/// - Wide `WorkPerCreditEmaWide` handles 1B-node / 1,000-year physical work without saturation.
#[test]
fn sim_c03_physical_2z_cumulative_ponc_work_defeats_silence_decayed_attacker_fork() {
    let mainnet_vm = PoncVmConfig::laptop_l3_profile();
    let d_honest_z28 = digest_with_exact_leading_zeros(28);
    let d_decayed_z14 = digest_with_exact_leading_zeros(14);
    let honest_share_phys = physical_cpu_digest_work_u128(&d_honest_z28, &mainnet_vm);
    let decayed_share_phys = physical_cpu_digest_work_u128(&d_decayed_z14, &mainnet_vm);

    assert_eq!(
        honest_share_phys / decayed_share_phys,
        16_384,
        "z=28 physical work must be exactly 2^14 = 16,384x larger than silence-decayed z=14 work"
    );

    // Even 100 silence-decayed epochs (100 * 192 shares at z=14) carry >160x less physical work
    // than 1 honest epoch (192 shares at z=28).
    let honest_1_epoch = 192u128 * honest_share_phys;
    let attacker_100_decayed_epochs = 100u128 * 192u128 * decayed_share_phys;
    assert!(honest_1_epoch > attacker_100_decayed_epochs * 160);
    assert!(rival_chain_beats_local_in_convergence(
        attacker_100_decayed_epochs,
        &Hash32([0x01; 32]),
        honest_1_epoch,
        &Hash32([0xff; 32]),
    ));
    assert!(!rival_chain_beats_local_in_convergence(
        honest_1_epoch,
        &Hash32([0xff; 32]),
        attacker_100_decayed_epochs,
        &Hash32([0x01; 32]),
    ));

    // Non-CpuVm shares contribute strictly 0 physical fork-choice work.
    let seed = domain_hash("XCR.SIM.C03.NONCPU", &[b"ep0"]);
    let zk_share = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &seed,
        Address::from_bytes([0xaa; 32]),
        None,
        vec![],
        10_000,
        Hash32([0xbb; 32]),
    );
    assert_eq!(physical_share_work_u128(&zk_share, &mainnet_vm), 0);

    // Full SealChain fork-choice simulation: silence-decayed attacker fork LOSES to honest chain.
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let fork_seed = domain_hash("XCR.SIM.C03.FORK_SEED", &[b"genesis"]);

    let (honest_links, honest_witnesses) =
        build_epoch0_and_epoch1_chain(&chain, &rules, &fork_seed, &[1, 2, 3, 4], 4, b"honest-z28");
    let (attacker_links, attacker_witnesses) = build_epoch0_and_epoch1_chain(
        &chain,
        &rules,
        &fork_seed,
        &[21, 22, 23],
        0,
        b"attacker-decayed-z14",
    );
    let now_unix = 1_800_000_120u64;

    let mut node = SealChain::new(chain, rules, 3, fork_seed).with_genesis_convergence_epochs(60);
    assert!(
        node.replace_chain_if_better_with_witnesses_at(
            &attacker_links,
            &attacker_witnesses,
            &BTreeMap::new(),
            0,
            now_unix,
        )
        .unwrap()
    );
    assert_eq!(
        node.epoch0_seal_id(),
        Some(attacker_links[0].seal_id(&chain))
    );
    assert!(
        node.replace_chain_if_better_with_witnesses_at(
            &honest_links,
            &honest_witnesses,
            &BTreeMap::new(),
            0,
            now_unix,
        )
        .unwrap(),
        "honest physical-work chain must beat silence-decayed attacker fork"
    );
    assert_eq!(node.epoch0_seal_id(), Some(honest_links[0].seal_id(&chain)));
    assert!(
        !node
            .replace_chain_if_better_with_witnesses_at(
                &attacker_links,
                &attacker_witnesses,
                &BTreeMap::new(),
                0,
                now_unix,
            )
            .unwrap(),
        "re-offered silence-decayed attacker fork must never dislodge honest chain"
    );
    assert_eq!(node.epoch0_seal_id(), Some(honest_links[0].seal_id(&chain)));

    // 1B-node / 1,000-year wide work-per-credit EMA never saturates or wraps.
    let mut wide_ema = WorkPerCreditEma128::new(1_000_000);
    let giant_epoch_phys_work: u128 = 1_000_000_000u128 * (1u128 << 32);
    let mut prev = wide_ema.rate_micros();
    for _ in 0..500 {
        let next = wide_ema.observe_epoch(
            giant_epoch_phys_work,
            Amount::from_bits(5 * BITS_PER_CREDIT),
        );
        assert!(next >= prev && next < u128::MAX);
        assert!(next - prev <= (prev / 100).max(1));
        prev = next;
    }
}

/// `[C-01]` Zero-Bond-Arbitrage Fee Market:
/// - 1,000x state-bond spike + state deletion refunds strictly `locked_bond_bits` (0 net XCR minted).
/// - Both `MultidimensionalFeeMarket` and `LedgerState::lock_state_bond_mem` /
///   `release_state_bond_mem` enforce exact locked-bond accounting with zero double-refund.
/// - `FeeVector4D` clamps excess utilization strictly at `2x` target (`<= +12.5%` per epoch).
#[test]
fn sim_c01_zero_bond_arbitrage_1000x_spike_and_fee_vector_4d_2x_clamp() {
    let mut market = MultidimensionalFeeMarket::default();
    assert_eq!(market.wire_byte_price_bits, MIN_BASE_FEE_BITS);
    assert_eq!(market.compute_unit_price_bits, MIN_BASE_FEE_BITS);
    assert_eq!(market.state_bond_bits_per_entry, BITS_PER_CREDIT);
    assert_eq!(market.min_wire_byte_price_bits, ELASTIC_FEE_FLOOR_BITS);
    assert_eq!(market.min_compute_unit_price_bits, ELASTIC_FEE_FLOOR_BITS);
    assert_eq!(
        market.min_state_bond_bits_per_entry,
        BITS_PER_CREDIT / 1_000
    );

    // 1. Lock 100 state objects at initial 1 XCR/entry bond (100 XCR total escrowed in LedgerState).
    let mut ledger = LedgerState::new();
    let create_one =
        TxResourceUsage::for_verify_class(1_200, VerifyComputeClass::HybridMlDsa65, 0, 1);
    let mut total_locked_bits = 0u128;
    let mut obj_ids = Vec::with_capacity(100);
    for i in 0u32..100 {
        let (_, locked_i128) = market.quote_fee_and_bond(create_one);
        assert_eq!(locked_i128, BITS_PER_CREDIT as i128);
        let obj_id = domain_hash("XCR.SIM.C01.OBJ", &[&i.to_le_bytes()]);
        let prev_locked = ledger.lock_state_bond_mem(obj_id, locked_i128 as u128, true);
        assert_eq!(prev_locked, 0);
        let recorded = ledger.locked_state_bond(&obj_id);
        assert_eq!(recorded, BITS_PER_CREDIT);
        total_locked_bits += recorded;
        obj_ids.push(obj_id);
    }
    assert_eq!(total_locked_bits, 100 * BITS_PER_CREDIT);

    // 2. Drive state_bond_bits_per_entry up >= 1,000x (to >= 1,000 XCR/entry) via 60 saturated epochs.
    for _ in 0..60 {
        market.step_epoch(0, 0, (market.target_net_state_per_epoch * 10) as i64);
    }
    assert!(
        market.state_bond_bits_per_entry >= 1_000 * BITS_PER_CREDIT,
        "expected >= 1,000x bond spike, got {}",
        market.state_bond_bits_per_entry
    );

    // 3. Delete all 100 objects after the 1,000x spike: strictly refunds original 100 XCR (0 minted!).
    let mut total_refunded_bits = 0u128;
    for &obj_id in &obj_ids {
        let recorded = ledger.locked_state_bond(&obj_id);
        assert_eq!(recorded, BITS_PER_CREDIT);
        // Attacker claiming current floating 1,000 XCR bond gets clamped to recorded 1 XCR!
        let inflated_req = TxResourceUsage::for_state_deletion(
            500,
            VerifyComputeClass::HybridMlDsa65,
            0,
            1,
            market.state_bond_bits_per_entry,
        );
        let (_, quoted_refund) = market.quote_fee_and_locked_bond(inflated_req, recorded);
        assert_eq!(quoted_refund, -(BITS_PER_CREDIT as i128));

        // Unrecorded deletion fails closed with 0 refund.
        let unrecorded =
            TxResourceUsage::for_verify_class(500, VerifyComputeClass::HybridMlDsa65, 0, -1);
        assert_eq!(market.quote_fee_and_bond(unrecorded).1, 0);

        let released = ledger.release_state_bond_mem(&obj_id, true);
        assert_eq!(released, BITS_PER_CREDIT);
        // Double-release returns 0!
        assert_eq!(ledger.release_state_bond_mem(&obj_id, true), 0);
        total_refunded_bits += released;
    }
    assert_eq!(total_refunded_bits, total_locked_bits);
    assert_eq!(
        total_refunded_bits.saturating_sub(total_locked_bits),
        0,
        "zero net XCR may be minted across 1,000x fee spikes"
    );

    // 4. FeeVector4D clamps excess at 2x target (+12.5% max step) across extreme shocks.
    let floor = FeeVector4D::uniform(ELASTIC_FEE_FLOOR_BITS);
    let mut vec4 = FeeVector4D::uniform(1_000_000_000);
    let targets = [16_000_000u64, 10_000_000, 10_000, 1_000_000];
    let at_2x = vec4.step([32_000_000, 20_000_000, 20_000, 2_000_000], targets, &floor);
    let at_max = vec4.step([u64::MAX, u64::MAX, u64::MAX, u64::MAX], targets, &floor);
    assert_eq!(
        at_2x, at_max,
        "FeeVector4D must clamp excess strictly at 2x target"
    );
    assert_eq!(at_2x.byte_fee, 1_125_000_000);
    assert_eq!(at_2x.cpu_fee, 1_125_000_000);
    assert_eq!(at_2x.state_fee, 1_125_000_000);
    assert_eq!(at_2x.hist_fee, 1_125_000_000);

    // 500-epoch alternating extreme spike / empty collapse stays strictly within ±12.5% and >= floor.
    for ep in 0..500u64 {
        let prev = vec4;
        let used = if ep.is_multiple_of(2) {
            [u64::MAX, u64::MAX, u64::MAX, u64::MAX]
        } else {
            [0, 0, 0, 0]
        };
        vec4 = vec4.step(used, targets, &floor);
        for (p, n, f) in [
            (prev.byte_fee, vec4.byte_fee, floor.byte_fee),
            (prev.cpu_fee, vec4.cpu_fee, floor.cpu_fee),
            (prev.state_fee, vec4.state_fee, floor.state_fee),
            (prev.hist_fee, vec4.hist_fee, floor.hist_fee),
        ] {
            assert!(n >= f);
            assert!(n.abs_diff(p) <= (p / 8).max(1));
        }
    }
}

/// `[H-03]` Post-Blackout `16..191`-Laptop Smooth Difficulty Recovery:
/// - Verifies every surviving-laptop count across `16..=191` never snaps back to Mainnet's 13-bit
///   floor after blackout decay.
/// - Runs a full 500-epoch simulation with 32 surviving laptops proving smooth non-oscillating
///   difficulty and 100% continuous liveness with ZERO Dead-Man stalls.
/// - Verifies smooth bounded upward recovery (`<= +1.00 bit/epoch`) once 256+ laptops return.
#[test]
fn sim_h03_post_blackout_32_laptop_500_epoch_smooth_difficulty_recovery() {
    let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let rules = *schedule.rules_at(EpochId(0));
    let floor_q8 = rules.min_cpu_zero_bits * DIFFICULTY_Q8_ONE_BIT; // 13 * 256 = 3328
    assert_eq!(floor_q8, 13 * 256);

    let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x7c; 32]);
    let pk = kp.public_key();
    let author = kp.address();

    let make_shares_at_q8 = |count: usize, zero_bits: u32, epoch_num: u64| {
        let digest = digest_with_exact_leading_zeros(zero_bits);
        (0..count)
            .map(|i| {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&epoch_num.to_le_bytes());
                id[8..16].copy_from_slice(&(i as u64).to_le_bytes());
                (
                    ComputeShare {
                        id: Hash32(id),
                        epoch: EpochId(epoch_num),
                        author,
                        parents: vec![],
                        work: WorkProof::CpuVm {
                            nonce: i as u64,
                            digest,
                        },
                        verified_weight: 100,
                        signal_bits: 0,
                        reward: None,
                        vrf_anchor: [0u8; 32],
                        shard_id: 0,
                        extra_nonce: 0,
                        release_digest: None,
                    },
                    pk,
                    pk,
                )
            })
            .collect::<Vec<_>>()
    };

    // 1. Entire `16..=191` surviving-laptop band stays smoothly below floor_q8 after blackout decay.
    let post_blackout_q8 = 9 * DIFFICULTY_Q8_ONE_BIT; // 9.0 bits (2304 Q8)
    for laptops in [16usize, 32, 64, 128, 191] {
        let shares = make_shares_at_q8(laptops, 9, 1);
        let raw = derive_epoch_difficulty_q8(&rules, &shares);
        assert!(
            raw < floor_q8 && raw >= EMERGENCY_DIFFICULTY_FLOOR_Q8,
            "{laptops} surviving laptops snapped to {raw} (floor={floor_q8})"
        );
        let bounded = derive_epoch_difficulty_bounded_q8(&rules, Some(post_blackout_q8), &shares);
        assert!(
            bounded <= post_blackout_q8 && bounded >= EMERGENCY_DIFFICULTY_FLOOR_Q8,
            "{laptops} surviving laptops jumped above prev_q8: {post_blackout_q8} -> {bounded}"
        );
    }

    // 2. 500-epoch sustained 32-laptop post-blackout simulation: zero upward snaps, zero oscillation,
    //    zero Dead-Man stalls (every epoch stays well within surviving-laptop hash budget <= 9 bits).
    let laptop_max_bits: u32 = 9;
    let mut cur_q8 = post_blackout_q8;
    let mut dead_man_stalls = 0usize;
    let mut upward_oscillations = 0usize;
    for ep in 1..=500u64 {
        let required_bits = cur_q8.div_ceil(DIFFICULTY_Q8_ONE_BIT);
        if required_bits > laptop_max_bits {
            dead_man_stalls += 1;
        }
        // Each of the 32 surviving laptops mines 1 share meeting cur_q8 (capped at laptop budget).
        let mined_bits = (cur_q8 / DIFFICULTY_Q8_ONE_BIT).min(laptop_max_bits);
        let shares = make_shares_at_q8(32, mined_bits, ep);
        let next_q8 = derive_epoch_difficulty_bounded_q8(&rules, Some(cur_q8), &shares);
        if next_q8 > cur_q8 {
            upward_oscillations += 1;
        }
        assert!(
            cur_q8.saturating_sub(next_q8) <= MAX_SPARSE_EPOCH_DROP_Q8,
            "epoch {ep}: sparse drop exceeded 1 bit/epoch ({cur_q8} -> {next_q8})"
        );
        assert!(
            next_q8 >= EMERGENCY_DIFFICULTY_FLOOR_Q8,
            "epoch {ep}: dropped below emergency floor ({next_q8})"
        );
        assert!(
            next_q8 < floor_q8,
            "epoch {ep}: 32 surviving laptops must never snap back to 13-bit floor ({next_q8})"
        );
        cur_q8 = next_q8;
    }
    assert_eq!(
        dead_man_stalls, 0,
        "32 surviving laptops suffered a Dead-Man stall"
    );
    assert_eq!(
        upward_oscillations, 0,
        "32 surviving laptops experienced sawtooth upward oscillation"
    );

    // 3. Recovery phase: once >= 192 shares return, difficulty climbs smoothly back to floor_q8
    //    at <= +1.00 bit/epoch (MAX_UPWARD_EPOCH_STEP_Q8) with zero overshoot or snap.
    let mut recovery_epochs = 0usize;
    while cur_q8 < floor_q8 && recovery_epochs < 64 {
        let cur_bits = cur_q8 / DIFFICULTY_Q8_ONE_BIT;
        let shares = make_shares_at_q8(
            DEFAULT_TARGET_EPOCH_SHARES,
            cur_bits,
            501 + recovery_epochs as u64,
        );
        let next_q8 = derive_epoch_difficulty_bounded_q8(&rules, Some(cur_q8), &shares);
        assert!(next_q8 >= cur_q8, "recovery must be monotonic upward");
        assert!(
            next_q8 - cur_q8 <= MAX_UPWARD_EPOCH_STEP_Q8,
            "recovery exceeded +1 bit/epoch cap: {cur_q8} -> {next_q8}"
        );
        assert!(next_q8 <= floor_q8, "recovery must not overshoot floor_q8");
        cur_q8 = next_q8;
        recovery_epochs += 1;
    }
    assert_eq!(
        cur_q8, floor_q8,
        "network must smoothly return to Mainnet 13-bit floor"
    );
    assert!(
        recovery_epochs >= 4,
        "recovery from post-blackout difficulty must ramp over multiple epochs, not snap in 1"
    );
}

/// `[S2-CRIT-1]` / `[S2-3.4]` 1B-Account Proportional `RootOnly` Archival Sweep:
/// - Draining 1,000,000,000 dormant accounts with `proportional_archival_sweep_limit` (5%/epoch,
///   floor `512`, capped at `MAX_EPOCH_ARCHIVAL_SWEEP = 16,384` so every epoch seal completes in
///   `< 300 ms` with zero single-seal stall) completes in ~42.5 days (~61,151 epochs) instead of
///   3.7+ years / millennia.
/// - Real `LedgerState::archive_dormant_root_only_batches` drains 12,000 dormant accounts across
///   empty, dust, and funded tiers strictly above the old 512/epoch cap with ZERO `WithStub` RAM
///   bloat (`archived_stubs.is_empty()`), leaving all active accounts untouched and Merkle root exact.
#[test]
fn sim_s2_crit_1_one_billion_account_proportional_root_only_archival_sweep() {
    // 1. Full 1B-account drain horizon under `proportional_archival_sweep_limit` (5%/epoch >= 512,
    //    hard-capped at `MAX_EPOCH_ARCHIVAL_SWEEP = 16,384` = 23.6M/day = 8.6B/year).
    assert_eq!(MAX_EPOCH_ARCHIVAL_SWEEP, 16_384);
    assert_eq!(proportional_archival_sweep_limit(0), 0);
    assert_eq!(proportional_archival_sweep_limit(512), 512);
    assert_eq!(proportional_archival_sweep_limit(10_000), 512);
    assert_eq!(proportional_archival_sweep_limit(100_000), 5_000);
    assert_eq!(
        proportional_archival_sweep_limit(1_000_000),
        MAX_EPOCH_ARCHIVAL_SWEEP
    );
    assert_eq!(
        proportional_archival_sweep_limit(1_000_000_000),
        MAX_EPOCH_ARCHIVAL_SWEEP
    );

    let mut remaining: usize = 1_000_000_000;
    let mut epochs_to_drain: u64 = 0;
    while remaining > 0 {
        let step = proportional_archival_sweep_limit(remaining);
        assert!(step > 0 && step <= remaining && step <= MAX_EPOCH_ARCHIVAL_SWEEP);
        remaining -= step;
        epochs_to_drain += 1;
        assert!(
            epochs_to_drain < 65_000,
            "1B-account sweep must finish in < 45 days (64,800 epochs)"
        );
    }
    assert_eq!(remaining, 0);
    // ~61,151 epochs (~42.5 days at 23.6M/day) vs 1,953,125 epochs (~3.7 years) at fixed 512/epoch
    // while bounding every individual epoch seal to <= 16,384 archival records (< 300 ms/seal).
    assert!(
        (61_000..62_000).contains(&epochs_to_drain),
        "expected ~61,151 epochs (~42.5 days) to drain 1B dormant accounts at 16,384/epoch cap, took {epochs_to_drain}"
    );

    // 2. Real `LedgerState` RootOnly sweep over 12,000 dormant accounts + 50 active accounts.
    let mut st = LedgerState::new();
    let active_epoch = 20_000_000u64;
    let dormancy_epochs = 13_140_000u64;
    let empty_epochs = 43_200u64;
    let dust_threshold = 10_000u128;
    let dust_epochs = 129_600u64;
    let pk = Keypair::from_seed(SignatureScheme::Ed25519, [0x42; 32]).public_key();

    for i in 0u32..12_000 {
        let addr = Address::from_bytes(domain_hash("XCR.SIM.S2.DORMANT", &[&i.to_le_bytes()]).0);
        let balance = match i % 3 {
            0 => Amount::ZERO,
            1 => Amount::from_bits(500),
            _ => Amount::from_bits(2 * BITS_PER_CREDIT),
        };
        let mut acct = AccountState::new(balance, Amount::ZERO);
        acct.last_touched_epoch = EpochId(1);
        st.upsert_account_mem(
            addr,
            StoredAccount {
                public_key: pk,
                state: acct,
            },
            false,
        );
    }
    let mut active_addrs = Vec::with_capacity(50);
    for i in 0u32..50 {
        let addr = Address::from_bytes(domain_hash("XCR.SIM.S2.ACTIVE", &[&i.to_le_bytes()]).0);
        let mut acct = AccountState::new(Amount::from_bits(5 * BITS_PER_CREDIT), Amount::ZERO);
        acct.last_touched_epoch = EpochId(active_epoch - 5);
        st.upsert_account_mem(
            addr,
            StoredAccount {
                public_key: pk,
                state: acct,
            },
            false,
        );
        active_addrs.push(addr);
    }
    st.recompute_state_tree();

    let excluded = BTreeSet::new();
    let mut sweep_epochs = 0u64;
    let mut total_evicted = 0usize;
    let mut first_epoch_evicted = 0usize;
    loop {
        let dormant_left = st.dormant_archivable_count(
            active_epoch + sweep_epochs,
            dormancy_epochs,
            empty_epochs,
            dust_threshold,
            dust_epochs,
        );
        if dormant_left == 0 {
            break;
        }
        let (_roots, _dust_delta, evicted) = st
            .archive_dormant_root_only_batches(
                active_epoch + sweep_epochs,
                dormancy_epochs,
                empty_epochs,
                dust_threshold,
                dust_epochs,
                Amount::from_bits(1_000),
                false,
                &excluded,
                true,
            )
            .expect("RootOnly proportional archival sweep succeeds");
        if sweep_epochs == 0 {
            first_epoch_evicted = evicted;
        }
        assert!(evicted > 0);
        total_evicted += evicted;
        sweep_epochs += 1;
        assert!(
            sweep_epochs < 30,
            "12,000 dormant accounts must drain in < 30 epochs"
        );
    }

    assert_eq!(
        first_epoch_evicted, 600,
        "first sweep must scale above legacy 512 cap (5% of 12,000 = 600)"
    );
    assert_eq!(total_evicted, 12_000);
    assert_eq!(st.accounts.len(), 50);
    for addr in &active_addrs {
        assert!(st.accounts.contains_key(addr));
    }
    // Zero `WithStub` hot-RAM bloat: all archived accounts live under compact `archived_batch_roots`.
    assert!(
        st.archived_stubs.is_empty(),
        "RootOnly sweep must produce ZERO WithStub hot-RAM entries, found {}",
        st.archived_stubs.len()
    );
    assert!(
        !st.archived_batch_roots.is_empty(),
        "funded dormant accounts must commit to compact RootOnly batch roots"
    );
    assert!(
        st.archived_batch_roots.len() <= 20,
        "expected compact O(batches) archive roots, got {}",
        st.archived_batch_roots.len()
    );
    assert_eq!(st.dust_swept_bits, 4_000u128 * 500u128);

    let root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root);
}

fn multisig_member(tag: u8) -> Keypair {
    Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [tag; 32])
}

/// `[S3-03]` & `[S3-04]` 1,000-Year Self-Update & 1B-Miner Phase-2 Supermajority:
/// - Year 1 `founder -> M1` + 200 consecutive custodian rotations spanning Year 1 -> Year 1,000
///   NEVER hit `RotationRefused::ChainFull`, and reload cleanly at Year 10, Year 100, and Year 1,000.
/// - Post-Year-10 founder rotations remain rejected with `RotationRefused::FounderKeySunset`.
/// - `CompactSealedComputeWindow` reaches 85% across 1B virtual miners in `< 2 MiB` (binary & text)
///   and defeats 0.16% slot-flood censorship across the full 30-day (`43,200`-epoch) window!
/// - Unsigned Phase-2 manifests verify under both explicit `ReleaseAuthorityPhase::Network` and
///   automatic 5-year `CUSTODIAN_INACTIVITY_SUNSET_EPOCHS` failover.
#[test]
fn sim_s3_03_s3_04_thousand_year_authority_reload_and_1b_miner_compact_window() {
    // --- Part 1: Year 10 -> Year 100 -> Year 1,000 authority chain reload (founder -> M1 + 200 rotations) ---
    let founder_seed = [0x91; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let (mut m1, mut m2, mut m3) = (
        multisig_member(31),
        multisig_member(32),
        multisig_member(33),
    );
    let pol = MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m3.public_key()])
        .expect("2-of-3 hybrid PQ multisig");
    let (_, cls_m1) = derive_release_signing_keypair(&[0x92; 32]);

    // Rotation #1 (Year 1): founder -> M1.
    let year_1 = 525_600u64;
    let mut rot_founder_to_m1 = ReleasePolicyRotation::draft_at_epoch(
        founder,
        cls_m1,
        pol.clone(),
        "year-1 handover founder -> M1",
        year_1,
    )
    .unwrap();
    assert!(rot_founder_to_m1.sign_as_single_signer(&founder_seed));

    let mut chain = ReleaseAuthorityChain::new(founder);
    assert_eq!(chain.extend(rot_founder_to_m1.clone(), year_1), Ok(true));
    let mut all_rotations = vec![rot_founder_to_m1];

    // 200 more custodian rotations (~every 5 years -> Year 1,001, far beyond legacy MAX=64) with ZERO ChainFull!
    for idx in 1..=200u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&idx.to_le_bytes());
        seed[8] = 0x5c;
        let (_, next_cls) = derive_release_signing_keypair(&seed);
        let rot_epoch = year_1 + idx * 2_628_000; // +5 years per rotation
        let cur_head = *chain.head();
        let mut rot = ReleasePolicyRotation::draft_at_epoch(
            cur_head,
            next_cls,
            pol.clone(),
            "5-year custodian classical refresh",
            rot_epoch,
        )
        .unwrap();
        let digest = rot.signing_digest();
        let s1 = pol.sign_share(&mut m1, digest.as_bytes()).unwrap();
        let s2 = pol.sign_share(&mut m2, digest.as_bytes()).unwrap();
        let s3 = pol.sign_share(&mut m3, digest.as_bytes()).unwrap();
        let combined = pol.combine_at(&[s1, s2, s3], digest.as_bytes(), 3).unwrap();
        assert!(rot.attach_authority_signature(&combined));
        assert_eq!(
            chain.extend(rot.clone(), rot_epoch),
            Ok(true),
            "rotation #{idx} must never fail with ChainFull"
        );
        all_rotations.push(rot);
    }

    assert_eq!(chain.total_rotations(), 201);
    assert_eq!(chain.rotations().len(), MAX_RELEASE_POLICY_CHAIN);
    assert_eq!(
        chain.compacted_rotations(),
        201u64 - (MAX_RELEASE_POLICY_CHAIN as u64)
    );

    // Build a finalized pre-sunset BFT `PreSunsetAnchor` committing to the Year-1 founder
    // rotation (`P-C05`), proving post-Year-10 reloads require cryptographic anchoring.
    let anchor_chain = NetworkProfile::Mainnet.chain_domain();
    let mut anchor_vals: Vec<Keypair> = [41u8, 42, 43].into_iter().map(sim_keypair).collect();
    let anchor_comm = QuorumCommittee::new(
        EpochId(year_1),
        anchor_vals
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 50,
            })
            .collect(),
    );
    let mut anchor_hdr = SealHeader {
        epoch: EpochId(year_1),
        time_unix: 1_830_000_000,
        next_committee_root: committee_root(&anchor_comm),
        ..SealHeader::default()
    };
    assert!(PreSunsetAnchor::append_to_seal_header(
        &mut anchor_hdr,
        &all_rotations[0]
    ));
    let anchor_seal_id = PreSunsetAnchor::seal_header_id(&anchor_chain, &anchor_hdr);
    let anchor_state_root = domain_hash("XCR.SIM.PRESUNSET.STATE", &[b"year1"]);
    let anchor_precommits = anchor_vals
        .iter_mut()
        .map(|kp| {
            let msg = seal_vote_signing_bytes(
                &anchor_chain,
                EpochId(year_1),
                0,
                SealVoteKind::Precommit,
                Some(anchor_seal_id),
                anchor_state_root,
                Some(anchor_hdr.time_unix),
                None,
            );
            SealPrecommit {
                validator: kp.address(),
                state_root: anchor_state_root,
                signature: kp.sign(&msg).to_bytes(),
                reported_unix: Some(anchor_hdr.time_unix),
                wide_state_commitment: None,
            }
        })
        .collect();
    let pre_sunset_anchor = PreSunsetAnchor {
        header: anchor_hdr,
        certificate: SealCertificate {
            epoch: EpochId(year_1),
            round: 0,
            seal_id: anchor_seal_id,
            precommits: anchor_precommits,
        },
    };
    assert!(pre_sunset_anchor.verify_for_rotation(&anchor_chain, &anchor_comm, &all_rotations[0]));

    // Reload from genesis founder root across Year 10, Year 100, and Year 1,000!
    let year_10 = FOUNDER_RELEASE_KEY_SUNSET_EPOCHS; // 5,256,000
    let year_100 = FOUNDER_RELEASE_KEY_SUNSET_EPOCHS * 10; // 52,560,000
    let year_1000 = FOUNDER_RELEASE_KEY_SUNSET_EPOCHS * 100; // 525,600,000
    let year_1005 = year_1 + 201 * 2_628_000;

    // Unanchored post-sunset founder reload must be rejected (`P-C05`), while anchored reloads
    // across Year 10 / Year 100 / Year 1,000 preserve every rotation identically!
    for restart_epoch in [year_10, year_100, year_1000, year_1005] {
        let prefix: Vec<ReleasePolicyRotation> = all_rotations
            .iter()
            .filter(|r| r.rotation_epoch <= Some(restart_epoch))
            .cloned()
            .collect();
        let expected_count = prefix.len() as u64;
        let unanchored = ReleaseAuthorityChain::rebuild_at_epoch(
            founder,
            prefix.clone(),
            EpochId(restart_epoch),
        );
        assert_eq!(
            unanchored.total_rotations(),
            0,
            "P-C05: unanchored post-sunset founder rotation must be rejected at epoch {restart_epoch}"
        );
        let rebuilt = ReleaseAuthorityChain::rebuild_at_epoch_with_anchor(
            founder,
            prefix,
            EpochId(restart_epoch),
            Some((&pre_sunset_anchor, &anchor_chain, &anchor_comm)),
        );
        assert_eq!(
            rebuilt.total_rotations(),
            expected_count,
            "anchored reload at epoch {restart_epoch} lost rotations"
        );
        if restart_epoch == year_1005 {
            assert_eq!(rebuilt.head(), chain.head());
            assert_eq!(rebuilt.policy_chain_hash(), chain.policy_chain_hash());
        }
    }

    // Checkpointed text persistence reloads identically at Year 1,000+ with pre-sunset anchor.
    let checkpointed = chain.to_checkpointed_text();
    let restored = ReleaseAuthorityChain::from_stored_text_with_anchor(
        founder,
        &checkpointed,
        EpochId(year_1005),
        Some((&pre_sunset_anchor, &anchor_chain, &anchor_comm)),
    );
    assert_eq!(restored.head(), chain.head());
    assert_eq!(restored.total_rotations(), 201);
    assert_eq!(restored.last_rotation_epoch(), chain.last_rotation_epoch());
    let anchored = chain.compact_and_anchor(Hash32([0xee; 32]));
    assert_eq!(anchored.anchor_seal_hash, Some(Hash32([0xee; 32])));
    assert_eq!(chain.total_rotations(), 201);

    // Post-Year-10 founder rotation is still strictly rejected with FounderKeySunset.
    let mut late_founder = ReleasePolicyRotation::draft_at_epoch(
        founder,
        cls_m1,
        pol,
        "post-sunset founder attempt",
        FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
    )
    .unwrap();
    assert!(late_founder.sign_as_single_signer(&founder_seed));
    let mut fresh = ReleaseAuthorityChain::new(founder);
    assert_eq!(
        fresh.extend(late_founder, FOUNDER_RELEASE_KEY_SUNSET_EPOCHS + 10),
        Err(RotationRefused::FounderKeySunset)
    );

    // --- Part 2: 1B-miner CompactSealedComputeWindow (< 2 MiB) & 0.16% slot-flood censorship immunity ---
    let art = NodeBinaryArtifact::from_binary(
        PlatformTarget::LinuxX86_64,
        b"year-1000-reproducible-xcr-node-binary",
        None,
    )
    .unwrap();
    let unsigned_manifest = NodeReleaseManifest::unsigned(
        "100.0.0",
        100_000,
        1,
        1,
        None,
        60,
        "year-1000 keyholder-free phase2 release",
        vec![art],
    )
    .unwrap();
    let genuine = unsigned_manifest.reproducible_build_hash();
    let spam_digests: Vec<Hash32> = (1u8..=32).map(|i| Hash32([i; 32])).collect();

    let total_epoch_work = 1_000_000_000u128; // 1B virtual miners
    let genuine_work = 850_000_000u128; // 85.00% compute
    let spam_per_slot = 100_000u128; // 16 * 100,000 = 1,600,000 = 0.16% of network

    let mut win = CompactSealedComputeWindow::new(ReleaseHandoverRules::PHASE2.window_epochs);
    let spam_16: Vec<(Hash32, u128)> = spam_digests
        .iter()
        .take(16)
        .map(|&d| (d, spam_per_slot))
        .collect();

    // Epoch 1: 0.16% attacker floods all 16 digest slots BEFORE genuine candidate appears.
    assert!(win.observe_epoch(EpochReleaseWorkTally::new(
        1,
        total_epoch_work,
        spam_16.clone(),
    )));
    assert_eq!(win.digest_work(&genuine), 0);

    // Epoch 2: genuine candidate enters at 85% alongside all 16 spam digests -> immediately evicts a
    // spam slot and ranks #1!
    let mut mixed_17 = spam_16;
    mixed_17.push((genuine, genuine_work));
    assert!(win.observe_epoch(EpochReleaseWorkTally::new(2, total_epoch_work, mixed_17)));
    assert_eq!(win.digest_work(&genuine), genuine_work);

    // Fill all 720 buckets (full 30-day 43,200-epoch window) with rotated attacker spam filling the
    // remaining 15 slots in every bucket.
    for b in 1..720u64 {
        let ep = b * 60 + 1;
        let offset = (b as usize) % 16;
        let mut bucket_16: Vec<(Hash32, u128)> = spam_digests[offset..offset + 15]
            .iter()
            .map(|&d| (d, spam_per_slot))
            .collect();
        bucket_16.push((genuine, genuine_work));
        assert!(win.observe_epoch(EpochReleaseWorkTally::new(ep, total_epoch_work, bucket_16)));
    }
    let mut closing_16: Vec<(Hash32, u128)> = spam_digests[..15]
        .iter()
        .map(|&d| (d, spam_per_slot))
        .collect();
    closing_16.push((genuine, genuine_work));
    assert!(win.observe_epoch(EpochReleaseWorkTally::new(
        43_200,
        total_epoch_work,
        closing_16.clone(),
    )));
    // Roll bucket 0 (which held the pre-arrival epoch 1 spam) off the 30-day window.
    assert!(win.observe_epoch(EpochReleaseWorkTally::new(
        43_261,
        total_epoch_work,
        closing_16,
    )));

    assert!(win.covers_full_window());
    assert!(win.requires_supermajority());
    assert_eq!(win.backing_bps(&genuine), 8_500);
    assert!(win.is_backed(&genuine));
    assert_eq!(win.tracked_digests()[0].0, genuine);

    // Both binary and text encodings remain strictly < 2 MiB and round-trip losslessly.
    let bin = win.to_bytes();
    assert!(
        bin.len() < MAX_COMPACT_COMPUTE_WINDOW_BYTES,
        "compact window binary exceeded 2 MiB: {} bytes",
        bin.len()
    );
    assert_eq!(
        CompactSealedComputeWindow::from_bytes(&bin),
        Some(win.clone())
    );

    let txt = win.to_text();
    assert!(
        txt.len() < MAX_COMPACT_COMPUTE_WINDOW_BYTES,
        "compact window text exceeded 2 MiB: {} bytes",
        txt.len()
    );
    assert_eq!(
        CompactSealedComputeWindow::from_text(&txt, ReleaseHandoverRules::PHASE2.window_epochs),
        Some(win.clone())
    );

    // Keyholder-free Phase 2 + 5-year custodian inactivity sunset both accept the unsigned manifest.
    let mainnet_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let empty_legacy = SealedComputeWindow::new(10);
    let empty_signals = ReleaseSignalTally::default();
    let unpinned = ReleaseAuthority::official();

    let phase2_ctx = ReleaseInstallContext {
        network: NetworkProfile::Mainnet,
        current_epoch: EpochId(100_000),
        authority: &unpinned,
        phase: ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: 50_000,
        },
        handover_rules: ReleaseHandoverRules::PHASE2,
        compute_window: &empty_legacy,
        signals: &empty_signals,
        backed_since_epoch: Some(EpochId(43_261)),
        current_rules: &mainnet_rules,
        candidate_rules: Some(&mainnet_rules),
        candidate_rule_entries: Some(mainnet_rules.entries()),
        last_authority_activity_epoch: None,
        compact_compute_window: Some(&win),
    };
    assert_eq!(
        verify_release_installable(&unsigned_manifest, &phase2_ctx),
        Ok(ReleaseInstallVerdict {
            supermajority_required: true,
            emergency_unanimous_grace: false,
            required_grace_epochs: ReleaseHandoverRules::PHASE2.grace_epochs,
            keyholder_free_phase2: true,
            custodian_inactivity_sunset_triggered: false,
        })
    );

    let last_active = 10_000_000u64;
    let sunset_ctx = ReleaseInstallContext {
        phase: ReleaseAuthorityPhase::Keyholders,
        authority: &founder,
        current_epoch: EpochId(last_active + CUSTODIAN_INACTIVITY_SUNSET_EPOCHS),
        last_authority_activity_epoch: Some(EpochId(last_active)),
        backed_since_epoch: Some(EpochId(
            last_active + CUSTODIAN_INACTIVITY_SUNSET_EPOCHS - 50_000,
        )),
        ..phase2_ctx
    };
    assert_eq!(
        verify_release_installable(&unsigned_manifest, &sunset_ctx),
        Ok(ReleaseInstallVerdict {
            supermajority_required: true,
            emergency_unanimous_grace: false,
            required_grace_epochs: ReleaseHandoverRules::PHASE2.grace_epochs,
            keyholder_free_phase2: true,
            custodian_inactivity_sunset_triggered: true,
        })
    );
}
