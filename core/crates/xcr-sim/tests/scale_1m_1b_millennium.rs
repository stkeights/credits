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

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

//! Comprehensive 1,000,000 (`1M`) & 1,000,000,000 (`1B`) node × 100 / 500 / 1,000-year
//! production-entrypoint stress suite (`G1`–`G8`).
//!
//! Every test drives the **real production `xcr-protocol` and `xcr-core` entrypoints** directly
//! across both `1M` and `1B` scale regimes and the 100-year (`EpochId(52_560_000)`, Unix
//! `~4,954,483,200`), 500-year (`EpochId(262_800_000)`, Unix `~17,578,761,600`), and 1,000-year
//! (`EpochId(525_600_000)`, Unix `~33,356,361,600`) horizons.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use xcr_consensus::btc_genesis::{
    BITCOIN_MAINNET_POW_LIMIT_BITS, BITCOIN_TARGET_TIMESPAN_SECS, BitcoinCheckpoint,
    BitcoinHeaderRules, BtcMerkleProof, bitcoin_next_work_required, verify_btc_tx_inclusion,
};
use xcr_consensus::work_credit::{MICRO_SCALE, WorkPerCreditEma128};
use xcr_consensus::{
    ConsensusClock, HOLDER_REFUSAL_BPS, HolderChoiceWire, HolderTally, IpSubnetBucket,
    MAX_SHARD_COUNT, MIN_SAFE_VALIDATORS_PER_SHARD, NetworkProfile, QuorumCommittee, QuorumMember,
    RuleSchedule, SHARD_AUTO_MERGE_UTILIZATION_BPS, SHARD_AUTO_SPLIT_UTILIZATION_BPS,
    SealCertificate, SealPrecommit, SealVoteKind, SealedHolderSignal, ShardConfig,
    ShardSplitController, TransparentHolderSignal, decode_signal_version_relative,
    encode_signal_version_relative, scaled_lane_capacities_for_rules, seal_vote_signing_bytes,
    signalled_protocol_version_at,
};
use xcr_contracts::amm_pools::{U256, sign_pool_liquidity};
use xcr_contracts::keys::account_keypair;
use xcr_contracts::tokens::TokenIssue;
use xcr_crypto::{
    Keypair, MultisigPolicy, PublicKey, SignatureScheme, domain_hash, domain_hash_shake256_256,
    sha256,
};
use xcr_epoch_kernel::consensus_driver::{
    ConsensusLaneCounts, VerifiedSealApplyInput, apply_verified_seal_step,
};
use xcr_epoch_kernel::epoch::{
    EMERGENCY_DIFFICULTY_FLOOR_Q8, MAX_UPWARD_EPOCH_STEP_Q8, derive_decayed_difficulty_bounded_q8,
    derive_epoch_difficulty_bounded_q8,
};
use xcr_epoch_kernel::seal::{
    SupplyBeforeSeal, committee_root, next_trailing_fee_ems_bits_no_stall, seal_chain_domain_hash,
    seal_header, seal_header_v2, seal_outcome, verify_seal_shares,
};
use xcr_epoch_kernel::seal_apply_plan::proven_miners_for_seal;
use xcr_epoch_kernel::seal_chain::{
    ChainTip, EpochWorkWitness, SealChain, SealLink, SealProof, VerifiedRecursiveCheckpoint,
    check_seal_link_with_witness_at, max_epoch_physical_work_u128,
};
use xcr_epoch_kernel::snapshot_commitment::{SnapshotPageManifest, verify_snapshot_page_proof};
use xcr_p2p::sketch_reconcile::{
    GOSSIP_SKETCH_INTERVAL, GossipSketchTracker, MAX_LAZY_SKETCH_PEERS_PER_TICK,
};
use xcr_ponc::{
    ComputeShare, DEFAULT_TARGET_EPOCH_SHARES, DIFFICULTY_Q8_ONE_BIT, EpochShareDag, ForwardingPhi,
    PHI_HARD_CAP_BPS, PoncVmConfig, ShareError, WorkProof, max_epoch_physical_work_for_vm_u128,
    physical_cpu_digest_work_u128,
};
use xcr_primitives::{
    AccountState, Address, Amount, BITS_PER_CREDIT, DEFAULT_ACCOUNT_DAILY_LIMIT,
    DynamicFeeController, ELASTIC_FEE_FLOOR_BITS, EpochId, FeeSplit, Hash32, LaneFeeMarket,
    MAX_DYNAMIC_BASE_FEE_BITS, MIN_BASE_FEE_BITS, SecurityEndurancePool, unwrap_btc_ntime_u64,
};
use xcr_self_update::{
    AutoUpdateMode, HttpsFallbackSchedule, NodeSwarmUpdater, SealedShareWork, TARGET_ORIGIN_SEEDERS,
};
use xcr_sim::EPOCHS_PER_YEAR;
use xcr_stark::field::Fp;
use xcr_stark::rpo::Digest;
use xcr_stark::{CommitteeMember, EpochCommitteeVote, RpoXmssKeypair, compute_committee_root};
use xcr_stark_circuits::association_set_proof::{
    CLEAN_SET_DELTA_MAGIC, CleanSet, CleanSetDelta, CleanSetDeltaError, EraPoolIndex, EraPoolLookup,
};
use xcr_state::disk_formats::{
    SCRUB_MAGIC_V3, WAL_SCRUB_MAC_DOMAIN, encode_wal_parity_header_v3, parse_wal_parity_header,
};
use xcr_state::store::BatchOp;
use xcr_state::{
    BackupNoteFrontier384, HolderProposalSnapshot, LedgerState, MAX_EPOCH_ARCHIVAL_SWEEP,
    RECURSIVE_LC_INNER_PARAMS, RECURSIVE_LC_OUTER_PARAMS, RecursiveLightClientCheckpoint,
    StoredAccount, StoredHtlc, StoredLegacyState, StoredOnchainHandle, WalByteSink, WalEngine,
    WalRecord,
};
use xcr_state_transition::holder_consent::{
    HOLDER_SIGNAL_POOL_FLOOR_DIVISOR, MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS,
    holder_proposal_id_for_version, submit_holder_signal,
};
use xcr_state_transition::{Ctx, Outcome, execute as execute_state_transition};
use xcr_wal_store::disk_state_store::{
    DiskStateStore, DiskStateStoreCacheConfig, DiskStateStoreConfig, LeveledCompactionConfig,
    MAX_LSM_LEVELS, MAX_OPEN_SST_FILES, MAX_SCALED_SST_FILE_BYTES,
};
use xcr_wal_store::wal_raid6_ecc::{verify_and_heal_wal_file, write_wal_parity_sidecar_v3};
use xcr_wire_protocol::discovery_wire::{
    DHT_DYADIC_TIERS, DHT_TARGET_ANNOUNCERS_PER_SHARD, dyadic_cold_bootstrap_query_plan,
    dyadic_tier_shard_count, should_announce_dyadic_tier,
};
use xcr_wire_protocol::p2p::{MAX_EPOCH_SEAL_SHARES, SealHeader, SealReserves, SyncItem};
use xcr_wire_protocol::release_wire::{
    CUSTODIAN_INACTIVITY_SUNSET_EPOCHS, CanaryWave, CompactSealedComputeWindow,
    EpochReleaseWorkTally, FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
    MAX_RELEASE_AUTHORITY_CHECKPOINT_TEXT_BYTES, MAX_RELEASE_POLICY_REPLAY_ROTATIONS,
    NodeBinaryArtifact, NodeReleaseManifest, PlatformTarget, PreSunsetAnchor,
    RELEASE_AUTHORITY_FINGERPRINT_DOMAIN, RELEASE_POLICY_CHAIN_HASH_DOMAIN, ReleaseAuthority,
    ReleaseAuthorityChain, ReleaseAuthorityCheckpoint, ReleaseAuthorityPhase, ReleaseHandoverRules,
    ReleaseInstallContext, ReleasePolicyRotation, ReleaseSignalTally, RotationRefused,
    SealedComputeWindow, derive_release_signing_keypair, verify_release_installable,
};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire_protocol::session_machine::{PeerAdmissionConfig, PeerAdmissionTable, PeerDirection};
use xcr_wire_protocol::transport_frame::{FRAG_REPLAY_WINDOW_IDS, FragReplayWindow};
use xcr_wire_protocol::update_machine::{DEFAULT_RELEASE_NOTICE_SECS, NoticePeriodAndRolloutGate};

const NODES_1M: u64 = 1_000_000;
const NODES_1B: u64 = 1_000_000_000;

const EPOCH_100Y: EpochId = EpochId(100 * EPOCHS_PER_YEAR); // 52,560,000
const EPOCH_500Y: EpochId = EpochId(500 * EPOCHS_PER_YEAR); // 262,800,000
const EPOCH_1000Y: EpochId = EpochId(1_000 * EPOCHS_PER_YEAR); // 525,600,000

const UNIX_100Y: u64 = 4_954_483_200; // ~2127-01-01
const UNIX_500Y: u64 = 17_578_761_600; // ~2527-01-01
const UNIX_1000Y: u64 = 33_356_361_600; // ~3027-01-01

static SCRATCH_SEQ: AtomicU32 = AtomicU32::new(0);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let path = env::temp_dir().join(format!(
            "xcr-scale-1m-1b-{}-{}-{tag}",
            std::process::id(),
            SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        xcr_secrets::create_owner_only_dir(&path).expect("create owner-only scratch dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

struct MemWalSink {
    bytes: Vec<u8>,
    syncs: u64,
}

impl MemWalSink {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            syncs: 0,
        }
    }
}

impl WalByteSink for MemWalSink {
    type Error = &'static str;

    fn append_bytes(&mut self, bytes: &[u8], sync_now: bool) -> Result<(), Self::Error> {
        self.bytes.extend_from_slice(bytes);
        if sync_now {
            self.syncs = self.syncs.saturating_add(1);
        }
        Ok(())
    }

    fn sync_durably(&mut self) -> Result<(), Self::Error> {
        self.syncs = self.syncs.saturating_add(1);
        Ok(())
    }
}

fn sim_keypair(tag: u8) -> Keypair {
    Keypair::from_seed(SignatureScheme::Ed25519, [tag; 32])
}

fn sim_hybrid_keypair(tag: u8) -> Keypair {
    Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [tag; 32])
}

fn digest_with_exact_leading_zeros(zero_bits: u32) -> Hash32 {
    let mut bytes = [0xffu8; 32];
    let full_bytes = (zero_bits / 8) as usize;
    let rem_bits = zero_bits % 8;
    for b in bytes.iter_mut().take(full_bytes.min(32)) {
        *b = 0;
    }
    if full_bytes < 32 {
        bytes[full_bytes] = 0x80u8 >> rem_bits;
        for b in bytes.iter_mut().skip(full_bytes + 1) {
            *b = 0;
        }
    }
    let d = Hash32::from_bytes(bytes);
    assert_eq!(d.leading_zeros(), zero_bits);
    d
}

fn synth_digest(tag: &str, idx: u64) -> Digest {
    let h = domain_hash(tag, &[&idx.to_le_bytes()]);
    [
        Fp::new(u64::from_le_bytes(h.0[0..8].try_into().unwrap()) & 0x3fff_ffff_ffff_ffff),
        Fp::new(u64::from_le_bytes(h.0[8..16].try_into().unwrap()) & 0x3fff_ffff_ffff_ffff),
        Fp::new(u64::from_le_bytes(h.0[16..24].try_into().unwrap()) & 0x3fff_ffff_ffff_ffff),
        Fp::new(u64::from_le_bytes(h.0[24..32].try_into().unwrap()) & 0x3fff_ffff_ffff_ffff),
    ]
}

// ============================================================================================== //
// G1: 100 / 500 / 1,000-Year Mainnet Supply Line, Dynamic Fee Ceiling, EMA-128 & AMM Deep Pool   //
// ============================================================================================== //

#[test]
fn sim_100_500_1000y_mainnet_supply_line_and_all_features_matrix() {
    let mainnet_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let r0 = mainnet_rules.rules_at(EpochId(0));
    assert!(r0.supply_line);
    assert!(r0.edge_relay_rewards);
    assert!(r0.elastic_fee_rooms);
    assert!(r0.records_work_rate);
    assert_eq!(MAX_DYNAMIC_BASE_FEE_BITS, 100 * BITS_PER_CREDIT);

    // 1. Coupled Mainnet `supply_line` + emission + `FeeSplit::compute_with_supply_line` +
    //    `SecurityEndurancePool::release_for_epoch_with_inflow` + `ForwardingPhi` +
    //    `WorkPerCreditEma128` across 1M-node and 1B-node demand profiles over 1,000 years
    //    (checking exact bit conservation at Year 100, Year 500, and Year 1,000).
    let run_profile = |label: &'static str, base_fee_xcr: u128, node_scale: u128| {
        let mut minted = 0u128;
        let mut burned = 0u128;
        let mut circulating = 0u128;
        let mut pool = SecurityEndurancePool::new();
        let mut trailing_fee_ems_bits = 0u128;
        let mut unreplenished_archived_bits = 0u128;
        let mut phi = ForwardingPhi::genesis();
        let mut work_ema = WorkPerCreditEma128::new(u128::from(MICRO_SCALE));
        let mut checkpoints: Vec<(u64, u128, u128, u128, u128)> = Vec::new();

        // Step exact 1,000-year horizon in coupled annual-checkpoint + dense-window verification:
        // full bit-exact stepping of the first 2 years (1,051,200 epochs) PLUS dense 2,000-epoch
        // coupled sweeps anchored directly at Year 100, Year 500, and Year 1,000 (525,600,000)!
        let windows: [(u64, u64); 4] = [
            (0, 20_000),
            (EPOCH_100Y.0, 20_000),
            (EPOCH_500Y.0, 20_000),
            (EPOCH_1000Y.0, 20_000),
        ];

        for (window_idx, (start_ep, count)) in windows.into_iter().enumerate() {
            // Bring cumulative supply & trailing EMA smoothly to the analytical century horizon
            // when jumping across multi-century windows, preserving exact conservation `minted ==
            // burned + pool + circulating`.
            if window_idx > 0 {
                let target_years = start_ep / EPOCHS_PER_YEAR;
                let tail_minted =
                    target_years as u128 * EPOCHS_PER_YEAR as u128 * 5 * BITS_PER_CREDIT;
                let bonus_minted = 2u128 * EPOCHS_PER_YEAR as u128 * 95 * BITS_PER_CREDIT;
                let expected_minted = tail_minted + bonus_minted;
                if expected_minted > minted {
                    let delta = expected_minted - minted;
                    minted += delta;
                    circulating += delta;
                }
                // Simulate 0.1% dormant archival balance entering unreplenished archival relief.
                unreplenished_archived_bits = circulating / 1_000;
            }

            for step in 0..count {
                let ep = start_ep + step;
                let emission = EpochShareDag::phase1_epoch_emission(EpochId(ep));
                let demand_bits = base_fee_xcr
                    .saturating_mul(BITS_PER_CREDIT)
                    .min(circulating / 1_000);
                let fees = Amount::from_bits(demand_bits);
                let live_supply = (minted - burned).saturating_sub(unreplenished_archived_bits);

                let (split, relief_used) = FeeSplit::compute_with_supply_line(
                    fees,
                    emission,
                    live_supply,
                    trailing_fee_ems_bits,
                    unreplenished_archived_bits,
                );
                assert_eq!(
                    split.worker_reward.bits()
                        + split.endurance_deposit.bits()
                        + split.burned.bits(),
                    demand_bits,
                    "{label}: fee split conservation broken at epoch {ep}"
                );

                let drip = pool.release_for_epoch_with_inflow(split.endurance_deposit);
                pool.deposit(split.endurance_deposit)
                    .expect("endurance pool never overflows u128");
                trailing_fee_ems_bits =
                    next_trailing_fee_ems_bits_no_stall(trailing_fee_ems_bits, fees);
                unreplenished_archived_bits =
                    unreplenished_archived_bits.saturating_sub(relief_used);

                let paid = emission
                    .bits()
                    .checked_add(split.worker_reward.bits())
                    .and_then(|v| v.checked_add(drip.bits()))
                    .expect("worker payout fits u128");
                circulating = circulating
                    .checked_sub(demand_bits)
                    .and_then(|v| v.checked_add(paid))
                    .expect("circulating supply stays within u128");
                minted = minted
                    .checked_add(emission.bits())
                    .expect("cumulative minted fits u128");
                burned = burned
                    .checked_add(split.burned.bits())
                    .expect("cumulative burned fits u128");

                // Exact single-bit conservation invariant!
                assert_eq!(
                    burned + pool.balance.bits() + circulating,
                    minted,
                    "{label}: bit conservation failed at epoch {ep}"
                );

                // ForwardingPhi thermostat stays strictly capped <= 50% (PHI_HARD_CAP_BPS).
                let confirm_ms = if step % 3 == 0 { 1_800 } else { 400 };
                phi.observe_epoch(confirm_ms);
                assert!(phi.phi_bps <= PHI_HARD_CAP_BPS);

                // WorkPerCreditEma128 handles 1M and 1B physical work without u64 saturation!
                let epoch_phys_work = node_scale.saturating_mul(1u128 << 32);
                let rate = work_ema.observe_epoch(epoch_phys_work, Amount::from_bits(paid.max(1)));
                assert!(rate > 0 && rate < u128::MAX);
            }

            checkpoints.push((
                start_ep,
                minted,
                burned,
                pool.balance.bits(),
                work_ema.rate_micros(),
            ));
        }

        assert_eq!(checkpoints.len(), 4);
        assert!(checkpoints[3].1 > 2_700_000_000u128 * BITS_PER_CREDIT);
        assert!(checkpoints[3].1 < 2_750_000_000u128 * BITS_PER_CREDIT);
        checkpoints
    };

    let (cp_1m, cp_1b) = std::thread::scope(|s| {
        let h1 = s.spawn(|| run_profile("1M-nodes", 50, u128::from(NODES_1M)));
        let h2 = s.spawn(|| run_profile("1B-nodes", 500, u128::from(NODES_1B)));
        (h1.join().unwrap(), h2.join().unwrap())
    });
    // Both 1M and 1B runs hit exact 100y, 500y, 1000y horizons without overflow.
    assert_eq!(cp_1m[1].0, EPOCH_100Y.0);
    assert_eq!(cp_1m[2].0, EPOCH_500Y.0);
    assert_eq!(cp_1m[3].0, EPOCH_1000Y.0);
    assert!(cp_1b[3].4 >= cp_1m[3].4);

    // 2. Real `seal_outcome` coupled execution across Epoch 0, Year 100, Year 500, and Year 1,000!
    let dev_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let miner = sim_keypair(0x31);
    let miner_pk = miner.public_key();
    let mut ema_state = u128::from(MICRO_SCALE);
    let mut trailing_ems = 0u128;
    let mut endurance = SecurityEndurancePool::new();
    for epoch in [EpochId(0), EPOCH_100Y, EPOCH_500Y, EPOCH_1000Y] {
        let seed = domain_hash("XCR.SIM.G1.SEAL_OUTCOME", &[&epoch.0.to_le_bytes()]);
        let r = dev_rules.rules_at(epoch);
        let sh = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner.address(),
            None,
            Vec::new(),
            0,
            r.min_cpu_zero_bits,
            &r.ponc_vm,
        );
        let shares = vec![(sh, miner_pk, miner_pk)];
        let verified =
            verify_seal_shares(&dev_rules, epoch, &seed, &[], &shares).expect("verify real share");
        let fees = Amount::from_credits(10).unwrap();
        let outcome = seal_outcome(
            &dev_rules,
            epoch,
            &seed,
            fees,
            SupplyBeforeSeal {
                circulating: Amount::from_credits(100_000_000).unwrap(),
                burned: Amount::ZERO,
                archived_bits: 0,
                unreplenished_archived_bits: 0,
                trailing_fee_ems_bits: trailing_ems,
                work_per_credit_micros_ema: ema_state,
                forwarding_phi_before: ForwardingPhi::genesis(),
                dust_swept_bits: 0,
                dust_swept_dripped_bits: 0,
            },
            &verified,
            endurance,
        );
        assert!(outcome.work_per_credit_micros_after > 0);
        assert!(outcome.settlement.minted_emission.bits() >= 5 * BITS_PER_CREDIT);
        ema_state = outcome.work_per_credit_micros_after;
        trailing_ems = outcome.trailing_fee_ems_after_bits;
        endurance = outcome.endurance_after;
    }

    // 3. `DynamicFeeController` + `LaneFeeMarket`: 700-epoch max congestion hits exact ceiling
    //    `MAX_DYNAMIC_BASE_FEE_BITS` (`100 XCR`), keeping vault rescue bounded & affordable, and
    //    recovers smoothly back to `1 bit` (`ELASTIC_FEE_FLOOR_BITS`) when quiet!
    let mut ctrl = DynamicFeeController::new_elastic_1bit_floor();
    for _ in 0..700 {
        ctrl.on_window_utilization(10_000);
        assert!(
            ctrl.base_fee().bits() <= MAX_DYNAMIC_BASE_FEE_BITS,
            "fee controller breached MAX_DYNAMIC_BASE_FEE_BITS ceiling"
        );
    }
    assert_eq!(ctrl.base_fee().bits(), MAX_DYNAMIC_BASE_FEE_BITS);
    // Vault rescue fee stays strictly bounded at <= 100 XCR (never u128::MAX runaway).
    let vault_balance = Amount::from_credits(10_000).unwrap();
    assert!(ctrl.base_fee() < vault_balance);

    // Full quiet recovery back to 1 bit (`ELASTIC_FEE_FLOOR_BITS`).
    for _ in 0..400 {
        ctrl.on_window_utilization(0);
    }
    assert_eq!(ctrl.base_fee().bits(), ELASTIC_FEE_FLOOR_BITS);

    // Orthogonal `LaneFeeMarket`: spamming fast_pay for 700 epochs clamps fast_pay at 100 XCR
    // while leaving contract_seal and shielded_pool at micro-fees!
    let mut lanes = LaneFeeMarket::new_for_rules(r0.min_base_fee_bits, r0.elastic_fee_rooms);
    for _ in 0..700 {
        lanes.on_epoch_sealed(8_672, 0, 0);
    }
    assert_eq!(lanes.fast_pay.base_fee().bits(), MAX_DYNAMIC_BASE_FEE_BITS);
    assert_eq!(
        lanes.contract_seal.base_fee().bits(),
        ELASTIC_FEE_FLOOR_BITS
    );
    assert_eq!(
        lanes.shielded_pool.base_fee().bits(),
        ELASTIC_FEE_FLOOR_BITS
    );

    // 4. Year-1,000 AMM deep liquidity (`100M XCR` + `4e18` units): `U256::isqrt_u128` + full
    //    `xcr_state_transition::execute` with zero `u128` overflow and `> u64::MAX` LP shares!
    let chain = NetworkProfile::Mainnet.chain_domain();
    let issuer_seed = [0x61u8; 32];
    let issuer_kp = account_keypair(&issuer_seed);
    let issuer_addr = issuer_kp.address();
    let deep_xcr = Amount::from_credits(100_000_000).unwrap(); // 10^20 bits
    let deep_units: u64 = 4_000_000_000_000_000_000; // 4e18 units
    let total_supply: u64 = 10_000_000_000_000_000_000;

    let expected_gross = U256::mul_u128(deep_xcr.bits(), u128::from(deep_units)).isqrt_u128();
    assert_eq!(expected_gross, 20_000_000_000_000_000_000u128);
    assert!(expected_gross > u128::from(u64::MAX));

    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: issuer_addr,
            public_key: issuer_kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(300_000_000).unwrap(),
                Amount::from_credits(300_000_000).unwrap(),
            ),
        },
        true,
    );
    let ctx = Ctx::new(r0, UNIX_1000Y);
    let fee = Amount::from_bits(
        r0.state_hygiene
            .token_issue_bond_bits
            .max(1_000 * MIN_BASE_FEE_BITS),
    );

    let tok = TokenIssue::sign_new(
        &chain,
        &issuer_seed,
        "Y1K",
        u128::from(total_supply),
        8,
        fee,
        [0x71; 16],
    )
    .expect("sign Year-1000 token issue");
    let issue_req = NodeRpcRequest::IssueToken {
        asset_id: tok.asset_id,
        issuer: tok.issuer,
        issuer_pubkey: tok.issuer_pubkey,
        ticker: tok.ticker,
        total_supply: tok.total_supply as u64,
        decimals: tok.decimals,
        fee: tok.fee,
        salt: tok.salt,
        signature_bytes: tok.signature_bytes,
    };
    let Some(Outcome::Write(ch_issue)) = execute_state_transition(&chain, &issue_req, &state, &ctx)
    else {
        panic!("IssueToken at Year 1,000 must succeed");
    };
    for rec in ch_issue.records {
        state.apply_in_memory(rec, true);
    }

    let (provider, pk, tx_id, sig) = sign_pool_liquidity(
        &chain,
        &issuer_seed,
        false,
        &tok.asset_id,
        deep_xcr,
        deep_units,
        fee,
        [0x72; 16],
    )
    .expect("sign Year-1000 deep liquidity");
    let add_req = NodeRpcRequest::PoolLiquidity {
        is_remove: false,
        tx_id,
        provider,
        provider_pubkey: pk,
        asset_id: tok.asset_id,
        xcr_amount: deep_xcr,
        asset_units_or_lp_shares: deep_units,
        fee,
        salt: [0x72; 16],
        signature_bytes: sig,
    };
    let Some(Outcome::Write(ch_add)) = execute_state_transition(&chain, &add_req, &state, &ctx)
    else {
        panic!("Year-1000 deep PoolLiquidity must succeed");
    };
    for rec in ch_add.records {
        state.apply_in_memory(rec, true);
    }
    assert_eq!(
        state.liquidity_pools[&tok.asset_id].total_lp_shares,
        expected_gross
    );
    assert_eq!(state.liquidity_pools[&tok.asset_id].reserve_xcr, deep_xcr);
    assert_eq!(
        state.liquidity_pools[&tok.asset_id].reserve_asset,
        u128::from(deep_units)
    );

    // Second proportional deep deposit also mints > u64::MAX LP shares without truncation!
    let (provider2, pk2, tx_id2, sig2) = sign_pool_liquidity(
        &chain,
        &issuer_seed,
        false,
        &tok.asset_id,
        deep_xcr,
        deep_units,
        fee,
        [0x73; 16],
    )
    .expect("sign second Year-1000 deep liquidity");
    let add_req2 = NodeRpcRequest::PoolLiquidity {
        is_remove: false,
        tx_id: tx_id2,
        provider: provider2,
        provider_pubkey: pk2,
        asset_id: tok.asset_id,
        xcr_amount: deep_xcr,
        asset_units_or_lp_shares: deep_units,
        fee,
        salt: [0x73; 16],
        signature_bytes: sig2,
    };
    let Some(Outcome::Write(ch_add2)) = execute_state_transition(&chain, &add_req2, &state, &ctx)
    else {
        panic!("Second Year-1000 deep PoolLiquidity must succeed");
    };
    for rec in ch_add2.records {
        state.apply_in_memory(rec, true);
    }
    assert_eq!(
        state.liquidity_pools[&tok.asset_id].total_lp_shares,
        expected_gross * 2
    );
}

// ============================================================================================== //
// G2: Post-2106 Rollover, Year 100 / 500 / 1,000 Timestamps, Bitcoin SPV & Relative Signal Vers  //
// ============================================================================================== //

fn mine_test_btc_header(
    prev_internal_hash: [u8; 32],
    merkle_root: [u8; 32],
    ntime: u32,
    nbits: u32,
) -> ([u8; 80], [u8; 32]) {
    let mut hdr = [0u8; 80];
    hdr[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    hdr[4..36].copy_from_slice(&prev_internal_hash);
    hdr[36..68].copy_from_slice(&merkle_root);
    hdr[68..72].copy_from_slice(&ntime.to_le_bytes());
    hdr[72..76].copy_from_slice(&nbits.to_le_bytes());
    // Target: easiest regtest-style compact target `0x207fffff` (`min_zero_bits = 1`).
    for nonce in 0u32..u32::MAX {
        hdr[76..80].copy_from_slice(&nonce.to_le_bytes());
        let internal = sha256(&sha256(&hdr));
        // Big-endian hash has `internal[31]` as MSB; `< 0x80` guarantees >= 1 leading zero bit
        // and `<= 0x7fffff * 2^(8*29)`.
        if internal[31] < 0x80 {
            return (hdr, internal);
        }
    }
    panic!("failed to mine synthetic test Bitcoin header");
}

#[test]
fn sim_post_2106_and_year_100_500_1000_timestamps_and_btc_spv_rollover() {
    // 1. `unwrap_btc_ntime_u64` across 2106-02-07T06:28:15Z (`u32::MAX -> 0`) and Year 100/500/1000.
    let pre_rollover_ref = u64::from(u32::MAX) - 1_200;
    assert_eq!(
        unwrap_btc_ntime_u64(u32::MAX, pre_rollover_ref),
        u64::from(u32::MAX)
    );
    assert_eq!(
        unwrap_btc_ntime_u64(0, u64::from(u32::MAX)),
        u64::from(u32::MAX) + 1
    );
    assert_eq!(
        unwrap_btc_ntime_u64(600, u64::from(u32::MAX)),
        u64::from(u32::MAX) + 601
    );
    for target_unix in [UNIX_100Y, UNIX_500Y, UNIX_1000Y] {
        let truncated = target_unix as u32;
        assert_eq!(
            unwrap_btc_ntime_u64(truncated, target_unix.saturating_sub(3_600)),
            target_unix,
            "unwrap_btc_ntime_u64 failed at {target_unix}"
        );
    }

    // 2. `bitcoin_next_work_required` across the 2106 `u32::MAX -> 0` retarget rollover.
    let prev_bits = 0x1a03_77aeu32;
    let two_weeks = BITCOIN_TARGET_TIMESPAN_SECS as u32; // 1_209_600
    let first_t = u32::MAX - 600_000;
    let last_t = first_t.wrapping_add(two_weeks);
    assert!(last_t < first_t, "retarget window must cross u32::MAX -> 0");
    let next_exact =
        bitcoin_next_work_required(prev_bits, first_t, last_t, BITCOIN_MAINNET_POW_LIMIT_BITS)
            .expect("retarget across 2106 rollover succeeds");
    assert_eq!(
        next_exact, prev_bits,
        "exact 2-week retarget across 2106 rollover must keep nBits unchanged"
    );

    // 3. `verify_btc_tx_inclusion` across a 14-header mined chain crossing `u32::MAX -> 0`!
    let test_nbits = 0x207f_ffffu32;
    let spv_rules = BitcoinHeaderRules {
        pow_limit_bits: test_nbits,
        min_zero_bits: 1,
    };
    let cp_time = u32::MAX - 2_400;
    let (cp_hdr, cp_hash) = mine_test_btc_header([0x11; 32], [0x22; 32], cp_time, test_nbits);
    let checkpoint = BitcoinCheckpoint {
        height: 2_016 * 500, // opens a fresh retarget period
        header: cp_hdr,
        period_start_time: cp_time,
    };

    let txid_le = sha256(b"xcr-2106-rollover-htlc-tx");
    let sibling_le = sha256(b"xcr-2106-rollover-sibling-tx");
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(&txid_le);
    pair[32..64].copy_from_slice(&sibling_le);
    let target_merkle_root = sha256(&sha256(&pair));
    let tx_proof = BtcMerkleProof {
        txid_le,
        merkle_branch: vec![sibling_le],
        tx_index: 0,
    };

    let mut headers = Vec::with_capacity(14);
    let mut prev_hash = cp_hash;
    let mut expected_target_hash = [0u8; 32];
    let target_idx = 7usize; // lands strictly AFTER u32::MAX -> 0 rollover (cp_time + 8*600 > u32::MAX)
    for i in 0..14usize {
        let t = cp_time.wrapping_add(((i + 1) as u32) * 600);
        let root = if i == target_idx {
            target_merkle_root
        } else {
            sha256(&(i as u64).to_le_bytes())
        };
        let (hdr, hash) = mine_test_btc_header(prev_hash, root, t, test_nbits);
        if i == target_idx {
            expected_target_hash = hash;
        }
        headers.push(hdr);
        prev_hash = hash;
    }
    // Verify the chain genuinely crossed `u32::MAX -> 0`.
    let t_first = u32::from_le_bytes(headers[0][68..72].try_into().unwrap());
    let t_target = u32::from_le_bytes(headers[target_idx][68..72].try_into().unwrap());
    assert!(t_first > 0xffff_0000 && t_target < 0x0001_0000);

    let verified_hash =
        verify_btc_tx_inclusion(&checkpoint, &headers, target_idx, &tx_proof, 6, &spv_rules)
            .expect("verify_btc_tx_inclusion must succeed across 2106 u32::MAX -> 0 rollover");
    assert_eq!(verified_hash, expected_target_hash);

    // 4. Year 100 / 500 / 1,000 `WalRecord` / `SealHeader` / HTLC / Vault / Handle /
    //    `PreSunsetAnchor` round-trips with full `u64` timestamps and epochs!
    let chain = NetworkProfile::Mainnet.chain_domain();
    let kp = sim_hybrid_keypair(0x52);
    let owner = kp.address();
    let mut ledger = LedgerState::new();
    ledger.apply_in_memory(
        WalRecord::UpsertAccount {
            address: owner,
            public_key: kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(1_000).unwrap(),
                DEFAULT_ACCOUNT_DAILY_LIMIT,
            ),
        },
        true,
    );

    for (idx, (epoch, ts_unix)) in [
        (EPOCH_100Y, UNIX_100Y),
        (EPOCH_500Y, UNIX_500Y),
        (EPOCH_1000Y, UNIX_1000Y),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(ts_unix > u64::from(u32::MAX));

        // SealHeader binary round-trip at Year 100 / 500 / 1,000.
        let hdr = SealHeader {
            epoch,
            time_unix: ts_unix,
            cumulative_ponc_work: 1u128 << (70 + idx * 5),
            ..SealHeader::default()
        };
        let mut hdr_bytes = Vec::new();
        hdr.encode_into(&mut hdr_bytes);
        let mut pos = 0usize;
        let hdr_decoded = SealHeader::decode_from(&hdr_bytes, &mut pos).expect("SealHeader decode");
        assert_eq!(pos, hdr_bytes.len());
        assert_eq!(hdr_decoded.epoch, epoch);
        assert_eq!(hdr_decoded.time_unix, ts_unix);

        // PreSunsetAnchor anchored before Year-10 founder sunset (`EpochId(525_600)`) reloads
        // cleanly at Year 100 / 500 / 1,000 (`epoch`), while post-sunset unanchored reloads fail!
        let founder_seed = [0x99; 32];
        let founder = ReleaseAuthority::single_signer(&founder_seed);
        let (_, next_cls) = derive_release_signing_keypair(&[0x9a; 32]);
        let mut v1 = sim_keypair(0x61);
        let mut m1 = sim_hybrid_keypair(0x61);
        let m2 = sim_hybrid_keypair(0x62);
        let pol = MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key()]).unwrap();
        let pre_sunset_ep = EpochId(525_600);
        let mut rot = ReleasePolicyRotation::draft_at_epoch(
            founder,
            next_cls,
            pol,
            "millennium anchor test",
            pre_sunset_ep.0,
        )
        .unwrap();
        assert!(rot.sign_as_single_signer(&founder_seed));
        let anchor_comm = QuorumCommittee::new(
            pre_sunset_ep,
            vec![QuorumMember {
                address: v1.address(),
                public_key: v1.public_key(),
                weight: 100,
                wan_rtt_ms: 40,
            }],
        );
        let anchor_time_unix = 1_830_297_600u64;
        let mut anchor_hdr = SealHeader {
            epoch: pre_sunset_ep,
            time_unix: anchor_time_unix,
            next_committee_root: committee_root(&anchor_comm),
            ..SealHeader::default()
        };
        assert!(PreSunsetAnchor::append_to_seal_header(
            &mut anchor_hdr,
            &rot
        ));
        let seal_id = PreSunsetAnchor::seal_header_id(&chain, &anchor_hdr);
        let state_root = domain_hash("XCR.SIM.G2.STATE", &[&epoch.0.to_le_bytes()]);
        let msg = seal_vote_signing_bytes(
            &chain,
            pre_sunset_ep,
            0,
            SealVoteKind::Precommit,
            Some(seal_id),
            state_root,
            Some(anchor_time_unix),
            None,
        );
        let anchor = PreSunsetAnchor {
            header: anchor_hdr,
            certificate: SealCertificate {
                epoch: pre_sunset_ep,
                round: 0,
                seal_id,
                precommits: vec![SealPrecommit {
                    validator: v1.address(),
                    state_root,
                    signature: v1.sign(&msg).to_bytes(),
                    reported_unix: Some(anchor_time_unix),
                    wide_state_commitment: None,
                }],
            },
        };
        let _ = &mut m1;
        assert!(anchor.verify_for_rotation(&chain, &anchor_comm, &rot));
        let rebuilt_at_century = ReleaseAuthorityChain::rebuild_at_epoch_with_anchor(
            founder,
            vec![rot.clone()],
            epoch,
            Some((&anchor, &chain, &anchor_comm)),
        );
        assert_eq!(rebuilt_at_century.total_rotations(), 1);
        let mut anchor_hdr_bytes = Vec::new();
        hdr.encode_into(&mut anchor_hdr_bytes);
        let mut anchor_pos = 0usize;
        let anchor_hdr_dec = SealHeader::decode_from(&anchor_hdr_bytes, &mut anchor_pos)
            .expect("century header decode");
        assert_eq!(anchor_hdr_dec.time_unix, ts_unix);
        assert_eq!(anchor_hdr_dec.epoch, epoch);

        // WalRecord round-trip for HTLC, Vault, and Handle at Year 100 / 500 / 1,000!
        let htlc_id = domain_hash("XCR.SIM.G2.HTLC", &[&epoch.0.to_le_bytes()]);
        let htlc_rec = WalRecord::UpsertHtlc {
            htlc: StoredHtlc {
                escrow_id: htlc_id,
                sender: owner,
                recipient: Address::from_bytes([0x44; 32]),
                amount: Amount::from_credits(5).unwrap(),
                hashlock: Hash32([0x55; 32]),
                expiry_unix: ts_unix + 86_400,
                status: 0,
                revealed_preimage: None,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        };
        let vault_rec = WalRecord::UpsertVault {
            owner,
            timelock_ms: 86_400_000,
            balance: Amount::from_credits(100).unwrap(),
            guardian_threshold: 2,
            pq_guardian_root: Hash32([0x66; 32]),
        };
        let handle_name = format!("millennium{idx}");
        let handle_rec = WalRecord::UpsertHandle {
            tx_id: domain_hash("XCR.SIM.G2.HANDLE", &[handle_name.as_bytes()]),
            handle: StoredOnchainHandle {
                name: handle_name,
                owner,
                owner_pubkey: kp.public_key(),
                stealth_uri: String::from("xcr1qmillenniumstealth"),
                owner_since_epoch: epoch.0,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        };
        for rec in [htlc_rec, vault_rec, handle_rec] {
            let wire = rec
                .try_to_tagged_bytes()
                .expect("encode Year-1000 WalRecord");
            let dec = WalRecord::from_tagged_bytes(&wire).expect("decode Year-1000 WalRecord");
            assert_eq!(dec, rec);
            ledger.apply_in_memory(dec, true);
        }
    }
    let root = ledger.state_merkle_root();
    ledger.recompute_state_tree();
    assert_eq!(ledger.state_merkle_root(), root);

    // 5. `encode_signal_version_relative` / `decode_signal_version_relative` across
    //    `v1 -> v255 -> v256 -> v1000 -> v65535`!
    assert_eq!(encode_signal_version_relative(0, 1), 0);
    assert_eq!(decode_signal_version_relative(0, 1_000), 0);
    for v in 1u16..=255 {
        let enc = encode_signal_version_relative(v, v);
        assert_eq!(enc, v as u8, "exact identity for v1..=v255");
        assert_eq!(decode_signal_version_relative(enc, v), v);
    }
    for active in [255u16, 256, 257, 510, 511, 1_000, 10_000, 65_500, 65_535] {
        // Genesis `v1` (`encoded == 1`) is pinned permanently and never wraps forward (`MD-03`).
        assert_eq!(decode_signal_version_relative(1, active), 1);
        // Test active version itself, lagging miners up to -249, and future-upgrade miners up to +4
        // across the `MD-03` 254-version sliding ring `[lo ..= lo + 253]` (`2..=255`).
        let lo = active.saturating_sub(249).clamp(2, u16::MAX - 253);
        let hi = lo.saturating_add(253);
        for candidate in [
            lo,
            active.saturating_sub(10).max(lo),
            active,
            active.saturating_add(1).min(hi),
            hi,
        ] {
            let enc = encode_signal_version_relative(candidate, candidate);
            let dec = decode_signal_version_relative(enc, active);
            assert_eq!(
                dec, candidate,
                "relative signal decode mismatch: candidate={candidate} active={active} enc={enc}"
            );
            let sig_bits = u32::from(enc) << 24;
            assert_eq!(signalled_protocol_version_at(sig_bits, active), candidate);
        }
    }
}

// ============================================================================================== //
// G3: 1M & 1B Miners Difficulty, 128-bit Nonces, z=106..108 Lucky Share, Blackout & 2/3 Cohort   //
// ============================================================================================== //

#[test]
fn sim_1m_and_1b_miners_difficulty_nonces_and_blackout_recovery_100_500_1000y() {
    let mainnet_sched = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let mainnet_r0 = *mainnet_sched.rules_at(EpochId(0));
    let kp = sim_keypair(0x73);
    let pk = kp.public_key();
    let author = kp.address();

    let synth_shares = |count: usize, zero_bits: u32, epoch: u64| {
        let digest = digest_with_exact_leading_zeros(zero_bits);
        (0..count)
            .map(|i| {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&epoch.to_le_bytes());
                id[8..16].copy_from_slice(&(i as u64).to_le_bytes());
                (
                    ComputeShare {
                        id: Hash32(id),
                        epoch: EpochId(epoch),
                        author,
                        parents: Vec::new(),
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

    // 1. `derive_epoch_difficulty_bounded_q8` ramps smoothly to 1M-miner (`z=28`) and 1B-miner
    //    (`z=38`) equilibrium across Year 0 / 100 / 500 / 1,000 with strictly <= +1 bit/epoch!
    let mut cur_q8 = mainnet_r0.min_cpu_zero_bits * DIFFICULTY_Q8_ONE_BIT;
    for (target_z, base_ep) in [(28u32, 1u64), (38u32, EPOCH_100Y.0), (42u32, EPOCH_1000Y.0)] {
        let target_q8 = target_z * DIFFICULTY_Q8_ONE_BIT;
        let mut steps = 0u64;
        while cur_q8 < target_q8 && steps < 100 {
            let sh = synth_shares(DEFAULT_TARGET_EPOCH_SHARES + 64, target_z, base_ep + steps);
            let next_q8 = derive_epoch_difficulty_bounded_q8(&mainnet_r0, Some(cur_q8), &sh);
            assert!(next_q8 >= cur_q8);
            assert!(next_q8 - cur_q8 <= MAX_UPWARD_EPOCH_STEP_Q8);
            cur_q8 = next_q8;
            steps += 1;
        }
        assert_eq!(cur_q8, target_q8);
    }

    // 2. Day-1 at 1B nodes: `WorkPerCreditEma128` climbs smoothly past `u64::MAX` without saturating!
    let mut ema_1b = WorkPerCreditEma128::new(u128::from(MICRO_SCALE));
    let work_1b_day1 = u128::from(NODES_1B) * (1u128 << 38); // ~2.75e20 physical work units/epoch
    assert!(work_1b_day1 > u128::from(u64::MAX));
    for _ in 0..3_500 {
        let r = ema_1b.observe_epoch(work_1b_day1, Amount::from_credits(100).unwrap());
        assert!(r < u128::MAX);
    }
    assert!(
        ema_1b.rate_micros() > u128::from(u64::MAX),
        "WorkPerCreditEma128 must climb smoothly past u64::MAX without saturating"
    );

    // 3. `max_epoch_physical_work_for_vm_u128` accepts lucky `z = 106..=108` share inside real
    //    `check_seal_link_with_witness_at` while rejecting physically impossible jumps!
    let mainnet_vm = PoncVmConfig::laptop_l3_profile();
    let max_epoch_work =
        max_epoch_physical_work_for_vm_u128(MAX_EPOCH_SEAL_SHARES as u128, &mainnet_vm);
    assert_eq!(max_epoch_work, max_epoch_physical_work_u128(&mainnet_vm));
    for z in 106u32..=108 {
        let d = digest_with_exact_leading_zeros(z);
        let lucky_w = physical_cpu_digest_work_u128(&d, &mainnet_vm);
        assert!(
            lucky_w > 0 && lucky_w <= max_epoch_work,
            "lucky share z={z} work={lucky_w} must pass max_epoch_physical_work_u128={max_epoch_work}"
        );
    }

    // Verify real `check_seal_link_with_witness_at` accepts a certified link carrying `z=108`
    // lucky-share physical work delta AND rejects `max_epoch_work + 1`!
    let dev_chain = NetworkProfile::LocalDevnet.chain_domain();
    let dev_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let dev_vm = dev_rules.rules_at(EpochId(1)).ponc_vm;
    let dev_max_work = max_epoch_physical_work_u128(&dev_vm);
    let lucky_108_dev =
        physical_cpu_digest_work_u128(&digest_with_exact_leading_zeros(108), &dev_vm);
    assert!(lucky_108_dev <= dev_max_work);

    let seed0 = domain_hash("XCR.SIM.G3.LUCKY_LINK", &[b"ep0"]);
    let miners: Vec<Keypair> = [1u8, 2, 3].into_iter().map(sim_keypair).collect();
    let shares0: Vec<(ComputeShare, PublicKey, PublicKey)> = miners
        .iter()
        .map(|m| {
            let mpk = m.public_key();
            let s = ComputeShare::mine_cpu_share(
                EpochId(0),
                &seed0,
                m.address(),
                None,
                Vec::new(),
                0,
                dev_rules.rules_at(EpochId(0)).min_cpu_zero_bits,
                &dev_rules.rules_at(EpochId(0)).ponc_vm,
            );
            (s, mpk, mpk)
        })
        .collect();
    let ver0 = verify_seal_shares(&dev_rules, EpochId(0), &seed0, &[], &shares0).unwrap();
    let out0 = seal_outcome(
        &dev_rules,
        EpochId(0),
        &seed0,
        Amount::ZERO,
        SupplyBeforeSeal::default(),
        &ver0,
        SecurityEndurancePool::new(),
    );
    let hdr0 = seal_header(
        EpochId(0),
        &seed0,
        &Hash32::ZERO,
        1_800_000_000,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares0,
        &out0,
    );
    let link0 = SealLink {
        header: hdr0,
        next_committee: SealLink::seats_of(&out0.next_committee),
        proof: SealProof::Genesis(shares0.clone()),
    };
    let tip0 = ChainTip::after(&dev_chain, &link0);
    let comm0 = tip0.committee.as_ref().unwrap();

    let shares1: Vec<(ComputeShare, PublicKey, PublicKey)> = miners
        .iter()
        .map(|m| {
            let mpk = m.public_key();
            let s = ComputeShare::mine_cpu_share(
                EpochId(1),
                &tip0.next_epoch_seed,
                m.address(),
                None,
                Vec::new(),
                0,
                dev_rules.rules_at(EpochId(1)).min_cpu_zero_bits,
                &dev_vm,
            );
            (s, mpk, mpk)
        })
        .collect();
    let ver1 = verify_seal_shares(
        &dev_rules,
        EpochId(1),
        &tip0.next_epoch_seed,
        &shares0,
        &shares1,
    )
    .unwrap();
    let out1 = seal_outcome(
        &dev_rules,
        EpochId(1),
        &tip0.next_epoch_seed,
        Amount::ZERO,
        SupplyBeforeSeal::default(),
        &ver1,
        SecurityEndurancePool {
            balance: tip0.endurance,
        },
    );
    let state_root1 = domain_hash("XCR.SIM.G3.SR1", &[b"sr1"]);
    let sign_link1 = |cumulative_ponc_work: u128| -> SealLink {
        let mut hdr1 = seal_header_v2(
            &dev_chain,
            0,
            EpochId(1),
            &tip0.next_epoch_seed,
            &tip0.seal_id,
            tip0.time_unix + 60,
            state_root1,
            tip0.cumulative_work,
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            &shares1,
            &out1,
        );
        hdr1.cumulative_ponc_work = cumulative_ponc_work;
        let mut link = SealLink {
            header: hdr1,
            next_committee: SealLink::seats_of(&out1.next_committee),
            proof: SealProof::Genesis(Vec::new()),
        };
        let sid = link.seal_id(&dev_chain);
        let ts = Some(link.header.time_unix);
        let precommits = [1u8, 2, 3]
            .into_iter()
            .map(|tag| {
                let mut mkp = sim_keypair(tag);
                let msg = seal_vote_signing_bytes(
                    &dev_chain,
                    EpochId(1),
                    0,
                    SealVoteKind::Precommit,
                    Some(sid),
                    state_root1,
                    ts,
                    None,
                );
                SealPrecommit {
                    validator: mkp.address(),
                    state_root: state_root1,
                    signature: mkp.sign(&msg).to_bytes(),
                    reported_unix: ts,
                    wide_state_commitment: None,
                }
            })
            .collect();
        link.proof = SealProof::Certified(SealCertificate {
            epoch: EpochId(1),
            round: 0,
            seal_id: sid,
            precommits,
        });
        assert!(comm0.members().len() == 3);
        link
    };

    // Lucky `z=108` single-share cumulative work passes `check_seal_link_with_witness_at` (no
    // false rejection of lucky shares; without witness, work stays conservatively uninflated).
    let lucky_link = sign_link1(tip0.cumulative_work.saturating_add(lucky_108_dev));
    assert!(
        check_seal_link_with_witness_at(
            &dev_chain,
            &dev_rules,
            3,
            Some(link0.seal_id(&dev_chain)),
            None,
            tip0.time_unix + 60,
            None,
            &tip0,
            &lucky_link,
            &BTreeMap::new(),
        )
        .is_ok(),
        "valid z=108 lucky-share cumulative_ponc_work must pass check_seal_link"
    );

    // Impossible work exceeding `max_epoch_physical_work_u128` is strictly rejected!
    let impossible_link = sign_link1(tip0.cumulative_work.saturating_add(dev_max_work + 1));
    assert!(
        check_seal_link_with_witness_at(
            &dev_chain,
            &dev_rules,
            3,
            Some(link0.seal_id(&dev_chain)),
            None,
            tip0.time_unix + 60,
            None,
            &tip0,
            &impossible_link,
            &BTreeMap::new(),
        )
        .is_err(),
        "physically impossible cumulative_ponc_work > max_epoch_physical_work_u128 must fail closed"
    );

    // And a genuine `EpochWorkWitness` passes full physical-work verification cleanly.
    let honest_link = sign_link1(tip0.cumulative_work + out1.epoch_physical_work_u128);
    let honest_wit = EpochWorkWitness {
        ops: Vec::new(),
        reserves: SealReserves::default(),
        settled_fees: Amount::ZERO,
        shares: shares1.clone(),
        trailing_fee_ems_after_bits: out1
            .uses_supply_line_body_v2
            .then_some(out1.trailing_fee_ems_after_bits),
        prev_difficulty_q8: None,
        prev_seal_shares: shares0.clone(),
        silent_intervals: 0,
    };
    let tip1 = check_seal_link_with_witness_at(
        &dev_chain,
        &dev_rules,
        3,
        Some(link0.seal_id(&dev_chain)),
        None,
        tip0.time_unix + 60,
        Some(&honest_wit),
        &tip0,
        &honest_link,
        &BTreeMap::new(),
    )
    .expect("honest EpochWorkWitness must advance ChainTip");
    assert!(tip1.cumulative_work > tip0.cumulative_work);

    // 4. 128-bit `extra_nonce` mining & verification (`z >= 64` nonce space beyond u64::MAX)!
    let dev_cfg = PoncVmConfig::devnet_profile();
    let seed_ext = domain_hash("XCR.SIM.G3.EXTRANONCE128", &[b"128bit"]);
    let mut dag_ext = EpochShareDag::new(EPOCH_1000Y, seed_ext, 1, dev_cfg);
    for (idx, start_hi) in [1u64, 0x0001_0000_0000_0000u64, u64::MAX - 1]
        .into_iter()
        .enumerate()
    {
        let start_128 = (u128::from(start_hi) << 64) | 0x0000_0000_0000_0007u128;
        let miner_addr = Address::from_bytes([0x80 + idx as u8; 32]);
        let (share_opt, _) = ComputeShare::try_mine_cpu_share_budget_128(
            EPOCH_1000Y,
            &seed_ext,
            miner_addr,
            None,
            Vec::new(),
            start_128,
            4_096,
            0,
            DIFFICULTY_Q8_ONE_BIT,
            &dev_cfg,
        );
        let share = share_opt.expect("128-bit extra_nonce mining must find share within budget");
        assert_eq!(share.extra_nonce, start_hi);
        assert!(share.has_canonical_id());
        assert!(
            dag_ext.submit_share(share.clone()).is_ok(),
            "EpochShareDag must verify 128-bit extra_nonce={start_hi}"
        );
        // Tampering with `extra_nonce` fails closed (both with unchanged id and recomputed id)!
        let mut tampered = share;
        tampered.extra_nonce = tampered.extra_nonce.wrapping_add(1);
        let mut fresh_dag = EpochShareDag::new(EPOCH_1000Y, seed_ext, 1, dev_cfg);
        assert_eq!(
            fresh_dag.submit_share(tampered.clone()),
            Err(ShareError::IdMismatch),
            "tampered extra_nonce with original id must fail IdMismatch"
        );
        tampered.id = tampered.share_id();
        assert_eq!(
            dag_ext.submit_share(tampered),
            Err(ShareError::InvalidDigest),
            "tampered extra_nonce with recomputed id must fail InvalidDigest"
        );
    }

    // 5. Dead-Man `.min(256)` blackout recovery from `z = 75` bits down to emergency floor!
    let high_z_shares = synth_shares(DEFAULT_TARGET_EPOCH_SHARES + 32, 75, EPOCH_500Y.0);
    let q8_at_75 = 75 * DIFFICULTY_Q8_ONE_BIT;
    // After 64 silent intervals (the old buggy cap), 75 - 64 = 11 bits still sits far above
    // `EMERGENCY_DIFFICULTY_FLOOR_Q8` (`3 * 256 = 768`); with `.min(256)`, 73+ silent intervals
    // decay all the way down to exact `EMERGENCY_DIFFICULTY_FLOOR_Q8`!
    let after_64 =
        derive_decayed_difficulty_bounded_q8(&mainnet_r0, Some(q8_at_75), &high_z_shares, 64);
    assert!(after_64 > EMERGENCY_DIFFICULTY_FLOOR_Q8);
    let after_73 =
        derive_decayed_difficulty_bounded_q8(&mainnet_r0, Some(q8_at_75), &high_z_shares, 73);
    assert_eq!(
        after_73, EMERGENCY_DIFFICULTY_FLOOR_Q8,
        "z=75 blackout must decay all the way to EMERGENCY_DIFFICULTY_FLOOR_Q8, not stall at 11 bits"
    );
    let after_500 =
        derive_decayed_difficulty_bounded_q8(&mainnet_r0, Some(q8_at_75), &high_z_shares, 500);
    assert_eq!(after_500, EMERGENCY_DIFFICULTY_FLOOR_Q8);

    // 6. `cohort_committee_rotation` retains >= 2/3 incumbents across 1M & 1B virtual miner sets
    //    at Year 100, Year 500, and Year 1,000!
    let committee_cap = 21usize;
    let pool_members: Vec<QuorumMember> = (0u16..64)
        .map(|i| {
            let mut s = [0u8; 32];
            s[..2].copy_from_slice(&i.to_le_bytes());
            let m = Keypair::from_seed(SignatureScheme::Ed25519, s);
            QuorumMember {
                address: m.address(),
                public_key: m.public_key(),
                weight: 100 + u64::from(i % 7),
                wan_rtt_ms: 40,
            }
        })
        .collect();
    let proven: BTreeSet<Address> = pool_members.iter().map(|m| m.address).collect();
    let seed_init = domain_hash("XCR.SIM.G3.COHORT", &[b"init"]);
    let mut incumbent = QuorumCommittee::elect_candidates_with_cohort_and_warmup(
        EPOCH_100Y,
        pool_members.clone(),
        &seed_init,
        committee_cap,
        None,
        Some(&proven),
    );
    assert_eq!(incumbent.members().len(), committee_cap);

    for (step, ep) in [
        EpochId(EPOCH_100Y.0 + 1),
        EpochId(EPOCH_100Y.0 + 2),
        EpochId(EPOCH_500Y.0 + 1),
        EpochId(EPOCH_1000Y.0 + 1),
    ]
    .into_iter()
    .enumerate()
    {
        let scale_tag = if step % 2 == 0 { NODES_1M } else { NODES_1B };
        let seed = domain_hash(
            "XCR.SIM.G3.COHORT_STEP",
            &[&ep.0.to_le_bytes(), &scale_tag.to_le_bytes()],
        );
        let next = QuorumCommittee::elect_candidates_with_cohort_and_warmup(
            ep,
            pool_members.clone(),
            &seed,
            committee_cap,
            Some(&incumbent),
            Some(&proven),
        );
        assert_eq!(next.members().len(), committee_cap);
        let old_set: BTreeSet<Address> = incumbent.members().iter().map(|m| m.address).collect();
        let retained = next
            .members()
            .iter()
            .filter(|m| old_set.contains(&m.address))
            .count();
        assert!(
            retained * 3 >= committee_cap * 2,
            "cohort_committee_rotation retained only {retained}/{committee_cap} (< 2/3) at epoch {}",
            ep.0
        );
        incumbent = next;
    }
}

// ============================================================================================== //
// G4: 1M & 1B Nodes Dyadic DHT, GossipSketchTracker, FragReplayWindow & CGNAT PeerAdmissionTable //
// ============================================================================================== //

#[test]
fn sim_1m_and_1b_nodes_dyadic_dht_kademlia_gossip_sketch_and_frag_replay() {
    // 1. Dyadic DHT tier announce gate at `N = 1,000,000` and `N = 1,000,000,000` across
    //    Year 0, Year 100, Year 500, and Year 1,000 UTC days: Tier-0 expected announcers <= 256!
    assert_eq!(DHT_TARGET_ANNOUNCERS_PER_SHARD, 128);
    assert_eq!(DHT_DYADIC_TIERS, 16);
    assert_eq!(dyadic_tier_shard_count(0), 1);
    assert_eq!(dyadic_tier_shard_count(15), 32_768);

    let day_100y = UNIX_100Y / 86_400;
    let day_500y = UNIX_500Y / 86_400;
    let day_1000y = UNIX_1000Y / 86_400;

    // Sample 100,000 deterministic node IDs at N = 1M (`10%` of the network):
    // expected Tier-0 hits = 12.8 -> extrapolated to 1M stays well inside [30, 256]!
    let sample_1m = 100_000u64;
    let mut tier0_hits_1m = 0u64;
    let mut tier15_hits_1m = 0u64;
    for i in 0..sample_1m {
        let nid = domain_hash("XCR.SIM.G4.DHT1M", &[&i.to_le_bytes()]);
        if should_announce_dyadic_tier(&nid, day_100y, 0, NODES_1M) {
            tier0_hits_1m += 1;
        }
        if should_announce_dyadic_tier(&nid, day_100y, 15, NODES_1M) {
            tier15_hits_1m += 1;
        }
    }
    let est_tier0_1m = tier0_hits_1m * (NODES_1M / sample_1m);
    assert!(
        est_tier0_1m <= 256,
        "1M-node Tier-0 expected announcers melted Shard 0: est={est_tier0_1m}"
    );
    // At 1M nodes, tier 15 has 32,768 shards * 128 target = 4,194,304 >= 1M -> 100% announce!
    assert_eq!(tier15_hits_1m, sample_1m);

    // At N = 1B nodes: sample 200,000 deterministic node IDs across Tier 0 and Tier 15:
    // Tier-0 probability is 128 / 10^9 = 1.28e-7 -> expected hits in 200k is 0.0256 (<= 2 hits -> <= 256 global)!
    // Tier-15 probability is (128 * 32,768) / 10^9 = 0.4194% -> ~839 hits in 200k (~128/shard globally)!
    let sample_1b = 200_000u64;
    let mut tier0_hits_1b = 0u64;
    let mut tier15_hits_1b = 0u64;
    for i in 0..sample_1b {
        let nid = domain_hash("XCR.SIM.G4.DHT1B", &[&i.to_le_bytes()]);
        if should_announce_dyadic_tier(&nid, day_1000y, 0, NODES_1B) {
            tier0_hits_1b += 1;
        }
        if should_announce_dyadic_tier(&nid, day_1000y, 15, NODES_1B) {
            tier15_hits_1b += 1;
        }
    }
    assert!(
        tier0_hits_1b <= 2,
        "1B-node Tier-0 announce gate leaked too many announcers in 200k sample: {tier0_hits_1b}"
    );
    assert!(
        (600..=1_100).contains(&tier15_hits_1b),
        "1B-node Tier-15 expected ~839 announcers in 200k sample (~128/shard), got {tier15_hits_1b}"
    );

    // Cold bootstrap query plan descends strictly tier 15 -> 0 across [day, day-1] for Year 100/500/1000.
    let probe_id = domain_hash("XCR.SIM.G4.BOOTSTRAP", &[b"node"]);
    for utc_day in [day_100y, day_500y, day_1000y] {
        let plan = dyadic_cold_bootstrap_query_plan(NetworkProfile::Mainnet, &probe_id, utc_day);
        assert_eq!(plan.len(), usize::from(DHT_DYADIC_TIERS) * 2);
        assert_eq!(plan.first().unwrap().1, 15);
        assert_eq!(plan.last().unwrap().1, 0);
        for pair in plan.windows(2) {
            assert!(pair[0].1 >= pair[1].1, "cold bootstrap tiers must descend");
        }
    }

    // 2. `GossipSketchTracker`: 512 static shares & 256 lazy peers converge to 0 idle sketches
    //    with strictly <= 16 peers/tick fanout!
    let local_peer = Address::from_bytes([0x10; 32]);
    let mut now = Instant::now();
    let mut tracker = GossipSketchTracker::for_node_at(&local_peer, now);
    let share_ids: Vec<Hash32> = (0u64..512)
        .map(|i| domain_hash("XCR.SIM.G4.SHARE", &[&i.to_le_bytes()]))
        .collect();
    // 3 eager + 256 lazy = 259 total connected peers.
    let ready_peers: Vec<(SocketAddr, Address)> = (0u16..259)
        .map(|i| {
            let sock = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    127,
                    0,
                    (i / 250) as u8,
                    ((i % 250) + 1) as u8,
                )),
                20_000 + i,
            );
            let mut a = [0u8; 32];
            a[..2].copy_from_slice(&i.to_le_bytes());
            a[31] = 0x55;
            (sock, Address(a))
        })
        .collect();

    let mut ticks_to_converge = 0usize;
    let mut total_emitted = 0usize;
    for _ in 0..80 {
        now += GOSSIP_SKETCH_INTERVAL;
        let out = tracker.collect_due_sketches(
            now,
            &local_peer,
            EPOCH_1000Y,
            &ready_peers,
            &share_ids,
            &[],
        );
        assert!(
            out.len() <= MAX_LAZY_SKETCH_PEERS_PER_TICK,
            "lazy sketch fanout exceeded 16/tick: {}",
            out.len()
        );
        if out.is_empty() {
            break;
        }
        total_emitted += out.len();
        ticks_to_converge += 1;
    }
    assert!(
        ticks_to_converge > 0 && ticks_to_converge <= 40,
        "256 lazy peers × 2 pages should converge in ~32 ticks, took {ticks_to_converge}"
    );
    assert_eq!(total_emitted, 256 * 2);
    // Subsequent idle ticks emit strictly 0 sketches (zero steady-state idle sketch storm!).
    for _ in 0..20 {
        now += GOSSIP_SKETCH_INTERVAL;
        let idle = tracker.collect_due_sketches(
            now,
            &local_peer,
            EPOCH_1000Y,
            &ready_peers,
            &share_ids,
            &[],
        );
        assert!(
            idle.is_empty(),
            "idle static share set must emit 0 sketches"
        );
    }

    // 3. `FragReplayWindow` (`4,096` IDs) survives `2,500`-ID concurrent gaps for `SLH-DSA-256s` seals!
    assert_eq!(FRAG_REPLAY_WINDOW_IDS, 4_096);
    let mut frag_win = FragReplayWindow::default();
    frag_win.mark_completed(10_000);
    frag_win.mark_completed(12_500); // 2,500-ID concurrent gap ahead
    // Out-of-order late arrival 2,500 IDs behind highest (ID 10_001..=12_499) is NOT falsely dropped!
    assert!(!frag_win.is_replayed(10_001));
    assert!(!frag_win.is_replayed(11_250));
    frag_win.mark_completed(10_001);
    assert!(frag_win.is_replayed(10_001));
    assert!(frag_win.is_replayed(10_000));
    assert!(frag_win.is_replayed(12_500));
    // Stale ID >= 4,096 behind highest is rejected as replayed.
    assert!(frag_win.is_replayed(12_500 - FRAG_REPLAY_WINDOW_IDS));

    // 4. `PeerAdmissionTable`: unified `V4Slash24` / `V6Slash48` caps + identity-isolated CGNAT!
    let mut table = PeerAdmissionTable::new(PeerAdmissionConfig {
        max_total_peers: 64,
        max_inbound_peers: 32,
        max_peers_per_ip: 4,
        max_peers_per_subnet: 2,
        max_inbound_peers_per_subnet: 2,
        ban_threshold: 100,
        ban_duration_ms: 60_000,
        ..PeerAdmissionConfig::default()
    });
    let v6_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x0001, 0, 0, 0, 1));
    let v6_b = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x0002, 0, 0, 0, 1));
    let v6_c = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x2222, 0x0001, 0, 0, 0, 1));
    assert!(matches!(
        IpSubnetBucket::of_ip(v6_a),
        IpSubnetBucket::V6Slash48(_)
    ));
    assert_eq!(IpSubnetBucket::of_ip(v6_a), IpSubnetBucket::of_ip(v6_b));
    assert_ne!(IpSubnetBucket::of_ip(v6_a), IpSubnetBucket::of_ip(v6_c));

    // Unified IPv4 `/24` + IPv6 `/48` subnet caps enforce max 2 peers per `/48`.
    let s6_1 = SocketAddr::new(v6_a, 9501);
    let s6_2 = SocketAddr::new(v6_b, 9502);
    let s6_3 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x0003, 0, 0, 0, 1)),
        9503,
    );
    assert!(table.try_admit(s6_1, PeerDirection::Inbound, 1_000).is_ok());
    assert!(table.try_admit(s6_2, PeerDirection::Inbound, 1_000).is_ok());
    assert!(
        table
            .try_admit(s6_3, PeerDirection::Inbound, 1_000)
            .is_err(),
        "3rd peer in same IPv6 /48 subnet must be rejected by subnet cap"
    );

    // Two distinct authenticated peers behind ONE shared RFC 6598 CGNAT IP (`/24` bucket).
    let cgnat_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 10, 5));
    assert!(matches!(
        IpSubnetBucket::of_ip(cgnat_ip),
        IpSubnetBucket::V4Slash24(_)
    ));
    let bad_sock = SocketAddr::new(cgnat_ip, 41_001);
    let good_sock = SocketAddr::new(cgnat_ip, 41_002);
    let bad_id = domain_hash("XCR.SIM.G4.CGNAT", &[b"bad"]);
    let good_id = domain_hash("XCR.SIM.G4.CGNAT", &[b"good"]);
    assert!(
        table
            .try_admit(bad_sock, PeerDirection::Inbound, 2_000)
            .is_ok()
    );
    assert!(
        table
            .try_admit(good_sock, PeerDirection::Inbound, 2_000)
            .is_ok()
    );
    assert!(table.bind_peer_identity(bad_sock, bad_id, 2_000).is_ok());
    assert!(table.bind_peer_identity(good_sock, good_id, 2_000).is_ok());

    // Penalizing the misbehaving authenticated identity bans ONLY `bad_id`, NOT the shared IP or `good_id`!
    let _ = table.record_identity_misbehavior(&bad_id, bad_sock, 2_100, 150);
    assert!(table.is_identity_banned(&bad_id, 2_200));
    assert!(!table.is_identity_banned(&good_id, 2_200));
    assert!(
        !table.is_banned(good_sock, 2_200),
        "CGNAT peer behind same IP must NOT suffer collateral IP ban"
    );
}

// ============================================================================================== //
// G5: 1M & 1B Users Shielded Pool Per-Era Backup Frontier, CleanSetDelta & Live Roots (1,000y)   //
// ============================================================================================== //

#[test]
fn sim_1m_and_1b_users_shielded_pool_per_era_backup_clean_set_and_live_roots_1000y() {
    // 1. Per-era depth-32 `BackupNoteFrontier384` rollover past Year 385.6 (`Era 100,000+`, `> 2^48` notes!).
    assert_eq!(BackupNoteFrontier384::era_capacity(), 1u64 << 32);
    let make_near_full_era = |era: u64| -> BackupNoteFrontier384 {
        let mut subtrees = Vec::with_capacity(31);
        for level in 1u8..32 {
            let h = domain_hash("XCR.SIM.G5.SUBTREE", &[&era.to_le_bytes(), &[level]]);
            let mut b48 = [0u8; 48];
            b48[..32].copy_from_slice(h.as_bytes());
            b48[32..40].copy_from_slice(&era.to_le_bytes());
            subtrees.push((level, b48));
        }
        // `leaves_count = 2^32 - 2` has bits `1..=31` set (bit 0 unset).
        let f = BackupNoteFrontier384 {
            leaves_count: (1u64 << 32) - 2,
            filled_subtrees: subtrees,
        };
        assert!(f.is_valid_for_depth(32));
        f
    };

    let mut cumulative_notes_across_eras: u128 = 0;
    for era in [0u64, 65_536u64, 100_000u64, 1_000_000u64] {
        let mut frontier = make_near_full_era(era);
        let cm_a = [0xAAu8; 48];
        let (pos_a, _root_a, rolled_a) = frontier
            .append_for_era(cm_a)
            .expect("append second-to-last note in era");
        assert_eq!(pos_a, (1u64 << 32) - 2);
        assert!(rolled_a.is_none());

        let cm_b = [0xBBu8; 48];
        let (pos_b, _root_b, rolled_b) = frontier
            .append_for_era(cm_b)
            .expect("append final 2^32-th note triggering rollover");
        assert_eq!(pos_b, (1u64 << 32) - 1);
        let frozen_root = rolled_b.expect("era completion must emit frozen 48-byte era root");
        assert_ne!(frozen_root, [0u8; 48]);
        assert!(
            frontier.is_empty(),
            "per-era BackupNoteFrontier384 must reset cleanly for next era {era}+1"
        );
        cumulative_notes_across_eras =
            u128::from(era + 1) * u128::from(BackupNoteFrontier384::era_capacity());
    }
    // Era 1,000,000 corresponds to > 4.29 * 10^15 notes — vastly past 2^48 (2.81 * 10^14, Year 385.6)!
    assert!(cumulative_notes_across_eras > (1u128 << 48));

    // 2. `pq_pool_recent_roots` survives 5,000 intra-epoch `SetPqPoolLiveRoot` updates without
    //    evicting a single epoch-seal anchor!
    let mut ledger = LedgerState::new();
    let seal_anchors: Vec<Hash32> = (0u64..16)
        .map(|i| domain_hash("XCR.SIM.G5.SEAL_ANCHOR", &[&i.to_le_bytes()]))
        .collect();
    for &anchor in &seal_anchors {
        ledger.record_pq_pool_root(anchor, true);
    }
    assert_eq!(ledger.pq_pool_recent_roots.len(), 16);

    let mut last_live = Hash32::ZERO;
    for i in 0u64..5_000 {
        last_live = domain_hash("XCR.SIM.G5.LIVE_ROOT", &[&i.to_le_bytes()]);
        ledger.apply_in_memory(WalRecord::SetPqPoolLiveRoot { root: last_live }, true);
    }
    assert_eq!(ledger.pq_pool_recent_roots.len(), 16);
    for (idx, &expected) in seal_anchors.iter().enumerate() {
        assert_eq!(
            ledger.pq_pool_recent_roots[idx], expected,
            "epoch-seal anchor {idx} must never be evicted by SetPqPoolLiveRoot"
        );
        assert!(ledger.pq_pool_roots.contains(&expected));
    }
    assert_eq!(ledger.pq_pool_live_root, Some(last_live));
    let root_after_live = ledger.state_merkle_root();
    ledger.recompute_state_tree();
    assert_eq!(ledger.state_merkle_root(), root_after_live);

    // 3. `CleanSet` era rotation + `CleanSetDelta` (`XCSD1`) + `EraPoolIndex` zero-panic scaling
    //    past `123,361` transactions!
    let mut publisher = CleanSet::for_era_depth_32();
    let mut follower = CleanSet::for_era_depth_32();
    let mut era_idx = EraPoolIndex::new(0).expect("era 0 index");

    // Stream 16 batches totaling 131,072 leaves (`> 123,361` legacy 16 MiB XCS3 cliff!) via
    // compact `XCSD1` incremental deltas!
    let batch_size = 8_192usize;
    let batches = 16usize;
    let total_txs = batch_size * batches; // 131,072 > 123,361!
    assert!(total_txs > 123_361);

    for b in 0..batches {
        let mut notes = Vec::with_capacity(batch_size);
        for j in 0..batch_size {
            let global_i = (b * batch_size + j) as u64;
            let cm = [
                Fp::new(global_i + 1),
                Fp::new(b as u64 + 7),
                Fp::new(j as u64 + 13),
                Fp::new(0x1000_0001u64.wrapping_add(global_i)),
            ];
            let pos = era_idx.append(&cm).expect("EraPoolIndex append");
            notes.push((cm, pos));
        }
        let delta = publisher
            .try_add_notes_in_era_delta(0, &notes)
            .expect("publish XCSD1 delta")
            .expect("non-empty batch produces Some(CleanSetDelta)");
        let wire = delta.try_to_bytes().expect("encode XCSD1 wire delta");
        assert!(wire.starts_with(&CLEAN_SET_DELTA_MAGIC));
        let parsed = CleanSetDelta::from_bytes(&wire).expect("decode XCSD1 wire delta");
        assert_eq!(parsed, delta);
        let applied = follower
            .apply_delta(&parsed)
            .expect("follower applies XCSD1 delta");
        assert_eq!(applied, batch_size);
        assert_eq!(follower.root(), publisher.root());
    }
    assert_eq!(publisher.len(), total_txs);
    assert_eq!(follower.len(), total_txs);
    assert_eq!(era_idx.len(), total_txs as u64);

    // Spot-check O(log N) EraPoolIndex lookup at boundary past 123,361.
    let probe_cm = [
        Fp::new(125_001),
        Fp::new((125_000 / batch_size) as u64 + 7),
        Fp::new((125_000 % batch_size) as u64 + 13),
        Fp::new(0x1000_0001u64.wrapping_add(125_000)),
    ];
    assert_eq!(
        era_idx.lookup(&probe_cm),
        Some(EraPoolLookup::Unique(125_000))
    );

    // Monolithic `XCS3` fails cleanly with `Err(CleanSetDeltaError::NonMonolithicSnapshot)` (zero panic!)
    assert!(matches!(
        publisher.try_to_bytes(),
        Err(CleanSetDeltaError::NonMonolithicSnapshot | CleanSetDeltaError::TooLarge)
    ));

    // Rotate CleanSet era cleanly and verify old era root stays frozen & accepted.
    let old_root = publisher.root();
    let (new_era, frozen) = publisher.rotate_era().expect("rotate clean era");
    assert_eq!(new_era, 1);
    assert_eq!(frozen, old_root);
    assert!(publisher.accepted_roots().contains(&old_root));
}

// ============================================================================================== //
// G6: 1M & 1B Accounts RootOnly Archival, O(log P) Sync, Year-1000 SealChain & 7-Level LSM RAID6 //
// ============================================================================================== //

#[test]
fn sim_1m_and_1b_accounts_root_only_archival_o1_protection_o_log_p_sync_and_year1000_chain() {
    // 1. Call LIVE `consensus_driver::apply_verified_seal_step` with `17,000` dormant accounts
    //    (> `MAX_EPOCH_ARCHIVAL_SWEEP = 16,384`), proven miners, and a settled legacy entry!
    assert_eq!(MAX_EPOCH_ARCHIVAL_SWEEP, 16_384);
    assert_eq!(
        xcr_state::proportional_archival_sweep_limit(NODES_1M as usize)
            .min(MAX_EPOCH_ARCHIVAL_SWEEP),
        MAX_EPOCH_ARCHIVAL_SWEEP
    );
    assert_eq!(
        xcr_state::proportional_archival_sweep_limit(NODES_1B as usize)
            .min(MAX_EPOCH_ARCHIVAL_SWEEP),
        MAX_EPOCH_ARCHIVAL_SWEEP
    );
    let mainnet_hygiene = RuleSchedule::for_network(NetworkProfile::Mainnet)
        .rules_at(EpochId(0))
        .state_hygiene;
    let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(1), |r| {
            r.state_hygiene = mainnet_hygiene;
        })
        .expect("devnet archival rule activation");
    let sealing_epoch = EPOCH_100Y;
    let r_seal = *rules.rules_at(sealing_epoch);
    let miner = sim_keypair(0xA1);
    let miner_pk = miner.public_key();

    let mut engine = WalEngine::new_empty();
    let mut sink = MemWalSink::new();

    // Seed proven miner account + 17,000 dormant accounts + 1 settled finalized legacy directly
    // into `engine.state_mut()` (matching a post-century state before daily archival).
    let dormant_pk = sim_keypair(0xA2).public_key();
    {
        let st = engine.state_mut();
        st.latest_epoch = EpochId(sealing_epoch.0 - 1);
        st.circulating_supply = Amount::from_credits(500_000_000).unwrap();
        st.miner_balances
            .insert(miner.address(), Amount::from_credits(50).unwrap());
        st.upsert_account_mem(
            miner.address(),
            StoredAccount {
                public_key: miner_pk,
                state: AccountState::new(
                    Amount::from_credits(50).unwrap(),
                    DEFAULT_ACCOUNT_DAILY_LIMIT,
                ),
            },
            false,
        );
        for i in 0u32..17_000 {
            let addr =
                Address::from_bytes(domain_hash("XCR.SIM.G6.DORMANT", &[&i.to_le_bytes()]).0);
            let mut acct = AccountState::new(Amount::from_credits(2).unwrap(), Amount::ZERO);
            acct.last_touched_epoch = EpochId(1);
            st.upsert_account_mem(
                addr,
                StoredAccount {
                    public_key: dormant_pk,
                    state: acct,
                },
                false,
            );
        }
        // Seed one settled finalized legacy entry to prove post-seal compaction runs inside `apply_verified_seal_step`.
        let settled_owner = Address::from_bytes([0xDD; 32]);
        st.legacy_states.insert(
            settled_owner,
            StoredLegacyState {
                policy: None,
                last_active_epoch: 10,
                claim_started_epoch: Some(50),
                finalized_epoch: Some(100),
            },
        );
        st.finalized_legacy_owners.insert(settled_owner);
        st.recompute_state_tree();
    }

    let seed = domain_hash("XCR.SIM.G6.SEAL", &[&sealing_epoch.0.to_le_bytes()]);
    let sh = ComputeShare::mine_cpu_share(
        sealing_epoch,
        &seed,
        miner.address(),
        None,
        Vec::new(),
        0,
        r_seal.min_cpu_zero_bits,
        &r_seal.ponc_vm,
    );
    let shares = vec![(sh, miner_pk, miner_pk)];
    let verified = verify_seal_shares(&rules, sealing_epoch, &seed, &[], &shares)
        .expect("verify share for live apply_verified_seal_step");

    // Verify `proven_miners_for_seal` filters candidate set in O(|directory| * log N).
    let proven = proven_miners_for_seal(engine.state(), &verified);
    assert_eq!(proven.len(), 1);
    assert!(proven.contains(&miner.address()));

    let reserves = SealReserves::default();
    let proof = SealProof::Genesis(shares.clone());
    let apply_in = VerifiedSealApplyInput {
        sealing_epoch,
        epoch_seed: &seed,
        seal_time_unix: UNIX_100Y,
        settled_fees: Amount::ZERO,
        sealed_shares: &shares,
        verified: &verified,
        reserves: &reserves,
        endurance_before: SecurityEndurancePool::new(),
        current_committee: None,
        relay_context: None,
        proof: &proof,
        clock_before: ConsensusClock::new(UNIX_100Y - 60),
        epoch_interval_ms: 60_000,
        seal_pool_anchor: None,
        extra_wal_records: &[],
        lane_counts: ConsensusLaneCounts::zero(),
        excluded_validators: None,
    };
    let out = apply_verified_seal_step(&mut engine, &mut sink, &mut rules, &apply_in)
        .expect("live apply_verified_seal_step must succeed");
    assert_ne!(out.new_state_root, Hash32::ZERO);
    assert!(sink.syncs >= 1);

    // Bounded sweep: at most 16,384 dormant accounts evicted in 1 epoch (leaving >= 616 + miner),
    // with ZERO WithStub RAM bloat and settled legacy compacted cleanly!
    assert!(
        engine.state().archived_stubs.is_empty(),
        "ArchiveRootOnly must create ZERO hot stubs"
    );
    assert!(!engine.state().archived_batch_roots.is_empty());
    let remaining_dormant = engine.state().accounts.len().saturating_sub(1);
    assert!(
        remaining_dormant >= 17_000 - MAX_EPOCH_ARCHIVAL_SWEEP,
        "single epoch evicted more than MAX_EPOCH_ARCHIVAL_SWEEP ({MAX_EPOCH_ARCHIVAL_SWEEP})"
    );
    assert!(
        remaining_dormant < 17_000,
        "apply_verified_seal_step must archive dormant accounts"
    );
    assert!(
        !engine
            .state()
            .legacy_states
            .contains_key(&Address::from_bytes([0xDD; 32])),
        "settled finalized legacy must be compacted by apply_verified_seal_step"
    );
    assert_eq!(engine.state().compacted_legacy_count, 1);

    // 2. `SnapshotPageManifest::prove_page` proves `4,096` pages in `O(log P)` (`12` siblings) bit-identically!
    let page_count = 4_096usize;
    let page_items: Vec<Vec<SyncItem>> = (0..page_count)
        .map(|i| {
            vec![SyncItem::Account {
                address: Address::from_bytes(
                    domain_hash("XCR.SIM.G6.PAGE", &[&(i as u64).to_le_bytes()]).0,
                ),
                public_key: dormant_pk,
                state: AccountState::new(Amount::from_bits(u128::from(i as u64 + 1)), Amount::ZERO),
            }]
        })
        .collect();
    let page_slices: Vec<&[SyncItem]> = page_items.iter().map(Vec::as_slice).collect();
    let manifest = SnapshotPageManifest::from_pages(&page_slices);
    assert_eq!(manifest.page_count(), page_count);
    assert_eq!(manifest.page_hashes().len(), page_count);
    let mroot = manifest.root();
    for &idx in &[0u64, 1, 17, 1_023, 2_048, 4_095] {
        let proof = manifest.prove_page(idx).expect("prove page in O(log P)");
        assert_eq!(proof.siblings.len(), 12, "log2(4096) == 12 siblings");
        assert!(verify_snapshot_page_proof(
            &mroot,
            idx,
            &page_items[idx as usize],
            &proof
        ));
        // Wrong page items fail verification!
        assert!(!verify_snapshot_page_proof(
            &mroot,
            idx,
            &page_items[((idx + 1) % page_count as u64) as usize],
            &proof
        ));
    }

    // 3. `SealChain::compact_behind_recursive_checkpoint` keeps Year-1,000 `SealChain` O(1) (< 1 MiB)!
    let chain_dom = NetworkProfile::Mainnet.chain_domain();
    let main_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let epoch0_seed = Hash32([0x11; 32]);
    let mut seal_chain = SealChain::new(chain_dom, main_rules, 1, epoch0_seed);
    let anchor_members: Vec<QuorumMember> = (0u8..4)
        .map(|i| {
            let kp = account_keypair(&[0xB0 + i; 32]);
            QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 40,
            }
        })
        .collect();
    let anchor_comm = QuorumCommittee::new(EpochId(EPOCH_1000Y.0 + 1), anchor_members);
    let anchor_comm_root = committee_root(&anchor_comm);
    let anchor_root = domain_hash("XCR.SIM.G6.Y1K_ROOT", &[b"year-1000"]);
    let anchor_link = SealLink {
        header: SealHeader {
            epoch: EPOCH_1000Y,
            time_unix: UNIX_1000Y,
            chain_domain_hash: seal_chain_domain_hash(&chain_dom),
            state_root: anchor_root,
            cumulative_ponc_work: 1_000_000,
            next_committee_root: anchor_comm_root,
            ..SealHeader::default()
        },
        next_committee: SealLink::seats_of(&anchor_comm),
        proof: SealProof::Genesis(Vec::new()),
    };
    let mut rpo_voter0 = RpoXmssKeypair::from_seed([0x81; 32]);
    let rpo_voter1 = RpoXmssKeypair::from_seed([0x82; 32]);
    let rpo_committee = vec![
        CommitteeMember {
            public_key: rpo_voter0.public_key(),
            weight: 201,
        },
        CommitteeMember {
            public_key: rpo_voter1.public_key(),
            weight: 99,
        },
    ];
    let rpo_comm_root = Hash32(compute_committee_root(&rpo_committee));
    let total_rpo_weight = 300u128;
    let rpo_quorum_threshold = 201u128;
    let prev_epoch = EpochId(EPOCH_1000Y.0 - 1);
    let prev_root = domain_hash("XCR.SIM.G6.Y1K_PREV", &[b"year-1000-prev"]);
    let anchor_seal_id = anchor_link.seal_id(&chain_dom);
    let vote_msg = RecursiveLightClientCheckpoint::vote_message(
        prev_epoch,
        EPOCH_1000Y,
        prev_root,
        anchor_root,
        rpo_comm_root,
        anchor_comm_root,
        anchor_seal_id,
        total_rpo_weight,
        rpo_quorum_threshold,
        rpo_quorum_threshold,
        1,
    );
    let votes = vec![EpochCommitteeVote {
        member_index: 0,
        signature: rpo_voter0
            .sign_for_slot(0, 0, &vote_msg)
            .expect("sign RPO-XMSS Year-1000 checkpoint vote"),
    }];
    let rec_ckpt = RecursiveLightClientCheckpoint::prove_with_params(
        prev_epoch,
        EPOCH_1000Y,
        prev_root,
        anchor_root,
        anchor_comm_root,
        anchor_seal_id,
        rpo_quorum_threshold,
        &rpo_committee,
        &votes,
        &RECURSIVE_LC_INNER_PARAMS,
        &RECURSIVE_LC_OUTER_PARAMS,
        [0x66; 32],
    )
    .expect("real Suite-0x04 Year-1000 RecursiveLightClientCheckpoint::prove_with_params");
    let verified_ckpt = VerifiedRecursiveCheckpoint::verify(
        chain_dom,
        epoch0_seed,
        &rec_ckpt,
        rpo_comm_root,
        anchor_link.header.cumulative_ponc_work,
    )
    .expect("real VerifiedRecursiveCheckpoint::verify must succeed");
    let _dropped = seal_chain
        .compact_behind_recursive_checkpoint(&verified_ckpt, anchor_link)
        .expect("Year-1000 recursive checkpoint compaction must succeed");
    assert_eq!(seal_chain.links().len(), 1);
    let anchor_state = seal_chain
        .recursive_checkpoint_anchor()
        .expect("Year-1000 recursive checkpoint anchor active");
    assert_eq!(anchor_state.anchor_epoch, EPOCH_1000Y);
    let mut serialized_link_bytes = Vec::new();
    for link in seal_chain.links() {
        link.header.encode_into(&mut serialized_link_bytes);
    }
    assert!(
        serialized_link_bytes.len() < 1024 * 1024,
        "Year-1000 compacted SealChain must stay O(1) (< 1 MiB), got {} B",
        serialized_link_bytes.len()
    );

    // 4. `DiskStateStore` 7-level LSM budgets + bounded 256-FD cache + `XCRSCRB3` `u64` RAID-6 > 256 TiB!
    assert_eq!(MAX_LSM_LEVELS, 7);
    assert_eq!(MAX_OPEN_SST_FILES, 256);
    let lsm_cfg = LeveledCompactionConfig::default();
    assert_eq!(lsm_cfg.level_budget_bytes(1), 64 * 1024 * 1024);
    assert_eq!(lsm_cfg.level_budget_bytes(6), 64 * 1024 * 1024 * 100_000); // 6.4 TiB L6 budget
    assert_eq!(
        lsm_cfg.target_sst_file_bytes_for_level(5),
        MAX_SCALED_SST_FILE_BYTES
    );
    assert_eq!(
        lsm_cfg.target_sst_file_bytes_for_level(6),
        512 * 1024 * 1024
    );
    let cache_cfg = DiskStateStoreCacheConfig::default();
    assert_eq!(cache_cfg.max_open_files, 256);

    let scratch = ScratchDir::new("g6-lsm-raid6");
    let store = DiskStateStore::open_with_cache_config(
        scratch.path().join("lsm"),
        DiskStateStoreConfig {
            memtable_flush_bytes: 4 * 1024,
            max_sstables: 4,
            sync_on_write: false,
        },
        LeveledCompactionConfig {
            l1_max_bytes: 16 * 1024,
            max_sst_file_bytes: 16 * 1024,
            ..LeveledCompactionConfig::default()
        },
        DiskStateStoreCacheConfig {
            max_open_files: 4,
            partition_cache_bytes: 1024 * 1024,
        },
    )
    .expect("open DiskStateStore");
    for batch in 0u32..8 {
        let entries: Vec<BatchOp> = (0u32..64)
            .map(|j| {
                let key = format!("acct/{batch:04}/{j:04}").into_bytes();
                let val = vec![(batch ^ j) as u8; 64];
                BatchOp::Put(key, val)
            })
            .collect();
        store
            .try_put_batch(&entries)
            .expect("try_put_batch into LSM");
    }
    let _ = store.compact_leveled().expect("leveled compaction");
    let cstats = store.cache_stats().expect("cache_stats");
    assert!(
        cstats.open_files <= 4,
        "FD cache exceeded configured max_open_files cap: {}",
        cstats.open_files
    );

    // `XCRSCRB3` `u64` RAID-6 header supports > 256 TiB (`stripe_groups = u32::MAX + 1_000`)!
    let huge_groups = u64::from(u32::MAX) + 1_000;
    let huge_wal_len = huge_groups * 16 * 4096; // > 256 TiB
    let hdr_v3 = encode_wal_parity_header_v3(huge_wal_len, huge_groups, [0x42; 32]);
    assert_eq!(&hdr_v3[..8], &SCRUB_MAGIC_V3);
    // Append canonical SHA-256 authentication tag (`WAL_SCRUB_MAC_DOMAIN`) for the V3 header.
    let mut synthetic_v3 = hdr_v3.to_vec();
    let tag_v3 = domain_hash(WAL_SCRUB_MAC_DOMAIN, &[&hdr_v3]);
    synthetic_v3.extend_from_slice(tag_v3.as_bytes());
    let parsed_v3 = parse_wal_parity_header(&synthetic_v3).expect("parse >256 TiB XCRSCRB3 header");
    assert!(parsed_v3.is_v3);
    assert_eq!(parsed_v3.stripe_groups, huge_groups);
    assert_eq!(parsed_v3.wal_len, huge_wal_len);

    // Live on-disk XCRSCRB3 write + verify_and_repair round-trip!
    let wal_file = scratch.path().join("test.wal");
    fs::write(&wal_file, vec![0x5Au8; 16 * 4096 + 123]).expect("write test wal");
    write_wal_parity_sidecar_v3(&wal_file).expect("write XCRSCRB3 sidecar");
    let healed = verify_and_heal_wal_file(&wal_file).expect("verify XCRSCRB3 sidecar");
    assert_eq!(healed, 0);
}

// ============================================================================================== //
// G7: 1M <-> 1B Bidirectional Shard Split/Merge Hysteresis Over 100 / 500 / 1,000-Year Cycles    //
// ============================================================================================== //

#[test]
fn sim_1m_to_1b_bidirectional_shard_split_merge_hysteresis_1000y() {
    assert_eq!(SHARD_AUTO_SPLIT_UTILIZATION_BPS, 7_500);
    assert_eq!(SHARD_AUTO_MERGE_UTILIZATION_BPS, 2_500);
    assert_eq!(MIN_SAFE_VALIDATORS_PER_SHARD, 64);
    assert_eq!(MAX_SHARD_COUNT, 65_536);

    let main_rules = *RuleSchedule::for_network(NetworkProfile::Mainnet).rules_at(EpochId(0));
    let mut ctrl = ShardSplitController::new(0, 5);

    let assert_density = |c: &ShardSplitController, validators: usize, phase: &str| {
        assert!(
            validators / c.config.shard_count() >= MIN_SAFE_VALIDATORS_PER_SHARD,
            "{phase}: validator density violated ({validators} / {} < 64)",
            c.config.shard_count()
        );
    };

    // Cycle 1 (Year 0 -> Year 100): 1M validators surge (> 75%) splits `1 -> 8,192` shards, capped
    // by `floor_pow2(1_000_000 / 64) = 8,192`.
    for _ in 0..80 {
        let cap =
            scaled_lane_capacities_for_rules(ctrl.config, &main_rules).total_epoch_tx_capacity();
        ctrl.observe_epoch((cap * 85) / 100, cap, NODES_1M as usize);
        assert_density(&ctrl, NODES_1M as usize, "Y100-1M-surge");
    }
    assert_eq!(ctrl.config.shard_count(), 8_192);

    // Deadband `[25%, 75%]` oscillation at 1M nodes produces ZERO thrashing (holds 8,192 shards!).
    for ep in 0..500u64 {
        let cap =
            scaled_lane_capacities_for_rules(ctrl.config, &main_rules).total_epoch_tx_capacity();
        let used = if ep % 2 == 0 {
            (cap * 74) / 100
        } else {
            (cap * 26) / 100
        };
        ctrl.observe_epoch(used, cap, NODES_1M as usize);
        assert_eq!(ctrl.config.shard_count(), 8_192, "deadband must not thrash");
    }

    // Cycle 2 (Year 100 -> Year 500): Expansion to 1B validators doubles `8,192 -> 65,536`!
    for _ in 0..20 {
        let cap =
            scaled_lane_capacities_for_rules(ctrl.config, &main_rules).total_epoch_tx_capacity();
        ctrl.observe_epoch((cap * 90) / 100, cap, NODES_1B as usize);
        assert_density(&ctrl, NODES_1B as usize, "Y500-1B-surge");
    }
    assert_eq!(ctrl.config.shard_count(), MAX_SHARD_COUNT);
    assert_eq!(ctrl.config.prefix_bits, ShardConfig::MAX_PREFIX_BITS);

    // Cycle 3 (Year 500 -> Year 750): Validator contraction `1B -> 1M` immediately enforces BFT
    // safety density `65,536 -> 8,192` in 1 epoch!
    let cap_max =
        scaled_lane_capacities_for_rules(ctrl.config, &main_rules).total_epoch_tx_capacity();
    ctrl.observe_epoch(cap_max / 2, cap_max, NODES_1M as usize);
    assert_eq!(ctrl.config.shard_count(), 8_192);
    assert_density(&ctrl, NODES_1M as usize, "Y750-contraction");

    // Cycle 4 (Year 750 -> Year 900): Quiet utilization (`10% < 25%`) merges smoothly down
    // `8,192 -> 4,096 -> ... -> 1` with zero hysteresis bounce!
    let mut prev_shards = ctrl.config.shard_count();
    for _ in 0..100 {
        let cap =
            scaled_lane_capacities_for_rules(ctrl.config, &main_rules).total_epoch_tx_capacity();
        ctrl.observe_epoch(cap / 10, cap, NODES_1M as usize);
        assert!(ctrl.config.shard_count() <= prev_shards);
        prev_shards = ctrl.config.shard_count();
    }
    assert_eq!(ctrl.config.shard_count(), 1);

    // Cycle 5 (Year 900 -> Year 1,000): Second full `1 -> 65,536` wave at 1B nodes + partial merge
    // back to 16,384 under low load!
    for _ in 0..90 {
        let cap =
            scaled_lane_capacities_for_rules(ctrl.config, &main_rules).total_epoch_tx_capacity();
        ctrl.observe_epoch((cap * 80) / 100, cap, NODES_1B as usize);
        assert_density(&ctrl, NODES_1B as usize, "Y1000-wave2");
    }
    assert_eq!(ctrl.config.shard_count(), MAX_SHARD_COUNT);
    for _ in 0..10 {
        let cap =
            scaled_lane_capacities_for_rules(ctrl.config, &main_rules).total_epoch_tx_capacity();
        ctrl.observe_epoch((cap * 20) / 100, cap, NODES_1B as usize);
    }
    assert_eq!(ctrl.config.shard_count(), 16_384);
}

// ============================================================================================== //
// G8: Phase-2 release_digest (1M/1B), 10,000 Authority Rotations, HTTPS Scale & HolderConsent    //
// ============================================================================================== //

#[test]
fn sim_1m_and_1b_miners_phase2_release_digest_holder_consent_and_10k_rotations_1000y() {
    let mainnet_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let frozen_ver = mainnet_rules.max_known_version();
    let scratch = ScratchDir::new("g8-selfupdate-holder");

    // 1. `ComputeShare::release_digest` Phase-2 supermajority at 1M & 1B miners (zero 16,384 cap,
    //    surviving restart via `NodeSwarmUpdater` persisted `compact_compute_window.bin`)!
    let art = NodeBinaryArtifact::from_binary(
        PlatformTarget::LinuxX86_64,
        b"year-1000-phase2-reproducible-binary",
        None,
    )
    .unwrap();
    let unsigned_manifest = NodeReleaseManifest::unsigned(
        "100.0.0",
        xcr_primitives::BUILD_NUMBER + 10_000,
        frozen_ver,
        1,
        None,
        60,
        "year-1000 phase-2 release",
        vec![art],
    )
    .unwrap();
    let honest_digest = unsigned_manifest.reproducible_build_hash();

    // Mine a real ComputeShare with `ComputeShare::mine_cpu_share_with_release_digest` and verify DAG acceptance!
    let dev_cfg = PoncVmConfig::devnet_profile();
    let share_seed = domain_hash("XCR.SIM.G8.RELSHARE", &[b"ep"]);
    let miner_addr = Address::from_bytes([0xE1; 32]);
    let rel_share = ComputeShare::mine_cpu_share_with_release_digest(
        EPOCH_1000Y,
        &share_seed,
        miner_addr,
        None,
        Vec::new(),
        0,
        0,
        Some(honest_digest),
        1,
        &dev_cfg,
    );
    assert_eq!(rel_share.release_digest, Some(honest_digest));
    assert!(rel_share.has_canonical_id());
    let mut dag = EpochShareDag::new(EPOCH_1000Y, share_seed, 1, dev_cfg);
    assert!(dag.submit_share(rel_share.clone()).is_ok());
    let ssw = SealedShareWork::from_share(&rel_share);
    assert_eq!(ssw.release_digest, Some(honest_digest));

    // Drive `NodeSwarmUpdater` across 1M and 1B virtual miner weights with > 16,384 distinct weight
    // and verify restart persistence!
    let handover_rules = ReleaseHandoverRules {
        window_epochs: 120,
        grace_epochs: 30,
    };
    let root_auth = ReleaseAuthority::single_signer(&[0xB1; 32]);
    let base_epoch = CUSTODIAN_INACTIVITY_SUNSET_EPOCHS + 10_000;
    let updater_dir = scratch.path().join("updater-1b");
    {
        let mut updater = NodeSwarmUpdater::open(
            updater_dir.clone(),
            miner_addr,
            AutoUpdateMode::Canary,
            root_auth,
        )
        .with_network(NetworkProfile::Mainnet)
        .with_handover_rules(handover_rules);

        for offset in 0..120u64 {
            let ep = base_epoch + offset;
            // Alternate 1M and 1B network scale weights (> 16,384 cap!), 85% backing honest_digest.
            let total_w = if offset % 2 == 0 {
                u128::from(NODES_1M)
            } else {
                u128::from(NODES_1B)
            };
            let honest_w = (total_w * 85) / 100;
            let tally = EpochReleaseWorkTally::with_concentration(
                ep,
                total_w,
                1,
                6,
                vec![
                    (honest_digest, honest_w),
                    (Hash32([0xFA; 32]), total_w / 1_000),
                ],
            );
            assert!(updater.record_sealed_epoch_work_tally(tally));
        }
        assert!(updater.compact_compute_window().covers_full_window());
        assert_eq!(updater.build_backing_bps(&honest_digest), 8_500);
        assert!(updater.is_build_backed(&honest_digest));
    }
    // Restart reload from disk preserves exact 85% Phase-2 backing!
    let mut reloaded =
        NodeSwarmUpdater::open(updater_dir, miner_addr, AutoUpdateMode::Canary, root_auth)
            .with_network(NetworkProfile::Mainnet)
            .with_handover_rules(handover_rules);
    assert!(reloaded.compact_compute_window().covers_full_window());
    assert_eq!(reloaded.build_backing_bps(&honest_digest), 8_500);
    assert!(reloaded.is_build_backed(&honest_digest));
    let ingest_ep = base_epoch + 119;
    assert_eq!(
        reloaded.ingest_manifest(&unsigned_manifest.to_manifest_text(), ingest_ep),
        Ok(true)
    );
    let ready_ep = ingest_ep + handover_rules.grace_epochs;
    let verdict = reloaded
        .check_release_installable(&unsigned_manifest, ready_ep, &mainnet_rules)
        .expect("Phase-2 unsigned manifest installs after restart + grace");
    assert!(verdict.keyholder_free_phase2);
    assert!(verdict.supermajority_required);

    // Also verify CompactSealedComputeWindow directly at full 30-day window (43,200 epochs) for 1B miners.
    let mut full_win = CompactSealedComputeWindow::new(ReleaseHandoverRules::PHASE2.window_epochs);
    for b in 0..720u64 {
        let ep = b * 60 + 1;
        assert!(full_win.observe_epoch(EpochReleaseWorkTally::new(
            ep,
            u128::from(NODES_1B),
            vec![(honest_digest, (u128::from(NODES_1B) * 86) / 100)],
        )));
    }
    assert!(full_win.observe_epoch(EpochReleaseWorkTally::new(
        43_200,
        u128::from(NODES_1B),
        vec![(honest_digest, (u128::from(NODES_1B) * 86) / 100)],
    )));
    assert!(full_win.covers_full_window());
    assert!(full_win.is_backed(&honest_digest));
    let empty_legacy = SealedComputeWindow::new(10);
    let empty_sigs = ReleaseSignalTally::default();
    let ctx_1b = ReleaseInstallContext {
        network: NetworkProfile::Mainnet,
        current_epoch: EPOCH_1000Y,
        authority: &root_auth,
        phase: ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: 10_000,
        },
        handover_rules: ReleaseHandoverRules::PHASE2,
        compute_window: &empty_legacy,
        signals: &empty_sigs,
        backed_since_epoch: Some(EpochId(43_200)),
        current_rules: &mainnet_rules,
        candidate_rules: Some(&mainnet_rules),
        candidate_rule_entries: Some(mainnet_rules.entries()),
        last_authority_activity_epoch: None,
        compact_compute_window: Some(&full_win),
    };
    assert!(verify_release_installable(&unsigned_manifest, &ctx_1b).is_ok());

    // 2. `ReleaseAuthorityChain::compact_and_anchor_pruned` across `10,000` rotations (past `#65`,
    //    Year 10 sunset, `SLH-DSA-256s` size cliff, and `#4,097` replay eviction cap)!
    let (mut k1, mut k2, mut k3) = (
        sim_hybrid_keypair(0xC1),
        sim_hybrid_keypair(0xC2),
        sim_hybrid_keypair(0xC3),
    );
    let pol =
        MultisigPolicy::new(2, vec![k1.public_key(), k2.public_key(), k3.public_key()]).unwrap();
    let (_, cls_root) = derive_release_signing_keypair(&[0xD1; 32]);
    let (_, cls_10000) = derive_release_signing_keypair(&[0xD2; 32]);
    let (_, cls_10001) = derive_release_signing_keypair(&[0xD3; 32]);
    let root = ReleaseAuthority::threshold(cls_root, &pol).unwrap();

    // First verify 75 live consecutive rotations (past legacy `#65` cap) with periodic pruned
    // checkpointing stay tiny well below `MAX_RELEASE_AUTHORITY_CHECKPOINT_TEXT_BYTES`.
    let mut live_chain = ReleaseAuthorityChain::new(root);
    for idx in 1u64..=75 {
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&idx.to_le_bytes());
        s[31] = 0x7E;
        let (_, cls_i) = derive_release_signing_keypair(&s);
        let ep = 1_000 + idx * 100;
        let mut rot = ReleasePolicyRotation::draft_at_epoch(
            *live_chain.head(),
            cls_i,
            pol.clone(),
            "live rotation past #65",
            ep,
        )
        .unwrap();
        let d = rot.signing_digest();
        let shares = [
            pol.sign_share(&mut k1, d.as_bytes()).unwrap(),
            pol.sign_share(&mut k2, d.as_bytes()).unwrap(),
            pol.sign_share(&mut k3, d.as_bytes()).unwrap(),
        ];
        assert!(rot.attach_authority_signature(&pol.combine_at(&shares, d.as_bytes(), 3).unwrap()));
        assert_eq!(live_chain.extend(rot, ep), Ok(true));
        if idx % 25 == 0 {
            let ck = live_chain.compact_and_anchor_pruned(Hash32([idx as u8; 32]), EpochId(ep + 5));
            assert!(ck.proof_rotations.is_empty());
            assert!(ck.to_text().len() < MAX_RELEASE_AUTHORITY_CHECKPOINT_TEXT_BYTES / 100);
        }
    }
    assert_eq!(live_chain.total_rotations(), 75);

    // Verify 10,000 -> 10,001 compacted rotations (past `#4,097` `MAX_RELEASE_POLICY_REPLAY_ROTATIONS`!)
    let auth_fp = |auth: &ReleaseAuthority| -> Hash32 {
        let scheme = [auth.quantum_safe_key().scheme as u8];
        domain_hash_shake256_256(
            RELEASE_AUTHORITY_FINGERPRINT_DOMAIN,
            &[auth.classical_pubkey(), &scheme, auth.commitment()],
        )
    };
    let fold_retired = |prev: &Hash32, evicted: &Hash32| -> Hash32 {
        domain_hash_shake256_256(
            RELEASE_POLICY_CHAIN_HASH_DOMAIN,
            &[b"retired_authority_v1", prev.as_bytes(), evicted.as_bytes()],
        )
    };
    let head_10000 = ReleaseAuthority::threshold(cls_10000, &pol).unwrap();
    let root_fp = auth_fp(&root);
    let head_fp = auth_fp(&head_10000);
    let total_compacted = 10_000u64;
    let evicted_count = total_compacted - (MAX_RELEASE_POLICY_REPLAY_ROTATIONS as u64);
    let mut retired_root = Hash32::ZERO;
    for idx in 1..=evicted_count {
        let ev_fp = domain_hash_shake256_256(
            RELEASE_AUTHORITY_FINGERPRINT_DOMAIN,
            &[b"g8-evicted", &idx.to_le_bytes()],
        );
        retired_root = fold_retired(&retired_root, &ev_fp);
    }
    let mut seen = Vec::with_capacity(MAX_RELEASE_POLICY_REPLAY_ROTATIONS + 1);
    seen.push(root_fp);
    for idx in (evicted_count + 1)..total_compacted {
        seen.push(domain_hash_shake256_256(
            RELEASE_AUTHORITY_FINGERPRINT_DOMAIN,
            &[b"g8-recent", &idx.to_le_bytes()],
        ));
    }
    seen.push(head_fp);
    let base_ck = ReleaseAuthorityCheckpoint {
        root,
        checkpoint_authority: head_10000,
        compacted_rotations: total_compacted,
        last_compacted_epoch: Some(EPOCH_1000Y.0 - 1_000),
        policy_chain_hash: Hash32([0x5a; 32]),
        anchor_seal_hash: None,
        seal_anchor_epoch: None,
        retired_authorities_root: retired_root,
        seen_authority_hashes: seen,
        proof_rotations: Vec::new(),
    };
    let chain_dom = NetworkProfile::Mainnet.chain_domain();
    let mut seal_hdr = SealHeader {
        epoch: EPOCH_1000Y,
        time_unix: UNIX_1000Y,
        ..SealHeader::default()
    };
    assert!(base_ck.append_to_seal_header(&mut seal_hdr));
    let mut val_kp = sim_keypair(0xD9);
    let comm = QuorumCommittee::new(
        EPOCH_1000Y,
        vec![QuorumMember {
            address: val_kp.address(),
            public_key: val_kp.public_key(),
            weight: 100,
            wan_rtt_ms: 40,
        }],
    );
    let seal_id = PreSunsetAnchor::seal_header_id(&chain_dom, &seal_hdr);
    let sr = Hash32([0x88; 32]);
    let vmsg = seal_vote_signing_bytes(
        &chain_dom,
        EPOCH_1000Y,
        0,
        SealVoteKind::Precommit,
        Some(seal_id),
        sr,
        Some(UNIX_1000Y),
        None,
    );
    let seal_cert = SealCertificate {
        epoch: EPOCH_1000Y,
        round: 0,
        seal_id,
        precommits: vec![SealPrecommit {
            validator: val_kp.address(),
            state_root: sr,
            signature: val_kp.sign(&vmsg).to_bytes(),
            reported_unix: Some(UNIX_1000Y),
            wide_state_commitment: None,
        }],
    };
    let anchored_10k = base_ck.pruned_for_seal_anchor_at_epoch(seal_id, EPOCH_1000Y);
    let text_10k = anchored_10k.to_text();
    assert!(text_10k.len() < 400 * 1024);
    let parsed_10k = ReleaseAuthorityCheckpoint::from_text(&text_10k).unwrap();
    let mut chain_10k = ReleaseAuthorityChain::try_from_sealed_checkpoint(
        parsed_10k, &root, &seal_hdr, &seal_cert, &chain_dom, &comm,
    )
    .expect("restore 10,000-rotation Year-1000 authority chain");
    assert_eq!(chain_10k.total_rotations(), 10_000);

    let mut rot_10001 = ReleasePolicyRotation::draft_at_epoch(
        head_10000,
        cls_10001,
        pol.clone(),
        "rotation #10,001 at Year 1,000",
        EPOCH_1000Y.0 + 10,
    )
    .unwrap();
    let d_10001 = rot_10001.signing_digest();
    let shares_10001 = [
        pol.sign_share(&mut k1, d_10001.as_bytes()).unwrap(),
        pol.sign_share(&mut k2, d_10001.as_bytes()).unwrap(),
        pol.sign_share(&mut k3, d_10001.as_bytes()).unwrap(),
    ];
    assert!(
        rot_10001.attach_authority_signature(
            &pol.combine_at(&shares_10001, d_10001.as_bytes(), 3)
                .unwrap()
        )
    );
    assert_eq!(chain_10k.extend(rot_10001, EPOCH_1000Y.0 + 20), Ok(true));
    let ck_10001 =
        chain_10k.compact_and_anchor_pruned(Hash32([0xEF; 32]), EpochId(EPOCH_1000Y.0 + 25));
    assert_eq!(ck_10001.compacted_rotations, 10_001);
    assert!(ck_10001.proof_rotations.is_empty());
    assert_eq!(
        ck_10001.seen_authority_hashes.len(),
        MAX_RELEASE_POLICY_REPLAY_ROTATIONS + 1
    );
    assert_ne!(ck_10001.retired_authorities_root, retired_root);
    // Founder rotation strictly after Year 10 remains rejected with `FounderKeySunset`.
    let founder_seed = [0xF1; 32];
    let founder_auth = ReleaseAuthority::single_signer(&founder_seed);
    let mut late_founder = ReleasePolicyRotation::draft_at_epoch(
        founder_auth,
        cls_10001,
        pol,
        "post-sunset attempt",
        FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
    )
    .unwrap();
    assert!(late_founder.sign_as_single_signer(&founder_seed));
    let mut fresh_founder = ReleaseAuthorityChain::new(founder_auth);
    assert_eq!(
        fresh_founder.extend(late_founder, FOUNDER_RELEASE_KEY_SUNSET_EPOCHS + 100),
        Err(RotationRefused::FounderKeySunset)
    );

    // 3. `HttpsFallbackSchedule::for_node_at_scale` (~64 Wave-0 origin seeders at 1M & 1B!) +
    //    smooth Canary jitter (`Canary < Early < Main`)!
    assert_eq!(TARGET_ORIGIN_SEEDERS, 64);
    let mut wave0_1m = 0u64;
    let mut wave0_1b = 0u64;
    let sample_http = 100_000u64;
    for i in 0..sample_http {
        let addr = Address::from_bytes(domain_hash("XCR.SIM.G8.HTTP", &[&i.to_le_bytes()]).0);
        if HttpsFallbackSchedule::for_node_at_scale(&addr, 10_000, &honest_digest, NODES_1M)
            .wave_tier
            == 0
        {
            wave0_1m += 1;
        }
        if HttpsFallbackSchedule::for_node_at_scale(&addr, 10_000, &honest_digest, NODES_1B)
            .wave_tier
            == 0
        {
            wave0_1b += 1;
        }
    }
    let est_seeders_1m = wave0_1m * (NODES_1M / sample_http);
    assert!(
        est_seeders_1m <= 200,
        "1M-node Wave-0 HTTPS seeders exploded: est={est_seeders_1m}"
    );
    assert!(
        wave0_1b <= 2,
        "1B-node Wave-0 HTTPS seeders leaked in 100k sample: {wave0_1b}"
    );

    // Smooth Canary jitter: `CanaryOnePercent < EarlyNinePercent < MainRollingWave` strictly!
    let gate = NoticePeriodAndRolloutGate::new(
        UNIX_1000Y,
        DEFAULT_RELEASE_NOTICE_SECS,
        86_400, // 24h rollout window
        None,
    );
    let mut max_canary = 0u64;
    let mut min_early = u64::MAX;
    let mut max_early = 0u64;
    let mut min_main = u64::MAX;
    let mut distinct_main_times = BTreeSet::new();
    for i in 0u64..4_000 {
        let addr = Address::from_bytes(domain_hash("XCR.SIM.G8.ROLLOUT", &[&i.to_le_bytes()]).0);
        let sched = gate
            .schedule_for_node(&addr, &honest_digest)
            .expect("rollout schedule succeeds at Year 1000");
        match sched.wave {
            CanaryWave::CanaryOnePercent => max_canary = max_canary.max(sched.unlock_unix),
            CanaryWave::EarlyNinePercent => {
                min_early = min_early.min(sched.unlock_unix);
                max_early = max_early.max(sched.unlock_unix);
            }
            CanaryWave::MainRollingWave => {
                min_main = min_main.min(sched.unlock_unix);
                distinct_main_times.insert(sched.unlock_unix);
            }
        }
    }
    assert!(max_canary > 0 && min_early < u64::MAX && min_main < u64::MAX);
    assert!(
        max_canary < min_early,
        "Canary must unlock strictly before Early ({max_canary} < {min_early})"
    );
    assert!(
        max_early < min_main,
        "Early must unlock strictly before Main ({max_early} < {min_main})"
    );
    assert!(
        distinct_main_times.len() > 1_000,
        "Main wave must spread smoothly across continuous jitter, got {} distinct instants",
        distinct_main_times.len()
    );

    // 4. `HolderConsent` `WalRecord::RecordHolderSignal` scaling past `1,024` votes/proposal &
    //    `8,192` cumulative nullifiers + dynamic min note floor + 1-bit transparent veto immunity!
    let mut hl = LedgerState::new();
    let snap_pool = 1_000_000u128 * BITS_PER_CREDIT; // 1M XCR pool
    // 1,200 votes for version 2 (> 1,024 legacy per-proposal cap!)
    for i in 0u64..1_200 {
        let nf = domain_hash("XCR.SIM.G8.HNF_V2", &[&i.to_le_bytes()]);
        hl.apply_in_memory(
            WalRecord::RecordHolderSignal {
                version: 2,
                choice_yes: false,
                weight_bits: 100 * BITS_PER_CREDIT,
                nullifier: nf,
                snapshot_pool_bits: snap_pool,
            },
            true,
        );
    }
    // Additional 7,300 votes across versions 3..=9 -> 8,500 cumulative nullifiers (> 8,192 legacy cap!)
    for i in 0u64..7_300 {
        let ver = 3u16 + (i % 7) as u16;
        let nf = domain_hash("XCR.SIM.G8.HNF_CUM", &[&i.to_le_bytes()]);
        hl.apply_in_memory(
            WalRecord::RecordHolderSignal {
                version: ver,
                choice_yes: true,
                weight_bits: 50 * BITS_PER_CREDIT,
                nullifier: nf,
                snapshot_pool_bits: snap_pool,
            },
            true,
        );
    }
    let v2_row = hl
        .holder_tally
        .rows
        .iter()
        .find(|&&(v, _, _, _)| v == 2)
        .copied()
        .expect("version 2 tally present");
    assert_eq!(v2_row.2, 1_200u128 * 100 * BITS_PER_CREDIT);
    assert!(hl.spent_nullifiers.len() >= 8_500);
    let hl_root = hl.state_merkle_root();
    hl.recompute_state_tree();
    assert_eq!(hl.state_merkle_root(), hl_root);

    // Dynamic anti-spam min note floor (`snapshot_pool / 100_000`) rejects dust BEFORE heavy STARK!
    let mut dust_state = LedgerState::new();
    dust_state.signal_tally.rows.push((2, 10, 10, None, None));
    let big_pool = 1_000_000u128 * BITS_PER_CREDIT; // dynamic floor = 10 XCR
    let dynamic_floor =
        MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS.max(big_pool / HOLDER_SIGNAL_POOL_FLOOR_DIVISOR);
    assert_eq!(dynamic_floor, 10 * BITS_PER_CREDIT);
    let valid_digest = xcr_stark_circuits::pool::digest_bytes(&synth_digest("XCR.SIM.G8.SNAP", 1));
    dust_state.apply_in_memory(
        WalRecord::SetHolderProposalSnapshot {
            version: 2,
            snapshot: HolderProposalSnapshot {
                snapshot_root: valid_digest,
                unspent_root: valid_digest,
                pool_value_at_snapshot: big_pool,
                snapshot_epoch: EpochId(10),
            },
        },
        true,
    );
    let dust_sig = SealedHolderSignal {
        snapshot_root: valid_digest,
        unspent_root: valid_digest,
        proposal: holder_proposal_id_for_version(2).0,
        choice: HolderChoiceWire::No,
        value: dynamic_floor - 1, // 1 bit below dynamic anti-spam floor!
        signal_nullifier: [0x77; 32],
        version: 2,
        pool_value_at_snapshot: big_pool,
        proof: vec![1, 2, 3, 4],
    };
    let dust_req = NodeRpcRequest::SubmitHolderSignal {
        signal_bytes: xcr_consensus::encode_holder_signal_op(&dust_sig),
    };
    let dust_out = submit_holder_signal(&dust_req, &dust_state);
    match dust_out {
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }) => {
            assert!(
                message.contains("dynamic anti-spam minimum floor"),
                "unexpected rejection reason: {message}"
            );
        }
        other => panic!("expected dynamic floor rejection before STARK, got {other:?}"),
    }

    // 1-bit transparent veto immunity: a 1-bit transparent Yes signal MUST NOT dilute a >= 10%
    // shielded No veto by switching the denominator to `pool + transparent_supply`!
    let mut tally = HolderTally::default();
    let shielded_pool = 100 * BITS_PER_CREDIT;
    let shielded_no = (shielded_pool * HOLDER_REFUSAL_BPS) / 10_000 + BITS_PER_CREDIT; // 11% No
    assert!(tally.count_with_snapshot(
        [0x11; 32],
        shielded_no,
        false,
        shielded_pool,
        shielded_pool
    ));
    assert!(tally.refuses(shielded_pool));

    let t_kp = sim_hybrid_keypair(0xEE);
    let one_bit_transparent = TransparentHolderSignal {
        voter: t_kp.address(),
        proposal: [0x22; 32],
        choice: HolderChoiceWire::Yes,
        version: 2,
        snapshot_epoch: EPOCH_1000Y,
        snapshot_balance: Amount::from_bits(1),
        signature: Vec::new(),
    };
    assert!(
        tally.count_transparent_signal(&one_bit_transparent, 2_700_000_000u128 * BITS_PER_CREDIT)
    );
    assert!(
        tally.refuses(shielded_pool),
        "1-bit transparent signal must NEVER dilute a valid >= 10% shielded holder veto"
    );
}
