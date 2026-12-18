// Frozen. A change here breaks the network.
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

#![forbid(unsafe_code)]
//! Rolling Compute-Elected Quorum, **1-RTT Single-Owner Fast Path (~150–250 ms)**,
//! **3-Round Uncertified Pipelined BFT DAG (~450 ms)**, and the sealed **work-per-credit
//! rate** (`WorkPerCreditEma`).

pub mod bft_median_clock;
pub mod btc_genesis;
pub mod compute_price;
pub mod epoch_state_machine;
pub mod fee_floor;
pub mod genesis_beacon;
pub mod governance;
pub mod holder_consent;
pub mod rules;
pub mod seal_bft;
pub mod seed_delay_freeze;
pub mod sequential_seed_delay;
pub mod sharding;
pub mod upgrade_weight_freeze;
pub mod vote_batch;
pub mod work_credit;

pub use vote_batch::{
    BatchVote, InclusionProof, MAX_VOTE_BATCH, QuorumCertificate, VerifiedVoteCache, VoteBatch,
    batch_vote_message,
};

pub use btc_genesis::{
    BITCOIN_HEADER_BYTES, BITCOIN_MAINNET_HEADER_RULES, BITCOIN_MAINNET_POW_LIMIT_BITS,
    BITCOIN_MAX_FUTURE_BLOCK_TIME_SECS, BITCOIN_RETARGET_INTERVAL, BITCOIN_TARGET_TIMESPAN_SECS,
    BitcoinCheckpoint, BitcoinGenesisChainProof, BitcoinHeaderRules,
    GENESIS_CHECKPOINT_MIN_LEAD_SECS, GENESIS_CROSSING_CONFIRMATIONS, GenesisCrossing,
    MAINNET_BTC_GENESIS_CHECKPOINT, MAINNET_BTC_GENESIS_CROSSING, MAINNET_BTC_HEADER_MIN_ZERO_BITS,
    MAINNET_CHECKPOINT_MAX_LEAD_SECS, MAINNET_CHECKPOINT_MIN_LEAD_SECS, MAX_GENESIS_CHAIN_HEADERS,
    MIN_GENESIS_CHAIN_HEADERS, bitcoin_block_hash_from_hex, bitcoin_header_bits,
    bitcoin_header_time, bitcoin_next_work_required, bitcoin_sha256d, compact_from_bitcoin_target,
    expand_bitcoin_compact_target, mine_bitcoin_header_for_test, verify_bitcoin_header_pow,
    verify_mainnet_genesis_chain,
};
pub use seal_bft::{
    HandoverCertificate, HandoverSignature, HandoverVote, MAX_PROPOSAL_ROUNDS_AHEAD,
    MAX_SEAL_SIGNATURE_BYTES, SealAction, SealCertificate, SealEngine, SealEquivocation,
    SealPrecommit, SealProposal, SealSafetyState, SealStep, SealTimeouts, SealVote, SealVoteKind,
    VOTE_TAG_V3, seal_handover_message, seal_proposal_message, seal_vote_message,
    seal_vote_signing_bytes,
};

pub use bft_median_clock::{
    ConsensusClock, MAX_CLOCK_STEP_PER_EPOCH_SECS, ValidatorTimeSample, weighted_median_unix,
};
pub use compute_price::hashes_per_credit;
pub use epoch_state_machine::{EpochLifecycleEngine, EpochTransitionReport};
pub use fee_floor::{FEE_FLOOR_MIN_BITS, LOW_UTILISATION_PPT, step_fee_floor};
pub use genesis_beacon::{
    BOOTSTRAP_INTRODUCER_HINTS_MAINNET, BOOTSTRAP_INTRODUCER_HINTS_TESTNET, GenesisStandbyStatus,
    MAINNET_DNS_SEEDS, MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX, MAINNET_SEED_NODES,
    NetworkProfile, PRACTICE_NETWORK_RUN, SEED_NODE_REGIONS, TESTNET_DNS_SEEDS, TESTNET_SEED_NODES,
    VerifiableGenesisBeacon,
};
pub use governance::{
    DEFAULT_ACTIVATION_GRACE_EPOCHS, DEFAULT_SIGNALING_WINDOW_EPOCHS, DEFAULT_ZOMBIE_VERSION_LAG,
    ProposalState, SUPERMAJORITY_COMPUTE_BPS, UpgradeGovernanceEngine, UpgradeProposal,
    effective_governance_weight,
};
pub use holder_consent::{
    HOLDER_REFUSAL_BPS, HOLDER_SIGNAL_OP_DOMAIN, HOLDER_SNAPSHOT_EPOCHS, HolderChoiceWire,
    HolderTally, HolderTallyRow, MAX_HOLDER_SIGNAL_PROOF_BYTES, SealedHolderSignal,
    count_sealed_holder_signal, decode_holder_signal_op, encode_holder_signal_op,
    holder_signal_op_id, holder_snapshot_epoch, holders_refuse,
};
pub use rules::{
    Activation, COMMITTEE_DECODE_BOUND, CancelWindowRules, DEFAULT_FAST_PATH_LANE_CAPACITY,
    DEFAULT_SEAL_LANE_CAPACITY, DEFAULT_SHIELDED_LANE_CAPACITY, HEIR_CLAIM_WINDOW_EPOCHS,
    HandleExpiryRules, KeyRotationRules, LAUNCH_EQUAL_SEAT_EPOCHS, LEGACY_SUPPLY_FLOOR_BPS,
    LegacyWindowRules, MAINNET_GENESIS_CPU_ZERO_BITS, PRACTICE_RULES_V2_EPOCH, ProtocolRules,
    RuleEntry, RuleSchedule, SHIELDED_DEPOSITS_CLOSED, SIGNAL_VERSION_SHIFT, SignalTallyRow,
    SignalledDeploymentStatus, StateHygieneRules, signalled_protocol_version,
};
pub use seed_delay_freeze::{
    PIN_DELAYED_OUTPUT, PIN_PRE_DELAY, SEED_PRE_VDF_DOMAIN, SEED_VDF_STEP_DOMAIN,
    pin_vector as seed_delay_pin_vector, seed_delay_digests_match_pins, undelayed_contrast_digest,
};
pub use sequential_seed_delay::{
    DEFAULT_SEED_VDF_ITERATIONS, SEED_VDF_CHECKPOINT_STRIDE, VdfSeedProof,
    prove_ungrindable_epoch_seed, verify_ungrindable_epoch_seed,
};
pub use sharding::{
    MIN_SAFE_VALIDATORS_PER_SHARD, ShardConfig, ShardSettlementRoot, ShardedFastPathCluster,
    WaveExecutionSummary, assign_validators_to_shards, compute_shard_merkle_root, partition_safe,
};
pub use upgrade_weight_freeze::{
    AUTHORS_TO_HALF, MAINNET_MAX_ZK_WORK_SHARE_BPS, MAX_AUTHOR_SHARE_BPS,
    mainnet_recursive_zk_class_is_capped, pin_vector as upgrade_weight_pin_vector,
};
pub use work_credit::{WorkCreditRecord, WorkPerCreditEma};

use std::collections::{BTreeMap, BTreeSet, HashMap};

use xcr_crypto::{
    HybridKeyBundle, Keypair, PublicKey, Signature, SignatureScheme, SpendSignatureError,
    chain_domain_hash, domain_hash, verify_account_spend,
};
use xcr_ponc::{EpochSettlement, EpochShareDag};
use xcr_primitives::{
    AccountError, AccountState, Address, Amount, ChainDomain, DynamicFeeController, EpochId,
    FeeSplit, Hash32, Transaction, TransactionKind,
};

mod bft_dag;
mod committee;
mod fast_path;
mod signing_digest;

pub use bft_dag::*;
pub use committee::*;
pub use fast_path::*;
pub use signing_digest::*;

mod release_probe;
pub use release_probe::release_probe;

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(
    since = "0.5.8",
    note = "split into `bft_median_clock` and `sequential_seed_delay`"
)]
pub mod consensus_clock {
    pub use super::bft_median_clock::*;
    pub use super::sequential_seed_delay::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(
    since = "0.5.8",
    note = "split into `genesis_beacon` and `epoch_state_machine`"
)]
pub mod lifecycle {
    pub use super::epoch_state_machine::*;
    pub use super::genesis_beacon::*;
}

#[cfg(test)]
mod robustness_tests;
#[cfg(test)]
mod tests;

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(deprecated)]
pub use rules::PRACTICE_SUPPLY_FLOOR_EPOCH;
#[allow(deprecated)]
pub use rules::SUPPLY_FLOOR_BPS;
#[allow(deprecated)]
pub use work_credit::EndogenousThermodynamicIndex;
// xcr-rename: keep-end
