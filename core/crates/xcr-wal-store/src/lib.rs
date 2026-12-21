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

//! Crash-Safe Append-Only **Write-Ahead Log (`XCRWAL02`)** & Materialized Ledger Store.
//!
//! - Every state transition (`Account` registration, `1-RTT` finality settlement, `Epoch` PoNC
//!   payout, `Vault` update, and spent Privacy Pool `nullifier`) is journaled with a 16-byte
//!   domain-separated SHA-256 authentication tag and `sync_data()` (`fsync`).
//! - On startup, `PersistentLedger::open` replays all valid records and automatically truncates
//!   any trailing torn write caused by sudden power loss or OS crash. A damaged record with an
//!   intact one after it is damage in the middle, not a torn write: opening stops with an error
//!   and cuts nothing (`wal_damage`).
//! - Computes a deterministic canonical `state_merkle_root()` across accounts, stealth outputs,
//!   nullifiers, contracts, and supply counters.

#![forbid(unsafe_code)]

pub mod disk_snapshot;
pub mod disk_state_store;
pub mod ledger;
mod ledger_ops;
pub mod ledger_sync;
pub mod pool_merkle_index;
pub mod segmented_seal_chain;
pub mod wal_damage;
pub mod wal_follow;
pub mod wal_frame_io;
pub mod wal_raid6_ecc;

pub use xcr_state::{
    LedgerState, WalStreamSummary, account_spending, archival, cancellable_sends, cosigner_cancel,
    inheritance, ledger_apply, ledger_queries, milestone_pledges, offline_allowances,
    pq_pool_check, radix_merkle, records, recurring_mandates, state_leaves, state_root, trade_keys,
    wal_record,
};

pub use cosigner_cancel::StoredCopilot;
pub use inheritance::{
    CascadingEstateEscrow, DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS, StoredLegacyState,
    TAG_UPSERT_ESTATE_ESCROW, TAG_UPSERT_LEGACY_STATE, estate_escrow_leaf_hash, legacy_leaf_hash,
};
pub use wal_damage::{WalDamage, WalDamageCut, cut_wal_at_damage};
pub use wal_follow::{FollowPoll, WalFollower};
pub use wal_raid6_ecc::{
    SCRUB_MAGIC_V3, SCRUB_SECTOR_BYTES, SCRUB_STRIPE_SECTORS, parity_sidecar_path,
    verify_and_heal_wal_file, write_wal_parity_sidecar, write_wal_parity_sidecar_v3,
};
pub use xcr_state::account_spending::{DailyLimitExceeded, FreeTransferOffSealDay, SealClock};
pub use xcr_state::archival::{
    ArchiveInclusionProof, ArchiveMode, ArchiveRecord, ArchivedAccountLeaf, ArchivedAccountStub,
    ArchivedBatch, ArchivedBatchRoot, DEFAULT_DORMANT_THRESHOLD_EPOCHS, DormantArchiveTree,
    EpochNullifierArchive, MAX_ARCHIVE_BATCH, RevivalError, TAG_ARCHIVE,
};
pub use xcr_state::cancellable_sends::{
    CANCELLABLE_CANCELLED, CANCELLABLE_PENDING, CANCELLABLE_SETTLED, StoredCancellableSend,
};
pub use xcr_state::family::{
    MAX_SPENDS_KEPT_PER_KEY, StoredLimitedKeyLimits, StoredLimitedKeySpend,
};
pub use xcr_state::guardian::StoredGuardianKey;
pub use xcr_state::milestone_pledges::{
    MILESTONE_COMPLETED, MILESTONE_FUNDED, MILESTONE_OPEN, MILESTONE_REFUNDED, MILESTONE_VETOED,
    StoredMilestonePledge,
};
pub use xcr_state::offline_allowances::{
    StoredOfflineAllowance, StoredOfflineClaim, merge_partitioned_allowances,
};
pub use xcr_state::radix_merkle::{
    RadixInclusionProof, RadixMerkleSet, RadixProofStep, smt_branch_hash, smt_leaf_hash,
};
pub use xcr_state::records::*;
pub use xcr_state::recurring_mandates::{PendingMandatePull, StoredRecurringMandate};
pub use xcr_state::snapshot::{
    CLOSED_CONTRACT_RETENTION_SECS, HTLC_PREIMAGE_GRACE_SECS, debited_accounts_of_record,
    debited_accounts_of_records,
};
pub use xcr_state::state_leaves::*;
pub use xcr_state::trade_keys::StoredTradeKey;
pub use xcr_state::undo::{LedgerStage, LedgerUndoLog};
pub use xcr_state::wal_record::*;

mod release_probe;

pub use disk_snapshot::{
    DEFAULT_SNAPSHOT_PAGE_BYTES, DISK_SNAPSHOT_MAGIC, DiskSnapshotHandle, DiskSnapshotHeader,
    StreamingSnapshotReader, StreamingSnapshotWriter, open_streaming_snapshot_reader,
};
pub use disk_state_store::{
    DEFAULT_PARTITION_CACHE_BYTES, DiskMerkleRangePage, DiskRangePage, DiskStateStore,
    DiskStateStoreCacheConfig, DiskStateStoreCacheStats, DiskStateStoreConfig,
    DiskStateStoreLevelStats, DiskStateStoreStats, KV_SST_V2_MAGIC, LevelStats,
    LeveledCompactionConfig, MAX_LSM_LEVELS, MAX_OPEN_SST_FILES, MAX_SCALED_SST_FILE_BYTES,
    StagedSstInfo, TempStagingDiskStateStore, compute_kv_range_merkle_root, state_lock_path,
};
pub use ledger::*;
pub use pool_merkle_index::{EraPoolWitness, POOL_ERA_CAP, POOL_MERKLE_DEPTH};
pub use release_probe::release_probe;
pub use segmented_seal_chain::{
    DEFAULT_SEAL_LRU_ENTRIES, DEFAULT_SEAL_SEGMENT_BYTES, RECURSIVE_ANCHORS_FILE_NAME,
    RECURSIVE_ANCHORS_MAGIC, RecursiveCheckpointAnchorRecord, SEAL_INDEX_FILE_NAME,
    SEAL_INDEX_MAGIC, SealChainIndexEntry, SealChainRangePage, SealChainRecord,
    SealChainRecordKind, SegmentedSealChainConfig, SegmentedSealChainLog, SegmentedSealChainStats,
};
pub use wal_frame_io::*;

#[cfg(test)]
mod edge_case_atomic_tests;
#[cfg(test)]
mod edge_case_heal_tests;
#[cfg(test)]
mod state_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod wal_damage_tests;
#[cfg(test)]
mod wal_writer_tests;
