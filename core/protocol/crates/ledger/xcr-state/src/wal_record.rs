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

//! The write-ahead log record: every state change a node persists, with its tag numbers
//! and its frame.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32, VaultState};

use crate::archival::{ArchiveRecord, ArchivedBatchRoot};
use crate::cancellable_sends::StoredCancellableSend;
use crate::cosigner_cancel::StoredCopilot;
use crate::family::{StoredLimitedKeyLimits, StoredLimitedKeySpend};
use crate::guardian::StoredGuardianKey;
use crate::inheritance::StoredLegacyState;
use crate::milestone_pledges::StoredMilestonePledge;
use crate::offline_allowances::StoredOfflineAllowance;
use crate::records::{
    StoredDeed, StoredDepositFilter, StoredDrop, StoredEndorsement, StoredGroupPledge,
    StoredHeldPayment, StoredHtlc, StoredLiquidityPool, StoredOnchainHandle, StoredOrder,
    StoredPayChannel, StoredPoll, StoredScriptVault, StoredSessionState, StoredToken,
};
use crate::recurring_mandates::StoredRecurringMandate;
use crate::trade_keys::StoredTradeKey;

/// 8-byte binary header identifying a Credits v2 Write-Ahead Log (`u128` 12-decimal amounts,
/// versioned framing, and extended-tag support).
pub const WAL_MAGIC: [u8; 8] = *b"XCRWAL02";

pub const TAG_UPSERT_ACCOUNT: u8 = 1;
pub const TAG_RECORD_FAST_FINALITY: u8 = 2;
pub const TAG_RECORD_EPOCH_SETTLEMENT: u8 = 3;
pub const TAG_UPSERT_VAULT: u8 = 4;
pub const TAG_CLAIM_STEALTH_UTXO: u8 = 5;
pub const TAG_UPSERT_HTLC: u8 = 6;
pub const TAG_UPSERT_PAYCHAN: u8 = 7;
pub const TAG_SETTLE_CHECK: u8 = 8;
pub const TAG_UPSERT_SCRIPT_VAULT: u8 = 9;
pub const TAG_UPSERT_SESSION_STATE: u8 = 10;
pub const TAG_UPSERT_TOKEN: u8 = 11;
pub const TAG_UPSERT_GROUP_PLEDGE: u8 = 12;
pub const TAG_UPSERT_ORDER_BOOK: u8 = 13;
pub const TAG_UPSERT_HANDLE: u8 = 14;
pub const TAG_UPSERT_LANE_OR_BUNDLE: u8 = 15;
pub const TAG_UPSERT_DEED_OR_ENDORSEMENT: u8 = 16;
pub const TAG_UPSERT_GOV_OR_SHIELD: u8 = 17;
/// Retired: was `UpsertShieldedPool`, the original RingCT shielded pool, removed before mainnet
/// genesis. Never reused (`docs/UPGRADES.md` §8); a WAL holding one is refused
/// ([`is_retired_wal_tag`]).
pub const TAG_RETIRED_SHIELDED_POOL: u8 = 18;
pub const TAG_UPSERT_LIQUIDITY_POOL: u8 = 19;
pub const TAG_UPSERT_PRICE_OR_FREE_TRANSFER: u8 = 20;
pub const TAG_UPSERT_HELD_FUNDS_OR_BURN: u8 = 21;
pub const TAG_UPSERT_RESTRICTED_KEY: u8 = 22;
pub const TAG_PUBLISH_KEY_BUNDLE: u8 = 23;
pub const TAG_UPSERT_PQ_POOL: u8 = 24;
pub const TAG_RECORD_SPENT_NULLIFIERS: u8 = 25;
// Phase 2 features take tags from their own blocks, so branches never collide.
pub const TAG_UPSERT_CANCELLABLE_SEND: u8 = 44;
/// WAL record tag for [`WalRecord::UpsertVaultState`] (full `VaultState` including `pending` withdrawals).
pub const TAG_UPSERT_VAULT_STATE: u8 = 46;
pub const TAG_KEEP_STEALTH_REMAINDER: u8 = 48;
/// WAL record tag for [`WalRecord::UpsertTradeKey`] (`trade_keys`).
pub const TAG_UPSERT_TRADE_KEY: u8 = 49;
/// WAL record tag for [`WalRecord::OpenSeal`].
pub const TAG_OPEN_SEAL: u8 = 54;
/// WAL record tag for [`WalRecord::ReleaseHandle`].
pub const TAG_RELEASE_HANDLE: u8 = 55;
// `TAG_UPSERT_ESTATE_ESCROW = 56` is in `legacy_splits`.
// `TAG_SET_KEY_RECORD = 57` is in `key_records`.
/// WAL record tag for [`WalRecord::SetTrailingFeeEms`] (`docs/SUPPLY_MANAGEMENT.md` §2, `docs/SELF_REGULATION.md` `SR-01`/`SR-07`).
pub const TAG_SET_TRAILING_FEE_EMS: u8 = 58;
/// WAL record tag for [`WalRecord::SetPqPoolFastState`].
pub const TAG_SET_PQ_POOL_FAST_STATE: u8 = 61;
/// WAL record tag for [`WalRecord::SetSignalTally`].
pub const TAG_SET_SIGNAL_TALLY: u8 = 62;
/// WAL record tag for [`WalRecord::SetHolderTally`] (`docs/UPGRADES.md` §12).
pub const TAG_SET_HOLDER_TALLY: u8 = 63;
/// WAL record tag for [`WalRecord::UpsertRecurringMandate`] (`IFR-18`).
/// Tag 63 is the frozen holder-consent tally, so this record takes the next tag.
pub const TAG_UPSERT_RECURRING_MANDATE: u8 = 64;
/// WAL record tag for [`WalRecord::SetWorkRate`] (`CLAIM-SAFE-06`, `CLAIM-SAFE-24`).
pub const TAG_SET_WORK_RATE: u8 = 65;
/// WAL record tag for [`WalRecord::SetForwardingPhi`] (`CLAIM-MINE-02`).
pub const TAG_SET_FORWARDING_PHI: u8 = 66;
/// WAL record tag for [`WalRecord::SnapshotPqPool`] (snapshot-restore-only shielded pool state).
pub const TAG_SNAPSHOT_PQ_POOL: u8 = 67;
/// WAL record tag for [`WalRecord::RecordPayoutRoot`] (32-byte epoch payout commitment).
pub const TAG_RECORD_PAYOUT_ROOT: u8 = 68;
/// WAL record tag for [`WalRecord::RecordArchivedBatchRoot`] (root-only cold-archive batch).
pub const TAG_RECORD_ARCHIVED_BATCH_ROOT: u8 = 69;
/// WAL record tag for [`WalRecord::RecordExtensionEntry`] (`S-05` extension rollup registry).
pub const TAG_RECORD_EXTENSION_ENTRY: u8 = 70;
/// WAL record tag for [`WalRecord::RecordHolderTallyRoot`] (compact holder-tally commitment).
pub const TAG_RECORD_HOLDER_TALLY_ROOT: u8 = 71;
/// WAL record tag for [`WalRecord::UpsertSwapOffer`] (active cross-chain atomic swap offer).
pub const TAG_UPSERT_SWAP_OFFER: u8 = 72;
/// WAL record tag for [`WalRecord::RemoveSwapOffer`] (remove filled, cancelled, or expired offer).
pub const TAG_REMOVE_SWAP_OFFER: u8 = 73;
/// WAL record tag for [`WalRecord::SetExtensionLocked`] (`S-05` turnstile locked asset balance).
pub const TAG_SET_EXTENSION_LOCKED: u8 = 74;
/// WAL record tag for [`WalRecord::SetPqPoolMeta`] (`[E-05]` decoupled pool note metadata,
/// parallel 384-bit backup root, retired era roots, and revival nullifiers).
pub const TAG_SET_PQ_POOL_META: u8 = 75;
/// WAL record tag for [`WalRecord::UpsertLiquidityPoolV2`] (`[E-07]` curve-aware AMM pools
/// supporting `PoolCurve::StableSwap { amp }`).
pub const TAG_UPSERT_LIQUIDITY_POOL_V2: u8 = 76;
/// WAL record tag for [`WalRecord::SetStateBondLock`] (`[C-01]` exact locked state-rent bond).
pub const TAG_SET_STATE_BOND_LOCK: u8 = 77;
/// WAL record tag for [`WalRecord::SetCompactedLegacies`] (`[C-06]` settled-legacy compaction root).
pub const TAG_SET_COMPACTED_LEGACIES: u8 = 78;
/// Maximum items per list in a single [`WalRecord::SetPqPoolMeta`] frame.
pub const MAX_PQ_POOL_META_ITEMS: usize = 2_048;
/// Maximum number of active cross-chain atomic swap offers retained in `LedgerState::swap_offers`.
pub const MAX_SWAP_OFFERS: usize = 4_096;
/// Most signalled deployments one [`WalRecord::SetSignalTally`] may carry.
pub const MAX_SIGNAL_TALLY_ROWS: usize = 64;
/// Most deployments one [`WalRecord::SetHolderTally`] may carry.
pub const MAX_HOLDER_TALLY_ROWS: usize = 64;
/// Most signal nullifiers one [`WalRecord::SetHolderTally`] may carry across all rows.
pub const MAX_HOLDER_TALLY_NULLIFIERS: usize = 8_192;
/// Most anchors [`WalRecord::SetPqPoolFastState`] may carry.
pub const MAX_PQ_POOL_ANCHORS: usize = 64;
/// Most frozen rows (a nullifier and one competing spend) [`WalRecord::SetPqPoolFastState`]
/// may carry.
pub const MAX_PQ_POOL_FROZEN_ROWS: usize = 8_192;
// A new tag goes after the last one; extend `is_known_wal_tag` to cover it.
/// Most nullifiers in one `RecordSpentNullifiers` record (64 KiB).
pub const MAX_NULLIFIERS_PER_RECORD: usize = 2_048;
/// Largest encoded note in a pool record.
pub const MAX_PQ_NOTE_BYTES: usize = 4096;
/// Maximum items decoded for variable-length WAL update slices (`orders`, `assets`, `accounts`, etc.).
pub const MAX_WAL_COLLECTION_ITEMS: usize = 65_536;

/// Atomic journal entry persisted inside `XCRWAL01`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalRecord {
    /// Publishes a hybrid account's full key bundle (`docs/QUANTUM_READINESS.md` D4), recorded the
    /// first time the account spends. Applied only if it matches the commitment in the account's
    /// stored `PublicKey`; never replaces a bundle already on record.
    PublishKeyBundle {
        address: Address,
        bundle: HybridKeyBundle,
    },
    UpsertAccount {
        address: Address,
        public_key: PublicKey,
        state: AccountState,
    },
    RecordFastFinality {
        tx_id: Hash32,
        sender: Address,
        new_nonce: u64,
        new_balance: Amount,
        new_daily_spent: Amount,
        day_index: u64,
        recipient_stealth: Address,
        stealth_amount: Amount,
        fee_worker: Amount,
        fee_burned: Amount,
        nullifier: Option<Hash32>,
        /// The epoch the payment was certified in. The payment shows its sender alive at
        /// that epoch, whenever a node applies it.
        epoch: EpochId,
    },
    /// Starts applying a seal: the operations and payouts recorded after it, up to the next
    /// one, run at this seal's epoch and time (`TAG_OPEN_SEAL = 54`). An Account an operation
    /// spends from is charged against its daily limit on the seal's day, and shown alive at the
    /// seal's epoch, whatever the node's own clock says (`docs/CONSENSUS_PONC.md` §4.2.4).
    OpenSeal { epoch: EpochId, time_unix: u64 },
    /// What the seal of `epoch` shows for the release handover (`release_handover`, tag 59):
    /// the fees it settled and each share author's verified weight, one entry per author.
    /// Written only on a network whose rules record the handover.
    RecordSealCompute {
        epoch: EpochId,
        settled_fees: Amount,
        authors: Vec<(Address, u64)>,
    },
    /// The release handover state, as compaction and catch-up sync carry it (tag 60): the
    /// summary, and part of the day's compute (`ReleaseHandoverState::snapshot_records`).
    RestoreReleaseHandover {
        summary: crate::release_handover::HandoverSummary,
        day_compute: Vec<(Address, u64)>,
    },
    /// The pool fast path's state after a seal (`TAG_SET_PQ_POOL_FAST_STATE = 61`,
    /// `docs/CONSENSUS_PONC.md` §4.3.1): it replaces [`crate::PqPoolFastState`] whole.
    SetPqPoolFastState {
        /// The note-tree root after each of the last seals, oldest first.
        anchors: Vec<Hash32>,
        /// `(nullifier key, epoch frozen in, competing transaction id)`, sorted.
        frozen: Vec<(Hash32, EpochId, Hash32)>,
    },
    /// The upgrade-signalling tally after a seal (`TAG_SET_SIGNAL_TALLY = 62`,
    /// `docs/UPGRADES.md` §3). It replaces [`crate::SignalTallyState`] whole. Written only once
    /// a signalling window has begun, so a release with no signalled deployment leaves the
    /// ledger unchanged. `rows` is `(version, yes weight, total weight, activation epoch if
    /// locked in, basis points if the window failed)`.
    #[allow(clippy::type_complexity)]
    SetSignalTally {
        last_epoch: Option<EpochId>,
        rows: Vec<(u16, u128, u128, Option<u64>, Option<u64>)>,
    },
    /// Holder-consent tallies after a seal (`TAG_SET_HOLDER_TALLY = 63`, `docs/UPGRADES.md` §12).
    /// `rows` is `(version, yes, no, pool_value_at_snapshot)`; `nullifiers` is
    /// `(version, signal_nullifier)` pairs so a note signals once per proposal across restarts.
    SetHolderTally {
        rows: Vec<(u16, u128, u128, u128)>,
        nullifiers: Vec<(u16, Hash32)>,
    },
    /// The 1-year settled-fee moving sum (`A`) and bounded unreplenished 25-year archived Account
    /// balance after an epoch seal (`TAG_SET_TRAILING_FEE_EMS = 58`, `docs/SUPPLY_MANAGEMENT.md` §2,
    /// `docs/SELF_REGULATION.md` `SR-01` & `SR-07`).
    SetTrailingFeeEms {
        trailing_fee_ems_bits: u128,
        unreplenished_archived_bits: u128,
    },
    RecordEpochSettlement {
        epoch: EpochId,
        minted_emission: Amount,
        worker_fees: Amount,
        burned_fees: Amount,
        payouts: Vec<(Address, Amount)>,
    },
    UpsertVault {
        owner: Address,
        timelock_ms: u64,
        balance: Amount,
        guardian_threshold: u8,
        pq_guardian_root: Hash32,
    },
    ClaimStealthUtxo {
        tx_id: Hash32,
        one_time_address: Address,
        claimant_account: Address,
        new_account_balance: Amount,
        fee_burned: Amount,
        claim_nullifier: Hash32,
    },
    /// What is left in a stealth output after a claim that took only part of it
    /// (`TAG_KEEP_STEALTH_REMAINDER = 48`). A claim empties the output; when a seal reserved
    /// less than the output held, this record puts the difference back.
    KeepStealthRemainder {
        one_time_address: Address,
        amount: Amount,
    },
    UpsertHtlc {
        htlc: StoredHtlc,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertPayChan {
        channel: StoredPayChannel,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    SettleCheck {
        check_id: Hash32,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        /// A payee with no Account is given one here, holding what the cheque pays, in the same
        /// record that takes the drawer's money: cashing a cheque is one record, whole or not
        /// at all.
        auto_onboard_account: Option<(Address, PublicKey, AccountState)>,
    },
    UpsertScriptVault {
        vault: StoredScriptVault,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertSessionState {
        tx_id: Hash32,
        state: StoredSessionState,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertToken {
        tx_id: Hash32,
        asset: Option<StoredToken>,
        balance_updates: Vec<(Address, Hash32, u64)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertGroupPledge {
        tx_id: Hash32,
        group_pledge: StoredGroupPledge,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertOrderBook {
        tx_id: Hash32,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertHandle {
        tx_id: Hash32,
        handle: StoredOnchainHandle,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// Returns `@name.xcr` to the open namespace: released by its owner (who pays the fee in
    /// `account_updates`), or freed at a seal because its wallet was empty and dormant
    /// (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
    ReleaseHandle {
        tx_id: Hash32,
        name: String,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertLaneOrBundle {
        tx_id: Hash32,
        lane_update: Option<(Address, u32, u64)>,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertDeedOrEndorsement {
        tx_id: Hash32,
        deed: Option<StoredDeed>,
        endorsement: Option<StoredEndorsement>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertGovOrShield {
        tx_id: Hash32,
        poll: Option<StoredPoll>,
        delegate_update: Option<(Address, Address)>,
        shield: Option<StoredDepositFilter>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertLiquidityPool {
        tx_id: Hash32,
        pool: Option<StoredLiquidityPool>,
        lp_updates: Vec<(Address, Hash32, u64)>,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertPriceOrFreeTransfer {
        tx_id: Hash32,
        oracle_report: Option<(String, Address, u64, u64)>,
        free_slot: Option<(Address, u64, u8)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertHeldFundsOrBurn {
        tx_id: Hash32,
        held_payment: Option<StoredHeldPayment>,
        drop_entry: Option<StoredDrop>,
        auto_onboard_account: Option<(Address, PublicKey, AccountState)>,
        asset_supply_update: Option<(Hash32, u64)>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        account_updates: Vec<(Address, Amount)>,
        total_burned_delta: Amount,
    },
    UpsertRestrictedKey {
        tx_id: Hash32,
        /// `(owner, key, role, bind id)`: the bind id is the id of the bind that puts the key
        /// in force, the bind generation each use of the key signs.
        proxy_bind: Option<(Address, PublicKey, u8, Hash32)>,
        poll: Option<StoredPoll>,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// A trade-only restricted key bound with its limits, or an order it placed
    /// (`TAG_UPSERT_TRADE_KEY = 49`, `trade_keys`). `key` is the key with its band and its
    /// daily usage after the change; an order's record also carries the order and what it
    /// moved. The key is recorded as bound in the trade-only role.
    UpsertTradeKey {
        tx_id: Hash32,
        key: StoredTradeKey,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// A quantum-safe (STARK) shielded pool transaction (`docs/QUANTUM_READINESS.md` item 14), or a
    /// compaction chunk of the pool's state. `nullifiers` are already keyed with
    /// [`pq_nullifier_key`]; `notes` are encoded encrypted notes; `roots` are new valid anchors.
    UpsertPqPool {
        tx_id: Hash32,
        nullifiers: Vec<Hash32>,
        notes: Vec<Vec<u8>>,
        roots: Vec<Hash32>,
        /// The note tree's frontier after this record (empty: unchanged).
        frontier: Vec<u8>,
        new_pool_balance: Amount,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// Marks nullifiers spent and changes nothing else. Catch-up import uses it for spent
    /// nullifiers that no imported payment record carries (private-pool spends, for example),
    /// which were otherwise dropped from the rewritten log.
    RecordSpentNullifiers { nullifiers: Vec<Hash32> },
    /// An offline allowance after a change (opened, a payment handed in, closed), with the
    /// balance changes that came with it (`offline_allowances`, tag 36).
    UpsertOfflineAllowance {
        tx_id: Hash32,
        allowance: StoredOfflineAllowance,
        auto_onboard_account: Option<(Address, PublicKey, AccountState)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// An account's registered vault guardian key (tag 32, `guardian_and_family`).
    UpsertGuardianKey {
        tx_id: Hash32,
        key: StoredGuardianKey,
    },
    /// An owner's change to a limited key's cap and end date (tag 33).
    UpsertLimitedKeyLimits {
        tx_id: Hash32,
        limits: StoredLimitedKeyLimits,
    },
    /// A note of one limited-key payment, for its owner to see (tag 34). Not part of the state
    /// root.
    LimitedKeySpendNote(StoredLimitedKeySpend),
    /// A cancellable send created, cancelled or settled ([`StoredCancellableSend`]).
    UpsertCancellableSend {
        tx_id: Hash32,
        send: StoredCancellableSend,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// Heartbeat Legacy Split state created, updated, claimed, or finalized (`TAG_UPSERT_LEGACY_STATE = 45`).
    /// An owner's co-pilot record after a registration, with the fee the owner paid for it
    /// (`cancel_copilots`, tag 51).
    UpsertCopilot {
        tx_id: Hash32,
        copilot: StoredCopilot,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// A milestone pledge after a change: created, joined, a tranche released, a veto cast or
    /// withdrawn, or a refund paid (`milestone_pledges`, tag 53). `pledge` is the whole pledge
    /// after the change.
    UpsertMilestonePledge {
        tx_id: Hash32,
        pledge: StoredMilestonePledge,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertLegacyState {
        owner: Address,
        state: StoredLegacyState,
    },
    /// A distributed estate's heirs' claim window: opened when the estate is first paid out,
    /// updated as it pays into heirs' stealth outputs, and closed when unclaimed shares go to
    /// the heirs who claimed (`TAG_UPSERT_ESTATE_ESCROW = 56`, `docs/LONG_TERM_SUSTAINABILITY.md`
    /// #19).
    UpsertEstateEscrow {
        owner: Address,
        escrow: crate::inheritance::CascadingEstateEscrow,
    },
    /// An account's key record: set by a key change or an escape-key registration, and by
    /// compaction and catch-up sync (no `tx_id`). Applying it also gives the account's Account
    /// the record's key and commitment, drops a key bundle that is not the active key's, and
    /// rewrites the key named by the account's handles (`key_records`,
    /// `TAG_SET_KEY_RECORD = 57`, `docs/KEY_ROTATION_PLAN.md`). Written only once a signalled
    /// upgrade has switched key rotation on.
    SetKeyRecord {
        tx_id: Option<Hash32>,
        address: Address,
        record: xcr_contracts::key_rotation::KeyRecord,
        fee_burned: Amount,
        account_updates: Vec<(Address, Amount)>,
    },
    /// Full `Savings Vault` transition including `next_withdrawal_id`, queued `pending`
    /// withdrawals, optional `tx_id`, `Account` balance updates, and burned fee (`TAG_UPSERT_VAULT_STATE = 46`).
    UpsertVaultState {
        tx_id: Option<Hash32>,
        owner: Address,
        vault: VaultState,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// Dormant accounts moved to the cold archive, one revived from it, or the archive's whole
    /// state for compaction and sync (`TAG_ARCHIVE = 47`, `archival`).
    Archive(ArchiveRecord),
    /// A recurring pull mandate created, pulled, undone, settled or cancelled
    /// (`TAG_UPSERT_RECURRING_MANDATE = 64`, `recurring_mandates`).
    UpsertRecurringMandate {
        tx_id: Hash32,
        mandate: StoredRecurringMandate,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// Verified-work-per-credit EMA and last epoch verified work / distributed bits counters
    /// (`TAG_SET_WORK_RATE = 65`, `CLAIM-SAFE-06`, `CLAIM-SAFE-24`).
    SetWorkRate {
        work_per_credit_micros_ema: u64,
        last_verified_work: u64,
        last_distributed_bits: u128,
    },
    /// Canonical 44-byte `ForwardingPhi::to_bytes()` payload (`TAG_SET_FORWARDING_PHI = 66`,
    /// `CLAIM-MINE-02`).
    SetForwardingPhi {
        /// Canonical 44-byte `ForwardingPhi::to_bytes()` payload (`xcr-ponc::FORWARDING_PHI_BYTES`).
        phi_bytes: [u8; 44],
    },
    /// Snapshot-restore-only shielded pool state (`TAG_SNAPSHOT_PQ_POOL = 67`).
    ///
    /// Never accepted during normal WAL replay (`apply_in_memory` / `check_pq_pool_record`); only
    /// accepted during explicit snapshot restoration (`LedgerState::apply_snapshot_record`).
    SnapshotPqPool {
        nullifiers: Vec<Hash32>,
        notes: Vec<Vec<u8>>,
        roots: Vec<Hash32>,
        frontier: Vec<u8>,
        pool_balance: Amount,
    },
    /// Compact 32-byte commitment to an epoch's payout distribution (`TAG_RECORD_PAYOUT_ROOT = 68`).
    RecordPayoutRoot {
        payouts_root: Hash32,
        payout_count: u64,
        total_bits: u128,
        epoch: EpochId,
    },
    /// Root-only cold-archive batch root (`TAG_RECORD_ARCHIVED_BATCH_ROOT = 69`, `T-02`).
    RecordArchivedBatchRoot { batch: ArchivedBatchRoot },
    /// Registered or updated extension rollup entry (`TAG_RECORD_EXTENSION_ENTRY = 70`, `S-05`).
    RecordExtensionEntry { entry: ExtensionRegistryEntry },
    /// Compact 32-byte commitment to a holder-consent tally snapshot (`TAG_RECORD_HOLDER_TALLY_ROOT = 71`).
    RecordHolderTallyRoot {
        root: Hash32,
        row_count: u64,
        nullifier_count: u64,
        epoch: EpochId,
    },
    /// Inserts or updates an active cross-chain atomic swap offer (`TAG_UPSERT_SWAP_OFFER = 72`).
    UpsertSwapOffer { offer: AtomicSwapOffer },
    /// Removes an active cross-chain atomic swap offer by `offer_id` (`TAG_REMOVE_SWAP_OFFER = 73`).
    RemoveSwapOffer { offer_id: Hash32 },
    /// Sets an extension rollup's locked turnstile asset balance (`TAG_SET_EXTENSION_LOCKED = 74`, `S-05`).
    SetExtensionLocked {
        extension_id: Hash32,
        asset_id: Hash32,
        amount: Amount,
    },
    /// Decoupled shielded-pool consensus metadata & retired-era revival state
    /// (`TAG_SET_PQ_POOL_META = 75`, `[E-05]`).
    SetPqPoolMeta {
        total_notes: u64,
        active_era: u32,
        note_acc: Hash32,
        backup_root_384: [u8; 48],
        retired_era_note_roots: Vec<(u32, Hash32)>,
        retired_era_nullifier_roots: Vec<(u32, Hash32)>,
        revival_nullifiers: Vec<Hash32>,
    },
    /// Curve-aware Layer-1 liquidity pool update (`ConstantProduct` or `StableSwap { amp }`,
    /// `TAG_UPSERT_LIQUIDITY_POOL_V2 = 76`, `[E-07]`).
    UpsertLiquidityPoolV2 {
        tx_id: Hash32,
        pool: Option<StoredLiquidityPool>,
        lp_updates: Vec<(Address, Hash32, u64)>,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// Records or releases an exact state-rent bond lock for `object_id` (`locked_bond_bits = 0`
    /// releases, `TAG_SET_STATE_BOND_LOCK = 77`, `[C-01]`).
    SetStateBondLock {
        object_id: Hash32,
        locked_bond_bits: u128,
    },
    /// Sets the compact settled-legacy rolling root and count (`TAG_SET_COMPACTED_LEGACIES = 78`,
    /// `[C-06]`).
    SetCompactedLegacies {
        compacted_root: Hash32,
        compacted_count: u64,
    },
}

impl WalRecord {
    /// `tag ‖ payload`, for carrying a record outside the WAL (catch-up sync).
    pub fn to_tagged_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8];
        out[0] = self.encode_payload_into(&mut out);
        // Debug builds (and so every test run) check that the encoder and decoder
        // agree: anything the decoder accepts must come back unchanged
        // (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.2). Deliberately invalid values, which
        // tests encode to check they are refused, are skipped.
        #[cfg(debug_assertions)]
        if let Some(back) = Self::from_tagged_bytes(&out) {
            assert_eq!(&back, self, "WalRecord encoder and decoder disagree");
        }
        out
    }

    /// Parses [`WalRecord::to_tagged_bytes`].
    pub fn from_tagged_bytes(bytes: &[u8]) -> Option<Self> {
        Self::decode(*bytes.first()?, &bytes[1..])
    }

    /// `version ‖ tag ‖ payload` (`XCRWAL02` versioned record framing).
    pub fn to_versioned_tagged_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.payload_size_hint());
        out.push(crate::wal_header::WAL_RECORD_VERSION);
        out.push(0);
        out[1] = self.encode_payload_into(&mut out);
        out
    }

    /// Parses [`WalRecord::to_versioned_tagged_bytes`], rejecting unknown record versions or
    /// unimplemented extended tags (`0xFF`).
    pub fn from_versioned_tagged_bytes(bytes: &[u8]) -> Option<Self> {
        let &version = bytes.first()?;
        if version != crate::wal_header::WAL_RECORD_VERSION {
            return None;
        }
        let &tag = bytes.get(1)?;
        if tag == crate::wal_header::TAG_EXTENDED {
            return None;
        }
        Self::decode(tag, &bytes[2..])
    }
}

impl WalRecord {
    /// The Account balances this record sets outright, each as `(address, new balance)`.
    pub fn account_updates(&self) -> &[(Address, Amount)] {
        match self {
            Self::UpsertHtlc {
                account_updates, ..
            }
            | Self::UpsertPayChan {
                account_updates, ..
            }
            | Self::SettleCheck {
                account_updates, ..
            }
            | Self::UpsertScriptVault {
                account_updates, ..
            }
            | Self::UpsertSessionState {
                account_updates, ..
            }
            | Self::UpsertToken {
                account_updates, ..
            }
            | Self::UpsertGroupPledge {
                account_updates, ..
            }
            | Self::UpsertOrderBook {
                account_updates, ..
            }
            | Self::UpsertHandle {
                account_updates, ..
            }
            | Self::ReleaseHandle {
                account_updates, ..
            }
            | Self::UpsertLaneOrBundle {
                account_updates, ..
            }
            | Self::UpsertDeedOrEndorsement {
                account_updates, ..
            }
            | Self::UpsertGovOrShield {
                account_updates, ..
            }
            | Self::UpsertLiquidityPool {
                account_updates, ..
            }
            | Self::UpsertLiquidityPoolV2 {
                account_updates, ..
            }
            | Self::UpsertPriceOrFreeTransfer {
                account_updates, ..
            }
            | Self::UpsertHeldFundsOrBurn {
                account_updates, ..
            }
            | Self::UpsertRestrictedKey {
                account_updates, ..
            }
            | Self::UpsertTradeKey {
                account_updates, ..
            }
            | Self::UpsertPqPool {
                account_updates, ..
            }
            | Self::UpsertOfflineAllowance {
                account_updates, ..
            }
            | Self::UpsertCancellableSend {
                account_updates, ..
            }
            | Self::UpsertCopilot {
                account_updates, ..
            }
            | Self::UpsertMilestonePledge {
                account_updates, ..
            }
            | Self::UpsertRecurringMandate {
                account_updates, ..
            }
            | Self::UpsertVaultState {
                account_updates, ..
            }
            | Self::SetKeyRecord {
                account_updates, ..
            } => account_updates,
            _ => &[],
        }
    }
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `TAG_UPSERT_ACCOUNT` (docs/NAMING_MIGRATION.md)"
)]
pub const TAG_UPSERT_POCKET: u8 = TAG_UPSERT_ACCOUNT;
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `TAG_UPSERT_HELD_FUNDS_OR_BURN` (docs/NAMING_MIGRATION.md)"
)]
pub const TAG_UPSERT_HELD_GIFT_OR_BURN: u8 = TAG_UPSERT_HELD_FUNDS_OR_BURN;
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `TAG_SET_TRAILING_FEE_EMS` (docs/NAMING_MIGRATION.md)"
)]
pub const TAG_SET_FEE_YEAR: u8 = TAG_SET_TRAILING_FEE_EMS;
#[allow(dead_code, clippy::too_many_arguments)]
impl WalRecord {
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `account_updates` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn pocket_updates(&self) -> &[(Address, Amount)] {
        Self::account_updates(self)
    }
}
// xcr-rename: keep-end
