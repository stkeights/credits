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

//! The ledger state every node holds, and builds only by applying records.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_primitives::{Address, Amount, EpochId, Hash32, VaultState};

use crate::archival::{ArchivedAccountStub, ArchivedBatchRoot, RetiredEraRecord};
use crate::cancellable_sends::StoredCancellableSend;
use crate::cosigner_cancel::StoredCopilot;
use crate::family::{StoredLimitedKeyLimits, StoredLimitedKeySpend};
use crate::guardian::StoredGuardianKey;
use crate::inheritance::StoredLegacyState;
use crate::offline_allowances::StoredOfflineAllowance;
use crate::radix_merkle::RadixMerkleSet;
use crate::records::{
    StoredAccount, StoredDeed, StoredDepositFilter, StoredDrop, StoredEndorsement,
    StoredGroupPledge, StoredHeldPayment, StoredHtlc, StoredLiquidityPool, StoredOnchainHandle,
    StoredOrder, StoredPayChannel, StoredPoll, StoredScriptVault, StoredSessionState, StoredToken,
};
use crate::store::{AccountIndexRegistry, KeyBundleLru, MAX_CACHED_KEY_BUNDLES};

use crate::wal_record::MAX_SWAP_OFFERS;

/// Everything a node holds about the ledger: every account and contract, the totals, and the
/// state tree behind its root. Records change it only through [`LedgerState::apply_in_memory`],
/// so every node that applies the same records holds the same state.
#[derive(Clone)]
pub struct LedgerState {
    /// The seal whose operations are being applied ([`WalRecord::OpenSeal`]): the day their
    /// spends are charged to and the epoch they show their owners alive at
    /// (`account_spending`). Not part of the state root: every seal sets it before it is used.
    pub seal_clock: Option<crate::account_spending::SealClock>,
    pub state_tree: RadixMerkleSet,
    pub accounts_total_bits: u128,
    pub stealth_utxos_total_bits: u128,
    pub miner_balances_total_bits: u128,
    pub locked_contracts_total_bits: u128,
    /// Exact locked state-rent bonds per canonical object ID (`[C-01]`), ensuring deletion refunds
    /// can never exceed the originally locked bond even when dynamic bond prices rise.
    pub state_bond_locks: BTreeMap<Hash32, u128>,
    /// Cached sum of [`Self::state_bond_locks`] (also folded into [`Self::locked_contracts_total_bits`]).
    pub state_bonds_total_bits: u128,
    pub open_script_vaults_count: u64,
    pub max_order_seq: u64,
    pub latest_epoch: EpochId,
    /// `true` once at least one `RecordEpochSettlement` has been applied to this state, allowing
    /// genesis epoch `0` to settle on a fresh ledger while strictly rejecting duplicate epoch `0`.
    pub settled_any: bool,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    /// Supply floor in basis points of everything ever issued (`RuleSchedule::legacy_supply_floor_bps`).
    /// `0` means the network has no floor, and settlement burns are applied as they always were.
    /// Not part of the state root: the node copies it from the rule schedule before replay.
    pub legacy_supply_floor_bps: u16,
    /// First epoch at which `legacy_supply_floor_bps` is in force. Earlier settlements keep the
    /// pre-floor rules, so a log from before the floor still replays.
    pub legacy_supply_floor_from_epoch: u64,
    pub accounts: BTreeMap<Address, StoredAccount>,
    /// Uncommitted witness-only cache of published hybrid key bundles (D4), bounded to
    /// [`MAX_CACHED_KEY_BUNDLES`]. Consensus commits only the 32-byte `PublicKey::merkle_root`.
    pub key_bundles: BTreeMap<Address, HybridKeyBundle>,
    /// LRU recency index keeping [`Self::key_bundles`] bounded without altering consensus state.
    pub key_bundle_lru: KeyBundleLru,
    /// Retired no-op legacy account index compatibility stub (`[E-03]`, always empty in consensus).
    pub account_index: AccountIndexRegistry,
    /// Activity-bucketed dormancy expiry index (`(tier, last_touched_epoch, address)`) enabling
    /// `O(k)` proportional archival selection without scanning active accounts (`[S2-CRIT-1]`).
    /// Tiers: `0 = empty (balance == 0)`, `1 = dust (0 < balance < DUST_ACCOUNT_THRESHOLD_BITS)`,
    /// `2 = funded (balance >= DUST_ACCOUNT_THRESHOLD_BITS)`. Query/archival index only (not a
    /// `state_tree` leaf).
    pub dormancy_index: BTreeSet<(u8, u64, Address)>,
    pub stealth_utxos: BTreeMap<Address, Amount>,
    pub miner_balances: BTreeMap<Address, Amount>,
    pub vaults: BTreeMap<Address, VaultState>,
    pub htlcs: BTreeMap<Hash32, StoredHtlc>,
    /// Active cross-chain atomic swap offers, keyed by `offer_id` (bounded to [`MAX_SWAP_OFFERS`]).
    pub swap_offers: BTreeMap<Hash32, AtomicSwapOffer>,
    pub pay_channels: BTreeMap<Hash32, StoredPayChannel>,
    pub script_vaults: BTreeMap<Hash32, StoredScriptVault>,
    pub session_states: BTreeMap<Hash32, StoredSessionState>,
    pub tokens: BTreeMap<Hash32, StoredToken>,
    pub asset_balances: BTreeMap<(Address, Hash32), u64>,
    pub group_pledges: BTreeMap<Hash32, StoredGroupPledge>,
    pub book_orders: BTreeMap<Hash32, StoredOrder>,
    /// Maintained `O(log N)` price-time index of active (open, `remaining_units > 0`) limit orders.
    /// Keyed by `(asset_id, is_bid, sort_price, seq_priority, order_id)` where `sort_price` is
    /// `u128::MAX - price_bits_per_unit` for bids (highest price first) and `price_bits_per_unit`
    /// for asks (lowest price first), so forward range scans yield exact price-time priority
    /// without scanning closed or other-asset orders. Query index only (not a state-root leaf).
    pub open_order_index: BTreeMap<(Hash32, bool, u128, u64, Hash32), ()>,
    pub handles: BTreeMap<String, StoredOnchainHandle>,
    pub lane_nonces: BTreeMap<(Address, u32), u64>,
    pub deeds: BTreeMap<Hash32, StoredDeed>,
    pub endorsements: BTreeMap<Hash32, StoredEndorsement>,
    pub polls: BTreeMap<Hash32, StoredPoll>,
    pub poll_delegations: BTreeMap<Address, Address>,
    pub deposit_filters: BTreeMap<Address, StoredDepositFilter>,
    /// Bounded hot DA window of encrypted shielded-pool notes (capped to
    /// [`crate::ledger_apply::MAX_HOT_POOL_NOTE_CIPHERTEXTS`]; decoupled from consensus
    /// `state_tree` hashing so validator RAM stays `O(1)` across 100B+ historical notes, `[E-05]`).
    pub pq_pool_notes: Vec<Vec<u8>>,
    /// Global note index corresponding to `pq_pool_notes[0]` after sliding-window eviction.
    pub pq_pool_notes_window_start: u64,
    /// Authoritative consensus counter of total shielded-pool notes appended across all eras
    /// (`[E-05]`; never derived from `pq_pool_notes.len()`).
    pub pq_pool_total_notes: u64,
    /// Authoritative active shielded-pool era index advancing deterministically from
    /// [`Self::pq_pool_total_notes`] (`[E-05]`).
    pub pq_pool_active_era: u32,
    /// Compact `O(1)` running commitment over appended pool note ciphertexts (committed in
    /// `state_tree` via [`crate::state_leaves::pq_pool_meta_leaf_hash`] instead of per-note blobs).
    pub pq_pool_note_acc: Hash32,
    /// Parallel `SHAKE256-384` `BackupNoteTree384` root enabling Year-200 Suite `0x03` emergency
    /// exit if Goldilocks / RPO-256 weakens (`[E-05]`, `[E-06]`).
    pub pq_pool_backup_root_384: [u8; 48],
    /// Active spend-anchor roots of the quantum-safe pool: at most
    /// [`crate::ledger_apply::MAX_RECENT_PQ_POOL_ROOTS`] rolling per-tx anchors plus permanent
    /// frozen Era roots.
    pub pq_pool_roots: BTreeSet<Hash32>,
    /// FIFO recency queue bounding rolling per-tx anchors in [`Self::pq_pool_roots`].
    pub pq_pool_recent_roots: VecDeque<Hash32>,
    /// Permanent frozen Era roots retained in [`Self::pq_pool_roots`] across rolling evictions.
    pub pq_pool_frozen_era_roots: BTreeSet<Hash32>,
    /// Total value held by the quantum-safe pool (the turnstile).
    pub pq_pool_balance: Amount,
    /// The note tree's current frontier (encoded `xcr_stark_circuits::pool::NoteFrontier`).
    pub pq_pool_frontier: Vec<u8>,
    /// The pool fast path's anchors and frozen nullifiers (`docs/CONSENSUS_PONC.md` §4.3.1).
    pub pq_pool_fast: crate::PqPoolFastState,
    /// The upgrade-signalling tally (`docs/UPGRADES.md` §3). Empty until a window begins.
    pub signal_tally: crate::SignalTallyState,
    pub holder_tally: crate::HolderTallyState,
    /// Exponential moving 1-year sum of settled fees (`docs/SUPPLY_MANAGEMENT.md` §2).
    pub trailing_fee_ems_bits: u128,
    /// Unreplenished balance (in bits) of cold-archived Accounts available to offset `O = min(B, M)`
    /// when `S_live < L` (`docs/SELF_REGULATION.md` `SR-07`).
    pub unreplenished_archived_bits: u128,
    /// Verified-work-per-credit EMA in micros (`CLAIM-SAFE-06`, `CLAIM-SAFE-24`).
    pub work_per_credit_micros_ema: u64,
    /// Verified work settled in the most recent epoch (`CLAIM-SAFE-06`, `CLAIM-SAFE-24`).
    pub last_epoch_verified_work: u64,
    /// Bits distributed in the most recent epoch (`CLAIM-SAFE-06`, `CLAIM-SAFE-24`).
    pub last_epoch_distributed_bits: u128,
    /// Canonical 44-byte `ForwardingPhi::to_bytes()` payload (`CLAIM-MINE-02`), `None` while unset.
    pub forwarding_phi_bytes: Option<[u8; 44]>,
    pub liquidity_pools: BTreeMap<Hash32, StoredLiquidityPool>,
    pub amm_lp_shares: BTreeMap<(Address, Hash32), u64>,
    pub price_feeds: BTreeMap<String, BTreeMap<Address, (u64, u64)>>,
    pub free_transfers_used_today: BTreeMap<(Address, u64), u8>,
    pub held_payments: BTreeMap<Hash32, StoredHeldPayment>,
    pub drops: BTreeMap<Hash32, StoredDrop>,
    /// Offline allowances, open and recently closed (`offline_allowances`).
    pub offline_allowances: BTreeMap<Hash32, StoredOfflineAllowance>,
    /// Cancellable sends: pending ones, and closed ones until they are pruned.
    pub cancellable_sends: BTreeMap<Hash32, StoredCancellableSend>,
    /// Milestone pledges, by id (`milestone_pledges`).
    pub milestone_pledges: BTreeMap<Hash32, crate::milestone_pledges::StoredMilestonePledge>,
    /// Bounded on-chain pull subscriptions, by `mandate_id` (`recurring_mandates`).
    pub recurring_mandates: BTreeMap<Hash32, crate::recurring_mandates::StoredRecurringMandate>,
    /// Registered co-pilots for cancellable sends, by owner (`cancel_copilots`).
    pub cancel_copilots: BTreeMap<Address, StoredCopilot>,
    /// Protocol-native Heartbeat Legacy Split states, keyed by owner account.
    pub legacy_states: BTreeMap<Address, StoredLegacyState>,
    /// Key records of accounts that changed their key or registered an escape key
    /// (`key_records`). Committed through each Account's `aux_commitment`; kept when an Account is
    /// archived.
    pub key_records: BTreeMap<Address, xcr_contracts::key_rotation::KeyRecord>,
    /// The release handover: the measurement and, once they retired, the epoch the release
    /// keys retired at (`release_handover`).
    pub release_handover: crate::release_handover::ReleaseHandoverState,
    pub finalized_legacy_owners: BTreeSet<Address>,
    /// `O(log N)` secondary index mapping each finalized legacy owner to their finalized legacy IDs
    /// (`GetFinalizedLegacyByOwner`, eliminating the 4,096-estate linear scan brick `[S5-E4]`).
    pub finalized_legacies_by_owner: BTreeMap<Address, Vec<Hash32>>,
    /// Compact rolling commitment over settled finalized legacies evicted from hot RAM (`[C-06]`).
    pub compacted_legacy_root: Hash32,
    /// Total count of settled finalized legacies compacted into [`Self::compacted_legacy_root`].
    pub compacted_legacy_count: u64,
    /// Heirs' claim windows of distributed estates, keyed by the deceased owner
    /// (`legacy_splits::CascadingEstateEscrow`).
    pub estate_escrows: BTreeMap<Address, crate::inheritance::CascadingEstateEscrow>,
    /// Addresses with archived accounts not yet revived, each with its nonce floor (`archival`).
    pub archived_stubs: BTreeMap<Address, ArchivedAccountStub>,
    /// Archive roots that still have accounts to revive, with how many.
    pub archive_roots: BTreeMap<Hash32, u32>,
    /// Root-only cold-archive batch roots (`0 B` hot stub per account, `T-02`).
    pub archived_batch_roots: BTreeMap<Hash32, ArchivedBatchRoot>,
    /// Per-account `(revival_epoch, nonce_floor)` recorded upon `RootOnly` revival (`[C-02]`),
    /// replacing the poisoned global waterline so a high-nonce dust attacker can never brick or
    /// shift any unrelated account's nonce.
    pub revived_account_nonces: BTreeMap<Address, (EpochId, u64)>,
    /// Deprecated legacy global waterline field retained at `0` for wire compatibility (`[C-02]`).
    /// Never populated or enforced on revival/reopen.
    pub root_only_min_post_archive_nonce: u64,
    /// Highest archival epoch recorded by `RootOnly` cold-archival batches.
    pub root_only_archive_epoch_waterline: EpochId,
    /// Cumulative dust bits swept to the Security Endurance Pool during root-only archival (`T-02`).
    pub dust_swept_bits: u128,
    /// Monotonic counter included in [`crate::ArchivedAccountLeaf::archive_seq`] so same-epoch
    /// archive/revive/re-archive cycles produce distinct revival nullifiers.
    pub next_archive_seq: u64,
    pub archived_total_bits: u128,
    /// Registered extension rollups (`S-05`), keyed by `extension_id`.
    pub extensions: BTreeMap<Hash32, ExtensionRegistryEntry>,
    /// Locked turnstile balances for extension rollups (`(extension_id, asset_id) -> Amount`, `S-05`).
    pub extension_locked: BTreeMap<(Hash32, Hash32), Amount>,
    /// Restricted keys in force, by `(owner, delegate)`: the key, its role and the id of the
    /// bind that put it in force (its bind generation, which every use signs).
    pub role_proxies: BTreeMap<(Address, Address), (PublicKey, u8, Hash32)>,
    /// The limits and daily usage of each trade-only restricted key, by `(owner, delegate)`
    /// (`trade_keys`).
    pub trade_keys: BTreeMap<(Address, Address), crate::trade_keys::StoredTradeKey>,
    /// Registered vault guardian keys, by account (`guardian_and_family`).
    pub guardian_keys: BTreeMap<Address, StoredGuardianKey>,
    /// Owners' changes to limited keys' caps and end dates, by key.
    pub limited_key_limits: BTreeMap<Hash32, StoredLimitedKeyLimits>,
    /// Each limited key's latest payments, newest first (a query index, not state).
    pub limited_key_spends: BTreeMap<Hash32, VecDeque<StoredLimitedKeySpend>>,
    /// Spent nullifiers (CoW-shared on [Clone] until the next insert).
    pub spent_nullifiers: crate::shared_set::SharedSet<Hash32>,
    /// Finalized transaction ids (CoW-shared on [Clone] until the next insert/remove).
    pub finalized_txs: crate::shared_set::SharedSet<Hash32>,
    /// Epoch-ordered index of finalized transaction ids so `prune_superseded_fast_tx_ids` drops
    /// the oldest entries first rather than the lexicographically lowest hashes.
    pub finalized_tx_order: crate::shared_set::SharedSet<(EpochId, Hash32)>,
    /// Per-epoch set of `state_tree` leaf keys mutated during `apply_record_in_memory`
    /// (`Upgrade #13b`). Ephemeral (not a `state_tree` leaf); automatically consumed on epoch
    /// advance (`OpenSeal`) and drained by [`Self::take_epoch_state_diff_root`] so it never leaks
    /// across epochs (`[C-06]`).
    pub epoch_mutated_keys: BTreeSet<Hash32>,
    /// Most recent epoch state-diff Merkle root captured when [`Self::epoch_mutated_keys`] was
    /// consumed at an epoch boundary (`[C-06]`).
    pub last_epoch_state_diff_root: Hash32,
    /// Per-era index of hot shielded-pool nullifiers tracked for rolling era compaction
    /// (`Upgrade #15b`).
    pub pq_pool_era_nullifiers: BTreeMap<u32, BTreeSet<Hash32>>,
    /// Per-era raw 32-byte RPO spend nullifiers (pre-keyed) retained only for active/uncompacted
    /// eras so compaction can build the exact 128-bit sorted `RetiredEraNullifierSet` gap root
    /// and immediately free the raw set from hot RAM (`[E-05]`).
    pub pq_pool_era_raw_nullifiers: BTreeMap<u32, BTreeSet<[u8; 32]>>,
    /// Explicit retirement epoch recorded for each retired shielded-pool era awaiting grace-window
    /// compaction (`Upgrade #15b`).
    pub pq_pool_era_retired_at: BTreeMap<u32, u64>,
    /// Permanent compact archival commitments for shielded-pool eras whose hot nullifiers have
    /// been compacted out of `spent_nullifiers` (`Upgrade #15b`).
    pub retired_era_archives: BTreeMap<u32, RetiredEraRecord>,
    /// Per-retired-era compacted sorted non-membership nullifier gap roots (`[E-05]`).
    pub retired_era_nullifier_roots: BTreeMap<u32, [u8; 32]>,
    /// Per-retired-era frozen note-tree roots (`[E-05]`).
    pub retired_era_note_roots: BTreeMap<u32, [u8; 32]>,
    /// One-time nullifiers for era-migration revivals and Suite `0x03` emergency pool exits
    /// preventing any retired or exited note from being claimed twice (`[E-05]`).
    pub revival_nullifiers: BTreeSet<[u8; 32]>,
}

impl LedgerState {
    /// An empty ledger.
    pub fn new() -> Self {
        Self {
            seal_clock: None,
            state_tree: RadixMerkleSet::new(),
            accounts_total_bits: 0,
            stealth_utxos_total_bits: 0,
            miner_balances_total_bits: 0,
            locked_contracts_total_bits: 0,
            state_bond_locks: BTreeMap::new(),
            state_bonds_total_bits: 0,
            open_script_vaults_count: 0,
            max_order_seq: 0,
            latest_epoch: EpochId(0),
            settled_any: false,
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            legacy_supply_floor_bps: 0,
            legacy_supply_floor_from_epoch: 0,
            accounts: BTreeMap::new(),
            key_bundles: BTreeMap::new(),
            key_bundle_lru: KeyBundleLru::default(),
            account_index: AccountIndexRegistry::new(),
            dormancy_index: BTreeSet::new(),
            stealth_utxos: BTreeMap::new(),
            miner_balances: BTreeMap::new(),
            vaults: BTreeMap::new(),
            htlcs: BTreeMap::new(),
            swap_offers: BTreeMap::new(),
            pay_channels: BTreeMap::new(),
            script_vaults: BTreeMap::new(),
            session_states: BTreeMap::new(),
            tokens: BTreeMap::new(),
            asset_balances: BTreeMap::new(),
            group_pledges: BTreeMap::new(),
            book_orders: BTreeMap::new(),
            open_order_index: BTreeMap::new(),
            handles: BTreeMap::new(),
            lane_nonces: BTreeMap::new(),
            deeds: BTreeMap::new(),
            endorsements: BTreeMap::new(),
            polls: BTreeMap::new(),
            poll_delegations: BTreeMap::new(),
            deposit_filters: BTreeMap::new(),
            pq_pool_notes: Vec::new(),
            pq_pool_notes_window_start: 0,
            pq_pool_total_notes: 0,
            pq_pool_active_era: 0,
            pq_pool_note_acc: Hash32::ZERO,
            pq_pool_backup_root_384: [0u8; 48],
            pq_pool_roots: BTreeSet::new(),
            pq_pool_recent_roots: VecDeque::new(),
            pq_pool_frozen_era_roots: BTreeSet::new(),
            pq_pool_balance: Amount::ZERO,
            pq_pool_frontier: Vec::new(),
            pq_pool_fast: crate::PqPoolFastState::default(),
            signal_tally: crate::SignalTallyState::default(),
            holder_tally: crate::HolderTallyState::default(),
            trailing_fee_ems_bits: 0,
            unreplenished_archived_bits: 0,
            work_per_credit_micros_ema: 0,
            last_epoch_verified_work: 0,
            last_epoch_distributed_bits: 0,
            forwarding_phi_bytes: None,
            liquidity_pools: BTreeMap::new(),
            amm_lp_shares: BTreeMap::new(),
            price_feeds: BTreeMap::new(),
            free_transfers_used_today: BTreeMap::new(),
            held_payments: BTreeMap::new(),
            drops: BTreeMap::new(),
            offline_allowances: BTreeMap::new(),
            cancellable_sends: BTreeMap::new(),
            milestone_pledges: BTreeMap::new(),
            recurring_mandates: BTreeMap::new(),
            cancel_copilots: BTreeMap::new(),
            legacy_states: BTreeMap::new(),
            key_records: BTreeMap::new(),
            estate_escrows: BTreeMap::new(),
            release_handover: Default::default(),
            finalized_legacy_owners: BTreeSet::new(),
            finalized_legacies_by_owner: BTreeMap::new(),
            compacted_legacy_root: Hash32::ZERO,
            compacted_legacy_count: 0,
            archived_stubs: BTreeMap::new(),
            archive_roots: BTreeMap::new(),
            archived_batch_roots: BTreeMap::new(),
            revived_account_nonces: BTreeMap::new(),
            root_only_min_post_archive_nonce: 0,
            root_only_archive_epoch_waterline: EpochId(0),
            dust_swept_bits: 0,
            next_archive_seq: 0,
            archived_total_bits: 0,
            extensions: BTreeMap::new(),
            extension_locked: BTreeMap::new(),
            role_proxies: BTreeMap::new(),
            trade_keys: BTreeMap::new(),
            guardian_keys: BTreeMap::new(),
            limited_key_limits: BTreeMap::new(),
            limited_key_spends: BTreeMap::new(),
            spent_nullifiers: crate::shared_set::SharedSet::new(),
            finalized_txs: crate::shared_set::SharedSet::new(),
            finalized_tx_order: crate::shared_set::SharedSet::new(),
            epoch_mutated_keys: BTreeSet::new(),
            last_epoch_state_diff_root: Hash32::ZERO,
            pq_pool_era_nullifiers: BTreeMap::new(),
            pq_pool_era_raw_nullifiers: BTreeMap::new(),
            pq_pool_era_retired_at: BTreeMap::new(),
            retired_era_archives: BTreeMap::new(),
            retired_era_nullifier_roots: BTreeMap::new(),
            retired_era_note_roots: BTreeMap::new(),
            revival_nullifiers: BTreeSet::new(),
        }
    }
}

impl LedgerState {
    /// State-root leaf for `(trailing_fee_ems_bits, unreplenished_archived_bits)`, omitted when both are `0`
    /// so networks without the supply line keep identical roots.
    #[inline]
    pub fn fee_year_leaf(&self) -> Option<Hash32> {
        Self::fee_year_leaf_of(self.trailing_fee_ems_bits, self.unreplenished_archived_bits)
    }

    #[inline]
    pub fn fee_year_leaf_of(
        trailing_fee_ems_bits: u128,
        unreplenished_archived_bits: u128,
    ) -> Option<Hash32> {
        if trailing_fee_ems_bits == 0 && unreplenished_archived_bits == 0 {
            None
        } else {
            Some(xcr_crypto::domain_hash(
                "XCR.STATE.FEE_YEAR.V1",
                &[
                    &trailing_fee_ems_bits.to_le_bytes(),
                    &unreplenished_archived_bits.to_le_bytes(),
                ],
            ))
        }
    }

    /// Appends a [`crate::WalRecord::SetTrailingFeeEms`] snapshot record when non-zero.
    pub fn push_fee_year_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if self.trailing_fee_ems_bits != 0 || self.unreplenished_archived_bits != 0 {
            out.push(crate::WalRecord::SetTrailingFeeEms {
                trailing_fee_ems_bits: self.trailing_fee_ems_bits,
                unreplenished_archived_bits: self.unreplenished_archived_bits,
            });
        }
    }

    /// State-root leaf for `(work_per_credit_micros_ema, last_epoch_verified_work,
    /// last_epoch_distributed_bits)`, omitted when all three are `0` so pre-activation
    /// networks keep bit-identical roots.
    #[inline]
    pub fn work_rate_leaf(&self) -> Option<Hash32> {
        Self::work_rate_leaf_of(
            self.work_per_credit_micros_ema,
            self.last_epoch_verified_work,
            self.last_epoch_distributed_bits,
        )
    }

    #[inline]
    pub fn work_rate_leaf_of(
        work_per_credit_micros_ema: u64,
        last_epoch_verified_work: u64,
        last_epoch_distributed_bits: u128,
    ) -> Option<Hash32> {
        if work_per_credit_micros_ema == 0
            && last_epoch_verified_work == 0
            && last_epoch_distributed_bits == 0
        {
            None
        } else {
            Some(xcr_crypto::domain_hash(
                "XCR.STATE.WORK_RATE.V1",
                &[
                    &work_per_credit_micros_ema.to_le_bytes(),
                    &last_epoch_verified_work.to_le_bytes(),
                    &last_epoch_distributed_bits.to_le_bytes(),
                ],
            ))
        }
    }

    /// Appends a [`crate::WalRecord::SetWorkRate`] snapshot record when any field is non-zero.
    pub fn push_work_rate_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if self.work_per_credit_micros_ema != 0
            || self.last_epoch_verified_work != 0
            || self.last_epoch_distributed_bits != 0
        {
            out.push(crate::WalRecord::SetWorkRate {
                work_per_credit_micros_ema: self.work_per_credit_micros_ema,
                last_verified_work: self.last_epoch_verified_work,
                last_distributed_bits: self.last_epoch_distributed_bits,
            });
        }
    }

    /// State-root leaf for `forwarding_phi_bytes`, omitted when `None` so inactive networks
    /// keep bit-identical state roots.
    #[inline]
    pub fn forwarding_phi_leaf(&self) -> Option<Hash32> {
        Self::forwarding_phi_leaf_of(self.forwarding_phi_bytes.as_ref())
    }

    #[inline]
    pub fn forwarding_phi_leaf_of(phi_bytes: Option<&[u8; 44]>) -> Option<Hash32> {
        phi_bytes.map(|bytes| xcr_crypto::domain_hash("XCR.STATE.FORWARDING_PHI.V1", &[bytes]))
    }

    /// Appends a [`crate::WalRecord::SetForwardingPhi`] snapshot record when set.
    pub fn push_forwarding_phi_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if let Some(phi_bytes) = self.forwarding_phi_bytes {
            out.push(crate::WalRecord::SetForwardingPhi { phi_bytes });
        }
    }

    /// Inserts a witness-only hybrid key bundle into the bounded LRU cache (`<= MAX_CACHED_KEY_BUNDLES`).
    pub fn cache_key_bundle(&mut self, address: Address, bundle: HybridKeyBundle) {
        self.key_bundles.insert(address, bundle);
        self.key_bundle_lru.touch(address);
        while self.key_bundles.len() > MAX_CACHED_KEY_BUNDLES {
            if let Some(victim) = self.key_bundle_lru.pop_lru() {
                if victim != address {
                    self.key_bundles.remove(&victim);
                }
            } else {
                // Fallback if entries were inserted directly into `key_bundles` bypassing `cache_key_bundle`.
                if let Some(&first) = self.key_bundles.keys().find(|&&k| k != address) {
                    self.key_bundles.remove(&first);
                } else {
                    break;
                }
            }
        }
    }

    /// Removes a key bundle from the witness cache and its LRU tracker.
    #[inline]
    pub fn remove_cached_key_bundle(&mut self, address: &Address) -> Option<HybridKeyBundle> {
        self.key_bundle_lru.remove(address);
        self.key_bundles.remove(address)
    }

    /// Records `tx_id` as finalized at the active seal epoch (or `latest_epoch`) so
    /// [`Self::prune_superseded_fast_tx_ids`] evicts the oldest entries first.
    #[inline]
    pub fn record_finalized_tx(&mut self, tx_id: Hash32) {
        let epoch = self.seal_clock.map_or(self.latest_epoch, |c| c.epoch);
        if self.finalized_txs.insert(tx_id) {
            self.finalized_tx_order.insert((epoch, tx_id));
        }
    }

    /// Records `tx_id` as finalized at an explicit `epoch`.
    #[inline]
    pub fn record_finalized_tx_at(&mut self, tx_id: Hash32, epoch: EpochId) {
        if self.finalized_txs.insert(tx_id) {
            self.finalized_tx_order.insert((epoch, tx_id));
        }
    }

    /// Prunes all epoch-tagged non-nullifier entries in [`Self::finalized_txs`] finalized strictly
    /// before `cutoff_epoch` (`ep < cutoff_epoch`), keeping `finalized_txs` RAM bounded over
    /// 1,000 years while preserving consensus replay protection (`spent_nullifiers`, account
    /// nonces, and the active epoch TTL window, `[C-06]` / `[S2-HIGH-1]`).
    pub fn prune_finalized_txs_before(&mut self, cutoff_epoch: EpochId) -> usize {
        let expired: Vec<(EpochId, Hash32)> = self
            .finalized_tx_order
            .iter()
            .take_while(|(ep, _)| *ep < cutoff_epoch)
            .copied()
            .collect();
        let mut pruned = 0usize;
        for (ep, tx_id) in expired {
            self.finalized_tx_order.remove(&(ep, tx_id));
            if !self.spent_nullifiers.contains(&tx_id) && self.finalized_txs.remove(&tx_id) {
                pruned += 1;
            }
        }
        pruned
    }

    /// Canonical dormancy tier (`0 = empty`, `1 = dust`, `2 = funded`) for [`Self::dormancy_index`].
    #[inline]
    pub const fn account_dormancy_tier(balance: Amount) -> u8 {
        let bits = balance.bits();
        if bits == 0 {
            0
        } else if bits < crate::archival::DUST_ACCOUNT_THRESHOLD_BITS {
            1
        } else {
            2
        }
    }

    /// Updates [`Self::dormancy_index`] when an account's `(balance, last_touched_epoch)` changes
    /// (or when inserting/removing an account).
    #[inline]
    pub(crate) fn update_dormancy_index(
        &mut self,
        address: Address,
        old: Option<(Amount, EpochId)>,
        new: Option<(Amount, EpochId)>,
    ) {
        if let Some((bal, ep)) = old {
            self.dormancy_index
                .remove(&(Self::account_dormancy_tier(bal), ep.0, address));
        }
        if let Some((bal, ep)) = new {
            self.dormancy_index
                .insert((Self::account_dormancy_tier(bal), ep.0, address));
        }
    }

    /// Rebuilds [`Self::dormancy_index`] from [`Self::accounts`].
    pub fn rebuild_dormancy_index(&mut self) {
        self.dormancy_index.clear();
        for (&addr, sp) in &self.accounts {
            self.dormancy_index.insert((
                Self::account_dormancy_tier(sp.state.balance),
                sp.state.last_touched_epoch.0,
                addr,
            ));
        }
    }

    /// Records or updates the exact state-rent bond locked for `object_id` (`[C-01]`), updating
    /// [`Self::state_bond_locks`], [`Self::state_bonds_total_bits`],
    /// [`Self::locked_contracts_total_bits`], and `state_tree`. Passing `locked_bond_bits == 0`
    /// releases the lock.
    pub fn set_state_bond_lock_mem(
        &mut self,
        object_id: Hash32,
        locked_bond_bits: u128,
        update_acc: bool,
    ) -> u128 {
        let old = if locked_bond_bits == 0 {
            self.state_bond_locks.remove(&object_id)
        } else {
            self.state_bond_locks.insert(object_id, locked_bond_bits)
        };
        let old_bits = old.unwrap_or(0);
        self.state_bonds_total_bits = self
            .state_bonds_total_bits
            .saturating_sub(old_bits)
            .saturating_add(locked_bond_bits);
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(old_bits)
            .saturating_add(locked_bond_bits);
        if update_acc && old_bits != locked_bond_bits {
            let old_h = (old_bits > 0)
                .then(|| crate::state_leaves::state_bond_lock_leaf_hash(&object_id, old_bits));
            let new_h = (locked_bond_bits > 0).then(|| {
                crate::state_leaves::state_bond_lock_leaf_hash(&object_id, locked_bond_bits)
            });
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        old_bits
    }

    /// Convenience alias locking `locked_bond_bits` for `object_id` (`[C-01]`).
    #[inline]
    pub fn lock_state_bond_mem(
        &mut self,
        object_id: Hash32,
        locked_bond_bits: u128,
        update_acc: bool,
    ) -> u128 {
        self.set_state_bond_lock_mem(object_id, locked_bond_bits, update_acc)
    }

    /// Releases the locked state-rent bond for `object_id` and returns the exact originally locked
    /// amount in bits (`0` if none was recorded), preventing dynamic bond-price refund inflation
    /// (`[C-01]`).
    #[inline]
    pub fn release_state_bond_mem(&mut self, object_id: &Hash32, update_acc: bool) -> u128 {
        self.set_state_bond_lock_mem(*object_id, 0, update_acc)
    }

    /// Returns the exact originally locked state-rent bond (in bits) for `object_id`, or `0`.
    #[inline]
    pub fn locked_state_bond(&self, object_id: &Hash32) -> u128 {
        self.state_bond_locks.get(object_id).copied().unwrap_or(0)
    }

    /// Appends [`crate::WalRecord::SetStateBondLock`] records for all non-zero state bond locks.
    pub fn push_state_bond_locks_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        for (&object_id, &locked_bond_bits) in &self.state_bond_locks {
            if locked_bond_bits > 0 {
                out.push(crate::WalRecord::SetStateBondLock {
                    object_id,
                    locked_bond_bits,
                });
            }
        }
    }

    /// Prunes all parallel `lane_nonces` entries belonging to `owner` (called on archival or
    /// cleanup so dormant accounts never leak `lane_nonces` RAM forever, `[C-06]`), returning the
    /// number of removed lane entries.
    pub fn prune_account_lane_nonces(&mut self, owner: &Address, update_acc: bool) -> usize {
        let lanes: Vec<(u32, u64)> = self
            .lane_nonces
            .range((*owner, 0u32)..=(*owner, u32::MAX))
            .map(|(&(_, lane), &seq)| (lane, seq))
            .collect();
        let count = lanes.len();
        for (lane, seq) in lanes {
            self.lane_nonces.remove(&(*owner, lane));
            if update_acc {
                self.state_tree
                    .remove(&crate::state_leaves::lane_leaf_hash(owner, lane, seq));
            }
        }
        count
    }

    /// Evicts all zero-balance entries from [`Self::miner_balances`] (`[C-06]`), returning the
    /// number of removed entries (zero-balance entries are never committed to `state_tree`).
    pub fn evict_zero_miner_balances(&mut self) -> usize {
        let before = self.miner_balances.len();
        self.miner_balances.retain(|_, amt| !amt.is_zero());
        before - self.miner_balances.len()
    }

    /// Sweeps dormant dust/zero entries from [`Self::miner_balances`] whose balance is strictly
    /// below `dust_threshold` and whose owner is absent from hot `accounts` (`[C-06]`), updating
    /// `miner_balances_total_bits` and `state_tree` and returning `(swept_count, swept_bits)`.
    pub fn sweep_dormant_miner_balances(
        &mut self,
        dust_threshold: Amount,
        max_sweep: usize,
        update_acc: bool,
    ) -> (usize, u128) {
        if max_sweep == 0 {
            return (0, 0);
        }
        let victims: Vec<(Address, Amount)> = self
            .miner_balances
            .iter()
            .filter(|&(addr, &amt)| {
                amt.is_zero() || (amt < dust_threshold && !self.accounts.contains_key(addr))
            })
            .take(max_sweep)
            .map(|(&addr, &amt)| (addr, amt))
            .collect();
        let mut swept_bits = 0u128;
        for (addr, amt) in &victims {
            self.miner_balances.remove(addr);
            if !amt.is_zero() {
                self.miner_balances_total_bits =
                    self.miner_balances_total_bits.saturating_sub(amt.bits());
                swept_bits = swept_bits.saturating_add(amt.bits());
                if update_acc {
                    self.state_tree
                        .remove(&crate::state_leaves::miner_balance_leaf_hash(addr, *amt));
                }
            }
        }
        (victims.len(), swept_bits)
    }

    /// Post-seal hygiene hook (`[C-06]`): deterministically consumes `epoch_mutated_keys` into
    /// [`Self::last_epoch_state_diff_root`], evicts zero `miner_balances`, and optionally prunes
    /// non-nullifier `finalized_txs` older than `finalized_tx_cutoff_epoch`.
    pub fn run_post_seal_hygiene(
        &mut self,
        finalized_tx_cutoff_epoch: Option<EpochId>,
    ) -> (Hash32, usize, usize) {
        let diff_root = self.take_epoch_state_diff_root();
        let zero_miners = self.evict_zero_miner_balances();
        let pruned_txs =
            finalized_tx_cutoff_epoch.map_or(0, |cutoff| self.prune_finalized_txs_before(cutoff));
        (diff_root, zero_miners, pruned_txs)
    }

    /// Appends a [`crate::WalRecord::UpsertSwapOffer`] snapshot record for every active swap offer.
    pub fn push_swap_offers_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        for offer in self.swap_offers.values() {
            out.push(crate::WalRecord::UpsertSwapOffer {
                offer: offer.clone(),
            });
        }
    }

    /// Inserts or updates a cross-chain atomic swap offer (bounded to [`MAX_SWAP_OFFERS`]),
    /// updating `locked_contracts_total_bits` and `state_tree`. Returns `false` if inserting a new
    /// offer would exceed capacity.
    pub fn apply_upsert_swap_offer_mem(
        &mut self,
        offer: AtomicSwapOffer,
        update_acc: bool,
    ) -> bool {
        let id = offer.offer_id;
        if !self.swap_offers.contains_key(&id) && self.swap_offers.len() >= MAX_SWAP_OFFERS {
            return false;
        }
        let new_bits = offer.xcr_amount.bits();
        let new_h = update_acc.then(|| crate::state_leaves::swap_offer_leaf_hash(&offer));
        let old = self.swap_offers.insert(id, offer);
        let old_bits = old.as_ref().map_or(0, |prev| prev.xcr_amount.bits());
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(old_bits)
            .saturating_add(new_bits);
        if update_acc {
            let old_h = old.as_ref().map(crate::state_leaves::swap_offer_leaf_hash);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.mark_state_dirty();
        true
    }

    /// Removes an active cross-chain atomic swap offer by `offer_id`, updating
    /// `locked_contracts_total_bits` and `state_tree`.
    pub fn apply_remove_swap_offer_mem(&mut self, offer_id: &Hash32, update_acc: bool) {
        let old = self.swap_offers.remove(offer_id);
        if let Some(prev) = old.as_ref() {
            self.locked_contracts_total_bits = self
                .locked_contracts_total_bits
                .saturating_sub(prev.xcr_amount.bits());
            if update_acc {
                let old_h = crate::state_leaves::swap_offer_leaf_hash(prev);
                self.state_tree.replace(Some(&old_h), None);
            }
            self.mark_state_dirty();
        }
    }

    /// Inserts or updates an extension rollup registry entry (`S-05`), updating `state_tree`.
    pub fn apply_extension_entry_mem(&mut self, entry: ExtensionRegistryEntry, update_acc: bool) {
        let id = entry.extension_id;
        let new_h = update_acc.then(|| crate::state_leaves::extension_leaf_hash(&entry));
        let old = self.extensions.insert(id, entry);
        if update_acc {
            let old_h = old.as_ref().map(crate::state_leaves::extension_leaf_hash);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
    }

    /// Sets the locked turnstile balance for `(extension_id, asset_id)` (`S-05`), updating
    /// `state_tree` and `locked_contracts_total_bits` (for native XCR `asset_id == Hash32::ZERO`).
    pub fn set_extension_locked_mem(
        &mut self,
        extension_id: Hash32,
        asset_id: Hash32,
        amount: Amount,
        update_acc: bool,
    ) {
        let old = if amount.is_zero() {
            self.extension_locked.remove(&(extension_id, asset_id))
        } else {
            self.extension_locked
                .insert((extension_id, asset_id), amount)
        };
        if asset_id == Hash32::ZERO {
            let old_bits = old.map_or(0, Amount::bits);
            self.locked_contracts_total_bits =
                self.locked_contracts_total_bits - old_bits + amount.bits();
        }
        if update_acc {
            let old_h = old.filter(|a| !a.is_zero()).map(|a| {
                crate::state_leaves::extension_locked_leaf_hash(&extension_id, &asset_id, a)
            });
            let new_h = (!amount.is_zero()).then(|| {
                crate::state_leaves::extension_locked_leaf_hash(&extension_id, &asset_id, amount)
            });
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
    }

    /// Canonical price-time key for [`Self::open_order_index`].
    #[inline]
    pub fn order_index_key(order: &StoredOrder) -> (Hash32, bool, u128, u64, Hash32) {
        let is_bid = !order.is_sell_asset;
        let sort_price = if is_bid {
            u128::MAX - order.price_bits_per_unit
        } else {
            order.price_bits_per_unit
        };
        (
            order.asset_id,
            is_bid,
            sort_price,
            order.seq_priority,
            order.order_id,
        )
    }

    /// Rebuilds [`Self::open_order_index`] from active entries in [`Self::book_orders`].
    pub fn rebuild_open_order_index(&mut self) {
        self.open_order_index.clear();
        for order in self.book_orders.values() {
            if !order.closed && order.remaining_units > 0 {
                self.open_order_index
                    .insert(Self::order_index_key(order), ());
            }
        }
    }

    /// Returns up to `limit` best open bids for `asset_id` in `O(log N + limit)` time,
    /// ordered highest price first, then earliest `seq_priority`, then lowest `order_id`.
    pub fn best_open_bids(&self, asset_id: &Hash32, limit: usize) -> Vec<&StoredOrder> {
        self.best_open_bids_above(asset_id, 0, limit)
    }

    /// Returns up to `limit` best open bids for `asset_id` with `price >= min_price_bits`
    /// in `O(log N + limit)` time.
    pub fn best_open_bids_above(
        &self,
        asset_id: &Hash32,
        min_price_bits: u128,
        limit: usize,
    ) -> Vec<&StoredOrder> {
        if limit == 0 {
            return Vec::new();
        }
        let lo = (*asset_id, true, 0u128, 0u64, Hash32::ZERO);
        let hi = (
            *asset_id,
            true,
            u128::MAX - min_price_bits,
            u64::MAX,
            Hash32([0xFF; 32]),
        );
        self.open_order_index
            .range(lo..=hi)
            .filter_map(|((_, _, _, _, oid), ())| {
                self.book_orders
                    .get(oid)
                    .filter(|o| !o.closed && o.remaining_units > 0 && !o.is_sell_asset)
            })
            .take(limit)
            .collect()
    }

    /// Returns up to `limit` best open asks for `asset_id` in `O(log N + limit)` time,
    /// ordered lowest price first, then earliest `seq_priority`, then lowest `order_id`.
    pub fn best_open_asks(&self, asset_id: &Hash32, limit: usize) -> Vec<&StoredOrder> {
        self.best_open_asks_below(asset_id, u128::MAX, limit)
    }

    /// Returns up to `limit` best open asks for `asset_id` with `price <= max_price_bits`
    /// in `O(log N + limit)` time.
    pub fn best_open_asks_below(
        &self,
        asset_id: &Hash32,
        max_price_bits: u128,
        limit: usize,
    ) -> Vec<&StoredOrder> {
        if limit == 0 {
            return Vec::new();
        }
        let lo = (*asset_id, false, 0u128, 0u64, Hash32::ZERO);
        let hi = (
            *asset_id,
            false,
            max_price_bits,
            u64::MAX,
            Hash32([0xFF; 32]),
        );
        self.open_order_index
            .range(lo..=hi)
            .filter_map(|((_, _, _, _, oid), ())| {
                self.book_orders
                    .get(oid)
                    .filter(|o| !o.closed && o.remaining_units > 0 && o.is_sell_asset)
            })
            .take(limit)
            .collect()
    }
}

impl Default for LedgerState {
    fn default() -> Self {
        Self::new()
    }
}
