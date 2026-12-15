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

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::OnceLock;

use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_primitives::{Address, Amount, EpochId, Hash32, VaultState};

use crate::archival::ArchivedAccountStub;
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
use crate::state_root::StateRootCacheKey;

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
    pub cached_state_root: OnceLock<(StateRootCacheKey, Hash32)>,
    pub cached_state_commitment_384: OnceLock<(StateRootCacheKey, [u8; 48])>,
    pub cached_state_commitment_512: OnceLock<(StateRootCacheKey, [u8; 64])>,
    pub accounts_total_bits: u128,
    pub stealth_utxos_total_bits: u128,
    pub locked_contracts_total_bits: u128,
    pub open_script_vaults_count: u32,
    pub max_order_seq: u64,
    pub latest_epoch: EpochId,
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
    /// Published hybrid key bundles (D4), keyed by account. Each one hashes to the commitment in
    /// that account's `PublicKey`, so the state root already covers it.
    pub key_bundles: BTreeMap<Address, HybridKeyBundle>,
    pub stealth_utxos: BTreeMap<Address, Amount>,
    pub miner_balances: BTreeMap<Address, Amount>,
    pub vaults: BTreeMap<Address, VaultState>,
    pub htlcs: BTreeMap<Hash32, StoredHtlc>,
    pub pay_channels: BTreeMap<Hash32, StoredPayChannel>,
    pub script_vaults: BTreeMap<Hash32, StoredScriptVault>,
    pub session_states: BTreeMap<Hash32, StoredSessionState>,
    pub tokens: BTreeMap<Hash32, StoredToken>,
    pub asset_balances: BTreeMap<(Address, Hash32), u64>,
    pub group_pledges: BTreeMap<Hash32, StoredGroupPledge>,
    pub book_orders: BTreeMap<Hash32, StoredOrder>,
    pub handles: BTreeMap<String, StoredOnchainHandle>,
    pub lane_nonces: BTreeMap<(Address, u32), u64>,
    pub deeds: BTreeMap<Hash32, StoredDeed>,
    pub endorsements: BTreeMap<Hash32, StoredEndorsement>,
    pub polls: BTreeMap<Hash32, StoredPoll>,
    pub poll_delegations: BTreeMap<Address, Address>,
    pub deposit_filters: BTreeMap<Address, StoredDepositFilter>,
    /// Quantum-safe pool: encoded encrypted notes in tree order.
    pub pq_pool_notes: Vec<Vec<u8>>,
    /// Every note-tree root the pool has had (valid spend anchors).
    pub pq_pool_roots: BTreeSet<Hash32>,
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
    pub unreplenished_archived_bits: u64,
    /// Verified-work-per-credit EMA in micros (`CLAIM-SAFE-06`, `CLAIM-SAFE-24`).
    pub work_per_credit_micros_ema: u64,
    /// Verified work settled in the most recent epoch (`CLAIM-SAFE-06`, `CLAIM-SAFE-24`).
    pub last_epoch_verified_work: u64,
    /// Bits distributed in the most recent epoch (`CLAIM-SAFE-06`, `CLAIM-SAFE-24`).
    pub last_epoch_distributed_bits: u64,
    /// Canonical 36-byte `ForwardingPhi::to_bytes()` payload (`CLAIM-MINE-02`), `None` while unset.
    pub forwarding_phi_bytes: Option<[u8; 36]>,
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
    /// Heirs' claim windows of distributed estates, keyed by the deceased owner
    /// (`legacy_splits::CascadingEstateEscrow`).
    pub estate_escrows: BTreeMap<Address, crate::inheritance::CascadingEstateEscrow>,
    /// Addresses with archived accounts not yet revived, each with its nonce floor (`archival`).
    pub archived_stubs: BTreeMap<Address, ArchivedAccountStub>,
    /// Archive roots that still have accounts to revive, with how many.
    pub archive_roots: BTreeMap<Hash32, u32>,
    pub archived_total_bits: u128,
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
}

impl LedgerState {
    /// An empty ledger.
    pub fn new() -> Self {
        Self {
            seal_clock: None,
            state_tree: RadixMerkleSet::new(),
            cached_state_root: OnceLock::new(),
            cached_state_commitment_384: OnceLock::new(),
            cached_state_commitment_512: OnceLock::new(),
            accounts_total_bits: 0,
            stealth_utxos_total_bits: 0,
            locked_contracts_total_bits: 0,
            open_script_vaults_count: 0,
            max_order_seq: 0,
            latest_epoch: EpochId(0),
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            legacy_supply_floor_bps: 0,
            legacy_supply_floor_from_epoch: 0,
            accounts: BTreeMap::new(),
            key_bundles: BTreeMap::new(),
            stealth_utxos: BTreeMap::new(),
            miner_balances: BTreeMap::new(),
            vaults: BTreeMap::new(),
            htlcs: BTreeMap::new(),
            pay_channels: BTreeMap::new(),
            script_vaults: BTreeMap::new(),
            session_states: BTreeMap::new(),
            tokens: BTreeMap::new(),
            asset_balances: BTreeMap::new(),
            group_pledges: BTreeMap::new(),
            book_orders: BTreeMap::new(),
            handles: BTreeMap::new(),
            lane_nonces: BTreeMap::new(),
            deeds: BTreeMap::new(),
            endorsements: BTreeMap::new(),
            polls: BTreeMap::new(),
            poll_delegations: BTreeMap::new(),
            deposit_filters: BTreeMap::new(),
            pq_pool_notes: Vec::new(),
            pq_pool_roots: BTreeSet::new(),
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
            archived_stubs: BTreeMap::new(),
            archive_roots: BTreeMap::new(),
            archived_total_bits: 0,
            role_proxies: BTreeMap::new(),
            trade_keys: BTreeMap::new(),
            guardian_keys: BTreeMap::new(),
            limited_key_limits: BTreeMap::new(),
            limited_key_spends: BTreeMap::new(),
            spent_nullifiers: crate::shared_set::SharedSet::new(),
            finalized_txs: crate::shared_set::SharedSet::new(),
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
        unreplenished_archived_bits: u64,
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
        last_epoch_distributed_bits: u64,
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
    pub fn forwarding_phi_leaf_of(phi_bytes: Option<&[u8; 36]>) -> Option<Hash32> {
        phi_bytes.map(|bytes| xcr_crypto::domain_hash("XCR.STATE.FORWARDING_PHI.V1", &[bytes]))
    }

    /// Appends a [`crate::WalRecord::SetForwardingPhi`] snapshot record when set.
    pub fn push_forwarding_phi_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if let Some(phi_bytes) = self.forwarding_phi_bytes {
            out.push(crate::WalRecord::SetForwardingPhi { phi_bytes });
        }
    }
}

impl Default for LedgerState {
    fn default() -> Self {
        Self::new()
    }
}
