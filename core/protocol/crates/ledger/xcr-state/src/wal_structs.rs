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

//! How each stored object is laid out inside a write-ahead log record: one line per field,
//! in the order the fields are stored.
//!
//! The record table (`wal_table`) names these for the fields of each record. The objects that
//! belong to one feature have their layouts in that feature's module.

use alloc::vec::Vec;
use xcr_codec::struct_codec;
use xcr_contracts::amm_pools::{MAX_STABLESWAP_AMP, MIN_STABLESWAP_AMP, PoolCurve};
use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
use xcr_contracts::wire::{
    Addr, Amt, Codec, Epoch, Flag, Hash, Opt, Pubkey, Raw, Sampler, U8, U16, U64, U128, ZeroIsUnset,
};
use xcr_crypto::{HYBRID_SIGNATURE_WITH_KEY_BYTES, STEALTH_URI_MAX_LEN};
use xcr_primitives::{AccountState, PendingWithdrawal, VaultState};

use crate::archival::ArchivedBatchRoot;

use crate::records::{
    MAX_POLL_VOTERS, StoredDeed, StoredDepositFilter, StoredDrop, StoredEndorsement,
    StoredGroupPledge, StoredHeldPayment, StoredHtlc, StoredLiquidityPool, StoredOnchainHandle,
    StoredOrder, StoredPayChannel, StoredPoll, StoredScriptVault, StoredSessionState, StoredToken,
};
use crate::wal_fields::{ANY, Blob16, Counted16, Fixed, Many, Text8, Text16};

struct_codec! {
    /// An Account's balance, nonce, daily spending, last-touched epoch, and spare commitment.
    pub Account for AccountState {
        balance: Amt, nonce: U64, daily_spent: Amt, daily_limit: Amt, current_day: U64,
        last_touched_epoch: Epoch, aux_commitment: ZeroIsUnset,
    }
}

struct_codec! {
    pub Htlc for StoredHtlc {
        escrow_id: Hash, sender: Addr, recipient: Addr, amount: Amt, hashlock: Hash,
        expiry_unix: U64, status: U8, revealed_preimage: Opt(Raw),
    }
}

struct_codec! {
    pub PayChan for StoredPayChannel {
        channel_id: Hash, payer: Addr, payer_pubkey: Pubkey, payee: Addr, deposit: Amt,
        expiry_unix: U64, closed: Flag, settled_amount: Amt,
    }
}

struct_codec! {
    pub ScriptVault for StoredScriptVault {
        vault_id: Hash, depositor: Addr, script_hash: Hash, amount: Amt, spent: Flag,
    }
}

struct_codec! {
    pub Session for StoredSessionState {
        session_id: Hash, cumulative_spent: Amt, revoked: Flag,
    }
}

struct_codec! {
    pub Token for StoredToken {
        asset_id: Hash, issuer: Addr, ticker: Text8(1..=12), total_supply: U64, decimals: U8,
    }
}

struct_codec! {
    pub Pledge for StoredGroupPledge {
        group_pledge_id: Hash, creator: Addr, beneficiary: Addr, title: Text8(1..=48),
        goal_amount: Amt, deadline_unix: U64, status: U8, pledges: Counted16(ANY, (Addr, Amt)),
    }
}

struct_codec! {
    /// A limit order. Refused if it is open with units left and no price, or an open bid
    /// whose total cost does not fit in a `u128`.
    pub Order for StoredOrder {
        order_id: Hash, seq_priority: U64, maker: Addr, asset_id: Hash, is_sell_asset: Flag,
        remaining_units: U64, price_bits_per_unit: U128, escrowed_xcr: Amt, closed: Flag,
    } accept order_is_valid
}

impl Fixed for Order {
    // 32 + 8 + 32 + 32 + 1 + 8 + 16 + 16 + 1 = 146
    const BYTES: usize = 146;
}

fn order_is_valid(o: &StoredOrder) -> bool {
    if o.closed {
        return true;
    }
    let priced = o.remaining_units == 0 || o.price_bits_per_unit != 0;
    let cost_fits = o.is_sell_asset
        || u128::from(o.remaining_units)
            .checked_mul(o.price_bits_per_unit)
            .is_some();
    priced && cost_fits
}

/// Orders a record adds or changes.
pub const ORDERS: Many<Order> = Many(Order);

struct_codec! {
    pub Handle for StoredOnchainHandle {
        name: Text8(3..=24), owner: Addr, owner_pubkey: Pubkey,
        stealth_uri: Text16(STEALTH_URI_MAX_LEN), owner_since_epoch: U64,
    }
}

struct_codec! {
    pub Deed for StoredDeed {
        deed_id: Hash, issuer: Addr, owner: Addr, collection: Text8(1..=24),
        title: Text8(1..=48), content_hash: Hash,
    }
}

struct_codec! {
    pub Endorsement for StoredEndorsement {
        endorsement_id: Hash, endorser: Addr, subject: Addr, schema: Text8(1..=32),
        claim_commitment: Hash, expiry_unix: U64, revoked: Flag,
    }
}

struct_codec! {
    pub Poll for StoredPoll {
        poll_id: Hash, proposer: Addr, title: Text8(1..=48), param_key: Text8(1..=40),
        param_value: U64, deadline_unix: U64, votes: Counted16(MAX_POLL_VOTERS, (Addr, U8)),
    }
}

struct_codec! {
    pub DepositFilter for StoredDepositFilter {
        owner: Addr, min_deposit: Amt, strict_allowlist_only: Flag, allowlist: Many(Addr),
    }
}

/// Legacy V1 liquidity pool codec (pinned wire format for `TAG_UPSERT_LIQUIDITY_POOL`, always
/// decodes `curve: PoolCurve::ConstantProduct`).
pub struct LiquidityPool;

impl Codec<StoredLiquidityPool> for LiquidityPool {
    fn put(&self, value: &StoredLiquidityPool, out: &mut Vec<u8>) {
        Hash.put(&value.asset_id, out);
        Amt.put(&value.reserve_xcr, out);
        U64.put(&value.reserve_asset, out);
        U64.put(&value.total_lp_shares, out);
    }

    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<StoredLiquidityPool> {
        let asset_id = Hash.take(bytes, pos)?;
        let reserve_xcr = Amt.take(bytes, pos)?;
        let reserve_asset = U64.take(bytes, pos)?;
        let total_lp_shares = U64.take(bytes, pos)?;
        Some(StoredLiquidityPool {
            asset_id,
            reserve_xcr,
            reserve_asset,
            total_lp_shares,
            curve: PoolCurve::ConstantProduct,
        })
    }

    fn len(&self, _value: &StoredLiquidityPool) -> usize {
        32 + 16 + 8 + 8
    }

    fn min_encoded_bytes(&self) -> usize {
        32 + 16 + 8 + 8
    }

    fn sample(&self, s: &mut Sampler) -> StoredLiquidityPool {
        StoredLiquidityPool {
            asset_id: Hash.sample(s),
            reserve_xcr: Amt.sample(s),
            reserve_asset: U64.sample(s),
            total_lp_shares: U64.sample(s),
            curve: PoolCurve::ConstantProduct,
        }
    }
}

/// V2 liquidity pool codec encoding curve type (`0 = ConstantProduct`, `1 = StableSwap`) and
/// `amp: u64` (`[E-07]`).
pub struct LiquidityPoolV2;

impl Codec<StoredLiquidityPool> for LiquidityPoolV2 {
    fn put(&self, value: &StoredLiquidityPool, out: &mut Vec<u8>) {
        LiquidityPool.put(value, out);
        let (curve_tag, amp) = match value.curve {
            PoolCurve::ConstantProduct => (0u8, 0u64),
            PoolCurve::StableSwap { amp } => (1u8, amp),
        };
        U8.put(&curve_tag, out);
        U64.put(&amp, out);
    }

    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<StoredLiquidityPool> {
        let mut pool = LiquidityPool.take(bytes, pos)?;
        let curve_tag = U8.take(bytes, pos)?;
        let amp = U64.take(bytes, pos)?;
        let curve = match curve_tag {
            0 if amp == 0 => PoolCurve::ConstantProduct,
            1 => {
                let c = PoolCurve::StableSwap { amp };
                if !c.is_valid() {
                    return None;
                }
                c
            }
            _ => return None,
        };
        pool.curve = curve;
        Some(pool)
    }

    fn len(&self, _value: &StoredLiquidityPool) -> usize {
        32 + 16 + 8 + 8 + 1 + 8
    }

    fn min_encoded_bytes(&self) -> usize {
        32 + 16 + 8 + 8 + 1 + 8
    }

    fn sample(&self, s: &mut Sampler) -> StoredLiquidityPool {
        let mut pool = LiquidityPool.sample(s);
        let is_stable = (s.next() & 1) == 1;
        pool.curve = if is_stable {
            let span = MAX_STABLESWAP_AMP - MIN_STABLESWAP_AMP + 1;
            let amp = MIN_STABLESWAP_AMP + (s.next() % span);
            PoolCurve::StableSwap { amp }
        } else {
            PoolCurve::ConstantProduct
        };
        pool
    }
}

struct_codec! {
    pub HeldPayment for StoredHeldPayment {
        claim_id: Hash, sender: Addr, recipient: Addr, amount: Amt, expiry_unix: U64,
        closed: Flag,
    }
}

struct_codec! {
    pub DropEntry for StoredDrop {
        drop_id: Hash, creator: Addr, each_amount: Amt, remaining_claims: U16,
        claim_key_root: Hash, expiry_unix: U64, claimants: Counted16(ANY, Addr),
    }
}

struct_codec! {
    /// A withdrawal waiting out a Savings Vault's time lock.
    pub Pending for PendingWithdrawal {
        id: U64, destination: Addr, amount: Amt, unlock_at_ms: U64,
    }
}

struct_codec! {
    /// A Savings Vault with its version and queued withdrawals.
    pub Vault for VaultState {
        version: U8, balance: Amt, timelock_ms: U64, guardian_threshold: U8,
        pq_guardian_root: Hash, next_withdrawal_id: U64, pending: Counted16(ANY, Pending),
    }
}

struct_codec! {
    /// Root-only cold-archive batch summary (`T-02`).
    pub ArchivedBatchRootCodec for ArchivedBatchRoot {
        epoch: Epoch, root: Hash, leaf_count: U64, total_archived_bits: U128,
    }
}

struct_codec! {
    /// Extension rollup registry record (`S-05`).
    pub ExtensionEntry for ExtensionRegistryEntry {
        extension_id: Hash, verifier_suite_id: U8, state_root: Hash, batch_nonce: U64,
        owner: Addr, bond: Amt, paused: Flag,
    }
}

struct_codec! {
    /// Active cross-chain atomic swap offer intent.
    pub SwapOffer for AtomicSwapOffer {
        offer_id: Hash, maker_address: Addr, maker_pubkey: Pubkey, xcr_amount: Amt,
        counter_asset: Text8(1..=24), counter_amount: Text8(1..=32), hashlock: Hash,
        timelock_secs: U64, expiry_unix: U64,
        signature_bytes: Blob16(HYBRID_SIGNATURE_WITH_KEY_BYTES),
    }
}
