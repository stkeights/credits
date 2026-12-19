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

//! **Restricted keys**: a helper key bound to one role, with no power to withdraw.
//!
//! The owner binds a poll-only key ([`NodeRpcRequest::BindOrUseRestrictedKey`]) or a
//! trade-only key with its band of limits ([`NodeRpcRequest::BindTradeKey`]). A poll-only key
//! votes in the owner's name; a trade-only key posts orders for the owner within its band, and
//! everything an order takes and later pays stays in the owner's Account.
//! [`NodeRpcRequest::GetRestrictedKey`] answers with the key in force ([`key_info`]).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use xcr_contracts::key_rotation::may_act;
use xcr_contracts::restricted_keys::{
    AgentQuotaPolicy, KEY_ROLE_POLL_ONLY, KEY_ROLE_TRADE_ONLY, TradeKeyBand, TradeKeyUsage,
    check_trade_key_order_with_caps, restricted_key_bind_digest, restricted_key_use_digest,
    verify_restricted_key_sig, verify_trade_key_bind_in,
};
use xcr_crypto::{chain_domain_hash, verify_agile_signature_bytes};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{
    ArchivedAccountStub, LedgerState, MAX_POLL_VOTERS, StoredOrder, StoredTradeKey, WalRecord,
};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::polls::POLLS_NOT_ON_THIS_NETWORK;
use crate::staged_ledger::{
    StagedLedger, archive_stub_record, checked_quote_bits_u128, credit_account_or_archived,
};
use crate::{
    Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, require_weight_fee,
    unchanged,
};

/// Maximum active restricted delegate keys bound to a single owner (`STATE-09`).
pub const MAX_RESTRICTED_KEYS_PER_OWNER: usize = 64;

/// Why the first form of bind is refused for a trade-only key (fits inside `Str(256)` with
/// `"rejected: "` prefix).
pub const TRADE_KEY_NEEDS_LIMITS: &str = "a trade-only key must be bound with its limits: \
     use `restricted-key-bind --role trade` with `--asset`, `--min-sell-bits`, `--max-buy-bits`, \
     `--max-units-day`, `--max-fee-bits`, and `--max-fee-bits-day`";

/// Why a trade-only key with no band on record can place no order.
pub const TRADE_KEY_HAS_NO_LIMITS: &str =
    "this trade-only key has no limits on record: its owner must bind it again with limits";

/// The owner binds a trade-only key with its band. One record lowers the owner's Account by the
/// fee and stores the key, the band and a fresh daily usage.
pub fn bind_trade_key(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let min_fee = ctx.min_fee;
    let NodeRpcRequest::BindTradeKey {
        tx_id,
        owner,
        owner_pubkey,
        proxy_pubkey,
        band_bytes,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(
            state,
            *tx_id,
            Amount::ZERO,
            "restricted key action recorded",
        );
    }
    let Some(band) = TradeKeyBand::decode(band_bytes) else {
        return reject(state, *tx_id, "malformed trade-only key limits");
    };
    if let Err(e) = verify_trade_key_bind_in(
        state,
        chain,
        owner,
        owner_pubkey,
        proxy_pubkey,
        &band,
        *fee,
        salt,
        tx_id,
        signature_bytes,
    ) {
        return reject(state, *tx_id, &e.to_string());
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, *tx_id, "fee below weight-scaled minimum");
    }
    let _ = min_fee;
    if !state.tokens.contains_key(&band.asset_id) {
        return reject(state, *tx_id, "the token this key may trade does not exist");
    }
    let delegate = proxy_pubkey.to_address();
    let already_active = state
        .role_proxies
        .get(&(*owner, delegate))
        .is_some_and(|&(_, r, _)| r > 0);
    if !already_active {
        let active_count = state
            .role_proxies
            .range(
                (*owner, Address::from_bytes([0u8; 32]))
                    ..=(*owner, Address::from_bytes([0xFF; 32])),
            )
            .filter(|(_, (_, r, _))| *r > 0)
            .count();
        if active_count >= MAX_RESTRICTED_KEYS_PER_OWNER {
            return reject(
                state,
                *tx_id,
                "maximum active restricted keys per owner reached",
            );
        }
    }
    let o_new = match debit_balance_checked(state, owner, *fee) {
        Ok(b) => b,
        Err(err) => return reject(state, *tx_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    records.push(WalRecord::UpsertTradeKey {
        tx_id: *tx_id,
        key: StoredTradeKey {
            owner: *owner,
            proxy_pubkey: *proxy_pubkey,
            band,
            usage: TradeKeyUsage::NONE,
            bind_id: *tx_id,
        },
        order_updates: Vec::new(),
        asset_updates: Vec::new(),
        account_updates: vec![(*owner, o_new)],
        fee_burned: fs.burned,
    });
    Change::receipt(
        records,
        Some(fs),
        *tx_id,
        Amount::ZERO,
        format!(
            "bound RestrictedKey {} -> TradeOnly (0 withdrawal power): sells from {} bits a \
                 unit, buys up to {} bits a unit, {} units a day",
            proxy_pubkey.to_address().short_hex(),
            band.min_sell_price_bits,
            band.max_buy_price_bits,
            band.max_units_per_day
        ),
    )
}

/// Runs a [`NodeRpcRequest::BindOrUseRestrictedKey`]: binds a poll-only key (or revokes one),
/// or acts with a bound key at the seal's time.
pub fn bind_or_use(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let polls_enabled = ctx.polls_enabled;
    let now_unix = ctx.now_unix;
    let NodeRpcRequest::BindOrUseRestrictedKey {
        is_execute,
        tx_id,
        owner,
        actor_pubkey,
        proxy_pubkey,
        role,
        target_id,
        vote_choice_or_side,
        units,
        price_bits,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if state.spent_nullifiers.contains(tx_id) {
            return unchanged(
                state,
                *tx_id,
                Amount::ZERO,
                "restricted key action recorded",
            );
        }
        if !*is_execute {
            // A trade-only key bound without limits could post any order for its owner: sell
            // the owner's tokens for nothing, buy at any price, pay any fee. It is bound only
            // with a band ([`bind_trade_key`]).
            if *role == KEY_ROLE_TRADE_ONLY {
                return reject(state, *tx_id, TRADE_KEY_NEEDS_LIMITS);
            }
            let expected = restricted_key_bind_digest(chain, owner, proxy_pubkey, *role, salt);
            let fee_bound =
                xcr_contracts::restricted_keys::restricted_key_signing_digest(chain, tx_id, *fee);
            let bind_sig_ok = verify_restricted_key_sig(actor_pubkey, &fee_bound, signature_bytes);
            if !may_act(state, owner, actor_pubkey)
                || *role > KEY_ROLE_TRADE_ONLY
                || expected != *tx_id
                || require_weight_fee(req, *fee, ctx).is_err()
                || !bind_sig_ok
            {
                return reject(state, *tx_id, "invalid RestrictedKey bind signature");
            }
            if *role > 0 {
                let delegate = proxy_pubkey.to_address();
                let already_active = state
                    .role_proxies
                    .get(&(*owner, delegate))
                    .is_some_and(|&(_, r, _)| r > 0);
                if !already_active {
                    let active_count = state
                        .role_proxies
                        .range(
                            (*owner, Address::from_bytes([0u8; 32]))
                                ..=(*owner, Address::from_bytes([0xFF; 32])),
                        )
                        .filter(|(_, (_, r, _))| *r > 0)
                        .count();
                    if active_count >= MAX_RESTRICTED_KEYS_PER_OWNER {
                        return reject(
                            state,
                            *tx_id,
                            "maximum active restricted keys per owner reached",
                        );
                    }
                }
            }
            let o_new = match debit_balance_checked(state, owner, *fee) {
                Ok(b) => b,
                Err(err) => return reject(state, *tx_id, err),
            };
            let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
            let role_name = match *role {
                0 => "Revoked",
                KEY_ROLE_POLL_ONLY => "PollOnly (0 withdrawal power)",
                _ => "TradeOnly (0 withdrawal power)",
            };
            records.push(WalRecord::UpsertRestrictedKey {
                tx_id: *tx_id,
                proxy_bind: Some((*owner, *proxy_pubkey, *role, *tx_id)),
                poll: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: vec![(*owner, o_new)],
                fee_burned: fs.burned,
            });
            Change::receipt(
                records,
                Some(fs),
                *tx_id,
                Amount::ZERO,
                format!(
                    "bound RestrictedKey {} -> {role_name}",
                    proxy_pubkey.to_address().short_hex()
                ),
            )
        } else {
            let delegate = actor_pubkey.to_address();
            let Some(&(bound_pk, bound_role, bind_id)) =
                state.role_proxies.get(&(*owner, delegate))
            else {
                return reject(state, *tx_id, "no active RestrictedKey bound for delegate");
            };
            // The use commits to the bind in force: one signed under an earlier bind of this
            // key (before a revoke or a rebind) is another id and is refused.
            let expected = restricted_key_use_digest(
                chain,
                owner,
                &bind_id,
                *role,
                target_id,
                *vote_choice_or_side,
                *units,
                *price_bits,
                salt,
            );
            let fee_bound =
                xcr_contracts::restricted_keys::restricted_key_signing_digest(chain, tx_id, *fee);
            let use_sig_ok = verify_restricted_key_sig(actor_pubkey, &fee_bound, signature_bytes);
            if bound_pk != *actor_pubkey
                || bound_role != *role
                || expected != *tx_id
                || !use_sig_ok
                || (*role == KEY_ROLE_POLL_ONLY && !fee.is_zero())
            {
                return reject(
                    state,
                    *tx_id,
                    "RestrictedKey role mismatch or invalid signature",
                );
            }

            if *role == KEY_ROLE_POLL_ONLY {
                if !polls_enabled {
                    return reject(state, *tx_id, POLLS_NOT_ON_THIS_NETWORK);
                }
                if !state.wallet_holds_xcr(owner) {
                    return reject(state, *tx_id, "voting in a poll requires a funded wallet");
                }
                if *vote_choice_or_side > 2 {
                    return reject(state, *tx_id, "invalid vote choice");
                }
                let Some(mut prop) = state.polls.get(target_id).cloned() else {
                    return reject(state, *tx_id, "poll not found");
                };
                if now_unix >= prop.deadline_unix {
                    return reject(state, *tx_id, "this poll has closed");
                }
                if let Some(slot) = prop.votes.iter_mut().find(|(v, _)| v == owner) {
                    slot.1 = *vote_choice_or_side;
                } else {
                    if prop.votes.len() >= MAX_POLL_VOTERS {
                        return reject(
                            state,
                            *tx_id,
                            "this poll has reached the maximum voter limit",
                        );
                    }
                    prop.votes.push((*owner, *vote_choice_or_side));
                }
                records.push(WalRecord::UpsertRestrictedKey {
                    tx_id: *tx_id,
                    proxy_bind: None,
                    poll: Some(prop.clone()),
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
                Change::receipt(
                    records,
                    None,
                    *tx_id,
                    Amount::ZERO,
                    format!(
                        "RestrictedKey[PollOnly] cast vote for {} on `{}` (0 withdrawal)",
                        owner.short_hex(),
                        prop.title
                    ),
                )
            } else if *role == KEY_ROLE_TRADE_ONLY {
                if *units == 0
                    || *price_bits == 0
                    || require_weight_fee(req, *fee, ctx).is_err()
                    || !state.tokens.contains_key(target_id)
                {
                    return reject(state, *tx_id, "invalid restricted-key order");
                }
                let is_sell = *vote_choice_or_side != 0;
                // The order must fit the band its owner bound the key with, fee and daily caps
                // included, judged at the seal's time. A key with no band on record (bound
                // before bands existed) can place no order.
                let Some(stored) = state.trade_key(owner, &delegate) else {
                    return reject(state, *tx_id, TRADE_KEY_HAS_NO_LIMITS);
                };
                let usage = match check_trade_key_order_with_caps(
                    &stored.band,
                    &stored.usage,
                    target_id,
                    is_sell,
                    *units,
                    *price_bits,
                    *fee,
                    now_unix,
                ) {
                    Ok(usage) => usage,
                    Err(e) => return reject(state, *tx_id, &e.to_string()),
                };
                let key = StoredTradeKey {
                    usage,
                    ..stored.clone()
                };
                let Some(initial_owner_bal) = state.accounts.get(owner).map(|p| p.state.balance)
                else {
                    return reject(state, *tx_id, "owner Pocket not found");
                };
                let price_u128 = *price_bits;
                let mut stage = StagedLedger::new(state);
                if let Err(e) = stage.debit_xcr(owner, *fee) {
                    return reject(state, *tx_id, e);
                }
                let bond = Amount::from_bits(ctx.state_hygiene.order_storage_bond_bits);
                let escrow_xcr = if is_sell {
                    if let Err(e) = stage.debit_asset(owner, target_id, *units) {
                        return reject(state, *tx_id, e);
                    }
                    let (sold, xcr_bits) = match stage.sell_into_bids(target_id, *units, price_u128)
                    {
                        Ok(v) => v,
                        Err(e) => return reject(state, *tx_id, e),
                    };
                    if let Err(e) = stage.credit_xcr(owner, Amount::from_bits(xcr_bits)) {
                        return reject(state, *tx_id, e);
                    }
                    let rem = *units - sold;
                    if rem > 0 {
                        if !bond.is_zero()
                            && let Err(e) = stage.debit_xcr(owner, bond)
                        {
                            return reject(state, *tx_id, e);
                        }
                        let seq = stage.next_seq;
                        stage.next_seq += 1;
                        stage.orders.insert(
                            *tx_id,
                            StoredOrder {
                                order_id: *tx_id,
                                seq_priority: seq,
                                maker: *owner,
                                asset_id: *target_id,
                                is_sell_asset: true,
                                remaining_units: rem,
                                price_bits_per_unit: price_u128,
                                escrowed_xcr: bond,
                                closed: false,
                            },
                        );
                        bond
                    } else {
                        Amount::ZERO
                    }
                } else {
                    let Some(max_quote_bits) = checked_quote_bits_u128(*units, price_u128) else {
                        return reject(state, *tx_id, "order quote overflow");
                    };
                    if let Err(e) = stage.debit_xcr(owner, Amount::from_bits(max_quote_bits)) {
                        return reject(state, *tx_id, e);
                    }
                    let (bought, spent_bits) =
                        match stage.buy_from_asks(target_id, *units, price_u128, max_quote_bits) {
                            Ok(v) => v,
                            Err(e) => return reject(state, *tx_id, e),
                        };
                    if let Err(e) = stage.credit_asset(owner, target_id, bought) {
                        return reject(state, *tx_id, e);
                    }
                    let rem_units = *units - bought;
                    let Some(rem_escrow_bits) = checked_quote_bits_u128(rem_units, price_u128)
                    else {
                        return reject(state, *tx_id, "order escrow overflow");
                    };
                    let refund_bits = max_quote_bits - spent_bits - rem_escrow_bits;
                    if let Err(e) = stage.credit_xcr(owner, Amount::from_bits(refund_bits)) {
                        return reject(state, *tx_id, e);
                    }
                    if rem_units > 0 {
                        let Some(total_escrow_bits) = rem_escrow_bits.checked_add(bond.bits())
                        else {
                            return reject(state, *tx_id, "order escrow + bond overflow");
                        };
                        if !bond.is_zero()
                            && let Err(e) = stage.debit_xcr(owner, bond)
                        {
                            return reject(state, *tx_id, e);
                        }
                        let esc = Amount::from_bits(total_escrow_bits);
                        let seq = stage.next_seq;
                        stage.next_seq += 1;
                        stage.orders.insert(
                            *tx_id,
                            StoredOrder {
                                order_id: *tx_id,
                                seq_priority: seq,
                                maker: *owner,
                                asset_id: *target_id,
                                is_sell_asset: false,
                                remaining_units: rem_units,
                                price_bits_per_unit: price_u128,
                                escrowed_xcr: esc,
                                closed: false,
                            },
                        );
                        esc
                    } else {
                        Amount::ZERO
                    }
                };
                let final_owner_bal = stage.account_bal(owner).unwrap_or(Amount::ZERO);
                if let Some(net_debit) = initial_owner_bal.checked_sub(final_owner_bal)
                    && !net_debit.is_zero()
                    && let Err(e) = debit_balance_checked(state, owner, net_debit)
                {
                    return reject(state, *tx_id, e);
                }
                let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
                let ((order_updates, asset_updates, account_updates), archive_rec) =
                    stage.into_deltas_with_archive();
                records.push(WalRecord::UpsertTradeKey {
                    tx_id: *tx_id,
                    key,
                    order_updates,
                    asset_updates,
                    account_updates,
                    fee_burned: fs.burned,
                });
                records.extend(archive_rec);
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    escrow_xcr,
                    format!(
                        "RestrictedKey[TradeOnly] posted order strictly for owner {} (0 external withdrawal)",
                        owner.short_hex()
                    ),
                )
            } else {
                reject(state, *tx_id, "unsupported restricted key role")
            }
        }
    }
}

/// The reply to [`NodeRpcRequest::GetRestrictedKey`]: the key in force for `owner` and
/// `delegate`, its band if it is a trade-only key with one, and what it has used of its
/// daily caps on the day of `now_unix` (nothing, if its last order was on an earlier day).
pub fn key_info(
    state: &LedgerState,
    owner: &Address,
    delegate: &Address,
    now_unix: u64,
) -> NodeRpcResponse {
    let today = now_unix / xcr_contracts::restricted_keys::TRADE_KEY_DAY_SECS;
    let Some(&(pk, role, bind_id)) = state
        .role_proxies
        .get(&(*owner, *delegate))
        .filter(|(_, role, _)| *role > 0)
    else {
        return NodeRpcResponse::RestrictedKeyInfo {
            found: false,
            role: 0,
            proxy_pubkey: None,
            bind_id: Hash32::from_bytes([0; 32]),
            band_bytes: Vec::new(),
            day: today,
            units_today: 0,
            fee_bits_today: 0,
        };
    };
    let trade = state.trade_key(owner, delegate);
    let (units_today, fee_bits_today) = trade
        .filter(|k| k.usage.day == today)
        .map_or((0, 0), |k| (k.usage.units, k.usage.fee_bits));
    NodeRpcResponse::RestrictedKeyInfo {
        found: true,
        role,
        proxy_pubkey: Some(pk),
        bind_id,
        band_bytes: trade.map_or_else(Vec::new, |k| k.band.encode().to_vec()),
        day: today,
        units_today,
        fee_bits_today,
    }
}

/// Canonical chain-domain-separated digest signed by [`AgentQuotaPolicy::agent_key`] to authorize
/// a bounded autonomous-agent payment (`[E-07]`).
#[allow(clippy::too_many_arguments)]
pub fn agent_quota_spend_digest(
    chain: &ChainDomain,
    owner: &Address,
    recipient: &Address,
    amount: Amount,
    fee: Amount,
    epoch: u64,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.AGENT_QUOTA.SPEND.V1",
        chain,
        &[
            owner.as_bytes(),
            recipient.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            &epoch.to_le_bytes(),
            salt,
        ],
    )
}

/// Executes an autonomous AI-agent spend guarded by [`AgentQuotaPolicy`] (`[E-07]`), returning
/// `(Outcome, Some(updated_epoch_spent_bits))` on acceptance or `(Outcome, None)` on rejection.
///
/// Enforces:
/// 1. Replay nullifier check (`tx_id` not in `state.spent_nullifiers`).
/// 2. [`AgentQuotaPolicy::check_spend`] (owner kill-switch, recipient allowlist, per-tx cap,
///    and checked cumulative per-epoch cap).
/// 3. Suite-agile PQ signature verification by `policy.agent_key` (`SLH-DSA-256s` `0x07`,
///    `SLH-DSA-128s/f`, `HybridMlDsa87`, `HybridSchnorr25519MlDsa65`).
/// 4. Minimum execution fee, deposit filter, owner balance + daily limit, and exact conservation.
#[allow(clippy::too_many_arguments)]
pub fn execute_agent_quota_spend_tracked(
    chain: &ChainDomain,
    owner: &Address,
    policy: &AgentQuotaPolicy,
    epoch_spent_bits: u128,
    recipient: &Address,
    amount: Amount,
    fee: Amount,
    epoch: u64,
    salt: &[u8; 16],
    agent_signature_bytes: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
) -> (Outcome, Option<u128>) {
    let tx_id = agent_quota_spend_digest(chain, owner, recipient, amount, fee, epoch, salt);
    if state.spent_nullifiers.contains(&tx_id) {
        return (
            unchanged(state, tx_id, Amount::ZERO, "agent quota spend recorded"),
            None,
        );
    }
    if fee < ctx.min_fee {
        return (reject(state, tx_id, "fee below minimum"), None);
    }
    let next_epoch_spent = match policy.check_spend(amount.bits(), epoch_spent_bits, recipient) {
        Ok(next) => next,
        Err(err) => return (reject(state, tx_id, err), None),
    };
    if verify_agile_signature_bytes(
        &policy.agent_key,
        tx_id.as_bytes(),
        agent_signature_bytes,
        None,
        None,
    )
    .is_err()
    {
        return (
            reject(state, tx_id, "invalid AgentQuotaPolicy agent signature"),
            None,
        );
    }
    if owner != recipient
        && let Err(err) = state.check_deposit_filter_allowed(owner, recipient, amount)
    {
        return (reject(state, tx_id, err), None);
    }
    let net_debit = if owner == recipient {
        fee
    } else {
        match amount.checked_add(fee) {
            Some(tot) => tot,
            None => {
                return (
                    reject(state, tx_id, "agent spend amount + fee overflow"),
                    None,
                );
            }
        }
    };
    let new_owner_bal = match debit_balance_checked(state, owner, net_debit) {
        Ok(b) => b,
        Err(err) => return (reject(state, tx_id, err), None),
    };
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    accounts.insert(*owner, new_owner_bal);
    if owner != recipient
        && let Err(err) =
            credit_account_or_archived(state, &mut accounts, &mut stubs, recipient, amount)
    {
        return (reject(state, tx_id, err), None);
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let mut records = vec![WalRecord::UpsertLaneOrBundle {
        tx_id,
        lane_update: None,
        order_updates: Vec::new(),
        asset_updates: Vec::new(),
        account_updates: accounts.into_iter().collect(),
        fee_burned: fs.burned,
    }];
    records.extend(archive_stub_record(stubs));
    let outcome = Change::receipt(
        records,
        Some(fs),
        tx_id,
        amount,
        format!(
            "AgentQuotaPolicy settled {} to {} (epoch spent: {} / {} bits)",
            amount.format_symbolic(),
            recipient.short_hex(),
            next_epoch_spent,
            policy.max_bits_per_epoch
        ),
    );
    (outcome, Some(next_epoch_spent))
}

/// Convenience wrapper over [`execute_agent_quota_spend_tracked`] returning only the [`Outcome`].
#[allow(clippy::too_many_arguments)]
pub fn execute_agent_quota_spend(
    chain: &ChainDomain,
    owner: &Address,
    policy: &AgentQuotaPolicy,
    epoch_spent_bits: u128,
    recipient: &Address,
    amount: Amount,
    fee: Amount,
    epoch: u64,
    salt: &[u8; 16],
    agent_signature_bytes: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    execute_agent_quota_spend_tracked(
        chain,
        owner,
        policy,
        epoch_spent_bits,
        recipient,
        amount,
        fee,
        epoch,
        salt,
        agent_signature_bytes,
        state,
        ctx,
    )
    .0
}

#[cfg(test)]
mod state_14_16_17_tests {
    use super::*;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_contracts::deposit_filter::sign_deposit_filter;
    use xcr_contracts::group_pledges::{sign_group_pledge_create, sign_group_pledge_join};
    use xcr_contracts::keys::{account_keypair, sign_self_contained};
    use xcr_contracts::order_book::LimitOrder;
    use xcr_contracts::restricted_keys::{restricted_key_signing_digest, sign_trade_key_bind};
    use xcr_contracts::tokens::TokenIssue;
    use xcr_primitives::{AccountState, EpochId};
    use xcr_state::{ArchiveRecord, ArchivedAccountLeaf, DormantArchiveTree};

    #[test]
    fn unfunded_zero_fee_ops_rejected_state_14_and_trade_key_matches_orders_state_16_and_archived_credits_state_17()
     {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(0));
        let ctx = Ctx::new(rules, 1_900_000_000);
        let fee = crate::test_fee(&ctx);

        let s_alice = [0x11; 32];
        let s_bob = [0x22; 32];
        let s_empty = [0x33; 32];
        let s_proxy = [0x44; 32];
        let alice = account_keypair(&s_alice);
        let bob = account_keypair(&s_bob);
        let empty = account_keypair(&s_empty);
        let proxy = account_keypair(&s_proxy);

        let mut state = LedgerState::new();
        let bal = Amount::from_credits(50).unwrap();
        for (kp, b) in [(&alice, bal), (&bob, bal), (&empty, Amount::ZERO)] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(b, bal),
                },
                true,
            );
        }

        // STATE-14: 0-balance Account cannot set DepositFilter for free.
        let (e_addr, e_pk, df_id, df_sig) = sign_deposit_filter(
            &chain,
            &s_empty,
            Amount::from_bits(100),
            false,
            &[],
            [1; 16],
        )
        .unwrap();
        let df_req = NodeRpcRequest::SetDepositFilter {
            tx_id: df_id,
            owner: e_addr,
            owner_pubkey: e_pk,
            min_deposit: Amount::from_bits(100),
            strict_allowlist_only: false,
            allowlist: Vec::new(),
            salt: [1; 16],
            signature_bytes: df_sig,
        };
        let Some(Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. })) =
            crate::execute(&chain, &df_req, &state, &ctx)
        else {
            panic!("expected rejected receipt");
        };
        assert!(!accepted, "0-balance DepositFilter spam must be rejected");

        // Issue token and give Bob XCR to post a resting bid, then archive Bob's Account (STATE-17)
        // and cross Bob's bid using Alice's TradeOnly restricted key (STATE-16)!
        let m = TokenIssue::sign_new(&chain, &s_alice, "DEX", 1_000, 0, fee, [2; 16]).unwrap();
        let issue = NodeRpcRequest::IssueToken {
            asset_id: m.asset_id,
            issuer: m.issuer,
            issuer_pubkey: m.issuer_pubkey,
            ticker: m.ticker,
            total_supply: m.total_supply as u64,
            decimals: m.decimals,
            fee: m.fee,
            salt: m.salt,
            signature_bytes: m.signature_bytes,
        };
        let Some(Outcome::Write(ch)) = crate::execute(&chain, &issue, &state, &ctx) else {
            panic!("issue must succeed");
        };
        for r in ch.records {
            state.apply_in_memory(r, true);
        }

        // Bob places resting bid for 10 units @ 1_000_000 bits/unit.
        let bid = LimitOrder::sign_new(
            &chain, &s_bob, m.asset_id, false, 10, 1_000_000, false, fee, [3; 16],
        )
        .unwrap();
        let bid_id = bid.order_id;
        let bid_req = NodeRpcRequest::PlaceOrder {
            order_id: bid.order_id,
            maker: bid.maker,
            maker_pubkey: bid.maker_pubkey,
            asset_id: m.asset_id,
            is_sell_asset: false,
            asset_units: 10,
            price_bits_per_unit: 1_000_000,
            fee,
            salt: [3; 16],
            signature_bytes: bid.signature_bytes,
            immediate_or_cancel: false,
        };
        let Some(Outcome::Write(ch)) = crate::execute(&chain, &bid_req, &state, &ctx) else {
            panic!("bid must succeed");
        };
        for r in ch.records {
            state.apply_in_memory(r, true);
        }

        // Bob also joins a GroupPledge that will miss its goal and refund while Bob is archived!
        let deadline = ctx.now_unix + 60;
        let (_, c_pk, gp_id, gp_sig) = sign_group_pledge_create(
            &chain,
            &s_alice,
            &alice.address(),
            "Goal",
            Amount::from_credits(100).unwrap(),
            deadline,
            fee,
            [4; 16],
        )
        .unwrap();
        let gp_create = NodeRpcRequest::CreateGroupPledge {
            group_pledge_id: gp_id,
            creator: alice.address(),
            creator_pubkey: c_pk,
            beneficiary: alice.address(),
            title: "Goal".to_owned(),
            goal_amount: Amount::from_credits(100).unwrap(),
            deadline_unix: deadline,
            fee,
            salt: [4; 16],
            signature_bytes: gp_sig,
        };
        let Some(Outcome::Write(ch)) = crate::execute(&chain, &gp_create, &state, &ctx) else {
            panic!("gp create");
        };
        for r in ch.records {
            state.apply_in_memory(r, true);
        }
        let pledge_amt = Amount::from_credits(5).unwrap();
        let (_, b_pk, join_id, join_sig) =
            sign_group_pledge_join(&chain, &s_bob, &gp_id, pledge_amt, fee, [5; 16]);
        let gp_join = NodeRpcRequest::JoinGroupPledge {
            pledge_id: join_id,
            group_pledge_id: gp_id,
            backer: bob.address(),
            backer_pubkey: b_pk,
            amount: pledge_amt,
            fee,
            salt: [5; 16],
            signature_bytes: join_sig,
        };
        let Some(Outcome::Write(ch)) = crate::execute(&chain, &gp_join, &state, &ctx) else {
            panic!("gp join");
        };
        for r in ch.records {
            state.apply_in_memory(r, true);
        }

        // Archive Bob's Account!
        let bob_account = state.accounts[&bob.address()].clone();
        let leaf = ArchivedAccountLeaf {
            address: bob.address(),
            public_key: bob_account.public_key,
            balance: bob_account.state.balance,
            nonce: bob_account.state.nonce,
            daily_limit: bob_account.state.daily_limit,
            archived_at_epoch: EpochId(5),
            aux_commitment: bob_account.state.aux_commitment,
            archive_seq: 0,
        };
        let arch_tree = DormantArchiveTree::build(vec![leaf]);
        let arch_root = arch_tree.root();
        state.apply_in_memory(
            WalRecord::Archive(ArchiveRecord::Archive {
                archive_root: arch_root,
                evict_key_bundles: false,
                addresses: vec![bob.address()],
            }),
            true,
        );
        assert!(!state.accounts.contains_key(&bob.address()));
        let bob_archived_before = state.archived_stubs[&bob.address()].archived_bits;

        // Bind TradeOnly key for Alice and cross Bob's resting bid!
        let band = TradeKeyBand {
            asset_id: m.asset_id,
            min_sell_price_bits: 900_000,
            max_buy_price_bits: 800_000,
            max_units_per_order: Some(100),
            max_units_per_day: 1_000,
            max_fee_bits_per_order: fee.bits() * 10,
            max_fee_bits_per_day: fee.bits() * 100,
        };
        let (_, o_pk, bind_id, bind_sig) =
            sign_trade_key_bind(&chain, &s_alice, &proxy.public_key(), &band, fee, [6; 16])
                .unwrap();
        let bind_req = NodeRpcRequest::BindTradeKey {
            tx_id: bind_id,
            owner: alice.address(),
            owner_pubkey: o_pk,
            proxy_pubkey: proxy.public_key(),
            band_bytes: band.encode().to_vec(),
            fee,
            salt: [6; 16],
            signature_bytes: bind_sig,
        };
        let Some(Outcome::Write(ch)) = crate::execute(&chain, &bind_req, &state, &ctx) else {
            panic!("bind trade key");
        };
        for r in ch.records {
            state.apply_in_memory(r, true);
        }

        let alice_bal_before = state.accounts[&alice.address()].state.balance;
        let mut proxy_mut = account_keypair(&s_proxy);
        let p_pk = proxy_mut.public_key();
        let use_id = restricted_key_use_digest(
            &chain,
            &alice.address(),
            &bind_id,
            KEY_ROLE_TRADE_ONLY,
            &m.asset_id,
            1,
            10,
            950_000,
            &[7; 16],
        );
        let fee_bound = restricted_key_signing_digest(&chain, &use_id, fee);
        let use_sig = sign_self_contained(&mut proxy_mut, fee_bound.as_bytes());
        let use_req = NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: true,
            tx_id: use_id,
            owner: alice.address(),
            actor_pubkey: p_pk,
            proxy_pubkey: p_pk,
            role: KEY_ROLE_TRADE_ONLY,
            target_id: m.asset_id,
            vote_choice_or_side: 1,
            units: 10,
            price_bits: 950_000,
            fee,
            salt: [7; 16],
            signature_bytes: use_sig,
        };
        let Some(Outcome::Write(ch)) = crate::execute(&chain, &use_req, &state, &ctx) else {
            panic!("TradeOnly crossed sell must succeed even when bid maker is archived");
        };
        for r in ch.records {
            state.apply_in_memory(r, true);
        }
        // STATE-16: TradeOnly order matched immediately against Bob's bid (10 * 1_000_000 bits)!
        assert!(!state.book_orders.contains_key(&bid_id));
        assert!(!state.book_orders.contains_key(&use_id));
        assert_eq!(state.asset_balances[&(bob.address(), m.asset_id)], 10);
        assert_eq!(
            state.accounts[&alice.address()].state.balance,
            alice_bal_before
                .checked_add(Amount::from_bits(10_000_000))
                .unwrap()
                .checked_sub(fee)
                .unwrap()
        );

        // STATE-17: Finalize expired GroupPledge -> refunds archived Bob!
        let mut expired_ctx = ctx;
        expired_ctx.now_unix = deadline + 1;
        let fin_req = NodeRpcRequest::FinalizeGroupPledge {
            group_pledge_id: gp_id,
        };
        let Some(Outcome::Write(ch)) = crate::execute(&chain, &fin_req, &state, &expired_ctx)
        else {
            panic!("GroupPledge refund must succeed for archived backer");
        };
        for r in ch.records {
            state.apply_in_memory(r, true);
        }
        let expected_bond = ctx.state_hygiene.order_storage_bond_bits;
        assert_eq!(
            state.archived_stubs[&bob.address()].archived_bits,
            bob_archived_before + expected_bond + pledge_amt.bits()
        );

        // Reviving Bob's archived Account restores original leaf balance + bond + pledge refund!
        state.apply_in_memory(
            WalRecord::Archive(ArchiveRecord::Revive {
                archive_root: arch_root,
                leaf,
            }),
            true,
        );
        assert_eq!(
            state.accounts[&bob.address()].state.balance.bits(),
            bob_archived_before + expected_bond + pledge_amt.bits()
        );
    }
}
