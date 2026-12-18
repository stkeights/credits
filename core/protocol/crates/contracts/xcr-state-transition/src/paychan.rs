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

//! Payment channels: open, close with the payer's latest voucher (whole-bit or sub-bit), and
//! reclaim by the payer after the grace period.

use xcr_contracts::key_rotation::may_act;
use xcr_contracts::paychan::{
    ChannelCloseProof, PayChanVoucher, SubBitPayChanVoucher, paychan_open_signing_digest,
    paychan_reclaim_opens_at, verify_paychan_reclaim,
};
use xcr_crypto::Signature;
use xcr_primitives::{Amount, ChainDomain};
use xcr_state::{LedgerState, StoredPayChannel, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, opened_marker, reject, unchanged};

/// `OpenPayChannel`: locks the deposit from the payer's Account in a channel to a registered
/// payee, then records that the channel was opened.
pub fn open(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::OpenPayChannel {
        channel_id,
        payer,
        payer_pubkey,
        payee,
        deposit,
        fee,
        expiry_unix,
        salt,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.pay_channels.contains_key(channel_id) {
        return unchanged(state, *channel_id, *deposit, "PayChan already open");
    }
    if state.spent_nullifiers.contains(&opened_marker(channel_id)) {
        return reject(
            state,
            *channel_id,
            "this channel was opened before and has since closed",
        );
    }
    let expected_id =
        paychan_open_signing_digest(chain, payer, payee, *deposit, *fee, *expiry_unix, salt);
    let sig_ok = Signature::from_bytes(signature_bytes)
        .is_some_and(|s| payer_pubkey.verify(expected_id.as_bytes(), &s));
    if !may_act(state, payer, payer_pubkey)
        || expected_id != *channel_id
        || !sig_ok
        || deposit.is_zero()
        || *fee < ctx.min_fee
    {
        return reject(
            state,
            *channel_id,
            "invalid PayChan open signature or params",
        );
    }
    if !state.accounts.contains_key(payee) {
        return reject(state, *channel_id, "payee Pocket must be registered first");
    }
    let Some(total_debit) = deposit.checked_add(*fee) else {
        return reject(state, *channel_id, "PayChan deposit overflow");
    };
    let Some(payer_sp) = state.accounts.get(payer) else {
        return reject(state, *channel_id, "payer Pocket not found");
    };
    let Some(new_payer_bal) = payer_sp.state.balance.checked_sub(total_debit) else {
        return reject(
            state,
            *channel_id,
            "insufficient Pocket balance for PayChan",
        );
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let channel = StoredPayChannel {
        channel_id: *channel_id,
        payer: *payer,
        payer_pubkey: *payer_pubkey,
        payee: *payee,
        deposit: *deposit,
        expiry_unix: *expiry_unix,
        closed: false,
        settled_amount: Amount::ZERO,
    };
    Change::receipt(
        vec![
            WalRecord::UpsertPayChan {
                channel,
                account_updates: vec![(*payer, new_payer_bal)],
                fee_burned: fs.burned,
            },
            WalRecord::RecordSpentNullifiers {
                nullifiers: vec![opened_marker(channel_id)],
            },
        ],
        Some(fs),
        *channel_id,
        *deposit,
        "streaming PayChan opened on-chain",
    )
}

/// `ClosePayChannel`: pays the channel out to the payer's whole-bit voucher.
pub fn close(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    _ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ClosePayChannel {
        channel_id,
        cumulative_amount,
        voucher_signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let Some(ch) = state.pay_channels.get(channel_id) else {
        return reject(state, *channel_id, "PayChan not found");
    };
    if ch.closed {
        return unchanged(
            state,
            *channel_id,
            ch.settled_amount,
            "PayChan already closed",
        );
    }
    let proof = ChannelCloseProof::WholeBit(PayChanVoucher {
        channel_id: *channel_id,
        cumulative_amount: *cumulative_amount,
        signature_bytes: voucher_signature_bytes.clone(),
    });
    let target_settled = match proof.settle_amount_bits(
        chain,
        &ch.channel_id,
        &ch.payer_pubkey,
        ch.deposit,
        ch.settled_amount,
    ) {
        Ok(bits) => bits,
        Err(e) => return reject(state, *channel_id, &e.to_string()),
    };
    settle_channel(state, ch, target_settled, false, *cumulative_amount)
}

/// `ReclaimPayChannel`: the payer takes back what a channel still holds, only with the
/// payer's signature, and only once the grace period after expiry has passed, so until then
/// the payee's voucher close always wins. The payee keeps everything already settled.
pub fn reclaim(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ReclaimPayChannel {
        channel_id,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let Some(ch) = state.pay_channels.get(channel_id) else {
        return reject(state, *channel_id, "PayChan not found");
    };
    if ch.closed {
        return unchanged(
            state,
            *channel_id,
            ch.settled_amount,
            "PayChan already closed",
        );
    }
    if !verify_paychan_reclaim(chain, channel_id, &ch.payer_pubkey, signature_bytes) {
        return reject(state, *channel_id, "only the payer can reclaim a PayChan");
    }
    if ctx.now_unix < paychan_reclaim_opens_at(ch.expiry_unix) {
        return reject(
            state,
            *channel_id,
            "the payee may still close this PayChan: reclaim opens after the grace period",
        );
    }
    settle_channel(state, ch, ch.settled_amount, true, Amount::ZERO)
}

/// `ClosePayChannelSubBit`: closes a channel with the payer's latest sub-bit voucher.
///
/// The pure rule decides what the voucher is worth
/// ([`ChannelCloseProof::settle_amount_bits`]): the signed pico-XCR total rounded down to whole
/// bits, and never more than the channel ever held. The fraction of a bit stays with the payer.
/// From there the close is the whole-bit close: the same payout, the same refund and the same
/// record ([`settle_channel`]).
pub fn close_sub_bit(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    _ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ClosePayChannelSubBit {
        channel_id,
        cumulative_pico_xcr_le,
        voucher_sig,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let Some(ch) = state.pay_channels.get(channel_id) else {
        return reject(state, *channel_id, "PayChan not found");
    };
    if ch.closed {
        return unchanged(
            state,
            *channel_id,
            ch.settled_amount,
            "PayChan already closed",
        );
    }
    let proof = ChannelCloseProof::SubBit(SubBitPayChanVoucher {
        channel_id: *channel_id,
        cumulative_pico_xcr: u128::from_le_bytes(*cumulative_pico_xcr_le),
        signature: voucher_sig.clone(),
    });
    let target_settled = match proof.settle_amount_bits(
        chain,
        &ch.channel_id,
        &ch.payer_pubkey,
        ch.deposit,
        ch.settled_amount,
    ) {
        Ok(bits) => bits,
        Err(e) => return reject(state, *channel_id, &e.to_string()),
    };
    settle_channel(state, ch, target_settled, false, target_settled)
}

/// Pays a channel out up to `target_settled`, the new total the payee has been paid over the
/// channel's life, and records it. The caller has checked the voucher: `target_settled` is at
/// least what the channel has paid already and at most everything it ever held.
///
/// The payee gets the difference. A voucher close never forces closure or refunds remaining
/// escrow merely because `expiry_unix` passed (protecting the 3-day grace window); the channel
/// closes only on an explicit post-grace [`reclaim`] (`is_reclaim == true`), when the escrow is
/// exhausted (`remaining_escrow.is_zero()`), or when `payer == payee`. `reported` is the amount
/// the receipt names.
fn settle_channel(
    state: &LedgerState,
    ch: &StoredPayChannel,
    target_settled: Amount,
    is_reclaim: bool,
    reported: Amount,
) -> Outcome {
    let channel_id = ch.channel_id;
    let payee_delta = target_settled
        .checked_sub(ch.settled_amount)
        .unwrap_or(Amount::ZERO);
    let remaining_escrow = ch.deposit.checked_sub(payee_delta).unwrap_or(Amount::ZERO);
    let finalize_close = is_reclaim || remaining_escrow.is_zero() || ch.payer == ch.payee;
    let refund = if finalize_close {
        remaining_escrow
    } else {
        Amount::ZERO
    };
    // Money leaving the channel must have an Account to land in: a credit to a missing Account
    // would vanish. The channel stays as it is until both parties have one.
    if (!payee_delta.is_zero() && !state.accounts.contains_key(&ch.payee))
        || ((finalize_close || !refund.is_zero()) && !state.accounts.contains_key(&ch.payer))
    {
        return reject(
            state,
            channel_id,
            "a party to this channel has no Pocket to be paid into",
        );
    }
    let mut updates = Vec::new();
    if ch.payer == ch.payee {
        if finalize_close && let Some(sp) = state.accounts.get(&ch.payer) {
            let Some(new_bal) = sp.state.balance.checked_add(ch.deposit) else {
                return reject(state, channel_id, "PayChan settlement balance overflow");
            };
            updates.push((ch.payer, new_bal));
        }
    } else {
        if !payee_delta.is_zero()
            && let Some(sp) = state.accounts.get(&ch.payee)
        {
            let Some(new_bal) = sp.state.balance.checked_add(payee_delta) else {
                return reject(state, channel_id, "PayChan payee balance overflow");
            };
            updates.push((ch.payee, new_bal));
        }
        if !refund.is_zero()
            && let Some(sp) = state.accounts.get(&ch.payer)
        {
            let Some(new_bal) = sp.state.balance.checked_add(refund) else {
                return reject(state, channel_id, "PayChan payer refund balance overflow");
            };
            updates.push((ch.payer, new_bal));
        }
    }
    let mut updated_ch = ch.clone();
    updated_ch.settled_amount = target_settled;
    updated_ch.closed = finalize_close;
    updated_ch.deposit = if finalize_close {
        Amount::ZERO
    } else {
        remaining_escrow
    };
    Change::receipt(
        vec![WalRecord::UpsertPayChan {
            channel: updated_ch,
            account_updates: updates,
            fee_burned: Amount::ZERO,
        }],
        None,
        channel_id,
        reported,
        format!(
            "PayChan settled (paid {}, auto-refunded {})",
            reported.format_symbolic(),
            refund.format_symbolic()
        ),
    )
}

/// `GetPayChannels`: the 32 newest channels by id.
pub fn list(state: &LedgerState) -> Outcome {
    let channels = state
        .pay_channels
        .values()
        .rev()
        .take(32)
        .map(|c| {
            (
                c.channel_id,
                c.payer,
                c.payer_pubkey,
                c.payee,
                c.deposit,
                c.expiry_unix,
                c.closed,
                c.settled_amount,
            )
        })
        .collect();
    Outcome::Answer(NodeRpcResponse::PayChannelList { channels })
}
