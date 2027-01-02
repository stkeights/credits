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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Payments on the XRP Ledger.

use super::{Amount, Ctx, Outcome, Plan, Quote, SendError, SendRequest, Sent, Speed};
use crate::asset::{ChainId, ExternalAsset};
use crate::keys::ExternalKeys;
use crate::net::NetError;
use crate::net::xrpl::{TxOutcome, XrplClient};
use crate::xrpl::address::classic_address;
use crate::xrpl::guard::{
    DestinationError, SendBlock, check_destination, parse_destination, spendable_drops,
};
use crate::xrpl::payment::{Memo, Payment, PaymentError};

/// A payment not in a validated ledger this many ledgers after it was quoted can never
/// succeed, so its failure becomes certain within about a minute and a half.
const LEDGER_WINDOW: u32 = 20;

/// No honest fee quote comes near this. A server must not be able to make the wallet burn XRP.
const MAX_FEE_DROPS: u64 = 1_000_000;

#[derive(Clone, Debug)]
pub(crate) struct XrplPlan {
    pub payment: Payment,
}

fn client<'a>(ctx: Ctx<'a>) -> XrplClient<'a> {
    XrplClient {
        transport: ctx.transport,
        urls: ctx.urls(ChainId::Xrpl),
    }
}

pub(crate) fn quote(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    request: &SendRequest,
    now_unix: u64,
) -> Result<Quote, SendError> {
    let dest = parse_destination(&request.recipient, request.destination_tag, ctx.network)
        .map_err(|e| match e {
            DestinationError::Malformed | DestinationError::WrongNetwork => SendError::BadRecipient,
            // The typed tag disagrees with the one inside the address: neither can be trusted.
            DestinationError::TagConflict => SendError::BadRecipient,
        })?;
    let me = keys.xrpl_account();
    if dest.account == me {
        return Err(SendError::SameAccount);
    }
    let client = client(ctx);
    let ledger = client.ledger_state()?;
    let fee = match request.speed {
        Speed::Fast => ledger.open_ledger_fee_drops.saturating_mul(2),
        _ => ledger.open_ledger_fee_drops,
    };
    if fee == 0 || fee > MAX_FEE_DROPS {
        return Err(NetError::BadReply("fee out of range".into()).into());
    }

    let mine = client.account_info(&me)?;
    let spendable = mine.map_or(0, |a| {
        spendable_drops(
            a.balance_drops,
            a.owner_count,
            ledger.reserve_base_drops,
            ledger.reserve_inc_drops,
        )
    });
    let amount = match request.amount {
        Amount::Exact(a) => u64::try_from(a).map_err(|_| SendError::BadAmount)?,
        Amount::All => spendable.saturating_sub(fee),
    };
    let needed = amount.saturating_add(fee);
    if amount == 0 || needed > spendable {
        return Err(SendError::InsufficientFunds {
            missing: (needed.saturating_sub(spendable)).max(1) as u128,
        });
    }
    let Some(mine) = mine else {
        return Err(SendError::InsufficientFunds {
            missing: needed as u128,
        });
    };

    let theirs = client.account_info(&dest.account)?;
    check_destination(
        theirs.is_some(),
        theirs.map_or(0, |a| a.flags),
        amount,
        ledger.reserve_base_drops,
        dest.tag,
    )
    .map_err(|block| match block {
        SendBlock::DestinationRequiresTag => SendError::DestinationRequiresTag,
        SendBlock::BelowReserveForNewAccount { reserve_base } => {
            SendError::BelowMinimumForNewAccount {
                asset: ExternalAsset::Xrp,
                minimum: reserve_base as u128,
            }
        }
    })?;

    let payment = Payment {
        account: me,
        destination: dest.account,
        destination_tag: dest.tag,
        amount_drops: amount,
        fee_drops: fee,
        sequence: mine.sequence,
        last_ledger_sequence: ledger.validated_ledger.saturating_add(LEDGER_WINDOW),
        memo: request
            .memo
            .as_deref()
            .filter(|m| !m.is_empty())
            .map(Memo::text),
    };
    // Sign-time checks (amount range, memo size) run now, so the review screen never shows a
    // payment that would then refuse to sign.
    payment
        .signing_bytes(&keys.xrpl_signing_key())
        .map_err(payment_error)?;
    Ok(Quote {
        asset: ExternalAsset::Xrp,
        recipient: classic_address(&dest.account),
        amount: amount as u128,
        fee: fee as u128,
        max_fee: fee as u128,
        fee_asset: ExternalAsset::Xrp,
        extra_cost: None,
        destination_tag: dest.tag,
        // Ledgers close every three to four seconds; leave a margin inside the window.
        expires_unix: now_unix + 45,
        plan: Plan::Xrpl(XrplPlan { payment }),
    })
}

fn payment_error(e: PaymentError) -> SendError {
    match e {
        PaymentError::MemoTooLong => SendError::TooLarge,
        PaymentError::SameAccount => SendError::SameAccount,
        PaymentError::ZeroAmount | PaymentError::AmountTooLarge | PaymentError::FeeTooLarge => {
            SendError::BadAmount
        }
        PaymentError::WrongKey => SendError::Signing("key does not match the account".into()),
    }
}

pub(crate) fn send(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    quote: &Quote,
    plan: &XrplPlan,
) -> Result<Sent, SendError> {
    let signed = plan
        .payment
        .sign(&keys.xrpl_signing_key())
        .map_err(payment_error)?;
    let result = match client(ctx).submit(&signed.tx_blob_hex) {
        // A `tec` result is not a refusal: the ledger includes the transaction, charges the
        // fee and moves nothing. Follow it like any sent payment so that fee is recorded.
        Err(NetError::Rpc { message, .. }) if message.starts_with("tec") => {
            Err(NetError::BadReply(message))
        }
        other => other,
    };
    let sent = Sent {
        tx_id: signed.id,
        fee: quote.fee,
    };
    super::broadcast_result(result, sent)
}

pub(crate) fn outcome(ctx: Ctx<'_>, tx_id: &str) -> Result<Outcome, SendError> {
    Ok(match client(ctx).outcome(tx_id)? {
        TxOutcome::Pending => Outcome::Pending,
        TxOutcome::Succeeded => Outcome::Confirmed,
        TxOutcome::Failed(code) => Outcome::Failed(code),
    })
}
