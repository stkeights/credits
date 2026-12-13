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

//! Payments on Bitcoin and Litecoin.

use super::snapshot::{ScanDepth, UtxoAccount, scan_utxo_account};
use super::{Amount, Ctx, Outcome, Plan, Quote, SendError, SendRequest, Sent, Speed};
use crate::asset::ChainId;
use crate::hex;
use crate::keys::{Branch, ExternalKeys};
use crate::net::NetError;
use crate::net::esplora::EsploraClient;
use crate::utxo::address::{p2wpkh_script, script_for_address};
use crate::utxo::build::{ChangeTarget, build_and_sign};
use crate::utxo::select::{P2WPKH_SCRIPT_LEN, Request, SelectError, SendAmount, select_coins};
use crate::utxo::{Selection, UtxoParams};

#[derive(Clone, Debug)]
pub(crate) struct UtxoPlan {
    pub selection: Selection,
    pub recipient_script: Vec<u8>,
    pub change: Option<ChangeTarget>,
}

fn client<'a>(ctx: Ctx<'a>, chain: ChainId) -> EsploraClient<'a> {
    EsploraClient {
        transport: ctx.transport,
        urls: ctx.urls(chain),
    }
}

pub(crate) fn quote(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    account: Option<&UtxoAccount>,
    request: &SendRequest,
    now_unix: u64,
) -> Result<Quote, SendError> {
    let chain = request.asset.chain();
    let params = UtxoParams::for_chain(chain, ctx.network).ok_or(SendError::Unsupported)?;
    let recipient_script =
        script_for_address(&params, &request.recipient).ok_or(SendError::BadRecipient)?;
    let client = client(ctx, chain);
    let scanned;
    let account = match account {
        Some(account) => account,
        None => {
            scanned = scan_utxo_account(&client, keys, chain, ScanDepth::Deep, None, None)?;
            &scanned
        }
    };
    let rates = client.fee_rates()?;
    let fee_rate = match request.speed {
        Speed::Slow => rates.slow,
        Speed::Normal => rates.normal,
        Speed::Fast => rates.fast,
    };
    let amount = match request.amount {
        Amount::Exact(a) => SendAmount::Exact(u64::try_from(a).map_err(|_| SendError::BadAmount)?),
        Amount::All => SendAmount::All,
    };
    // Coins still waiting for a block are spent only when they are this wallet's own change:
    // an incoming payment that is not confirmed yet can still be replaced by its sender.
    let spendable: Vec<_> = account
        .utxos
        .iter()
        .filter(|u| u.confirmed || u.branch == Branch::Change)
        .copied()
        .collect();
    let selection = select_coins(
        &spendable,
        &Request {
            amount,
            recipient_script_len: recipient_script.len(),
            change_script_len: P2WPKH_SCRIPT_LEN,
            fee_rate,
            dust_limit: params.dust_limit,
            allow_unconfirmed: true,
        },
    )
    .map_err(|e| match e {
        SelectError::NothingToSpend => SendError::InsufficientFunds { missing: 1 },
        SelectError::InsufficientFunds { missing } => SendError::InsufficientFunds {
            missing: missing as u128,
        },
        SelectError::AmountBelowDust { .. } | SelectError::Overflow => SendError::BadAmount,
    })?;
    let change = if selection.change > 0 {
        let key = keys
            .utxo_key(chain, Branch::Change, account.next_change)
            .ok_or(SendError::Unsupported)?;
        Some(ChangeTarget {
            script: p2wpkh_script(&crate::hash::hash160(&key.public_key())),
            index: account.next_change,
        })
    } else {
        None
    };
    Ok(Quote {
        asset: request.asset,
        recipient: request.recipient.clone(),
        amount: selection.amount as u128,
        fee: selection.fee as u128,
        max_fee: selection.fee as u128,
        fee_asset: request.asset,
        extra_cost: None,
        destination_tag: None,
        // Fee rates drift slowly; the coins chosen stay valid until spent.
        expires_unix: now_unix + 600,
        plan: Plan::Utxo(UtxoPlan {
            selection,
            recipient_script,
            change,
        }),
    })
}

pub(crate) fn send(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    quote: &Quote,
    plan: &UtxoPlan,
) -> Result<Sent, SendError> {
    let chain = quote.asset.chain();
    let signed = build_and_sign(
        &plan.selection,
        &plan.recipient_script,
        plan.change.as_ref(),
        |branch, index| {
            keys.utxo_key(chain, branch, index)
                .map(|key| *key.private_key())
        },
    )
    .map_err(|e| SendError::Signing(format!("{e:?}")))?;
    let result = client(ctx, chain).broadcast(&signed.raw_hex);
    let sent = Sent {
        tx_id: signed.txid,
        fee: signed.fee as u128,
    };
    super::broadcast_result(result, sent)
}

pub(crate) fn outcome(ctx: Ctx<'_>, chain: ChainId, tx_id: &str) -> Result<Outcome, SendError> {
    let txid: [u8; 32] = hex::decode_array(tx_id).ok_or(SendError::BadRecipient)?;
    match client(ctx, chain).is_confirmed(&txid) {
        Ok(true) => Ok(Outcome::Confirmed),
        // Not seen by this server yet counts as pending, not as failed: it may still be
        // travelling, and a replaced transaction is told apart by its coins being spent.
        Ok(false) | Err(NetError::Status(404)) => Ok(Outcome::Pending),
        Err(e) => Err(e.into()),
    }
}
