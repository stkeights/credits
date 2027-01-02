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

//! Payments of SOL and SPL tokens.

use super::{Amount, Ctx, Outcome, Plan, Quote, SendError, SendRequest, Sent, Speed};
use crate::asset::{ChainId, ExternalAsset};
use crate::keys::ExternalKeys;
use crate::net::solana::{SolanaClient, TxOutcome};
use crate::solana::address::{self, Pubkey};
use crate::solana::associated_token_address;
use crate::solana::instruction::{
    AccountMeta, Instruction, create_associated_token_account_idempotent, memo,
    set_compute_unit_limit, set_compute_unit_price, system_transfer, token_transfer_checked,
};
use crate::solana::message::{Blockhash, Message, TxError};
use crate::solana::transfer::Priority;

/// Lamports charged per signature; every payment here carries one.
const SIGNATURE_FEE: u64 = 5000;

/// Compute budgets with headroom: a transfer of SOL, of a token, and of a token that first
/// creates the recipient's account. The priority fee is charged on the budget asked for.
const UNITS_SOL: u32 = 1_000;
const UNITS_TOKEN: u32 = 12_000;
const UNITS_TOKEN_WITH_ACCOUNT: u32 = 45_000;
const UNITS_MEMO: u32 = 20_000;

#[derive(Clone, Debug)]
pub(crate) struct SolanaPlan {
    pub instructions: Vec<Instruction>,
    pub blockhash: Blockhash,
}

fn client<'a>(ctx: Ctx<'a>) -> SolanaClient<'a> {
    SolanaClient {
        transport: ctx.transport,
        urls: ctx.urls(ChainId::Solana),
    }
}

pub(crate) fn quote(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    request: &SendRequest,
    now_unix: u64,
) -> Result<Quote, SendError> {
    let me = keys.solana_pubkey();
    let to = address::parse(&request.recipient).ok_or(SendError::BadRecipient)?;
    if to == me {
        return Err(SendError::SameAccount);
    }
    let note = request.memo.as_deref().filter(|m| !m.is_empty());
    let client = client(ctx);
    client.check_cluster(ctx.network)?;
    let sol = client.balance(&me)?;

    let mint = match request.asset.token_id(ctx.network) {
        Some(id) => Some(address::parse(id).ok_or(SendError::Unsupported)?),
        None => None,
    };
    let token_accounts = match &mint {
        Some(mint) => {
            let source = associated_token_address(&me, mint)
                .ok_or(SendError::Unsupported)?
                .0;
            let destination = associated_token_address(&to, mint)
                .ok_or(SendError::BadRecipient)?
                .0;
            Some((source, destination))
        }
        None => None,
    };
    let needs_account = match &token_accounts {
        Some((_, destination)) => !client.account_exists(destination)?,
        None => false,
    };

    let mut units = match (&mint, needs_account) {
        (None, _) => UNITS_SOL,
        (Some(_), false) => UNITS_TOKEN,
        (Some(_), true) => UNITS_TOKEN_WITH_ACCOUNT,
    };
    if note.is_some() {
        units += UNITS_MEMO;
    }
    let price = match request.speed {
        Speed::Slow => 0,
        Speed::Normal => client.priority_fee(&[me, to])?,
        Speed::Fast => client
            .priority_fee(&[me, to])?
            .saturating_mul(2)
            .max(10_000),
    };
    let priority = (price > 0).then_some(Priority {
        compute_unit_limit: units,
        micro_lamports_per_unit: price,
    });
    let fee = SIGNATURE_FEE.saturating_add(priority.map_or(0, |p| p.fee_lamports()));

    let mut instructions = match priority {
        Some(p) => vec![
            set_compute_unit_limit(p.compute_unit_limit),
            set_compute_unit_price(p.micro_lamports_per_unit),
        ],
        None => Vec::new(),
    };
    let references: Vec<AccountMeta> = request
        .references
        .iter()
        .map(|key| AccountMeta::readonly(*key, false))
        .collect();

    let (amount, extra_cost) = match (&mint, token_accounts) {
        (Some(mint), Some((source, destination))) => {
            let held = client.token_balance(&source, mint)?;
            let amount = match request.amount {
                Amount::Exact(a) => u64::try_from(a).map_err(|_| SendError::BadAmount)?,
                Amount::All => held,
            };
            if amount == 0 || amount > held {
                return Err(SendError::InsufficientFunds {
                    missing: (amount.saturating_sub(held)).max(1) as u128,
                });
            }
            let rent = if needs_account {
                client.token_account_rent()?
            } else {
                0
            };
            let needed = fee.saturating_add(rent);
            if sol < needed {
                return Err(SendError::NeedsFeeBalance {
                    fee_asset: ExternalAsset::Sol,
                    needed: needed as u128,
                    have: sol as u128,
                });
            }
            if needs_account {
                instructions.push(create_associated_token_account_idempotent(
                    &me,
                    &destination,
                    &to,
                    mint,
                ));
            }
            instructions.push(token_transfer_checked(
                &source,
                mint,
                &destination,
                &me,
                amount,
                request.asset.decimals(),
                &request.references,
            ));
            let extra = needs_account.then_some((
                rent as u128,
                "One-off cost of opening the recipient's token account",
            ));
            (amount, extra)
        }
        _ => {
            // An address must hold at least the rent minimum or nothing at all.
            let minimum = client.rent(0)?;
            let amount = match request.amount {
                Amount::Exact(a) => u64::try_from(a).map_err(|_| SendError::BadAmount)?,
                Amount::All => sol.saturating_sub(fee),
            };
            let needed = amount.saturating_add(fee);
            if amount == 0 || needed > sol {
                return Err(SendError::InsufficientFunds {
                    missing: (needed.saturating_sub(sol)).max(1) as u128,
                });
            }
            let left = sol - needed;
            if left > 0 && left < minimum {
                return Err(SendError::InsufficientFunds {
                    missing: (minimum - left) as u128,
                });
            }
            if amount < minimum && !client.account_exists(&to)? {
                return Err(SendError::BelowMinimumForNewAccount {
                    asset: ExternalAsset::Sol,
                    minimum: minimum as u128,
                });
            }
            let mut transfer = system_transfer(&me, &to, amount);
            transfer.accounts.extend(references);
            instructions.push(transfer);
            (amount, None)
        }
    };
    if let Some(text) = note {
        instructions.push(memo(text, &me));
    }

    let blockhash = client.latest_blockhash()?;
    // Compile now, so a transaction too large for the network is reported on the review screen
    // and not after the slide to pay.
    Message::compile(&me, &instructions, blockhash).map_err(tx_error)?;
    Ok(Quote {
        asset: request.asset,
        recipient: address::to_string(&to),
        amount: amount as u128,
        fee: fee as u128,
        max_fee: fee as u128,
        fee_asset: ExternalAsset::Sol,
        extra_cost,
        destination_tag: None,
        // A blockhash is accepted for about a minute.
        expires_unix: now_unix + 40,
        plan: Plan::Solana(SolanaPlan {
            instructions,
            blockhash,
        }),
    })
}

fn tx_error(e: TxError) -> SendError {
    match e {
        TxError::TooLarge | TxError::TooManyAccounts => SendError::TooLarge,
        other => SendError::Signing(format!("{other:?}")),
    }
}

pub(crate) fn send(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    quote: &Quote,
    plan: &SolanaPlan,
) -> Result<Sent, SendError> {
    let key = keys.solana_signing_key();
    let me: Pubkey = key.verifying_key().to_bytes();
    let signed = Message::compile(&me, &plan.instructions, plan.blockhash)
        .and_then(|message| message.sign(&[&key]))
        .map_err(tx_error)?;
    let sent = Sent {
        tx_id: signed.id(),
        fee: quote.fee,
    };
    super::broadcast_result(client(ctx).send(&signed.to_base64()), sent)
}

pub(crate) fn outcome(ctx: Ctx<'_>, tx_id: &str) -> Result<Outcome, SendError> {
    Ok(match client(ctx).outcome(tx_id)? {
        TxOutcome::Pending => Outcome::Pending,
        TxOutcome::Succeeded => Outcome::Confirmed,
        TxOutcome::Failed(why) => Outcome::Failed(why),
    })
}
