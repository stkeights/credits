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

//! Payments on Ethereum, Base and Arbitrum.

use super::{Amount, Ctx, Outcome, Plan, Quote, SendError, SendRequest, Sent, Speed};
use crate::asset::{ChainId, ExternalAsset};
use crate::evm::address::{self, Address};
use crate::evm::tx::{Eip1559Tx, pad_u128};
use crate::hash::keccak256;
use crate::hex;
use crate::keys::ExternalKeys;
use crate::net::NetError;
use crate::net::evm::EvmClient;

/// Base's fee oracle: a transaction there also pays for its bytes on Ethereum, which the gas
/// estimate does not include.
const BASE_GAS_PRICE_ORACLE: Address = [
    0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0f,
];

/// A signature adds about this many bytes to the transaction the oracle prices.
const SIGNATURE_BYTES: usize = 67;

/// Hard ceiling on the total native ETH fee (`0.1 ETH` in wei) and Base L1 data fee (`0.05 ETH`)
/// so a compromised RPC cannot drain an account's native balance via fee quotes.
pub const MAX_TOTAL_FEE_WEI: u128 = 100_000_000_000_000_000;
const MAX_BASE_L1_FEE_WEI: u128 = 50_000_000_000_000_000;

#[derive(Clone, Debug)]
pub(crate) struct EvmPlan {
    pub tx: Eip1559Tx,
}

fn client<'a>(ctx: Ctx<'a>, chain: ChainId) -> Result<EvmClient<'a>, SendError> {
    let chain_id = chain
        .evm_chain_id(ctx.network)
        .ok_or(SendError::Unsupported)?;
    Ok(EvmClient {
        transport: ctx.transport,
        urls: ctx.urls(chain),
        chain_id,
    })
}

pub(crate) fn quote(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    request: &SendRequest,
    now_unix: u64,
) -> Result<Quote, SendError> {
    let chain = request.asset.chain();
    let client = client(ctx, chain)?;
    client.check_chain()?;
    let me = keys.evm_address();
    let to = address::parse(&request.recipient).map_err(|_| SendError::BadRecipient)?;
    if to == me {
        return Err(SendError::SameAccount);
    }
    let native = ExternalAsset::Eth { chain };
    let token = match request.asset.token_id(ctx.network) {
        Some(id) => Some(address::parse(id).map_err(|_| SendError::Unsupported)?),
        None => None,
    };

    let balance = client.balance(&me)?;
    let mut fees = client.fees()?;
    if request.speed == Speed::Fast {
        let fast_tip = fees
            .max_priority_fee_per_gas
            .saturating_mul(2)
            .min(crate::net::evm::MAX_PRIORITY_FEE_PER_GAS);
        let extra = fast_tip.saturating_sub(fees.max_priority_fee_per_gas);
        fees.max_priority_fee_per_gas = fast_tip;
        fees.max_fee_per_gas = fees.max_fee_per_gas.saturating_add(extra);
        fees.expected_fee_per_gas = fees.expected_fee_per_gas.saturating_add(extra);
    }
    let nonce = client.nonce(&me)?;

    // Token payments: check the token balance first, because the node cannot estimate gas for a
    // transfer that would fail.
    let (mut tx, amount) = match token {
        Some(token) => {
            let held = client.token_balance(&token, &me)?;
            let amount = match request.amount {
                Amount::Exact(a) => a,
                Amount::All => held,
            };
            if amount == 0 || amount > held {
                return Err(SendError::InsufficientFunds {
                    missing: amount.saturating_sub(held).max(1),
                });
            }
            (
                Eip1559Tx::erc20_transfer(client.chain_id, nonce, token, to, amount),
                amount,
            )
        }
        None => {
            // For "send everything" the value is filled in once the fee is known.
            let value = match request.amount {
                Amount::Exact(a) => a,
                Amount::All => 0,
            };
            (
                Eip1559Tx::transfer(client.chain_id, nonce, to, value),
                value,
            )
        }
    };
    tx.max_priority_fee_per_gas = fees.max_priority_fee_per_gas;
    tx.max_fee_per_gas = fees.max_fee_per_gas;

    // Estimate with a value the account certainly has, so an over-large request is reported as
    // a shortfall below rather than as a node error here. For `Amount::All` native transfers,
    // probe with a non-zero value when `balance > 0` so payable contract recipients run their
    // `msg.value > 0` code paths during gas estimation.
    let mut probe = tx.clone();
    probe.value = match (token.is_none(), request.amount) {
        (true, Amount::All) if balance > 0 => (balance / 2).max(1),
        _ => probe.value.min(balance / 2),
    };
    tx.gas_limit = match client.estimate_gas(&me, &probe) {
        Ok(gas) => gas,
        // The node refuses to estimate when the account cannot even pay for gas.
        Err(NetError::Rpc { .. }) if token.is_some() && balance == 0 => {
            return Err(SendError::NeedsFeeBalance {
                fee_asset: native,
                needed: 1,
                have: 0,
            });
        }
        Err(e) => return Err(e.into()),
    };

    let l1_fee = if chain == ChainId::Base {
        base_l1_fee(&client, &tx)?
    } else {
        0
    };
    let fee = fees
        .expected_fee_per_gas
        .saturating_mul(tx.gas_limit as u128)
        .saturating_add(l1_fee);
    // The ceiling leaves a quarter extra for the Ethereum data fee, which moves between the
    // quote and the block.
    let max_fee = tx.max_fee().saturating_add(l1_fee + l1_fee / 4);
    if fee > MAX_TOTAL_FEE_WEI || max_fee > MAX_TOTAL_FEE_WEI {
        return Err(NetError::BadReply("fee out of range".into()).into());
    }

    let amount = if token.is_some() {
        if balance < max_fee {
            return Err(SendError::NeedsFeeBalance {
                fee_asset: native,
                needed: max_fee,
                have: balance,
            });
        }
        amount
    } else {
        let amount = match request.amount {
            Amount::Exact(a) => a,
            Amount::All => balance.saturating_sub(max_fee),
        };
        let needed = amount.saturating_add(max_fee);
        if amount == 0 || needed > balance {
            return Err(SendError::InsufficientFunds {
                missing: needed.saturating_sub(balance).max(1),
            });
        }
        tx.value = amount;
        amount
    };

    Ok(Quote {
        asset: request.asset,
        recipient: address::to_checksum(&to),
        amount,
        fee,
        max_fee,
        fee_asset: native,
        extra_cost: None,
        destination_tag: None,
        // Long enough to read the review screen; short enough that fees have not moved far.
        expires_unix: now_unix + 90,
        plan: Plan::Evm(EvmPlan { tx }),
    })
}

/// What Base will charge for posting `tx`'s bytes to Ethereum: `getL1Fee(bytes)` on its fee
/// oracle, given the transaction padded to its signed size.
fn base_l1_fee(client: &EvmClient<'_>, tx: &Eip1559Tx) -> Result<u128, SendError> {
    let mut bytes = tx.unsigned_bytes();
    bytes.resize(bytes.len() + SIGNATURE_BYTES, 0xff);
    let mut data = keccak256(b"getL1Fee(bytes)")[..4].to_vec();
    data.extend_from_slice(&pad_u128(32));
    data.extend_from_slice(&pad_u128(bytes.len() as u128));
    data.extend_from_slice(&bytes);
    data.resize(data.len() + (32 - bytes.len() % 32) % 32, 0);
    let word = client.eth_call(&BASE_GAS_PRICE_ORACLE, &data)?;
    if word[..16].iter().any(|&b| b != 0) {
        return Err(NetError::BadReply("fee out of range".into()).into());
    }
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&word[16..]);
    let l1 = u128::from_be_bytes(lo);
    if l1 > MAX_BASE_L1_FEE_WEI {
        return Err(NetError::BadReply("fee out of range".into()).into());
    }
    Ok(l1)
}

pub(crate) fn send(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    quote: &Quote,
    plan: &EvmPlan,
) -> Result<Sent, SendError> {
    let client = client(ctx, quote.asset.chain())?;
    let signed = plan
        .tx
        .sign(keys.evm_key().private_key())
        .map_err(|e| SendError::Signing(format!("{e:?}")))?;
    let expected_hash = keccak256(&signed.raw);
    debug_assert_eq!(expected_hash, signed.hash);
    let sent = Sent {
        tx_id: format!("0x{}", hex::encode(&expected_hash)),
        fee: quote.fee,
    };
    super::broadcast_result(client.send_raw_checked(&signed.raw, &expected_hash), sent)
}

pub(crate) fn outcome(ctx: Ctx<'_>, chain: ChainId, tx_id: &str) -> Result<Outcome, SendError> {
    let hash: [u8; 32] = hex::decode_array(tx_id).ok_or(SendError::BadRecipient)?;
    Ok(match client(ctx, chain)?.receipt_status(&hash)? {
        None => Outcome::Pending,
        Some(true) => Outcome::Confirmed,
        Some(false) => Outcome::Failed("the transaction was reverted".into()),
    })
}
