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

//! What the apps call: read a chain's balances, price a payment, then sign and broadcast it.
//!
//! A payment is two steps on purpose. [`quote`] asks the network what the payment would cost
//! and checks everything that could make it fail or lose money, and returns a [`Quote`] the
//! review screen shows. [`send`] signs exactly that quote. Nothing is signed that the user has
//! not seen.

#[cfg(feature = "evm")]
mod evm;
mod schedule;
mod snapshot;
#[cfg(feature = "solana")]
mod solana;
mod utxo;
#[cfg(feature = "xrpl")]
mod xrpl;

pub use schedule::{FOREGROUND_INTERVAL_SECS, PollSchedule};
pub(crate) use snapshot::refresh_with_cancel;
pub use snapshot::{
    ChainSnapshot, MAX_SCAN_INDEX, ScanDepth, UtxoAccount, observe_received, refresh,
};

use crate::asset::{ChainId, ExternalAsset, Network};
use crate::keys::ExternalKeys;
use crate::ledger::{EntryKind, LedgerEntry, Valuation};
use crate::net::{Endpoints, NetError, Transport};
use crate::rates::Rate;

/// Everything a chain call needs besides the keys.
#[derive(Clone, Copy)]
pub struct Ctx<'a> {
    pub transport: &'a dyn Transport,
    pub endpoints: &'a Endpoints,
    pub network: Network,
}

impl Ctx<'_> {
    pub(crate) fn urls(&self, chain: ChainId) -> Vec<String> {
        self.endpoints.for_chain(chain, self.network)
    }
}

/// How much to send, in the asset's smallest units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Amount {
    Exact(u128),
    /// Everything that can be sent after the fee and any balance the chain makes an account
    /// keep.
    All,
}

/// How soon the payment should confirm, where the chain lets the sender choose.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Speed {
    Slow,
    #[default]
    Normal,
    Fast,
}

/// A payment the user has asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendRequest {
    pub asset: ExternalAsset,
    pub recipient: String,
    pub amount: Amount,
    /// XRP Ledger destination tag.
    pub destination_tag: Option<u32>,
    /// A note carried on-chain where the chain supports one (Solana, XRP Ledger).
    pub memo: Option<String>,
    /// Solana Pay reference keys.
    pub references: Vec<[u8; 32]>,
    pub speed: Speed,
}

impl SendRequest {
    pub fn new(asset: ExternalAsset, recipient: &str, amount: Amount) -> Self {
        Self {
            asset,
            recipient: recipient.trim().to_owned(),
            amount,
            destination_tag: None,
            memo: None,
            references: Vec::new(),
            speed: Speed::Normal,
        }
    }
}

/// Why a payment cannot be made, in terms the send screen can show.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendError {
    /// The wallet does not hold this asset on this network.
    Unsupported,
    /// The recipient is not a valid address for this chain and network.
    BadRecipient,
    /// Paying yourself.
    SameAccount,
    /// Zero, or too large or too small for the chain to carry.
    BadAmount,
    /// The balance of the asset falls short by `missing`.
    InsufficientFunds {
        missing: u128,
    },
    /// There is enough of the asset, but not enough of the chain's coin to pay the fee: the
    /// "stablecoins but no gas" case. `needed` and `have` are in `fee_asset`'s units.
    NeedsFeeBalance {
        fee_asset: ExternalAsset,
        needed: u128,
        have: u128,
    },
    /// The recipient (usually an exchange) only accepts XRP payments that carry a destination
    /// tag.
    DestinationRequiresTag,
    /// The recipient address has never been used, and the chain requires the first payment to
    /// it to be at least `minimum` (the XRP Ledger's base reserve, Solana's rent minimum).
    BelowMinimumForNewAccount {
        asset: ExternalAsset,
        minimum: u128,
    },
    /// The memo or the transaction is too large for the chain.
    TooLarge,
    Network(NetError),
    /// The payment was signed and handed to the network, but no server confirmed receiving
    /// it. It may still go through: treat it as sent until its outcome is known, and never
    /// sign the same payment again on the strength of this error.
    Unconfirmed {
        sent: Sent,
        error: NetError,
    },
    /// Signing failed. Not expected; reported rather than hidden.
    Signing(String),
}

impl From<NetError> for SendError {
    fn from(e: NetError) -> Self {
        SendError::Network(e)
    }
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::asset::display_units;
        match self {
            SendError::Unsupported => f.write_str("This asset is not available on this network."),
            SendError::BadRecipient => f.write_str("That is not a valid address for this network."),
            SendError::SameAccount => f.write_str("That is your own address."),
            SendError::BadAmount => f.write_str("Enter an amount this network can send."),
            SendError::InsufficientFunds { .. } => {
                f.write_str("Not enough balance for this payment and its fee.")
            }
            SendError::NeedsFeeBalance {
                fee_asset,
                needed,
                have,
            } => write!(
                f,
                "The network fee is paid in {t}. You need about {} {t} and have {}.",
                display_units(*needed, fee_asset.decimals()),
                display_units(*have, fee_asset.decimals()),
                t = fee_asset.ticker(),
            ),
            SendError::DestinationRequiresTag => f.write_str(
                "This exchange or merchant requires a destination tag. Add the tag they gave you.",
            ),
            SendError::BelowMinimumForNewAccount { asset, minimum } => write!(
                f,
                "This address is new. The first payment to it must be at least {} {}.",
                display_units(*minimum, asset.decimals()),
                asset.ticker()
            ),
            SendError::TooLarge => f.write_str("The note is too long for this network."),
            SendError::Network(e) => write!(f, "{e}"),
            SendError::Unconfirmed { .. } => f.write_str(
                "The network did not confirm receiving this payment. It may still go through, \
                 so do not send it again until its status is known.",
            ),
            SendError::Signing(why) => write!(f, "Could not sign the payment ({why})."),
        }
    }
}

impl std::error::Error for SendError {}

/// A priced payment, ready for the review screen. Signing uses exactly what is in here.
#[derive(Clone, Debug)]
pub struct Quote {
    pub asset: ExternalAsset,
    /// The recipient as the chain writes it.
    pub recipient: String,
    /// What the recipient gets, in `asset`'s smallest units.
    pub amount: u128,
    /// The network fee expected, in `fee_asset`'s smallest units.
    pub fee: u128,
    /// The most the fee can be. Equal to `fee` except where a chain charges up to a ceiling.
    pub max_fee: u128,
    pub fee_asset: ExternalAsset,
    /// A one-off cost on top of the fee, in `fee_asset`'s units, with what it is for: creating
    /// the recipient's token account on Solana.
    pub extra_cost: Option<(u128, &'static str)>,
    pub destination_tag: Option<u32>,
    /// Unix seconds after which the quote must be made again (a blockhash or ledger window
    /// runs out, or fees have moved).
    pub expires_unix: u64,
    pub(crate) plan: Plan,
}

#[derive(Clone, Debug)]
pub(crate) enum Plan {
    #[cfg(feature = "evm")]
    Evm(evm::EvmPlan),
    Utxo(utxo::UtxoPlan),
    #[cfg(feature = "solana")]
    Solana(solana::SolanaPlan),
    #[cfg(feature = "xrpl")]
    Xrpl(xrpl::XrplPlan),
}

/// A payment that was broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    /// Transaction id, hash or signature, as explorers show it.
    pub tx_id: String,
    /// The fee in `fee_asset`'s units: exact where the chain fixes it at signing, otherwise the
    /// expected fee.
    pub fee: u128,
}

/// What became of a broadcast payment.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    Pending,
    Confirmed,
    /// Included but failed; the fee was still charged.
    Failed(String),
}

/// Prices `request` and checks it against the network. `now_unix` stamps the quote's expiry.
/// The wallet prices Bitcoin and Litecoin; any other asset is refused before a chain is asked.
pub fn quote(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    account: Option<&UtxoAccount>,
    request: &SendRequest,
    now_unix: u64,
) -> Result<Quote, SendError> {
    if !request.asset.offered_at_launch() {
        return Err(SendError::Unsupported);
    }
    quote_prepared(ctx, keys, account, request, now_unix)
}

/// Prices a payment the way the chain engines do, including coins the apps do not offer.
/// The engines stay so a later review can turn one on. [`quote`] is what the apps call.
pub(crate) fn quote_prepared(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    account: Option<&UtxoAccount>,
    request: &SendRequest,
    now_unix: u64,
) -> Result<Quote, SendError> {
    if !request.asset.available_on(ctx.network) || keys.network() != ctx.network {
        return Err(SendError::Unsupported);
    }
    if request.amount == Amount::Exact(0) {
        return Err(SendError::BadAmount);
    }
    match request.asset.chain() {
        ChainId::Bitcoin | ChainId::Litecoin => utxo::quote(ctx, keys, account, request, now_unix),
        #[cfg(feature = "evm")]
        ChainId::Ethereum | ChainId::Base | ChainId::Arbitrum => {
            evm::quote(ctx, keys, request, now_unix)
        }
        #[cfg(feature = "solana")]
        ChainId::Solana => solana::quote(ctx, keys, request, now_unix),
        #[cfg(feature = "xrpl")]
        ChainId::Xrpl => xrpl::quote(ctx, keys, request, now_unix),
    }
}

/// The result of handing a signed payment to the network. A refusal is an error; silence or
/// a garbled answer is [`SendError::Unconfirmed`], because the payment may have got through.
pub(crate) fn broadcast_result<T>(
    result: Result<T, NetError>,
    sent: Sent,
) -> Result<Sent, SendError> {
    match result {
        Ok(_) => Ok(sent),
        Err(
            error @ (NetError::Unreachable(_) | NetError::BadReply(_) | NetError::Status(500..)),
        ) => Err(SendError::Unconfirmed { sent, error }),
        Err(error) => Err(error.into()),
    }
}

/// Signs `quote` and broadcasts it.
pub fn send(ctx: Ctx<'_>, keys: &ExternalKeys, quote: &Quote) -> Result<Sent, SendError> {
    if !quote.asset.offered_at_launch() {
        return Err(SendError::Unsupported);
    }
    send_prepared(ctx, keys, quote)
}

/// Broadcasts a quote the engines built, including a coin the apps do not offer.
pub(crate) fn send_prepared(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    quote: &Quote,
) -> Result<Sent, SendError> {
    if keys.network() != ctx.network {
        return Err(SendError::Unsupported);
    }
    match &quote.plan {
        #[cfg(feature = "evm")]
        Plan::Evm(plan) => evm::send(ctx, keys, quote, plan),
        Plan::Utxo(plan) => utxo::send(ctx, keys, quote, plan),
        #[cfg(feature = "solana")]
        Plan::Solana(plan) => solana::send(ctx, keys, quote, plan),
        #[cfg(feature = "xrpl")]
        Plan::Xrpl(plan) => xrpl::send(ctx, keys, quote, plan),
    }
}

/// Looks up a payment made earlier by its id.
pub fn outcome(ctx: Ctx<'_>, chain: ChainId, tx_id: &str) -> Result<Outcome, SendError> {
    match chain {
        ChainId::Bitcoin | ChainId::Litecoin => utxo::outcome(ctx, chain, tx_id),
        #[cfg(feature = "evm")]
        ChainId::Ethereum | ChainId::Base | ChainId::Arbitrum => evm::outcome(ctx, chain, tx_id),
        #[cfg(feature = "solana")]
        ChainId::Solana => solana::outcome(ctx, tx_id),
        #[cfg(feature = "xrpl")]
        ChainId::Xrpl => xrpl::outcome(ctx, tx_id),
    }
}

/// The history entry for a payment just sent, valued at `rates` when they are fresh:
/// `asset_rate` prices the asset, `fee_rate` the fee asset (the same rate for a chain's own
/// coin).
pub fn sent_entry(
    quote: &Quote,
    sent: &Sent,
    now_unix: u64,
    asset_rate: Option<&Rate>,
    fee_rate: Option<&Rate>,
    memo: &str,
) -> LedgerEntry {
    let valuation = asset_rate.and_then(|rate| {
        Some(Valuation {
            currency: rate.currency.clone(),
            unit_rate_micros: rate.unit_rate_micros,
            total_cents: rate.value_cents(quote.amount, quote.asset.decimals())?,
            fee_cents: fee_rate
                .filter(|f| f.currency == rate.currency)
                .and_then(|f| f.value_cents(sent.fee, quote.fee_asset.decimals()))
                .unwrap_or(0),
            source: rate.source.clone(),
        })
    });
    LedgerEntry {
        timestamp_unix: now_unix,
        kind: EntryKind::Sent,
        chain: quote.asset.chain().slug().to_owned(),
        asset_ticker: quote.asset.ticker().to_owned(),
        raw_units: quote.amount,
        decimals: quote.asset.decimals(),
        fee_raw_units: sent.fee,
        fee_asset_ticker: quote.fee_asset.ticker().to_owned(),
        fee_decimals: quote.fee_asset.decimals(),
        valuation,
        tx_reference: sent.tx_id.clone(),
        counterparty: match quote.destination_tag {
            Some(tag) => format!("{} (tag {tag})", quote.recipient),
            None => quote.recipient.clone(),
        },
        swap_group: None,
        memo: memo.to_owned(),
    }
}

#[cfg(test)]
mod tests;
