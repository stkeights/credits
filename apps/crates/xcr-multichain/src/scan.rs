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

//! One reader for anything scanned or pasted: it works out which chain an address or payment
//! link belongs to, so nobody has to pick a network first.
//!
//! The rule throughout is to refuse rather than guess. A link that names a token or chain this
//! wallet does not hold, or an amount that is not exact, is reported as unsupported; it is
//! never reinterpreted as a payment of something else.

use crate::asset::{ChainId, ExternalAsset, Network};
use crate::utxo::uri::{UriError, parse_bip21};
use crate::utxo::{UtxoParams, address as utxo_address};

/// What a scanned or pasted text is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scanned {
    /// A Credits address, handle, payment link or voucher: hand the text to the Credits flow
    /// unchanged.
    Credits(String),
    /// A Lightning invoice (BOLT-11).
    Lightning(String),
    /// A payment on another chain.
    Payment(PaymentRequest),
    /// Recognised, but not something this wallet can pay. The text says why.
    Unsupported(String),
    /// Not an address or payment link of any kind known here.
    Unknown,
}

/// A request to pay on an external chain, as far as the text specified it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentRequest {
    /// The chain. `None` when the text names no chain.
    pub chain: Option<ChainId>,
    /// The asset, when the text names one. A bare address names none.
    pub asset: Option<ExternalAsset>,
    /// The recipient in the chain's usual form.
    pub recipient: String,
    /// The amount in `asset`'s smallest units, when the text gives one.
    pub amount: Option<u128>,
    /// XRP Ledger destination tag.
    pub destination_tag: Option<u32>,
    pub memo: Option<String>,
    pub label: Option<String>,
    pub message: Option<String>,
    /// Solana Pay reference keys, which let the merchant's till find the payment.
    pub references: Vec<[u8; 32]>,
    /// A Lightning invoice offered beside a Bitcoin address, as an alternative way to pay.
    pub lightning: Option<String>,
}

impl PaymentRequest {
    /// Whether the apps may pay this. The wallet pays Bitcoin and Litecoin. A bare address that
    /// names no chain is not offered.
    pub fn offered_at_launch(&self) -> bool {
        match (self.chain, self.asset) {
            (Some(chain), Some(asset)) => chain.offered_at_launch() && asset.offered_at_launch(),
            (Some(chain), None) => chain.offered_at_launch(),
            (None, Some(asset)) => asset.offered_at_launch(),
            (None, None) => false,
        }
    }
}

/// Classifies `text` for a wallet on `network`.
pub fn classify(text: &str, network: Network) -> Scanned {
    let text = text.trim();
    if text.is_empty() {
        return Scanned::Unknown;
    }
    let lower = text.to_ascii_lowercase();
    if is_credits_text(text, &lower) {
        return Scanned::Credits(text.to_owned());
    }
    if let Some(invoice) = lower.strip_prefix("lightning:") {
        return lightning(&text[text.len() - invoice.len()..]);
    }
    if is_bolt11(&lower) {
        return Scanned::Lightning(text.to_owned());
    }
    if let Some((scheme, _)) = text.split_once(':') {
        match scheme.to_ascii_lowercase().as_str() {
            "bitcoin" => return utxo_link(ChainId::Bitcoin, text, network),
            "litecoin" => return utxo_link(ChainId::Litecoin, text, network),
            "ethereum" | "solana" | "xrpl" | "ripple" | "xrp" | "monero" => {
                return Scanned::Unsupported(
                    "This wallet does not support payments on that chain.".into(),
                );
            }
            _ => return Scanned::Unknown,
        }
    }
    bare_address(text, network)
}

fn is_credits_text(text: &str, lower: &str) -> bool {
    text.starts_with('@')
        || lower.starts_with("xcr:")
        || lower.starts_with("address:")
        || lower.starts_with("address/")
        || (lower.starts_with("xcr") && lower.contains('_'))
}

fn lightning(invoice: &str) -> Scanned {
    if is_bolt11(&invoice.to_ascii_lowercase()) {
        Scanned::Lightning(invoice.to_owned())
    } else {
        Scanned::Unsupported("This is not a Lightning invoice the wallet can read.".into())
    }
}

/// Whether lower-case `text` looks like a BOLT-11 invoice: a network prefix, an optional
/// amount, the Bech32 separator and a long data part.
fn is_bolt11(text: &str) -> bool {
    let Some(rest) = ["lnbcrt", "lntbs", "lnbc", "lntb"]
        .iter()
        .find_map(|p| text.strip_prefix(p))
    else {
        return false;
    };
    text.len() > 100 && rest.contains('1') && text.bytes().all(|c| c.is_ascii_alphanumeric())
}

fn utxo_link(chain: ChainId, text: &str, network: Network) -> Scanned {
    let params = UtxoParams::for_chain(chain, network).expect("a UTXO chain");
    match parse_bip21(&params, text) {
        Ok(uri) => match uri.address {
            Some(address) => Scanned::Payment(PaymentRequest {
                chain: Some(chain),
                asset: Some(chain.native_asset()),
                recipient: address,
                amount: uri.amount.map(u128::from),
                label: uri.label,
                message: uri.message,
                lightning: uri.lightning,
                ..Default::default()
            }),
            None => match uri.lightning {
                Some(invoice) => lightning(&invoice),
                None => Scanned::Unsupported("This payment link has no address.".into()),
            },
        },
        Err(UriError::BadAddress) => Scanned::Unsupported(format!(
            "The address in this link is not a valid {} address.",
            chain.display_name(network)
        )),
        Err(UriError::BadAmount) => {
            Scanned::Unsupported("The amount in this link is not a valid amount.".into())
        }
        Err(UriError::UnsupportedRequirement(name)) => Scanned::Unsupported(format!(
            "This link requires something the wallet does not support ({name})."
        )),
        Err(_) => Scanned::Unsupported("This payment link is damaged.".into()),
    }
}

/// An address on its own, with no scheme.
fn bare_address(text: &str, network: Network) -> Scanned {
    for chain in [ChainId::Bitcoin, ChainId::Litecoin] {
        let params = UtxoParams::for_chain(chain, network).expect("a UTXO chain");
        // Bitcoin's and Litecoin's test networks share legacy address prefixes, so a bare
        // legacy test address is ambiguous; Bitcoin, first in the list, is assumed there.
        if utxo_address::script_for_address(&params, text).is_some() {
            return Scanned::Payment(PaymentRequest {
                chain: Some(chain),
                asset: Some(chain.native_asset()),
                recipient: text.to_owned(),
                ..Default::default()
            });
        }
    }
    Scanned::Unknown
}

#[cfg(test)]
mod tests;
