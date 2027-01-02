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

//! One reader for anything scanned or pasted: it works out which chain an address or payment
//! link belongs to, so nobody has to pick a network first.
//!
//! The rule throughout is to refuse rather than guess. A link that names a token or chain this
//! wallet does not hold, or an amount that is not exact, is reported as unsupported; it is
//! never reinterpreted as a payment of something else.

#[cfg(any(feature = "solana", feature = "xrpl"))]
use crate::asset::parse_units;
use crate::asset::{ChainId, ExternalAsset, Network};
#[cfg(feature = "evm")]
use crate::evm;
#[cfg(feature = "solana")]
use crate::solana;
use crate::utxo::uri::{UriError, parse_bip21};
use crate::utxo::{UtxoParams, address as utxo_address};
#[cfg(feature = "xrpl")]
use crate::xrpl;

/// What a scanned or pasted text is.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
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
    /// The chain. `None` for a bare `0x…` address, which is valid on Ethereum, Base and
    /// Arbitrum alike: the user chooses.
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

fn unsupported_chain() -> Scanned {
    Scanned::Unsupported("This wallet does not support payments on that chain.".into())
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
    if let Some((scheme, rest)) = text.split_once(':') {
        let _ = rest;
        match scheme.to_ascii_lowercase().as_str() {
            "bitcoin" => return utxo_link(ChainId::Bitcoin, text, network),
            "litecoin" => return utxo_link(ChainId::Litecoin, text, network),
            #[cfg(feature = "evm")]
            "ethereum" => return evm_link(rest, network),
            #[cfg(not(feature = "evm"))]
            "ethereum" => return unsupported_chain(),
            #[cfg(feature = "solana")]
            "solana" => return solana_link(rest, network),
            #[cfg(not(feature = "solana"))]
            "solana" => return unsupported_chain(),
            #[cfg(feature = "xrpl")]
            "xrpl" | "ripple" | "xrp" => return xrpl_link(rest, network),
            #[cfg(not(feature = "xrpl"))]
            "xrpl" | "ripple" | "xrp" => return unsupported_chain(),
            "monero" => return unsupported_chain(),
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
    let Some(params) = UtxoParams::for_chain(chain, network) else {
        return unsupported_chain();
    };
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

/// EIP-681: `ethereum:<address>[@<chain id>][/transfer]?…`. A plain link pays ether (`value`,
/// in wei); `/transfer` calls an ERC-20 token at `<address>`, paying `address` the amount
/// `uint256`.
#[cfg(feature = "evm")]
fn evm_link(rest: &str, network: Network) -> Scanned {
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let path = path.strip_prefix("pay-").unwrap_or(path);
    let (target, function) = match path.split_once('/') {
        Some((t, f)) => (t, Some(f)),
        None => (path, None),
    };
    let (target, chain_id) = match target.split_once('@') {
        Some((t, id)) => match parse_exact_integer(id).and_then(|n| u64::try_from(n).ok()) {
            Some(id) => (t, Some(id)),
            None => return Scanned::Unsupported("This link names an invalid network.".into()),
        },
        None => (target, None),
    };
    let Ok(target) = evm::address::parse(target) else {
        return Scanned::Unsupported(
            "The address in this link is not a valid Ethereum address.".into(),
        );
    };
    // EIP-681 says a link without a chain id is for Ethereum mainnet.
    let chain = match ChainId::from_evm_chain_id(chain_id.unwrap_or(1)) {
        Some((chain, net)) if net == network => chain,
        Some((chain, net)) => {
            return Scanned::Unsupported(format!(
                "This link is for {}, and the wallet is on {}.",
                chain.display_name(net),
                chain.display_name(network)
            ));
        }
        None => {
            return Scanned::Unsupported(
                "This link is for a network the wallet does not support.".into(),
            );
        }
    };
    let Some(pairs) = query_pairs(query) else {
        return Scanned::Unsupported("This payment link is damaged.".into());
    };
    let get = |key: &str| {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    let amount = |key: &str| -> Result<Option<u128>, String> {
        match get(key) {
            None => Ok(None),
            Some(v) => parse_exact_integer(v)
                .map(Some)
                .ok_or_else(|| "The amount in this link is not a valid amount.".to_owned()),
        }
    };
    match function {
        None => match amount("value") {
            Ok(amount) => Scanned::Payment(PaymentRequest {
                chain: Some(chain),
                asset: Some(ExternalAsset::Eth { chain }),
                recipient: evm::address::to_checksum(&target),
                amount,
                ..Default::default()
            }),
            Err(why) => Scanned::Unsupported(why),
        },
        Some("transfer") => {
            let token = ExternalAsset::ALL.into_iter().find(|a| {
                a.chain() == chain
                    && a.token_id(network)
                        .and_then(|id| evm::address::parse(id).ok())
                        == Some(target)
            });
            let Some(asset) = token else {
                return Scanned::Unsupported(
                    "This link asks for a token the wallet does not hold.".into(),
                );
            };
            let Some(Ok(recipient)) = get("address").map(evm::address::parse) else {
                return Scanned::Unsupported("This link does not say who to pay.".into());
            };
            match amount("uint256") {
                Ok(amount) => Scanned::Payment(PaymentRequest {
                    chain: Some(chain),
                    asset: Some(asset),
                    recipient: evm::address::to_checksum(&recipient),
                    amount,
                    ..Default::default()
                }),
                Err(why) => Scanned::Unsupported(why),
            }
        }
        Some(_) => Scanned::Unsupported(
            "This link asks the wallet to call a contract, which it does not do.".into(),
        ),
    }
}

/// Solana Pay transfer request: `solana:<recipient>?amount=…&spl-token=…&reference=…`.
#[cfg(feature = "solana")]
fn solana_link(rest: &str, network: Network) -> Scanned {
    let (recipient, query) = rest.split_once('?').unwrap_or((rest, ""));
    if recipient.starts_with("http") {
        return Scanned::Unsupported(
            "This is an interactive Solana Pay request, which the wallet does not support.".into(),
        );
    }
    let Some(recipient_key) = solana::address::parse(recipient) else {
        return Scanned::Unsupported(
            "The address in this link is not a valid Solana address.".into(),
        );
    };
    let Some(pairs) = query_pairs(query) else {
        return Scanned::Unsupported("This payment link is damaged.".into());
    };
    let mut request = PaymentRequest {
        chain: Some(ChainId::Solana),
        asset: Some(ExternalAsset::Sol),
        recipient: solana::address::to_string(&recipient_key),
        ..Default::default()
    };
    let mut amount_text = None;
    for (key, value) in pairs {
        match key.as_str() {
            "amount" => amount_text = Some(value),
            "spl-token" => {
                let asset = ExternalAsset::ALL.into_iter().find(|a| {
                    a.chain() == ChainId::Solana && a.token_id(network) == Some(value.as_str())
                });
                match asset {
                    Some(asset) => request.asset = Some(asset),
                    None => {
                        return Scanned::Unsupported(
                            "This link asks for a token the wallet does not hold.".into(),
                        );
                    }
                }
            }
            "reference" => match solana::address::parse(&value) {
                Some(key) => request.references.push(key),
                None => return Scanned::Unsupported("This payment link is damaged.".into()),
            },
            "label" => request.label = Some(value),
            "message" => request.message = Some(value),
            "memo" => request.memo = Some(value),
            _ => {}
        }
    }
    if let Some(text) = amount_text {
        let Some(asset) = request.asset else {
            return Scanned::Unsupported("This payment link is damaged.".into());
        };
        let decimals = asset.decimals();
        match parse_units(&text, decimals) {
            Some(units) => request.amount = Some(units),
            None => {
                return Scanned::Unsupported(
                    "The amount in this link is not a valid amount.".into(),
                );
            }
        }
    }
    Scanned::Payment(request)
}

/// `xrpl:<address>?dt=<tag>&amount=<XRP>`. There is no single standard, so the common
/// parameter names are accepted.
#[cfg(feature = "xrpl")]
fn xrpl_link(rest: &str, network: Network) -> Scanned {
    let (address, query) = rest.split_once('?').unwrap_or((rest, ""));
    let Some(pairs) = query_pairs(query) else {
        return Scanned::Unsupported("This payment link is damaged.".into());
    };
    let get = |keys: &[&str]| {
        pairs
            .iter()
            .find(|(k, _)| keys.contains(&k.as_str()))
            .map(|(_, v)| v.as_str())
    };
    let tag_keys = ["dt", "tag", "destination_tag"];
    if pairs
        .iter()
        .filter(|(k, _)| tag_keys.contains(&k.as_str()))
        .count()
        > 1
    {
        return Scanned::Unsupported("This payment link is damaged.".into());
    }
    let tag = match get(&tag_keys) {
        None => None,
        Some(v) => match v.parse::<u32>() {
            Ok(tag) => Some(tag),
            Err(_) => {
                return Scanned::Unsupported("The destination tag in this link is invalid.".into());
            }
        },
    };
    let amount = match get(&["amount"]) {
        None => None,
        Some(v) => match parse_units(v, 6) {
            Some(drops) => Some(drops),
            None => {
                return Scanned::Unsupported(
                    "The amount in this link is not a valid amount.".into(),
                );
            }
        },
    };
    match xrpl_destination(address, tag, network) {
        Ok(mut request) => {
            request.amount = amount;
            Scanned::Payment(request)
        }
        Err(why) => Scanned::Unsupported(why),
    }
}

#[cfg(feature = "xrpl")]
fn xrpl_destination(
    address: &str,
    tag: Option<u32>,
    network: Network,
) -> Result<PaymentRequest, String> {
    use xrpl::guard::DestinationError;
    match xrpl::guard::parse_destination(address, tag, network) {
        Ok(dest) => Ok(PaymentRequest {
            chain: Some(ChainId::Xrpl),
            asset: Some(ExternalAsset::Xrp),
            recipient: xrpl::address::classic_address(&dest.account),
            destination_tag: dest.tag,
            ..Default::default()
        }),
        Err(DestinationError::WrongNetwork) => {
            Err("This XRP address is for a different network than the wallet is on.".into())
        }
        Err(DestinationError::TagConflict) => {
            Err("This address already carries a different destination tag.".into())
        }
        Err(DestinationError::Malformed) => Err("This is not a valid XRP address.".into()),
    }
}

/// An address on its own, with no scheme.
fn bare_address(text: &str, network: Network) -> Scanned {
    #[cfg(feature = "evm")]
    if text.starts_with("0x") || text.starts_with("0X") {
        return match evm::address::parse(text) {
            Ok(address) => Scanned::Payment(PaymentRequest {
                recipient: evm::address::to_checksum(&address),
                ..Default::default()
            }),
            Err(evm::address::AddressError::BadChecksum) => Scanned::Unsupported(
                "This Ethereum address has a typing error in it (its checksum does not match). \
                 Copy it again from the recipient."
                    .into(),
            ),
            Err(_) => Scanned::Unknown,
        };
    }
    for chain in [ChainId::Bitcoin, ChainId::Litecoin] {
        let Some(params) = UtxoParams::for_chain(chain, network) else {
            continue;
        };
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
    #[cfg(feature = "xrpl")]
    if xrpl::address::parse_classic(text).is_some()
        || xrpl::address::parse_x_address(text).is_some()
    {
        return match xrpl_destination(text, None, network) {
            Ok(request) => Scanned::Payment(request),
            Err(why) => Scanned::Unsupported(why),
        };
    }
    #[cfg(feature = "solana")]
    if let Some(key) = solana::address::parse(text) {
        return Scanned::Payment(PaymentRequest {
            chain: Some(ChainId::Solana),
            recipient: solana::address::to_string(&key),
            ..Default::default()
        });
    }
    Scanned::Unknown
}

/// Splits a query string into decoded pairs. `None` if an escape is broken, the text is not
/// UTF-8 once decoded, or a key appears twice (which of two amounts to pay must never be a
/// guess).
#[cfg(any(feature = "evm", feature = "solana", feature = "xrpl"))]
fn query_pairs(query: &str) -> Option<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    for part in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        let key = percent_decode(key)?.to_ascii_lowercase();
        if key != "reference" && out.iter().any(|(k, _)| *k == key) {
            return None;
        }
        out.push((key, percent_decode(value)?));
    }
    Some(out)
}

#[cfg(any(feature = "evm", feature = "solana", feature = "xrpl"))]
fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let pair = bytes.get(i + 1..i + 3)?;
            let pair = std::str::from_utf8(pair).ok()?;
            out.push(u8::from_str_radix(pair, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Reads a non-negative whole number that may be written with a decimal point and exponent,
/// as EIP-681 allows (`2.014e18`). `None` unless the value is an exact integer.
#[cfg(feature = "evm")]
fn parse_exact_integer(text: &str) -> Option<u128> {
    let (mantissa, exponent) = match text.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<u32>().ok()?),
        None => (text, 0),
    };
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if (int.is_empty() && frac.is_empty())
        || !int.bytes().chain(frac.bytes()).all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let frac = frac.trim_end_matches('0');
    if frac.len() as u32 > exponent {
        return None;
    }
    let digits = format!("{int}{frac}");
    let value: u128 = if digits.is_empty() {
        0
    } else {
        digits.parse().ok()?
    };
    value.checked_mul(10u128.checked_pow(exponent - frac.len() as u32)?)
}

#[cfg(test)]
mod tests;
