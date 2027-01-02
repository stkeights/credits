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

//! BIP-21 payment links: `bitcoin:` and `litecoin:` URIs, as found in QR codes.

use super::address::script_for_address;
use super::params::UtxoParams;
use crate::asset::parse_units;

/// What a payment link asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentUri {
    /// The address to pay, already checked for this chain and network. Absent only when the
    /// link carries a Lightning invoice alone.
    pub address: Option<String>,
    /// The amount in smallest units, when the link names one.
    pub amount: Option<u64>,
    /// Who is being paid.
    pub label: Option<String>,
    /// What the payment is for.
    pub message: Option<String>,
    /// A Lightning invoice offered as another way to pay, exactly as written, for the
    /// Lightning flow to read.
    pub lightning: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UriError {
    /// Not a link for this chain.
    WrongScheme,
    /// The address is not valid for this chain and network.
    BadAddress,
    /// The amount is not a plain decimal number with at most eight decimal places, or it
    /// appears more than once.
    BadAmount,
    /// The link needs something this wallet does not understand (a `req-` parameter), so it
    /// must not be paid.
    UnsupportedRequirement(String),
    /// A percent-escape is broken or the text is not UTF-8.
    BadEncoding,
    /// Neither an address nor a Lightning invoice.
    NothingToPay,
}

/// Reads a BIP-21 link for the chain and network of `params`.
pub fn parse_bip21(params: &UtxoParams, text: &str) -> Result<PaymentUri, UriError> {
    let text = text.trim();
    let (scheme, rest) = text.split_once(':').ok_or(UriError::WrongScheme)?;
    if !scheme.eq_ignore_ascii_case(params.uri_scheme) {
        return Err(UriError::WrongScheme);
    }
    let (address, query) = rest.split_once('?').unwrap_or((rest, ""));
    let address = percent_decode(address)?;

    let mut out = PaymentUri {
        address: None,
        amount: None,
        label: None,
        message: None,
        lightning: None,
    };
    if !address.is_empty() {
        script_for_address(params, &address).ok_or(UriError::BadAddress)?;
        out.address = Some(address);
    }

    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(key)?.to_ascii_lowercase();
        let value = percent_decode(value)?;
        match key.as_str() {
            "amount" => {
                if out.amount.is_some() {
                    return Err(UriError::BadAmount);
                }
                let units = parse_units(&value, 8).ok_or(UriError::BadAmount)?;
                out.amount = Some(u64::try_from(units).map_err(|_| UriError::BadAmount)?);
            }
            "label" => out.label = out.label.or(Some(value)),
            "message" => out.message = out.message.or(Some(value)),
            "lightning" => out.lightning = out.lightning.or(Some(value)),
            _ if key.starts_with("req-") => {
                return Err(UriError::UnsupportedRequirement(key));
            }
            // Other parameters are optional by definition.
            _ => {}
        }
    }
    if out.address.is_none() && out.lightning.is_none() {
        return Err(UriError::NothingToPay);
    }
    Ok(out)
}

/// Undoes percent-escapes. Decodes to bytes first, so a character escaped as several bytes
/// comes out whole and anything that is not UTF-8 is refused.
fn percent_decode(text: &str) -> Result<String, UriError> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let pair = bytes.get(i + 1..i + 3).ok_or(UriError::BadEncoding)?;
            let hi = (pair[0] as char)
                .to_digit(16)
                .ok_or(UriError::BadEncoding)?;
            let lo = (pair[1] as char)
                .to_digit(16)
                .ok_or(UriError::BadEncoding)?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| UriError::BadEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset::{ChainId, Network};

    fn btc() -> UtxoParams {
        UtxoParams::for_chain(ChainId::Bitcoin, Network::Mainnet).unwrap()
    }

    fn ltc() -> UtxoParams {
        UtxoParams::for_chain(ChainId::Litecoin, Network::Mainnet).unwrap()
    }

    const ADDR: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

    #[test]
    fn reads_address_amount_and_notes() {
        let uri = parse_bip21(
            &btc(),
            &format!("bitcoin:{ADDR}?amount=0.0015&label=Caf%C3%A9%20Luna&message=Flat%20white"),
        )
        .unwrap();
        assert_eq!(uri.address.as_deref(), Some(ADDR));
        assert_eq!(uri.amount, Some(150_000));
        assert_eq!(uri.label.as_deref(), Some("Café Luna"));
        assert_eq!(uri.message.as_deref(), Some("Flat white"));
        assert_eq!(uri.lightning, None);

        let bare = parse_bip21(&btc(), &format!("bitcoin:{ADDR}")).unwrap();
        assert_eq!((bare.address.as_deref(), bare.amount), (Some(ADDR), None));

        // QR codes often hold the whole link in capitals.
        let upper = parse_bip21(&btc(), &format!("BITCOIN:{}?AMOUNT=1", ADDR.to_uppercase()));
        assert_eq!(upper.unwrap().amount, Some(100_000_000));

        let legacy = parse_bip21(
            &btc(),
            "bitcoin:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa?amount=21000000",
        );
        assert_eq!(legacy.unwrap().amount, Some(2_100_000_000_000_000));
    }

    #[test]
    fn litecoin_links() {
        let uri = parse_bip21(
            &ltc(),
            "litecoin:ltc1qr0dqutfewkrq0uce9jdxmyf5pehjlcrg8nzk25?amount=2.5",
        )
        .unwrap();
        assert_eq!(uri.amount, Some(250_000_000));
        // A Bitcoin link is not a Litecoin link, and a Bitcoin address is not a Litecoin one.
        assert_eq!(
            parse_bip21(&ltc(), &format!("bitcoin:{ADDR}")),
            Err(UriError::WrongScheme)
        );
        assert_eq!(
            parse_bip21(&ltc(), &format!("litecoin:{ADDR}")),
            Err(UriError::BadAddress)
        );
    }

    #[test]
    fn lightning_invoice_is_passed_through() {
        let uri = parse_bip21(
            &btc(),
            &format!("bitcoin:{ADDR}?amount=0.0001&lightning=lnbc100u1pexample"),
        )
        .unwrap();
        assert_eq!(uri.lightning.as_deref(), Some("lnbc100u1pexample"));
        let only = parse_bip21(&btc(), "bitcoin:?lightning=LNBC100U1PEXAMPLE").unwrap();
        assert_eq!(only.address, None);
        assert_eq!(only.lightning.as_deref(), Some("LNBC100U1PEXAMPLE"));
        assert_eq!(parse_bip21(&btc(), "bitcoin:"), Err(UriError::NothingToPay));
    }

    #[test]
    fn refuses_what_it_cannot_honour() {
        let link = |query: &str| parse_bip21(&btc(), &format!("bitcoin:{ADDR}?{query}"));
        assert_eq!(
            link("req-somethingnew=1"),
            Err(UriError::UnsupportedRequirement("req-somethingnew".into()))
        );
        assert!(link("somethingnew=1").is_ok());
        for bad in [
            "amount=0.000000001",
            "amount=-1",
            "amount=1e3",
            "amount=1,5",
            "amount=",
            "amount=1&amount=2",
            "amount=99999999999999999999",
        ] {
            assert_eq!(link(bad), Err(UriError::BadAmount), "{bad}");
        }
        assert_eq!(link("label=%zz"), Err(UriError::BadEncoding));
        assert_eq!(link("label=%C3"), Err(UriError::BadEncoding));
        assert_eq!(link("label=%4"), Err(UriError::BadEncoding));
        assert_eq!(
            parse_bip21(&btc(), "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"),
            Err(UriError::BadAddress)
        );
        assert_eq!(parse_bip21(&btc(), ADDR), Err(UriError::WrongScheme));
    }
}
