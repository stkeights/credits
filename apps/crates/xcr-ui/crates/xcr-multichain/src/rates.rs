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

//! Local-currency prices, for showing what a balance or fee is worth and for valuing each
//! history entry when it happens.
//!
//! Prices are an outside opinion, not chain data, so they never decide whether or how much the
//! wallet sends: every amount signed is the amount the user entered or a payment link named.
//! The source is the user's choice, and the wallet works with none.

use serde_json::Value;

use crate::asset::ExternalAsset;
use crate::net::jsonrpc::with_fallback;
use crate::net::transport::{NetError, Transport};

/// The local currencies an invoice or a valuation can be in.
pub const FIAT_CURRENCIES: [&str; 6] = ["AUD", "USD", "EUR", "GBP", "NZD", "CAD"];

/// The currency a region code such as `AU` (from a locale like `en_AU`) uses, for the first-run
/// default. USD when the region is not one of the supported ones.
pub fn currency_for_region(region: &str) -> &'static str {
    match region.to_ascii_uppercase().as_str() {
        "AU" => "AUD",
        "GB" | "UK" => "GBP",
        "NZ" => "NZD",
        "CA" => "CAD",
        "AT" | "BE" | "DE" | "ES" | "FI" | "FR" | "GR" | "IE" | "IT" | "NL" | "PT" => "EUR",
        _ => "USD",
    }
}

/// Where prices come from.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RateSource {
    /// Coinbase's public exchange-rate API.
    Coinbase,
    /// CoinGecko's public price API.
    CoinGecko,
    /// The user's own server. It is asked `GET {url}?currency={TICKER}` and must answer like
    /// Coinbase: `{"data":{"rates":{"AUD":"1.52", …}}}`.
    Custom(String),
    /// No prices. Balances show without a local-currency value.
    Off,
}

impl RateSource {
    /// The name stored with each valuation.
    pub fn name(&self) -> &str {
        match self {
            RateSource::Coinbase => "Coinbase",
            RateSource::CoinGecko => "CoinGecko",
            RateSource::Custom(_) => "Custom",
            RateSource::Off => "None",
        }
    }
}

/// The price of one whole unit of an asset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rate {
    pub currency: String,
    /// Millionths of the currency per whole unit.
    pub unit_rate_micros: u64,
    pub source: String,
    /// When it was fetched (Unix seconds).
    pub fetched_unix: u64,
}

impl Rate {
    /// What `units` smallest units of an asset with `decimals` places are worth, in cents,
    /// rounded to the nearest cent. `None` if the result does not fit.
    pub fn value_cents(&self, units: u128, decimals: u8) -> Option<u64> {
        // cents = units × micros ÷ 10^decimals ÷ 10^4
        let scale = 10u128.checked_pow(decimals as u32)?.checked_mul(10_000)?;
        let cents = match units.checked_mul(self.unit_rate_micros as u128) {
            Some(product) => {
                (product / scale).checked_add(u128::from(product % scale >= scale / 2))?
            }
            // Too large to multiply first: divide first and lose only sub-cent precision on a
            // sum that is already astronomically large.
            None => (units / scale).checked_mul(self.unit_rate_micros as u128)?,
        };
        u64::try_from(cents).ok()
    }

    /// Older than `max_age_secs` at `now_unix`. A stale rate must not be recorded as the value
    /// at the time of a payment.
    pub fn is_stale(&self, now_unix: u64, max_age_secs: u64) -> bool {
        now_unix.saturating_sub(self.fetched_unix) > max_age_secs
    }
}

/// CoinGecko's name for each asset.
fn coingecko_id(asset: ExternalAsset) -> &'static str {
    match asset {
        ExternalAsset::Btc => "bitcoin",
        ExternalAsset::Ltc => "litecoin",
        #[cfg(feature = "evm")]
        ExternalAsset::Eth { .. } => "ethereum",
        #[cfg(any(feature = "evm", feature = "solana"))]
        ExternalAsset::Usdc { .. } => "usd-coin",
        #[cfg(any(feature = "evm", feature = "solana"))]
        ExternalAsset::Usdt { .. } => "tether",
        #[cfg(feature = "solana")]
        ExternalAsset::Sol => "solana",
        #[cfg(feature = "xrpl")]
        ExternalAsset::Xrp => "ripple",
    }
}

/// Fetches the price of `asset` in `currency` from `source`. `Ok(None)` when prices are off.
pub fn fetch(
    transport: &dyn Transport,
    source: &RateSource,
    asset: ExternalAsset,
    currency: &str,
    now_unix: u64,
) -> Result<Option<Rate>, NetError> {
    if !FIAT_CURRENCIES.contains(&currency) {
        return Err(NetError::BadReply("unsupported currency".into()));
    }
    let ticker = asset.ticker();
    let micros = match source {
        RateSource::Off => return Ok(None),
        RateSource::Coinbase => coinbase_shape(
            transport,
            &format!("https://api.coinbase.com/v2/exchange-rates?currency={ticker}"),
            currency,
        )?,
        RateSource::Custom(url) => {
            if !crate::net::transport::url_is_allowed(url) || url.contains(['?', '#', '@']) {
                return Err(NetError::InsecureUrl);
            }
            coinbase_shape(transport, &format!("{url}?currency={ticker}"), currency)?
        }
        RateSource::CoinGecko => {
            let id = coingecko_id(asset);
            let lower = currency.to_ascii_lowercase();
            let url = format!(
                "https://api.coingecko.com/api/v3/simple/price?ids={id}&vs_currencies={lower}"
            );
            let v = get_json(transport, &url)?;
            let price = v
                .get(id)
                .and_then(|p| p.get(&lower))
                .ok_or_else(|| NetError::BadReply("no price".into()))?;
            decimal_to_micros(&price.to_string())?
        }
    };
    Ok(Some(Rate {
        currency: currency.to_owned(),
        unit_rate_micros: micros,
        source: source.name().to_owned(),
        fetched_unix: now_unix,
    }))
}

fn get_json(transport: &dyn Transport, url: &str) -> Result<Value, NetError> {
    with_fallback(&[url.to_owned()], |u| {
        let body = transport.get(u)?;
        serde_json::from_slice(&body).map_err(|_| NetError::BadReply("not JSON".into()))
    })
}

fn coinbase_shape(transport: &dyn Transport, url: &str, currency: &str) -> Result<u64, NetError> {
    let v = get_json(transport, url)?;
    let price = v
        .get("data")
        .and_then(|d| d.get("rates"))
        .and_then(|r| r.get(currency))
        .and_then(Value::as_str)
        .ok_or_else(|| NetError::BadReply("no price".into()))?;
    decimal_to_micros(price)
}

/// Reads a positive decimal price as millionths, working on its text so no floating point is
/// involved. Digits past the sixth place are dropped.
fn decimal_to_micros(text: &str) -> Result<u64, NetError> {
    let bad = || NetError::BadReply("bad price".into());
    let (int, frac) = text.split_once('.').unwrap_or((text, ""));
    if int.is_empty()
        || !int.bytes().all(|c| c.is_ascii_digit())
        || !frac.bytes().all(|c| c.is_ascii_digit())
    {
        return Err(bad());
    }
    let mut digits: String = frac.chars().take(6).collect();
    while digits.len() < 6 {
        digits.push('0');
    }
    let micros = int
        .parse::<u64>()
        .ok()
        .and_then(|i| i.checked_mul(1_000_000))
        .and_then(|i| i.checked_add(digits.parse::<u64>().ok()?))
        .ok_or_else(bad)?;
    if micros == 0 {
        return Err(bad());
    }
    Ok(micros)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::jsonrpc::testing::Script;

    #[test]
    fn coinbase_and_coingecko_replies() {
        let t = Script::new(vec![
            Ok(r#"{"data":{"currency":"BTC","rates":{"AUD":"153210.455","USD":"99000.1"}}}"#),
            Ok(r#"{"litecoin":{"aud":312.4567891}}"#),
            Ok(r#"{"data":{"rates":{"AUD":"1.5"}}}"#),
            Ok(r#"{"data":{"rates":{"USD":"1"}}}"#),
        ]);
        let r = fetch(&t, &RateSource::Coinbase, ExternalAsset::Btc, "AUD", 100)
            .unwrap()
            .unwrap();
        assert_eq!(
            (r.unit_rate_micros, r.source.as_str()),
            (153_210_455_000, "Coinbase")
        );
        assert_eq!(
            t.request(0).0,
            "https://api.coinbase.com/v2/exchange-rates?currency=BTC"
        );
        let r = fetch(&t, &RateSource::CoinGecko, ExternalAsset::Ltc, "AUD", 100)
            .unwrap()
            .unwrap();
        assert_eq!(r.unit_rate_micros, 312_456_789);
        assert!(t.request(1).0.ends_with("ids=litecoin&vs_currencies=aud"));
        let custom = RateSource::Custom("https://rates.example/v1".into());
        let r = fetch(&t, &custom, ExternalAsset::Ltc, "AUD", 100)
            .unwrap()
            .unwrap();
        assert_eq!(r.unit_rate_micros, 1_500_000);
        assert_eq!(t.request(2).0, "https://rates.example/v1?currency=LTC");
        assert!(fetch(&t, &RateSource::Coinbase, ExternalAsset::Ltc, "AUD", 100).is_err());
        assert_eq!(
            fetch(&t, &RateSource::Off, ExternalAsset::Ltc, "AUD", 100),
            Ok(None)
        );
        assert!(fetch(&t, &RateSource::Coinbase, ExternalAsset::Ltc, "JPY", 100).is_err());
    }

    #[test]
    fn prices_parse_exactly_or_not_at_all() {
        assert_eq!(decimal_to_micros("1").unwrap(), 1_000_000);
        assert_eq!(decimal_to_micros("0.000001").unwrap(), 1);
        assert_eq!(
            decimal_to_micros("153210.4559999").unwrap(),
            153_210_455_999
        );
        for bad in ["", "0", "0.0000001", "-1", "1e5", "NaN", ".5", "1.2.3"] {
            assert!(decimal_to_micros(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn values_round_to_the_cent() {
        let rate = |micros| Rate {
            currency: "AUD".into(),
            unit_rate_micros: micros,
            source: "t".into(),
            fetched_unix: 1000,
        };
        // 12.5 USDC at 1.52 AUD is 19.00 AUD.
        assert_eq!(rate(1_520_000).value_cents(12_500_000, 6), Some(1900));
        // 0.0015 BTC at 153,210.455 AUD is 229.82 AUD (229.8157 rounded).
        assert_eq!(rate(153_210_455_000).value_cents(150_000, 8), Some(22_982));
        // 21,000 gas at 30 gwei of ETH at 5,000 AUD is 3.15 AUD.
        assert_eq!(
            rate(5_000_000_000).value_cents(21_000 * 30_000_000_000, 18),
            Some(315)
        );
        assert_eq!(rate(1_000_000).value_cents(0, 6), Some(0));
        // Half a cent rounds up.
        assert_eq!(rate(1_000_000).value_cents(5000, 6), Some(1));
        assert_eq!(rate(1_000_000).value_cents(4999, 6), Some(0));
        // Absurd sums do not wrap around or panic during rounding.
        assert_eq!(rate(u64::MAX).value_cents(u128::MAX, 0), None);
        assert_eq!(
            rate(1).value_cents(u128::MAX, 18),
            Some(34_028_236_692_093_846)
        );
        assert_eq!(rate(1).value_cents(u128::MAX, 10), None);
        assert!(rate(1).is_stale(1200, 120));
        assert!(!rate(1).is_stale(1100, 120));
    }

    #[test]
    fn region_defaults() {
        assert_eq!(currency_for_region("au"), "AUD");
        assert_eq!(currency_for_region("NZ"), "NZD");
        assert_eq!(currency_for_region("DE"), "EUR");
        assert_eq!(currency_for_region("US"), "USD");
        assert_eq!(currency_for_region(""), "USD");
        for c in ["AUD", "GBP", "NZD", "CAD", "USD", "EUR"] {
            assert!(FIAT_CURRENCIES.contains(&c));
        }
    }
}
