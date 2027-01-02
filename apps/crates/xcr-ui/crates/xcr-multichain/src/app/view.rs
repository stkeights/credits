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

//! What the apps draw: a plain snapshot of the Bitcoin and Litecoin wallet, replaced whenever
//! something changes.

use crate::asset::{ChainId, ExternalAsset, Network, display_units};
use crate::fee_check::currency_symbol;
use crate::net::Endpoints;
use crate::rates::RateSource;
use crate::tax::TaxClock;
use crate::wallet::Quote;

/// One asset the wallet can hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holding {
    pub asset: ExternalAsset,
    /// Smallest units. `None` until the chain has answered once.
    pub units: Option<u128>,
    /// Value in the chosen currency, in cents, when a fresh price is known.
    pub cents: Option<u64>,
}

/// One chain: where to receive on it and how the last read went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainView {
    pub chain: ChainId,
    /// The address to show for receiving.
    pub address: String,
    /// Part of the coin's balance the chain makes the account keep (the XRP Ledger reserve).
    pub locked: u128,
    /// Part of the coin's balance still waiting for its first confirmation.
    pub unconfirmed: u128,
    /// When the chain last answered (Unix seconds).
    pub synced_unix: Option<u64>,
    /// Why the last read failed, as a sentence.
    pub error: Option<String>,
}

/// A priced payment waiting for the owner's yes.
#[derive(Clone, Debug)]
pub struct QuoteView {
    pub quote: Quote,
    pub memo: String,
    /// What the recipient gets, in the chosen currency.
    pub amount_cents: Option<u64>,
    /// The network fee and any one-off cost, in the chosen currency.
    pub fee_cents: Option<u64>,
    /// Set when the fee is out of proportion to the payment.
    pub fee_warning: Option<String>,
}

#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub enum QuoteState {
    #[default]
    None,
    /// Asking the network what the payment would cost.
    Working,
    Ready(Box<QuoteView>),
    /// Why the payment cannot be made, as a sentence.
    Failed(String),
    Sending,
}

/// A payment that has left and is not yet settled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingView {
    pub asset: ExternalAsset,
    pub amount: u128,
    pub recipient: String,
    pub tx_id: String,
    pub sent_unix: u64,
    /// No server confirmed receiving it; it is being looked for.
    pub unacknowledged: bool,
}

/// Something to tell the owner once. `serial` changes with every new notice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub text: String,
    pub ok: bool,
    pub serial: u64,
}

#[derive(Clone, Debug)]
pub struct View {
    /// The wallet is unlocked and its other-chain keys are in memory.
    pub unlocked: bool,
    /// The owner has turned other chains on. Until then nothing is asked of any server, so
    /// no server learns the wallet's addresses.
    pub enabled: bool,
    pub network: Network,
    pub currency: String,
    pub rate_source: RateSource,
    pub tax_clock: TaxClock,
    pub endpoints: Endpoints,
    pub holdings: Vec<Holding>,
    pub chains: Vec<ChainView>,
    pub quote: QuoteState,
    pub pending: Vec<PendingView>,
    pub notice: Option<Notice>,
    /// Entries in the encrypted history.
    pub history_len: usize,
}

impl Default for View {
    fn default() -> Self {
        Self {
            unlocked: false,
            enabled: false,
            network: Network::Practice,
            currency: "AUD".into(),
            rate_source: RateSource::Coinbase,
            tax_clock: TaxClock::AustraliaEastern,
            endpoints: Endpoints::default(),
            holdings: Vec::new(),
            chains: Vec::new(),
            quote: QuoteState::None,
            pending: Vec::new(),
            notice: None,
            history_len: 0,
        }
    }
}

impl View {
    pub fn chain(&self, chain: ChainId) -> Option<&ChainView> {
        self.chains.iter().find(|c| c.chain == chain)
    }

    pub fn holding(&self, asset: ExternalAsset) -> Option<&Holding> {
        self.holdings.iter().find(|h| h.asset == asset)
    }

    /// The value of everything held, when every non-zero holding has a price.
    pub fn total_cents(&self) -> Option<u64> {
        let mut total = 0u64;
        for h in &self.holdings {
            match (h.units, h.cents) {
                (Some(0), _) => {}
                (Some(_), Some(c)) => total = total.checked_add(c)?,
                _ => return None,
            }
        }
        Some(total)
    }

    /// Cents as `$12.34 AUD`, `€12.34 EUR`, or `£12.34 GBP`.
    pub fn fiat(&self, cents: u64) -> String {
        // Whole units in groups of three: `$3,155.20 AUD`, `€3,155.20 EUR`, `£3,155.20 GBP`.
        let whole = (cents / 100).to_string();
        let rest = format!("{:02}", cents % 100);
        let mut grouped = String::with_capacity(whole.len() + whole.len() / 3);
        for (i, digit) in whole.chars().enumerate() {
            if i > 0 && (whole.len() - i).is_multiple_of(3) {
                grouped.push(',');
            }
            grouped.push(digit);
        }
        format!(
            "{}{grouped}.{rest} {}",
            currency_symbol(&self.currency),
            self.currency
        )
    }
}

/// An amount with its ticker, as people read it: `0.015 BTC`, `0.00 LTC`
/// ([`display_units`]).
pub fn amount_text(asset: ExternalAsset, units: u128) -> String {
    format!(
        "{} {}",
        display_units(units, asset.decimals()),
        asset.ticker()
    )
}

/// An asset's name with its chain where the ticker alone is ambiguous: `USDC on Base`.
pub fn asset_label(asset: ExternalAsset, network: Network) -> String {
    #[cfg(any(feature = "evm", feature = "solana"))]
    {
        #[cfg(feature = "evm")]
        let plain = !asset.chain().is_evm() || asset.chain() == ChainId::Ethereum;
        #[cfg(not(feature = "evm"))]
        let plain = true;
        if asset.is_native() && plain {
            asset.ticker().to_owned()
        } else {
            format!(
                "{} on {}",
                asset.ticker(),
                asset.chain().display_name(network)
            )
        }
    }
    #[cfg(not(any(feature = "evm", feature = "solana")))]
    {
        let _ = network;
        asset.ticker().to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fiat_groups_thousands() {
        let view = View::default();
        assert_eq!(view.fiat(5), "$0.05 AUD");
        assert_eq!(view.fiat(99_950), "$999.50 AUD");
        assert_eq!(view.fiat(315_520), "$3,155.20 AUD");
        assert_eq!(view.fiat(12_345_678_900), "$123,456,789.00 AUD");
        let eur = View {
            currency: "EUR".into(),
            ..View::default()
        };
        assert_eq!(eur.fiat(315_520), "€3,155.20 EUR");
        let gbp = View {
            currency: "GBP".into(),
            ..View::default()
        };
        assert_eq!(gbp.fiat(315_520), "£3,155.20 GBP");
    }

    /// Other assets' amounts read like every other amount in the apps: at least two decimals
    /// and thousands separated, so an empty Litecoin wallet is "0.00 LTC", not "0 LTC".
    #[test]
    fn amounts_keep_two_decimals_and_every_digit() {
        assert_eq!(amount_text(ExternalAsset::Ltc, 0), "0.00 LTC");
        assert_eq!(amount_text(ExternalAsset::Btc, 1_500_000), "0.015 BTC");
        assert_eq!(amount_text(ExternalAsset::Btc, 100_000_000), "1.00 BTC");
        for asset in ExternalAsset::ALL {
            let zero = amount_text(asset, 0);
            assert!(zero.starts_with("0.00 "), "{zero}");
            let big = amount_text(asset, 12_345 * 10u128.pow(u32::from(asset.decimals())));
            assert!(big.starts_with("12,345.00 "), "{big}");
        }
    }
}
