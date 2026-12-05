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

//! Bitcoin and Litecoin, the chains this wallet holds.

/// Which set of networks the wallet is on. Follows the Credits network in use: mainnet with
/// Credits mainnet, public test networks with the practice network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Network {
    Mainnet,
    Practice,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainId {
    Bitcoin,
    Litecoin,
}

impl ChainId {
    pub const ALL: [ChainId; 2] = [ChainId::Bitcoin, ChainId::Litecoin];

    /// Whether the apps offer this chain. The wallet ships Bitcoin and Litecoin.
    pub fn offered_at_launch(self) -> bool {
        matches!(self, ChainId::Bitcoin | ChainId::Litecoin)
    }

    /// The short name stored in history records.
    pub fn slug(self) -> &'static str {
        match self {
            ChainId::Bitcoin => "btc",
            ChainId::Litecoin => "ltc",
        }
    }

    pub fn from_slug(slug: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.slug() == slug)
    }

    /// The name shown to people.
    pub fn display_name(self, network: Network) -> &'static str {
        match (self, network) {
            (ChainId::Bitcoin, Network::Mainnet) => "Bitcoin",
            (ChainId::Bitcoin, Network::Practice) => "Bitcoin Signet",
            (ChainId::Litecoin, Network::Mainnet) => "Litecoin",
            (ChainId::Litecoin, Network::Practice) => "Litecoin Testnet",
        }
    }

    /// The asset that pays this chain's fees.
    pub fn native_asset(self) -> ExternalAsset {
        match self {
            ChainId::Bitcoin => ExternalAsset::Btc,
            ChainId::Litecoin => ExternalAsset::Ltc,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExternalAsset {
    Btc,
    Ltc,
}

impl ExternalAsset {
    /// Every asset the wallet holds, in display order.
    pub const ALL: [ExternalAsset; 2] = [ExternalAsset::Btc, ExternalAsset::Ltc];

    /// Whether the apps offer this asset. The wallet ships Bitcoin and Litecoin.
    pub fn offered_at_launch(self) -> bool {
        matches!(self, ExternalAsset::Btc | ExternalAsset::Ltc)
    }

    /// False for a combination the wallet does not hold.
    pub fn is_supported(self) -> bool {
        Self::ALL.contains(&self)
    }

    pub fn chain(self) -> ChainId {
        match self {
            ExternalAsset::Btc => ChainId::Bitcoin,
            ExternalAsset::Ltc => ChainId::Litecoin,
        }
    }

    pub fn ticker(self) -> &'static str {
        match self {
            ExternalAsset::Btc => "BTC",
            ExternalAsset::Ltc => "LTC",
        }
    }

    /// Decimal places between a satoshi and one whole coin.
    pub fn decimals(self) -> u8 {
        match self {
            ExternalAsset::Btc | ExternalAsset::Ltc => 8,
        }
    }

    pub fn is_native(self) -> bool {
        self.chain().native_asset() == self
    }

    /// Whether the asset can be held on `network`.
    pub fn available_on(self, _network: Network) -> bool {
        self.is_supported()
    }
}

/// Writes `units` of the smallest unit as a decimal number of whole units, without trailing
/// zeros: `format_units(1_500_000, 6)` is `"1.5"`.
pub fn format_units(units: u128, decimals: u8) -> String {
    // With more decimal places than a `u128` has digits, every amount is below one whole unit.
    let (whole, frac) = match 10u128.checked_pow(u32::from(decimals)) {
        Some(scale) => (units / scale, units % scale),
        None => (0, units),
    };
    if frac == 0 {
        return whole.to_string();
    }
    let frac = format!("{frac:0width$}", width = decimals as usize);
    format!("{whole}.{}", frac.trim_end_matches('0'))
}

/// Writes `units` for a person to read, the way every amount in the apps is written
/// (`docs/DESIGN.md` §3): thousands separated, every significant digit kept and at least two
/// decimals, so `0` LTC is `"0.00"`, not `"0"`, and a balance doesn't change width as it
/// moves between whole and part units. An asset with fewer than two decimal places shows the
/// ones it has. For a text box to edit, use [`format_units`], which [`parse_units`] reads back.
pub fn display_units(units: u128, decimals: u8) -> String {
    let plain = format_units(units, decimals);
    let (whole, frac) = plain.split_once('.').unwrap_or((&plain, ""));
    let mut grouped = String::with_capacity(whole.len() + whole.len() / 3);
    for (i, c) in whole.chars().enumerate() {
        if i > 0 && (whole.len() - i).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(c);
    }
    let shown = usize::from(decimals.min(2)).max(frac.len());
    if shown == 0 {
        grouped
    } else {
        format!("{grouped}.{frac:0<shown$}")
    }
}

/// Reads a decimal number of whole units as smallest units. Exact: rejects more decimal
/// places than the asset has, signs, exponents and anything that overflows.
pub fn parse_units(text: &str, decimals: u8) -> Option<u128> {
    let text = text.trim();
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    if (whole.is_empty() && frac.is_empty())
        || frac.len() > decimals as usize
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let whole: u128 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let frac_units: u128 = if frac.is_empty() {
        0
    } else {
        frac.parse().ok()?
    };
    // `frac.len() <= decimals` was checked above, so the subtraction can't go below zero.
    let pad = u32::try_from(usize::from(decimals) - frac.len()).ok()?;
    let frac_units = frac_units.checked_mul(10u128.checked_pow(pad)?)?;
    whole
        .checked_mul(10u128.checked_pow(u32::from(decimals))?)?
        .checked_add(frac_units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_consistent() {
        for asset in ExternalAsset::ALL {
            assert!(asset.is_supported());
            assert!(asset.available_on(Network::Mainnet), "{asset:?}");
            assert!(asset.is_native());
        }
    }

    #[test]
    fn amounts_read_with_two_decimals_and_every_digit() {
        assert_eq!(display_units(0, 8), "0.00");
        assert_eq!(display_units(100_000_000, 8), "1.00");
        assert_eq!(display_units(150_000_000, 8), "1.50");
        assert_eq!(display_units(12_345, 8), "0.00012345");
        assert_eq!(display_units(1_234_567_890_000, 6), "1,234,567.89");
        assert_eq!(display_units(1, 18), "0.000000000000000001");
        assert_eq!(display_units(5, 0), "5");
        assert_eq!(display_units(1_234, 0), "1,234");
        assert_eq!(display_units(15, 1), "1.5");
        assert_eq!(display_units(u128::MAX, 38), format_units(u128::MAX, 38));
        // What a person reads is what they would type, separators aside.
        for (units, decimals) in [(0, 6), (1_500_000, 6), (123_456_789, 8), (7, 18)] {
            let shown = display_units(units, decimals).replace(',', "");
            assert_eq!(parse_units(&shown, decimals), Some(units), "{shown}");
        }
    }

    #[test]
    fn units_are_exact() {
        assert_eq!(format_units(1_500_000, 6), "1.5");
        assert_eq!(format_units(0, 18), "0");
        assert_eq!(format_units(1, 18), "0.000000000000000001");
        assert_eq!(parse_units("1.5", 6), Some(1_500_000));
        assert_eq!(parse_units(".5", 6), Some(500_000));
        assert_eq!(parse_units("12", 8), Some(1_200_000_000));
        assert_eq!(parse_units("0.0000001", 6), None);
        assert_eq!(parse_units("-1", 6), None);
        assert_eq!(parse_units("1e3", 6), None);
        assert_eq!(parse_units("", 6), None);
        assert_eq!(parse_units(".", 6), None);
        assert_eq!(
            parse_units("340282366920938463463374607431768211455", 6),
            None
        );
        for (units, decimals) in [(123_456_789u128, 8u8), (10u128.pow(18) * 7 + 5, 18)] {
            assert_eq!(
                parse_units(&format_units(units, decimals), decimals),
                Some(units)
            );
        }
    }

    #[test]
    fn units_never_overflow_at_any_number_of_decimals() {
        // More decimal places than a `u128` has digits: refused or exact, never wrapped.
        for decimals in [38u8, 39, 40, 77, 255] {
            assert_eq!(
                parse_units("1", decimals),
                10u128.checked_pow(decimals.into())
            );
            assert_eq!(parse_units("0.5", decimals), {
                10u128
                    .checked_pow(u32::from(decimals) - 1)
                    .and_then(|p| p.checked_mul(5))
            });
            assert_eq!(parse_units("0", decimals), {
                10u128.checked_pow(decimals.into()).map(|_| 0)
            });
            let text = format_units(u128::MAX, decimals);
            assert!(text.parse::<f64>().is_ok(), "{text}");
            if decimals > 38 {
                assert!(text.starts_with("0."), "{text}");
            }
        }
        assert_eq!(
            format_units(u128::MAX, 38),
            "3.40282366920938463463374607431768211455"
        );
        assert_eq!(
            parse_units(&format_units(u128::MAX, 38), 38),
            Some(u128::MAX)
        );
    }

    #[test]
    fn launch_offers_bitcoin_and_litecoin() {
        for chain in ChainId::ALL {
            assert!(chain.offered_at_launch());
        }
        for asset in ExternalAsset::ALL {
            assert!(asset.offered_at_launch());
        }
    }
}
