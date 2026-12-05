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

//! The chains and assets this crate can hold, and the token registry.
//!
//! Launch offers Bitcoin. The other chains stay here so a later review can turn one on without
//! changing a key, and the apps do not show or spend them.
//!
//! Token contracts and mints are fixed in this file and were each checked against the issuer's
//! own published list (Circle for USDC, Tether for USDT). They are never fetched: a wrong
//! contract loses money, so a server must not be able to choose one.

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
    Ethereum,
    Base,
    Arbitrum,
    Solana,
    Xrpl,
}

impl ChainId {
    pub const ALL: [ChainId; 7] = [
        ChainId::Bitcoin,
        ChainId::Litecoin,
        ChainId::Ethereum,
        ChainId::Base,
        ChainId::Arbitrum,
        ChainId::Solana,
        ChainId::Xrpl,
    ];

    /// Whether the apps offer this chain. Launch offers Bitcoin.
    pub fn offered_at_launch(self) -> bool {
        matches!(self, ChainId::Bitcoin)
    }

    /// The short name stored in history records.
    pub fn slug(self) -> &'static str {
        match self {
            ChainId::Bitcoin => "btc",
            ChainId::Litecoin => "ltc",
            ChainId::Ethereum => "eth",
            ChainId::Base => "base",
            ChainId::Arbitrum => "arbitrum",
            ChainId::Solana => "solana",
            ChainId::Xrpl => "xrpl",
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
            (ChainId::Ethereum, Network::Mainnet) => "Ethereum",
            (ChainId::Ethereum, Network::Practice) => "Ethereum Sepolia",
            (ChainId::Base, Network::Mainnet) => "Base",
            (ChainId::Base, Network::Practice) => "Base Sepolia",
            (ChainId::Arbitrum, Network::Mainnet) => "Arbitrum One",
            (ChainId::Arbitrum, Network::Practice) => "Arbitrum Sepolia",
            (ChainId::Solana, Network::Mainnet) => "Solana",
            (ChainId::Solana, Network::Practice) => "Solana Devnet",
            (ChainId::Xrpl, Network::Mainnet) => "XRP Ledger",
            (ChainId::Xrpl, Network::Practice) => "XRP Ledger Testnet",
        }
    }

    pub fn is_evm(self) -> bool {
        matches!(self, ChainId::Ethereum | ChainId::Base | ChainId::Arbitrum)
    }

    /// The EIP-155 chain id signed into every transaction, so a transaction for one chain can
    /// never be replayed on another.
    pub fn evm_chain_id(self, network: Network) -> Option<u64> {
        Some(match (self, network) {
            (ChainId::Ethereum, Network::Mainnet) => 1,
            (ChainId::Ethereum, Network::Practice) => 11_155_111,
            (ChainId::Base, Network::Mainnet) => 8453,
            (ChainId::Base, Network::Practice) => 84_532,
            (ChainId::Arbitrum, Network::Mainnet) => 42_161,
            (ChainId::Arbitrum, Network::Practice) => 421_614,
            _ => return None,
        })
    }

    pub fn from_evm_chain_id(id: u64) -> Option<(Self, Network)> {
        Self::ALL.into_iter().find_map(|c| {
            [Network::Mainnet, Network::Practice]
                .into_iter()
                .find(|&n| c.evm_chain_id(n) == Some(id))
                .map(|n| (c, n))
        })
    }

    /// The asset that pays this chain's fees.
    pub fn native_asset(self) -> ExternalAsset {
        match self {
            ChainId::Bitcoin => ExternalAsset::Btc,
            ChainId::Litecoin => ExternalAsset::Ltc,
            ChainId::Ethereum | ChainId::Base | ChainId::Arbitrum => {
                ExternalAsset::Eth { chain: self }
            }
            ChainId::Solana => ExternalAsset::Sol,
            ChainId::Xrpl => ExternalAsset::Xrp,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExternalAsset {
    Btc,
    Ltc,
    /// Ether on Ethereum, Base or Arbitrum.
    Eth {
        chain: ChainId,
    },
    /// USDC on Ethereum, Base, Arbitrum or Solana.
    Usdc {
        chain: ChainId,
    },
    /// USDT on Ethereum or Solana.
    Usdt {
        chain: ChainId,
    },
    Sol,
    Xrp,
}

impl ExternalAsset {
    /// Every asset the wallet holds, in display order.
    pub const ALL: [ExternalAsset; 13] = [
        ExternalAsset::Btc,
        ExternalAsset::Ltc,
        ExternalAsset::Eth {
            chain: ChainId::Ethereum,
        },
        ExternalAsset::Eth {
            chain: ChainId::Base,
        },
        ExternalAsset::Eth {
            chain: ChainId::Arbitrum,
        },
        ExternalAsset::Usdc {
            chain: ChainId::Ethereum,
        },
        ExternalAsset::Usdc {
            chain: ChainId::Base,
        },
        ExternalAsset::Usdc {
            chain: ChainId::Arbitrum,
        },
        ExternalAsset::Usdc {
            chain: ChainId::Solana,
        },
        ExternalAsset::Usdt {
            chain: ChainId::Ethereum,
        },
        ExternalAsset::Usdt {
            chain: ChainId::Solana,
        },
        ExternalAsset::Sol,
        ExternalAsset::Xrp,
    ];

    /// Whether the apps offer this asset. Launch offers Bitcoin.
    pub fn offered_at_launch(self) -> bool {
        matches!(self, ExternalAsset::Btc)
    }

    /// False for a combination the wallet does not hold, such as USDT on Base.
    pub fn is_supported(self) -> bool {
        Self::ALL.contains(&self)
    }

    pub fn chain(self) -> ChainId {
        match self {
            ExternalAsset::Btc => ChainId::Bitcoin,
            ExternalAsset::Ltc => ChainId::Litecoin,
            ExternalAsset::Eth { chain }
            | ExternalAsset::Usdc { chain }
            | ExternalAsset::Usdt { chain } => chain,
            ExternalAsset::Sol => ChainId::Solana,
            ExternalAsset::Xrp => ChainId::Xrpl,
        }
    }

    pub fn ticker(self) -> &'static str {
        match self {
            ExternalAsset::Btc => "BTC",
            ExternalAsset::Ltc => "LTC",
            ExternalAsset::Eth { .. } => "ETH",
            ExternalAsset::Usdc { .. } => "USDC",
            ExternalAsset::Usdt { .. } => "USDT",
            ExternalAsset::Sol => "SOL",
            ExternalAsset::Xrp => "XRP",
        }
    }

    /// Decimal places between the smallest unit (satoshi, wei, lamport, drop) and one whole
    /// unit. Amounts are always whole numbers of the smallest unit, never floating point.
    pub fn decimals(self) -> u8 {
        match self {
            ExternalAsset::Btc | ExternalAsset::Ltc => 8,
            ExternalAsset::Eth { .. } => 18,
            ExternalAsset::Usdc { .. } | ExternalAsset::Usdt { .. } => 6,
            ExternalAsset::Sol => 9,
            ExternalAsset::Xrp => 6,
        }
    }

    pub fn is_native(self) -> bool {
        self.chain().native_asset() == self
    }

    /// The token contract (EVM, as checksummed hex) or mint (Solana, Base58) on `network`.
    /// `None` for a chain's own coin, and for a token its issuer does not publish there.
    pub fn token_id(self, network: Network) -> Option<&'static str> {
        use ChainId::*;
        use Network::*;
        Some(match (self, network) {
            // Circle: https://developers.circle.com/stablecoins/usdc-contract-addresses
            (ExternalAsset::Usdc { chain: Ethereum }, Mainnet) => {
                "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
            }
            (ExternalAsset::Usdc { chain: Base }, Mainnet) => {
                "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
            }
            (ExternalAsset::Usdc { chain: Arbitrum }, Mainnet) => {
                "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"
            }
            (ExternalAsset::Usdc { chain: Solana }, Mainnet) => {
                "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
            }
            (ExternalAsset::Usdc { chain: Ethereum }, Practice) => {
                "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"
            }
            (ExternalAsset::Usdc { chain: Base }, Practice) => {
                "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
            }
            (ExternalAsset::Usdc { chain: Arbitrum }, Practice) => {
                "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d"
            }
            (ExternalAsset::Usdc { chain: Solana }, Practice) => {
                "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"
            }
            // Tether: https://tether.to/en/supported-protocols/
            // Tether publishes no test-network tokens, and does not list Arbitrum.
            (ExternalAsset::Usdt { chain: Ethereum }, Mainnet) => {
                "0xdAC17F958D2ee523a2206206994597C13D831ec7"
            }
            (ExternalAsset::Usdt { chain: Solana }, Mainnet) => {
                "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB"
            }
            _ => return None,
        })
    }

    /// Whether the asset can be held on `network`.
    pub fn available_on(self, network: Network) -> bool {
        self.is_supported() && (self.is_native() || self.token_id(network).is_some())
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
            if let Some(id) = asset.token_id(Network::Mainnet) {
                assert!(!asset.is_native());
                assert_eq!(id.starts_with("0x"), asset.chain().is_evm(), "{asset:?}");
            }
        }
        assert!(
            !ExternalAsset::Usdt {
                chain: ChainId::Arbitrum
            }
            .is_supported()
        );
        assert!(
            !ExternalAsset::Usdt {
                chain: ChainId::Base
            }
            .is_supported()
        );
        assert!(
            !ExternalAsset::Usdc {
                chain: ChainId::Bitcoin
            }
            .is_supported()
        );
        assert!(
            !ExternalAsset::Usdt {
                chain: ChainId::Ethereum
            }
            .available_on(Network::Practice)
        );
    }

    #[test]
    fn evm_chain_ids_round_trip() {
        assert_eq!(
            ChainId::from_evm_chain_id(8453),
            Some((ChainId::Base, Network::Mainnet))
        );
        assert_eq!(
            ChainId::from_evm_chain_id(11_155_111),
            Some((ChainId::Ethereum, Network::Practice))
        );
        assert_eq!(ChainId::from_evm_chain_id(137), None);
        assert_eq!(ChainId::Solana.evm_chain_id(Network::Mainnet), None);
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
    fn launch_offers_bitcoin_only() {
        assert!(ChainId::Bitcoin.offered_at_launch());
        assert!(ExternalAsset::Btc.offered_at_launch());
        for chain in ChainId::ALL {
            assert_eq!(chain.offered_at_launch(), chain == ChainId::Bitcoin);
        }
        for asset in ExternalAsset::ALL {
            assert_eq!(asset.offered_at_launch(), asset == ExternalAsset::Btc);
        }
    }
}
