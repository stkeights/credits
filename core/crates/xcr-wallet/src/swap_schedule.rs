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

//! Counter-lock safety for cross-chain HTLCs (`CLAIM-SWAP-01`).
//!
//! The side that locks second must use the shorter timeout, and must not lock until the
//! other side's funding lock is final. The gaps are the ones in
//! `docs/BITCOIN_ETHEREUM_XRP.md` section 5.2.

/// Which chain the other side locked on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapChain {
    Bitcoin,
    Lightning,
    Litecoin,
    Ethereum,
    OpStack,
    Arbitrum,
}

impl SwapChain {
    /// Reads a chain from an asset code such as `BTC`, `BTC-LN`, `LTC`, `ETH`, `USDC-BASE`.
    pub fn from_asset(asset: &str) -> Self {
        let code = asset.trim().to_ascii_uppercase();
        let parts: Vec<&str> = code
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|p| !p.is_empty())
            .collect();
        let any = |names: &[&str]| parts.iter().any(|p| names.contains(p));
        if any(&["LN", "LIGHTNING"]) {
            Self::Lightning
        } else if any(&["LTC", "LITECOIN"]) {
            Self::Litecoin
        } else if any(&["ARB", "ARB1", "ARBITRUM"]) {
            Self::Arbitrum
        } else if any(&["OP", "OPTIMISM", "BASE"]) {
            Self::OpStack
        } else if code == "ETH" || any(&["ERC20", "ETHEREUM"]) {
            Self::Ethereum
        } else {
            Self::Bitcoin
        }
    }

    /// Minimum `their_expiry - our_expiry` when we are the counterparty (the shorter lock).
    pub const fn min_timeout_gap_secs(self) -> u64 {
        match self {
            Self::Bitcoin | Self::Lightning | Self::Litecoin | Self::Ethereum => 3_600,
            Self::OpStack => 13 * 3_600,
            Self::Arbitrum => 25 * 3_600,
        }
    }

    /// Confirmations the other side's funding lock must already have. Lightning is instant.
    pub const fn min_funding_confirmations(self) -> u32 {
        match self {
            Self::Lightning => 0,
            Self::Bitcoin => 6,
            Self::Litecoin => 24,
            Self::Ethereum | Self::OpStack | Self::Arbitrum => 1,
        }
    }
}

/// The two deadlines and the other side's funding depth, as the counterparty sees them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterLock {
    pub our_expiry_unix: u64,
    pub their_expiry_unix: u64,
    pub their_confirmations: u32,
}

/// Refuses a counter-lock that would leave less than the chain's gap, or that moves before
/// the other side's funding lock is final.
pub fn refuse_unsafe_counter_lock(chain: SwapChain, lock: CounterLock) -> Result<(), &'static str> {
    if lock.our_expiry_unix >= lock.their_expiry_unix {
        return Err("a counter-lock must expire before the initiator's lock");
    }
    let gap = lock.their_expiry_unix - lock.our_expiry_unix;
    if gap < chain.min_timeout_gap_secs() {
        return Err("timeout margin is below the chain's safe inclusion gap");
    }
    if lock.their_confirmations < chain.min_funding_confirmations() {
        return Err("funding lock lacks finality");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CLAIM-SWAP-01
    #[test]
    fn a_counter_lock_below_the_chain_gap_or_without_finality_is_refused() {
        let safe = CounterLock {
            our_expiry_unix: 1_000 + 3_600,
            their_expiry_unix: 1_000 + 4 * 3_600,
            their_confirmations: 6,
        };
        assert!(refuse_unsafe_counter_lock(SwapChain::Bitcoin, safe).is_ok());

        let tight = CounterLock {
            their_expiry_unix: safe.our_expiry_unix + 1_800,
            ..safe
        };
        assert_eq!(
            refuse_unsafe_counter_lock(SwapChain::Bitcoin, tight),
            Err("timeout margin is below the chain's safe inclusion gap")
        );

        let unfinal = CounterLock {
            their_confirmations: 5,
            ..safe
        };
        assert_eq!(
            refuse_unsafe_counter_lock(SwapChain::Bitcoin, unfinal),
            Err("funding lock lacks finality")
        );

        let lightning = CounterLock {
            their_confirmations: 0,
            ..safe
        };
        assert!(refuse_unsafe_counter_lock(SwapChain::Lightning, lightning).is_ok());

        let rollup = CounterLock {
            our_expiry_unix: 1_000 + 14 * 3_600,
            their_expiry_unix: 1_000 + 29 * 3_600,
            their_confirmations: 1,
        };
        assert!(refuse_unsafe_counter_lock(SwapChain::OpStack, rollup).is_ok());
        let short_rollup = CounterLock {
            their_expiry_unix: rollup.our_expiry_unix + 12 * 3_600,
            ..rollup
        };
        assert!(refuse_unsafe_counter_lock(SwapChain::OpStack, short_rollup).is_err());

        assert_eq!(SwapChain::from_asset("BTC-LN"), SwapChain::Lightning);
        assert_eq!(SwapChain::from_asset("LTC"), SwapChain::Litecoin);
        assert_eq!(SwapChain::from_asset("USDC-BASE"), SwapChain::OpStack);
    }
}
