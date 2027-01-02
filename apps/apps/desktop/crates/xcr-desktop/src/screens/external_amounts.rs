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

//! How Other assets writes an amount: `0.00 LTC`, `0.015 BTC`, `12,345.00 USDT`, like every
//! other amount in the app (`docs/DESIGN.md` §3: thousands separated, every significant digit,
//! at least two decimals). `xcr_multichain::app::amount_text` at the pinned tag (ui-0.5.5)
//! writes the bare number a text box takes ("0 LTC"); xcr-ui's main has the fix as
//! `xcr_multichain::display_units`, and this file goes when the pin moves past it.

use xcr_multichain::{ExternalAsset, format_units};

/// An amount with its ticker, as people read it.
pub fn amount_text(asset: ExternalAsset, units: u128) -> String {
    format!(
        "{} {}",
        display_units(units, asset.decimals()),
        asset.ticker()
    )
}

/// `units` of the smallest unit for a person to read. An asset with fewer than two decimal
/// places shows the ones it has. A text box takes `format_units`, which `parse_units` reads.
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

#[cfg(test)]
mod tests {
    use xcr_multichain::{ExternalAsset, parse_units};

    use super::{amount_text, display_units};

    #[test]
    fn amounts_keep_two_decimals_and_every_digit() {
        assert_eq!(amount_text(ExternalAsset::Ltc, 0), "0.00 LTC");
        assert_eq!(amount_text(ExternalAsset::Btc, 1_500_000), "0.015 BTC");
        assert_eq!(amount_text(ExternalAsset::Btc, 100_000_000), "1.00 BTC");
        assert_eq!(display_units(1_234_567_890_000, 6), "1,234,567.89");
        assert_eq!(display_units(1, 18), "0.000000000000000001");
        assert_eq!(display_units(1_234, 0), "1,234");
        for asset in ExternalAsset::ALL {
            let zero = amount_text(asset, 0);
            assert!(zero.starts_with("0.00 "), "{zero}");
            let big = amount_text(asset, 12_345 * 10u128.pow(u32::from(asset.decimals())));
            assert!(big.starts_with("12,345.00 "), "{big}");
        }
        for (units, decimals) in [(0, 6), (1_500_000, 6), (123_456_789, 8), (7, 18)] {
            let shown = display_units(units, decimals).replace(',', "");
            assert_eq!(parse_units(&shown, decimals), Some(units), "{shown}");
        }
    }
}
