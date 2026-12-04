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

//! Trading tokens on the network's own market: best-price swaps, limit orders and pool
//! liquidity. Each handler re-checks the XCR the trade needs before signing.

use xcr_cli::{
    cli_best_price_swap_with_seed, cli_cancel_order_with_seed, cli_place_order_with_seed,
    cli_pool_liquidity_with_seed,
};
use xcr_sdk::random_salt16;
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use super::Worker;
use super::shared::{fee, receipt};

impl Worker {
    pub(super) fn swap(
        &self,
        asset_id: Hash32,
        ticker: &str,
        buy_asset: bool,
        amount_in: u64,
        min_out: u64,
    ) {
        let Some(seed) = self.seed() else { return };
        if buy_asset
            && !self.spendable_check(Amount::from_bits(
                amount_in.saturating_add(MIN_BASE_FEE_BITS),
            ))
        {
            return;
        }
        let res = cli_best_price_swap_with_seed(
            &seed,
            &asset_id.to_hex(),
            buy_asset,
            amount_in,
            min_out,
            random_salt16("XCR.MOBILE.SWAP.V1"),
            self.endpoint(),
        );
        match receipt(res) {
            Ok(m) => self.ok(format!("Swap filled: {m}")),
            Err(e) => self.fail(format!("{ticker} swap failed: {e}")),
        }
    }

    pub(super) fn place_order(
        &self,
        asset_id: Hash32,
        ticker: &str,
        sell_asset: bool,
        units: u64,
        price_bits: u64,
        immediate_or_cancel: bool,
    ) {
        let Some(seed) = self.seed() else { return };
        if !sell_asset
            && !self.spendable_check(Amount::from_bits(
                units
                    .saturating_mul(price_bits)
                    .saturating_add(MIN_BASE_FEE_BITS),
            ))
        {
            return;
        }
        let res = cli_place_order_with_seed(
            &seed,
            &asset_id.to_hex(),
            sell_asset,
            units,
            price_bits,
            immediate_or_cancel,
            random_salt16("XCR.MOBILE.ORDER.V1"),
            self.endpoint(),
        );
        match receipt(res) {
            Ok(m) => self.ok(format!("{ticker} order placed: {m}")),
            Err(e) => self.fail(format!("{ticker} order failed: {e}")),
        }
    }

    pub(super) fn cancel_order(&self, order_id: Hash32) {
        let Some(seed) = self.seed() else { return };
        match receipt(cli_cancel_order_with_seed(
            &seed,
            &order_id.to_hex(),
            self.endpoint(),
        )) {
            Ok(_) => self.ok("Order cancelled"),
            Err(e) => self.fail(format!("Cancel failed: {e}")),
        }
    }

    pub(super) fn add_liquidity(&self, asset_id: Hash32, ticker: &str, xcr: Amount, units: u64) {
        let Some(seed) = self.seed() else { return };
        if !self.spendable_check(xcr.saturating_add(fee())) {
            return;
        }
        let res = cli_pool_liquidity_with_seed(
            &seed,
            false,
            &asset_id.to_hex(),
            xcr,
            units,
            random_salt16("XCR.MOBILE.POOL_LP.V1"),
            self.endpoint(),
        );
        match receipt(res) {
            Ok(m) => self.ok(format!("Added liquidity to XCR/{ticker}: {m}")),
            Err(e) => self.fail(format!("Couldn't add liquidity: {e}")),
        }
    }

    pub(super) fn remove_liquidity(&self, asset_id: Hash32, ticker: &str, lp_shares: u64) {
        let Some(seed) = self.seed() else { return };
        let res = cli_pool_liquidity_with_seed(
            &seed,
            true,
            &asset_id.to_hex(),
            Amount::ZERO,
            lp_shares,
            random_salt16("XCR.MOBILE.POOL_LP.V1"),
            self.endpoint(),
        );
        match receipt(res) {
            Ok(m) => self.ok(format!("Withdrew from XCR/{ticker}: {m}")),
            Err(e) => self.fail(format!("Couldn't withdraw liquidity: {e}")),
        }
    }
}
