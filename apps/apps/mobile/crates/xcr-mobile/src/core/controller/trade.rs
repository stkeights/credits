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

//! Trading tokens on the network's own market: best-price swaps, limit orders and pool
//! liquidity. Each handler re-checks the XCR the trade needs before signing.

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::random_salt16;
use xcr_wallet::{
    cli_best_price_swap_with_seed, cli_cancel_order_with_seed, cli_place_order_with_seed,
    cli_pool_liquidity_with_seed,
};

use super::Worker;
use super::shared::{fee, receipt};
use super::trade_words::{
    cancel_refused, order_cancelled, order_placed, order_refused, swap_done, swap_refused,
};

/// The node's answer to a trade: its receipt text, accepted or not, kept apart from a network
/// failure, which `receipt` already words for people.
enum Answer {
    Accepted(String),
    Refused(String),
    Failed(String),
}

fn answer(res: std::io::Result<NodeRpcResponse>) -> Answer {
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => Answer::Accepted(message),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Answer::Refused(message),
        other => Answer::Failed(receipt(other).err().unwrap_or_default()),
    }
}

impl Worker {
    pub(super) fn swap(
        &self,
        asset_id: Hash32,
        ticker: &str,
        buy_asset: bool,
        amount_in: u128,
        min_out: u128,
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
        // The node's receipt names the route and writes amounts its own way; the toast says
        // what was swapped for what, as the rest of the app shows amounts (DESIGN.md §6).
        match answer(res) {
            Answer::Accepted(m) => self.ok(swap_done(&m, buy_asset, ticker)),
            Answer::Refused(m) => self.fail(swap_refused(&m, ticker)),
            Answer::Failed(e) => self.fail(format!("{ticker} swap failed: {e}")),
        }
    }

    pub(super) fn place_order(
        &self,
        asset_id: Hash32,
        ticker: &str,
        sell_asset: bool,
        units: u64,
        price_bits: u128,
        immediate_or_cancel: bool,
    ) {
        let Some(seed) = self.seed() else { return };
        if !sell_asset
            && !self.spendable_check(Amount::from_bits(
                u128::from(units)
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
        match answer(res) {
            Answer::Accepted(_) => self.ok(order_placed(
                sell_asset,
                units,
                price_bits,
                ticker,
                immediate_or_cancel,
            )),
            Answer::Refused(m) => self.fail(order_refused(&m, ticker)),
            Answer::Failed(e) => self.fail(format!("{ticker} order failed: {e}")),
        }
    }

    pub(super) fn cancel_order(&self, order_id: Hash32) {
        let Some(seed) = self.seed() else { return };
        match answer(cli_cancel_order_with_seed(
            &seed,
            &order_id.to_hex(),
            self.endpoint(),
        )) {
            Answer::Accepted(m) => self.ok(order_cancelled(&m)),
            Answer::Refused(m) => self.fail(cancel_refused(&m)),
            Answer::Failed(e) => self.fail(format!("Cancel failed: {e}")),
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
            Ok(_) => self.ok(format!(
                "Put {} and {} {ticker} into the {ticker} pool.",
                xcr.format_display(),
                xcr_primitives::group_thousands(u128::from(units))
            )),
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
            Ok(_) => self.ok(format!(
                "Took {} pool shares out of the {ticker} pool. Your part of both sides is back in \
                 your wallet.",
                xcr_primitives::group_thousands(u128::from(lp_shares))
            )),
            Err(e) => self.fail(format!("Couldn't withdraw liquidity: {e}")),
        }
    }
}
