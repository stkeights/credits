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

//! Sending XCR and tokens, and recording what was sent.

use xcr_primitives::{Amount, Hash32};
use xcr_sdk::{Recipient, random_salt16};
use xcr_wallet::recipient_shield::{GuardedSend, send_with_shield};
use xcr_wallet::{
    SafeSendError, SafeSendOutcome, cli_send_token_with_seed, cli_token_fee_transfer_with_seed,
};

use super::Worker;
use super::shared::{fee, network_error, now_secs, read, receipt, short};

impl Worker {
    fn record_sent(&self, seed: &[u8; 32], to: &Recipient, amount: Amount, memo: &str) {
        self.books.current(&self.paths.data(), &self.state, |b| {
            b.record(seed, xcr_sdk::KIND_SENT, amount, to.as_str(), memo);
        });
        self.safety_after_send(seed, to.as_str(), amount);
    }

    /// Sends XCR through `cli_send_to_recipient_with_seed`, which never falls back to a
    /// hashed, unspendable address (see `xcr_sdk::recipient`), behind the scam shield: a
    /// payment the shield wants cancellable leaves with a cancel window instead. `true` once
    /// it has left (with or without a cancel window).
    pub(super) fn send_xcr(&self, to: &Recipient, amount: Amount, memo: &str) -> bool {
        let Some(seed) = self.seed() else {
            return false;
        };
        if !self.spendable_check(amount.saturating_add(fee())) {
            return false;
        }
        let shown = read(&self.state).show(amount);
        match send_with_shield(&seed, to, amount, fee(), memo, now_secs(), self.endpoint()) {
            Ok(GuardedSend::Shielded(o)) => {
                self.shield_sent(&seed, to.as_str(), &o);
                true
            }
            Ok(GuardedSend::Sent(SafeSendOutcome::Private { .. })) => {
                self.record_sent(&seed, to, amount, memo);
                self.remember_paid(&seed, to.as_str());
                self.ok(format!("Sent {shown} privately to {}", short(to.as_str())));
                true
            }
            Ok(GuardedSend::Sent(SafeSendOutcome::FreeTransfer { .. })) => {
                self.record_sent(&seed, to, amount, memo);
                self.remember_paid(&seed, to.as_str());
                self.ok(format!("Sent {shown} to {}", short(to.as_str())));
                true
            }
            Err(SafeSendError::Network(e)) => {
                self.fail(network_error(&e));
                false
            }
            Err(SafeSendError::Rejected(m)) => {
                self.fail(m);
                false
            }
            Err(other) => {
                self.fail(other.to_string());
                false
            }
        }
    }

    /// Sends `units` of a token. With `fee_in_asset` the fee is paid in the token, so the
    /// wallet needs no XCR.
    pub(super) fn send_asset(
        &self,
        asset_id: Hash32,
        ticker: &str,
        to: &str,
        units: u64,
        fee_in_asset: bool,
    ) {
        let Some(seed) = self.seed() else { return };
        if !fee_in_asset && !self.spendable_check(fee()) {
            return;
        }
        let ep = self.endpoint();
        let salt = random_salt16("XCR.MOBILE.TOKEN_SEND.V1");
        let res = if fee_in_asset {
            cli_token_fee_transfer_with_seed(
                &seed,
                &asset_id.to_hex(),
                to.trim(),
                units,
                1,
                salt,
                ep,
            )
        } else {
            cli_send_token_with_seed(&seed, &asset_id.to_hex(), to.trim(), units, salt, ep)
        };
        match receipt(res) {
            Ok(_) => self.ok(format!("Sent {units} {ticker}")),
            Err(e) => self.fail(format!("{ticker} transfer failed: {e}")),
        }
    }
}
