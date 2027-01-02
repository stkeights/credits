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

//! Settling up: paying what this wallet owes in a group, all or nothing, and telling the
//! people paid.

use xcr_primitives::{Amount, Hash32};
use xcr_sdk::group_tabs::SignedExpense;
use xcr_wallet::group_tabs::{SettleOutcome, settle_tab, settlement_fee};

use super::super::{Worker, now_secs, read};
use super::codes::plain_refusal;
use super::view::ShareCode;

impl Worker {
    pub(super) fn settle(&self, seed: &[u8; 32], group: &Hash32) {
        let st = read(&self.state);
        let here = (st.address, st.network);
        let Some(tab) = st.group_tabs.of(here).tab(group).cloned() else {
            return self.fail("That group isn't on this phone.");
        };
        let fees = Amount::from_bits(
            settlement_fee()
                .bits()
                .saturating_mul(tab.my_bundles.max(1) as u128),
        );
        if !tab.my_payments.is_empty() && !self.spendable_check(tab.my_total().saturating_add(fees))
        {
            return;
        }
        let res = settle_tab(
            &self.group_tab_book(),
            seed,
            &group.to_hex(),
            self.endpoint(),
            now_secs(),
        );
        let codes = |records: &[SignedExpense]| -> Vec<String> {
            records.iter().map(SignedExpense::to_code).collect()
        };
        match res {
            Ok(SettleOutcome::NothingOwed) => self.ok("You owe nothing in this group."),
            Ok(SettleOutcome::AwaitingConfirmation(records)) => {
                self.share(Some(ShareCode::new(
                    "Already paid: send this again",
                    "Your payment reached the network, so nothing more was sent. Your balance clears when the people you paid confirm it on their phones.",
                    &codes(&records),
                )));
                self.ok("Already paid. Waiting for them to confirm.");
            }
            Ok(SettleOutcome::Paid(bundles)) => {
                let mut all = Vec::new();
                let mut total = Amount::ZERO;
                for b in &bundles {
                    for t in &b.transfers {
                        total = total.saturating_add(t.amount);
                        self.books.current(&self.paths.data(), &self.state, |book| {
                            book.record(
                                seed,
                                xcr_sdk::KIND_SENT,
                                t.amount,
                                b.bundle_id.to_hex(),
                                format!("Settled up in {}", tab.name),
                            );
                        });
                    }
                    all.extend(codes(&b.records));
                }
                self.share(Some(ShareCode::new(
                    "Tell them you paid",
                    "Send this to the people you paid. Your balance in the group clears when each of them confirms it on their phone.",
                    &all,
                )));
                self.ok(format!(
                    "Paid {}. Send them the code shown with the group; your share clears as each confirms.",
                    st.show(total)
                ));
            }
            Err(e) => self.fail(plain_refusal(&e)),
        }
    }
}
