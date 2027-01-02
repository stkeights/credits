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

//! "More ways to pay" on the Send & Receive tab: limited keys (for spending or trading),
//! covered fees, pre-signed transfers (with a date if wanted), pay buttons, local-currency
//! invoices, cash links and metered cheques.
//!
//! The wallet logic is shared with Credits Mobile (`xcr_wallet::payments`). This module draws the
//! cards and runs actions on the backend thread. Anything that moves money or hands out
//! spending power goes through [`review`](crate::review) first.

// The cards' shared state, the backend handler and the layout.
mod view;

// One module per card.
mod cash_claim;
mod cash_links;
mod covered_fees;
mod limited_keys;
mod local_invoices;
pub(crate) mod metered;
mod metered_cash;
mod pay_buttons;
mod presigned;
mod presigned_later;
mod trade_keys;

#[cfg(test)]
mod cheques_tests;
#[cfg(test)]
mod dates_tests;
#[cfg(test)]
mod keys_tests;
#[cfg(test)]
mod links_tests;
#[cfg(test)]
mod tests;

pub(crate) use trade_keys::{band_lines, band_problem, plain as plain_price, price};
pub(crate) use view::handle;
pub use view::{PaymentsUi, render_more, render_requests, take_code_from_send_box};
