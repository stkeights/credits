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

//! The Safeguards tab: 1-tap Legacy live-veto banner, payment alerts, contacts with check words
//! (look-alike address protection), envelopes with monthly limits, duress PIN, on-chain Safety
//! Vault (`VaultState` + WOTS+ Guardian emergency cancel), multi-recipient Heartbeat Legacy Split
//! plans ("Never Inform While Alive"), and Shamir `k`-of-`n` Guardian Share backups.
//!
//! The wallet logic is shared with Credits CLI and Credits Mobile (`xcr_wallet::wallet_safety`,
//! `xcr_wallet::duress_pin`, `xcr_wallet::inheritance`, `xcr_sdk::shamir`). While the duress
//! PIN's decoy wallet is open, everything the app would write to its data folder goes to a
//! throwaway folder instead ([`data_dir`]), so the folder never shows a second wallet.

// What the tab asks for, and how the backend thread carries it out.
mod command;
mod handler;
mod session;

// The command handlers, by topic.
mod duress_ops;
mod legacy_ops;
mod shamir_ops;
mod vault_ops;

// The tab and its cards.
mod duress_card;
mod estate_card;
mod legacy_card;
mod looked_after;
mod notebook_cards;
mod send_review;
mod shamir_card;
mod shield_card;
mod shield_sends;
mod sos_card;
mod sos_guard_card;
mod view;

#[cfg(test)]
mod guard_tests;
#[cfg(test)]
mod tests;

pub use command::SafetyCommand;
pub(crate) use duress_ops::session_decoy;
pub use estate_card::forget_unless_shown as forget_estate_unless_shown;
pub(crate) use handler::handle;
pub use looked_after::render_looked_after;
pub use send_review::{annotate_review, send_extras};
pub(crate) use session::{
    RealView, after_balance_change, after_send, begin_session, data_dir, decoy_open, end_session,
    real_dir, reload_notebook,
};
pub use shield_card::{blocks as shield_blocks, held as shield_held, urgent_banners};
pub use view::{
    SafetyUi, keep_loaded, render_emergencies, render_payments, render_savings, urgent,
};
