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

//! Touch-first egui UI shared by Android and iOS, built from the `xcr-ui` kit. Design rules:
//! `docs/DESIGN.md` (§7 information architecture, §8 phones).
//!
//! The shell is a bottom bar with five labelled destinations (Home, Pay, Trade, Grow, You) and
//! a stack of screens pushed over them (Together, Security, Settings…), which hide the bar and
//! show Back. Anything that signs a transaction goes through the review sheet (`sheet`) first,
//! so a stray tap never moves money. The system Back gesture closes the scanner, then the sheet,
//! then pops a screen, then returns to Home.

/// What an activity row says and the signed figure beside it.
mod activity_words;
mod backup;
mod bundle;
mod cancellable;
mod checkup;
mod chrome;
mod cold_sign;
mod convert;
mod external;
mod family;
mod grow;
mod home;
mod home_node;
mod key_upgrade;
mod lightning;
mod merchant;
mod multisig;
mod nav;
mod needs_you;
mod offline;
mod onboarding;
mod open;
mod outbox;
mod ownership;
mod p2p;
mod pay;
mod pay_link;
mod payments;
mod plate;
mod platform;
mod private_pool;
mod receive;
mod recover;
mod safety;
mod scan;
mod send;
mod settings;
mod sheet;
mod shell;
mod tax;
mod theme;
/// Tills: labelled requests, payments in and refunds, inside the merchant tools.
mod tills;
mod together;
mod trade;
mod wallet_move;
/// Warranty cards: issued in the merchant tools, held and checked under You.
mod warranty;
mod widgets;
mod you;

use std::sync::Arc;
use std::time::Instant;

use crate::core::{Appearance, Controller};
use crate::runner::Haptic;

pub use checkup::{CheckItem, checkup};
pub use family::Section as FamilySection;
pub use merchant::Section as MerchantScreen;
pub use offline::Section as OfflineSection;
pub use payments::Section as PaymentsScreen;
pub use payments::{CashMode as CashLinksPart, MeterMode as MeteredPart};
pub use safety::Section as SafeguardsSection;
pub use sheet::Review;
pub use together::Section as TogetherSection;

use chrome::network_chip;
pub(crate) use nav::Go;
use nav::PasteTo;
pub use nav::{Route, Tab, TradeScreen};

pub struct MobileApp {
    ctrl: Controller,
    tab: Tab,
    stack: Vec<Route>,
    applied: Option<Appearance>,
    review: Option<Review>,
    /// Where the clipboard text the runner is fetching should go.
    paste_into: PasteTo,
    onboarding: onboarding::State,
    backup: backup::State,
    plate: plate::State,
    pay: pay::State,
    send: send::State,
    receive: receive::State,
    trade: trade::State,
    grow: grow::State,
    settings: settings::State,
    wallet_move: wallet_move::State,
    ownership: ownership::State,
    camera: Option<Arc<dyn crate::core::Camera>>,
    scan: scan::State,
    payments: payments::State,
    together: together::State,
    merchant: merchant::State,
    offline: offline::State,
    family: family::State,
    safety: safety::State,
    cancellable: cancellable::State,
    external: external::State,
    tax: tax::State,
    home_node: home_node::State,
    lightning: lightning::State,
    /// The warranty cards this wallet holds, and checking one (You › Warranties).
    warranties: warranty::HeldState,
    /// Private balance, viewing keys (`FVK`/`IVK`), and clean-funds proofs (Pay › Private balance).
    private_pool: private_pool::State,
    /// Post-quantum account key suite, rotation, and FORS escape key (You › Security › Account keys).
    key_upgrade: key_upgrade::State,
    /// Shared accounts (`m`-of-`n` multisig) under You › Security › Shared accounts.
    multisig: multisig::State,
    /// Watch-only (`xcrwatch1:`) and offline signing under You › Security.
    cold_sign: cold_sign::State,
    /// A payment link opened from outside the app, waiting for the wallet to be unlocked.
    held_link: Option<crate::links::Incoming>,
    /// The last toast seen, so each one gives one haptic.
    toast_seen: Option<Instant>,
    haptic: Option<Haptic>,
    /// The screen is being recorded or mirrored: draw the capture cover, nothing else.
    screen_captured: bool,
    /// Previous frame's active pushed route, so leaving a secret screen scrubs its inputs.
    last_route: Option<Route>,
}

impl MobileApp {
    pub fn new(ctx: &egui::Context, ctrl: Controller) -> Self {
        theme::install(ctx);
        Self {
            ctrl,
            tab: Tab::Home,
            stack: Vec::new(),
            applied: None,
            review: None,
            paste_into: PasteTo::Send,
            onboarding: Default::default(),
            backup: Default::default(),
            plate: Default::default(),
            pay: Default::default(),
            send: Default::default(),
            receive: Default::default(),
            trade: Default::default(),
            grow: Default::default(),
            settings: Default::default(),
            wallet_move: Default::default(),
            ownership: Default::default(),
            camera: None,
            scan: Default::default(),
            payments: Default::default(),
            together: Default::default(),
            merchant: Default::default(),
            offline: Default::default(),
            family: Default::default(),
            safety: Default::default(),
            cancellable: Default::default(),
            external: Default::default(),
            tax: Default::default(),
            home_node: Default::default(),
            lightning: Default::default(),
            warranties: Default::default(),
            private_pool: Default::default(),
            key_upgrade: Default::default(),
            multisig: Default::default(),
            cold_sign: Default::default(),
            held_link: None,
            toast_seen: None,
            haptic: None,
            screen_captured: false,
            last_route: None,
        }
    }
}

#[cfg(test)]
mod tests;

/// No network epochs or protocol names in what the phone shows.
#[cfg(test)]
mod plain_words_tests;

#[cfg(test)]
mod shell_tests;

#[cfg(test)]
mod reach_tests;

#[cfg(test)]
mod pay_link_tests;

#[cfg(test)]
mod offline_tests;
