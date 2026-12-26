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

//! Pay (`docs/DESIGN.md` §7): Send and Receive, then every other way to pay one tap deeper:
//! requests in dollars or euros, pay buttons, pre-signed sends (also dated ones), covered fees,
//! limited and trading keys, cash links, metered cheques and your `@handle`, offline payments
//! and the merchant tools. Each row's subtitle says when to use it in plain words, so the
//! person recognises the one they need instead of recalling a name (Nielsen 6).
//! Send also shows saved contacts and payments still in their cancel window.

use egui::Ui;
use xcr_ui::{Card, Icon, Tone};

use super::payments::Section;
use super::theme::Palette;
use super::widgets::{self, Leading};
use super::{Go, Review, Route, receive, send};
use crate::core::{Controller, Snapshot};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Send,
    Receive,
}

#[derive(Default)]
pub struct State {
    pub mode: Mode,
}

/// The rows under "More ways to pay", in order: what it is, one line on when to use it.
const MORE: &[(Section, Icon, &str)] = &[
    (
        Section::LocalCurrency,
        Icon::Request,
        "Price it in dollars or euros, paid in XCR",
    ),
    (
        Section::PayButtons,
        Icon::Merchant,
        "Pay or make a button for a website",
    ),
    (
        Section::Presigned,
        Icon::Edit,
        "Sign on one device, send from another, or not before a date",
    ),
    (
        Section::CoveredFees,
        Icon::Coins,
        "Pay someone's fee, or ask for yours to be paid",
    ),
    (
        Section::LimitedKeys,
        Icon::Key,
        "Let an app spend up to a limit, or trade for you",
    ),
    (
        Section::CashLinks,
        Icon::Link,
        "Send money as a link, with a PIN you tell them",
    ),
    (
        Section::Metered,
        Icon::Timer,
        "A cheque for fuel, charging or a taxi, paid by the meter",
    ),
    (
        Section::Subscriptions,
        Icon::Refresh,
        "Recurring payment schedules you control, or capped mandates",
    ),
];

#[allow(clippy::too_many_arguments)]
pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    send_st: &mut send::State,
    receive_st: &mut receive::State,
    nav: &mut Option<Go>,
) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    widgets::segmented(
        ui,
        pal,
        &mut st.mode,
        &[(Mode::Send, "Send"), (Mode::Receive, "Receive")],
    );
    let review = match st.mode {
        Mode::Send => {
            // Contacts and envelopes first (`safety`), then the form, then payments still in
            // their cancel window, both ways.
            super::safety::send_extras(ui, pal, snap, ctrl, &mut send_st.to);
            let r = send::show(ui, pal, snap, send_st);
            super::cancellable::pending(ui, pal, snap, ctrl);
            r
        }
        Mode::Receive => {
            receive::show(ui, pal, snap, receive_st);
            None
        }
    };

    let _ = Card::new()
        .title("More ways to pay")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for &(section, icon, sub) in MORE {
                if widgets::list_row(
                    ui,
                    pal,
                    Leading::Icon(icon, Tone::Info),
                    section.title(),
                    sub,
                    "›",
                    None,
                )
                .clicked()
                {
                    *nav = Some(Go::Payments(section));
                }
            }
            let offline_sub = if snap.online {
                "Pay and get paid with no internet"
            } else {
                "You're offline: pay from your allowance"
            };
            for (route, icon, title, sub) in [
                (
                    Route::PrivatePool,
                    Icon::Security,
                    "Private balance",
                    "Private notes, viewing keys and clean-funds proofs",
                ),
                (
                    Route::Offline,
                    Icon::Offline,
                    "Offline payments",
                    offline_sub,
                ),
                (
                    Route::Merchant,
                    Icon::Receipt,
                    "Merchant tools",
                    "Tills, receipts, refunds and exchange reserves",
                ),
                (
                    Route::Lightning,
                    Icon::Fast,
                    super::lightning::ENTRY.0,
                    super::lightning::ENTRY.1,
                ),
            ] {
                if widgets::list_row(
                    ui,
                    pal,
                    Leading::Icon(icon, Tone::Info),
                    title,
                    sub,
                    "›",
                    None,
                )
                .clicked()
                {
                    *nav = Some(Go::Push(route));
                }
            }
        });

    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let (title, sub) = if snap.handle.is_empty() {
            (
                "Claim an @handle",
                "A short name people can pay instead of an address",
            )
        } else {
            (
                snap.handle.as_str(),
                "Your handle: people can pay you by typing it",
            )
        };
        if widgets::list_row(
            ui,
            pal,
            Leading::Icon(Icon::Contacts, Tone::Info),
            title,
            sub,
            "›",
            None,
        )
        .clicked()
        {
            *nav = Some(Go::Push(Route::Handle));
        }
    });
    review
}
