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

//! "Warranties" on Activity: the cards this wallet holds, newest first, with where each stands;
//! warranty deeds that arrived without their text, with a box for the card the shop gave; and a
//! box to check a card someone shows.
//!
//! One card opens at a time (progressive disclosure): the list says what and until when, the
//! open card says everything, and the way to show it at the shop is right there.

use eframe::egui;
use xcr_primitives::{Address, Hash32};
use xcr_ui::{Button, EmptyState, Icon, TextRole, space};

use super::{card_details, check_box, follow_wallet, hand_over, view_of};
use crate::backend::warranty::WarrantyCommand;
use crate::backend::{ActiveNetworkMode, UserCommand};
use crate::kit;
use crate::qr_sequence::QrParts;
use crate::shell::Cx;
use crate::untrusted;
use crate::warranty::{HeldRow, ITEM_BYTES, MAX_TEXT_BYTES, WarrantyView, contact_name, today};

/// The card's title, which the command palette brings into view.
pub const HELD_TITLE: &str = "Warranties";

/// The customer's side.
#[derive(Default)]
pub struct HeldUi {
    loaded_for: Option<(Address, ActiveNetworkMode)>,
    /// The card open now.
    pub open: Option<Hash32>,
    /// A card pasted for a deed that arrived without its text.
    keep: String,
    check: String,
    qr: QrParts,
}

/// Draws the "Warranties" card.
pub fn render_held(ui: &mut egui::Ui, cx: &Cx, st: &mut HeldUi) {
    let snap = cx.snap;
    if !snap.initialized || snap.locked {
        return;
    }
    if follow_wallet(cx, &mut st.loaded_for) {
        *st = HeldUi {
            loaded_for: st.loaded_for,
            ..HeldUi::default()
        };
    }
    let empty = WarrantyView::default();
    let view = view_of(snap).unwrap_or(&empty);
    let th = cx.th;
    kit::card(ui, &th, HELD_TITLE, |ui| {
        kit::split_ratio(
            ui,
            0.5,
            st,
            |ui, st| list(ui, cx, view, st),
            |ui, st| {
                let open = st
                    .open
                    .and_then(|id| view.held.iter().find(|h| h.held.deed_id == id));
                match open {
                    Some(row) => open_card(ui, cx, row, st),
                    None => {
                        kit::subheading(ui, &th, "Check a card");
                        kit::note(
                            ui,
                            &th,
                            "Someone selling you something with its warranty, or a shop's \
                             own card: paste it to see whether it's genuine.",
                        );
                        check_box(ui, cx, &mut st.check);
                    }
                }
            },
        );
    });
}

fn list(ui: &mut egui::Ui, cx: &Cx, view: &WarrantyView, st: &mut HeldUi) {
    let (th, snap) = (cx.th, cx.snap);
    if view.held.is_empty() && view.waiting.is_empty() {
        EmptyState::new(
            Icon::Deed,
            "No warranties yet",
            "When a shop gives you a warranty card, it's kept here with its dates, ready to \
             show.",
        )
        .show(ui, &th);
    }
    if !view.online {
        kit::note(
            ui,
            &th,
            "Can't reach the network, so these are the cards as last checked.",
        );
    }
    let today = today();
    let contacts = || {
        snap.safety
            .notebook
            .contacts
            .iter()
            .map(|c| (c.name.as_str(), c.address.as_str()))
    };
    for row in &view.held {
        let h = &row.held;
        let shop = contact_name(contacts(), &h.issuer).unwrap_or_else(|| {
            if h.card.shop.is_empty() {
                h.issuer.short_hex()
            } else {
                untrusted::shown(&h.card.shop, 32)
            }
        });
        let mut sub = format!("{} · {}", h.card.standing_words(today), shop);
        if row.still_held == Some(false) {
            sub = format!("Sent on to another wallet · {shop}");
        }
        let selected = st.open == Some(h.deed_id);
        let r = ui.selectable_label(
            selected,
            TextRole::Body
                .text(untrusted::shown(&h.card.item, ITEM_BYTES))
                .color(th.pal.text),
        );
        kit::note(ui, &th, &sub);
        if r.clicked() {
            st.open = if selected { None } else { Some(h.deed_id) };
            st.qr.clear();
        }
        ui.add_space(space::XS);
    }
    for d in &view.waiting {
        kit::divider(ui, &th);
        let from = contact_name(contacts(), &d.issuer).unwrap_or_else(|| d.issuer.short_hex());
        kit::subheading(
            ui,
            &th,
            &format!(
                "\u{201c}{}\u{201d} from {from}",
                untrusted::shown(&d.title, ITEM_BYTES)
            ),
        );
        kit::note(
            ui,
            &th,
            "A warranty deed came to this wallet without its card. Paste the card the shop gave \
             you to see its terms and dates.",
        );
    }
    if !view.waiting.is_empty() {
        ui.add(
            kit::input_multiline(&mut st.keep)
                .hint_text("Credits warranty card 1 …")
                .font(xcr_ui::mono(12.0))
                .desired_rows(3)
                .desired_width(ui.available_width()),
        );
        let blocked = if st.keep.trim().is_empty() {
            Some("Paste the card")
        } else if st.keep.len() > MAX_TEXT_BYTES {
            Some("That's too long to be a card")
        } else {
            None
        };
        if Button::primary("Keep card")
            .blocked(blocked)
            .show(ui, &th)
            .clicked()
        {
            cx.send(UserCommand::Warranty(WarrantyCommand::Keep {
                text: std::mem::take(&mut st.keep),
            }));
        }
    }
}

fn open_card(ui: &mut egui::Ui, cx: &Cx, row: &HeldRow, st: &mut HeldUi) {
    let th = cx.th;
    let h = &row.held;
    card_details(ui, cx, &h.card, Some(&h.issuer));
    ui.add_space(space::SM);
    if row.still_held == Some(false) {
        kit::note(
            ui,
            &th,
            "This wallet no longer holds the card's deed: it was sent on. Whoever holds it now \
             can show the card.",
        );
    } else {
        kit::subheading(ui, &th, "Show it at the shop");
        kit::note(
            ui,
            &th,
            "The shop scans this or you send them the text. It shows only this card: nothing \
             about your wallet or your money.",
        );
        hand_over(ui, cx, &h.card, &h.deed_id, &mut st.qr);
    }
    if kit::tertiary(ui, &th, "Close").clicked() {
        st.open = None;
    }
}
