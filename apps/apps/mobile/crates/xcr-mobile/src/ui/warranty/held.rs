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

//! You › Warranties: the cards this wallet holds, newest first, with where each stands; warranty
//! deeds that arrived without their card; and one place to bring a card in, by Paste or the
//! camera, to keep it or check it.
//!
//! One card opens at a time (progressive disclosure): the list says what and until when, the
//! open card says everything, and the way to show it at the shop is right under it, in the
//! thumb's reach (Fitts's law).

use egui::Ui;
use xcr_primitives::{Address, Hash32};
use xcr_ui::{Icon, Tone as KitTone};

use super::super::Review;
use super::super::theme::{Palette, SPACE_S};
use super::super::widgets::{self, Leading};
use super::show::{card_details, check_box, hand_over};
use super::{PasteField, QrParts, follow_wallet, view_of};
use crate::core::controller::warranty::WarrantyCommand;
use crate::core::untrusted;
use crate::core::warranty::{
    HEADER, ITEM_BYTES, Standing, WarrantyView, contact_name, read_card, today,
};
use crate::core::{Command, Controller, Network, Snapshot};

/// The customer's side.
#[derive(Default)]
pub struct HeldState {
    loaded_for: Option<(Address, Network)>,
    /// The card open now.
    pub open: Option<Hash32>,
    /// A card brought in by Paste or the camera.
    card: String,
    qr: QrParts,
    pub(in super::super) paste: Option<PasteField>,
}

impl HeldState {
    /// Takes a card scanned anywhere in the app. `true` when it was one.
    pub(in super::super) fn accept_code(&mut self, text: &str) -> bool {
        if !text
            .trim_start()
            .starts_with(HEADER.trim_end_matches(char::is_numeric))
        {
            return false;
        }
        self.card = text.trim().to_owned();
        self.open = None;
        true
    }

    pub(in super::super) fn deliver_paste(&mut self, text: &str) {
        self.card = text.trim().to_owned();
    }
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut HeldState,
) -> Option<Review> {
    if follow_wallet(snap, ctrl, &mut st.loaded_for) {
        *st = HeldState {
            loaded_for: st.loaded_for,
            ..HeldState::default()
        };
    }
    let empty = WarrantyView::default();
    let view = view_of(snap).unwrap_or(&empty);
    let open = st
        .open
        .and_then(|id| view.held.iter().find(|h| h.held.deed_id == id));
    if let Some(row) = open {
        let h = &row.held;
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            card_details(ui, pal, snap, &h.card, Some(&h.issuer));
        });
        if row.still_held == Some(false) {
            widgets::note(
                ui,
                pal,
                "This wallet no longer holds the card's deed: it was sent on. Whoever holds it \
                 now can show the card.",
            );
        } else {
            widgets::group_header(ui, pal, "Show it at the shop");
            widgets::note(
                ui,
                pal,
                "The shop scans this or you send them the card. It shows only this card: \
                 nothing about your wallet or your money.",
            );
            hand_over(ui, pal, &h.card, &h.deed_id, &mut st.qr);
        }
        if widgets::tertiary(ui, pal, "All warranties").clicked() {
            st.open = None;
        }
        return None;
    }
    list(ui, pal, snap, view, st);
    bring_in(ui, pal, snap, ctrl, st);
    None
}

fn list(ui: &mut Ui, pal: &Palette, snap: &Snapshot, view: &WarrantyView, st: &mut HeldState) {
    if view.held.is_empty() && view.waiting.is_empty() {
        widgets::empty_state(
            ui,
            pal,
            Icon::Deed,
            "No warranties yet",
            "When a shop gives you a warranty card, it's kept here with its dates, ready to \
             show.",
        );
    }
    if !view.online && view.loaded_for.is_some() {
        widgets::note(
            ui,
            pal,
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
    if !view.held.is_empty() {
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            for row in &view.held {
                let h = &row.held;
                let shop = contact_name(contacts(), &h.issuer).unwrap_or_else(|| {
                    if h.card.shop.is_empty() {
                        h.issuer.short_hex()
                    } else {
                        untrusted::shown(&h.card.shop, 32)
                    }
                });
                let sub = if row.still_held == Some(false) {
                    format!("Sent on to another wallet · {shop}")
                } else {
                    format!("{} · {shop}", h.card.standing_words(today))
                };
                let tone = if matches!(h.card.standing(today), Standing::Covered(_)) {
                    KitTone::Success
                } else {
                    KitTone::Neutral
                };
                if widgets::list_row(
                    ui,
                    pal,
                    Leading::Icon(Icon::Deed, tone),
                    &untrusted::shown(&h.card.item, ITEM_BYTES),
                    &sub,
                    "›",
                    None,
                )
                .clicked()
                {
                    st.open = Some(h.deed_id);
                    st.qr.clear();
                }
            }
        });
    }
    for d in &view.waiting {
        let from = contact_name(contacts(), &d.issuer).unwrap_or_else(|| d.issuer.short_hex());
        widgets::callout(
            ui,
            pal,
            widgets::Tone::Info,
            &format!(
                "\u{201c}{}\u{201d} from {from} is waiting for its card. A warranty deed came \
                 to this wallet without its text: paste or scan the card the shop gave you.",
                untrusted::shown(&d.title, ITEM_BYTES)
            ),
        );
    }
}

/// One place for a card brought in by Paste or the camera: keep it (it's yours) or check it
/// (someone else's).
fn bring_in(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut HeldState) {
    widgets::group_header(ui, pal, "A card you were given");
    widgets::note(
        ui,
        pal,
        "Keep a card a shop gave you, or check one someone shows you, such as a seller's.",
    );
    // Keep is offered only once a whole card is in the box, so it never fails on a half paste
    // (error prevention, Nielsen 5).
    if read_card(&st.card).is_ok() {
        let label = if snap.busy.is_some() {
            "Please wait…"
        } else {
            "Keep card"
        };
        if widgets::primary(ui, pal, label, snap.busy.is_none()).clicked() {
            ctrl.send(Command::Warranty(WarrantyCommand::Keep {
                text: st.card.clone(),
            }));
        }
        ui.add_space(SPACE_S);
    }
    check_box(
        ui,
        pal,
        snap,
        ctrl,
        &mut st.card,
        &mut st.paste,
        PasteField::Card,
    );
}
