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

//! A card on screen (both sides), handing it over as a QR code and text, and checking a card
//! someone shows against the network.

use std::time::Duration;

use egui::{RichText, Ui};
use xcr_primitives::{Address, Hash32};
use xcr_sdk::QrCode;

use super::super::theme::{CAPTION, Palette};
use super::super::widgets::{self, Tone};
use super::{PasteField, QrParts, view_of};
use crate::core::controller::warranty::WarrantyCommand;
use crate::core::untrusted;
use crate::core::warranty::{
    Checked, ITEM_BYTES, REFERENCE_CHARS, Standing, TERMS_CHARS, WarrantyCard, contact_name,
    date_text, read_card, share_text, today,
};
use crate::core::{Command, Controller, Snapshot};

/// How long each QR code of a run stays up.
const FRAME_SECS: f64 = 0.5;

/// The card as a QR code (a run of them when long) and a Copy button.
pub(super) fn hand_over(
    ui: &mut Ui,
    pal: &Palette,
    card: &WarrantyCard,
    deed_id: &Hash32,
    cache: &mut QrParts,
) {
    let text = share_text(card, deed_id);
    let parts =
        xcr_sdk::multipart_qr::split_into_parts(&text, xcr_sdk::multipart_qr::QR_PART_CHARS)
            .unwrap_or_default();
    if cache.len() != parts.len() || cache.first().is_none_or(|(p, _)| Some(p) != parts.first()) {
        *cache = parts
            .iter()
            .filter_map(|p| QrCode::encode_str(p).ok().map(|q| (p.clone(), q)))
            .collect();
    }
    let i = ((ui.input(|i| i.time) / FRAME_SECS) as usize) % cache.len().max(1);
    ui.vertical_centered(|ui| {
        let size = ui.available_width().min(280.0);
        widgets::qr(ui, cache.get(i).map(|(_, q)| q), size, pal.border);
        if cache.len() > 1 {
            ui.label(
                RichText::new(format!("Code {} of {}", i + 1, cache.len()))
                    .size(CAPTION)
                    .color(pal.text_muted),
            );
            ui.ctx()
                .request_repaint_after(Duration::from_secs_f64(FRAME_SECS / 2.0));
        }
    });
    if widgets::secondary(ui, pal, "Copy card").clicked() {
        ui.ctx().copy_text(text);
    }
}

/// What a card says, with who issued it. `issuer` is the deed's issuer from the network, the
/// only part of "which shop" the network vouches for; the `@handle` is the shop's own words.
pub(super) fn card_details(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    card: &WarrantyCard,
    issuer: Option<&Address>,
) {
    widgets::card_title(ui, pal, &untrusted::shown(&card.item, ITEM_BYTES));
    let words = card.standing_words(today());
    match card.standing(today()) {
        Standing::Covered(_) => widgets::ok_line(ui, pal, &words),
        _ => widgets::note(ui, pal, &words),
    }
    if !card.reference.is_empty() {
        widgets::kv(
            ui,
            pal,
            "Serial or order",
            untrusted::shown(&card.reference, REFERENCE_CHARS),
        );
    }
    widgets::kv(ui, pal, "Bought", date_text(card.bought));
    widgets::kv(ui, pal, "Covered until", date_text(card.until));
    widgets::kv(ui, pal, "Card number", card.number.clone());
    if let Some(r) = card.receipt {
        widgets::kv(ui, pal, "Payment", format!("{}…", &r.to_hex()[..12]));
    }
    widgets::label(ui, pal, "Terms");
    widgets::note(ui, pal, &untrusted::shown(&card.terms, TERMS_CHARS));
    if let Some(a) = issuer {
        let contacts = snap
            .safety
            .notebook
            .contacts
            .iter()
            .map(|c| (c.name.as_str(), c.address.as_str()));
        let who = match (contact_name(contacts, a), card.shop.is_empty()) {
            (Some(name), _) => format!("Issued by {name}, a saved contact"),
            (None, false) => format!(
                "Issued by a shop that calls itself {}",
                untrusted::shown(&card.shop, 32)
            ),
            (None, true) => String::from("Issued by this address"),
        };
        widgets::label(ui, pal, &who);
        widgets::address_groups(ui, pal, &xcr_primitives::hex_encode(a.as_bytes()));
    } else if !card.shop.is_empty() {
        widgets::kv(ui, pal, "Shop", untrusted::shown(&card.shop, 32));
    }
}

/// A card pasted or scanned in, a Check button, and what the last check found. Cards are long,
/// so they come in by Paste or the camera, never by typing; what was read is summed up in a
/// line before checking (recognition over recall).
pub(super) fn check_box(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    text: &mut String,
    paste: &mut Option<PasteField>,
    field: PasteField,
) {
    pasted_line(ui, pal, text);
    ui.horizontal(|ui| {
        if widgets::pill_icon(ui, pal, xcr_ui::Icon::Copy, "Paste").clicked() {
            *paste = Some(field);
        }
        if !text.is_empty() && widgets::pill(ui, pal, "Clear").clicked() {
            text.clear();
        }
    });
    let readable = read_card(text).is_ok();
    let blocked = if text.is_empty() {
        Some("Paste a card")
    } else if !readable {
        Some("Paste a whole card")
    } else {
        None
    };
    if xcr_ui::Button::secondary("Check")
        .icon(xcr_ui::Icon::Search)
        .blocked(blocked)
        .full_width()
        .show(ui, &widgets::th(ui, pal))
        .clicked()
        && readable
    {
        ctrl.send(Command::Warranty(WarrantyCommand::Check {
            text: text.clone(),
        }));
    }
    if let Some(c) = view_of(snap).and_then(|v| v.check.as_ref()) {
        checked(ui, pal, snap, ctrl, c);
    }
}

/// One line saying what the pasted text is.
pub(super) fn pasted_line(ui: &mut Ui, pal: &Palette, text: &str) {
    if text.trim().is_empty() {
        return;
    }
    match read_card(text) {
        Ok(r) => widgets::note(
            ui,
            pal,
            &format!(
                "A card for {}, covered until {}",
                untrusted::shown(&r.card.item, ITEM_BYTES),
                date_text(r.card.until)
            ),
        ),
        Err(e) => widgets::error(ui, pal, &e.to_string()),
    }
}

fn checked(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, c: &Checked) {
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if c.verdict.is_genuine() {
            widgets::ok_line(ui, pal, &c.verdict.words());
        } else {
            widgets::error(ui, pal, &c.verdict.words());
        }
        if let Some(v) = &c.void {
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                &format!(
                    "You marked this card void on {}{}. That note is only on this phone: the \
                     customer still holds the deed.",
                    xcr_sdk::utc_date_string(v.at_unix),
                    if v.note.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", v.note)
                    }
                ),
            );
        }
        if let Some(d) = &c.deed {
            let holder = if d.holder == snap.address {
                String::from("Held by this wallet")
            } else {
                format!("Held by {}", d.holder.short_hex())
            };
            widgets::note(ui, pal, &holder);
        }
        card_details(ui, pal, snap, &c.card, c.deed.as_ref().map(|d| &d.issuer));
        if widgets::pill(ui, pal, "Clear").clicked() {
            ctrl.send(Command::Warranty(WarrantyCommand::DismissCheck));
        }
    });
}
