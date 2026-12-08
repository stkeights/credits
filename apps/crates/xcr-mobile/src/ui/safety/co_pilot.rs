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

//! The co-pilot's side of the scam shield, under Family and recovery: the people this wallet
//! looks after, the payments they are making that the shield held, and cancelling one.
//!
//! A co-pilot never holds a key that moves someone else's money anywhere but back to them:
//! they are told, they can ask, they can use a cancel code they were handed, and, if the person
//! registered this wallet's code on the network, they can cancel by themselves.

use egui::{RichText, Ui};
use xcr_primitives::Amount;
use xcr_sdk::recipient_shield::UndoCode;
use xcr_wallet::cancellable::time_left_label;
use xcr_wallet::recipient_shield::{NOTE_CARRIER_BITS, WatchedStatus};

use super::shield::{cmd, keep_fresh, short_code};
use super::{PasteField, State};
use crate::core::controller::safety::shield::{ShieldCommand, WatchedRow};
use crate::core::{Controller, Snapshot, fee};
use crate::ui::Review;
use crate::ui::theme::{CAPTION, Palette, SUBHEAD};
use crate::ui::widgets::{self, Tone};

/// The "I look after" section of Family and recovery.
pub fn looked_after(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    if !snap.ready() {
        return None;
    }
    keep_fresh(ui, snap, ctrl, &mut st.shield);
    let mut review = None;
    // An SOS can't wait: before anything else.
    super::sos_guard::alerts(ui, pal, snap);
    // What needs acting on comes first, before setup (recognition over recall: the person does
    // not have to remember where a held payment is listed).
    if let Some(r) = watched_card(ui, pal, snap) {
        review = Some(r);
    }
    wards_card(ui, pal, snap, ctrl, st);
    super::sos_guard::wards(ui, pal, snap, ctrl, st);
    if let Some(r) = code_card(ui, pal, snap, st) {
        review = Some(r);
    }
    my_codes_card(ui, pal, snap, st);
    review
}

fn who(w: &WatchedRow) -> &str {
    w.from.as_deref().unwrap_or("Someone")
}

/// Payments by the people this wallet looks after, newest first, the open ones on top.
fn watched_card(ui: &mut Ui, pal: &Palette, snap: &Snapshot) -> Option<Review> {
    let v = &snap.shield;
    if v.wards.is_empty() {
        return None;
    }
    let mut review = None;
    widgets::group_header(ui, pal, "Payments to new recipients");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if v.watched.is_empty() {
            widgets::note(
                ui,
                pal,
                "Nothing yet. When the shield of someone you look after holds a payment, it shows here and this phone tells you.",
            );
            return;
        }
        let open = v.watched_open().count();
        if open > 0 {
            // Specific, not generic: what is happening and the one thing to do first.
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                &format!(
                    "{open} payment{} can still be cancelled. Call them first: if anyone is telling them to pay, or to keep it secret, cancel it.",
                    if open == 1 { "" } else { "s" }
                ),
            );
        }
        let mut rows: Vec<&WatchedRow> = v.watched.iter().collect();
        rows.sort_by_key(|w| !matches!(w.status, WatchedStatus::CanBeUndone { .. }));
        for (i, w) in rows.into_iter().enumerate() {
            ui.push_id(("watched", i), |ui| {
                if let Some(r) = watched_row(ui, pal, snap, w) {
                    review = Some(r);
                }
                widgets::row_divider(ui, pal, 0.0);
            });
        }
    });
    review
}

fn watched_row(ui: &mut Ui, pal: &Palette, snap: &Snapshot, w: &WatchedRow) -> Option<Review> {
    let to = w.to.map_or_else(
        || String::from("a recipient not known yet"),
        |a| a.short_hex(),
    );
    ui.horizontal(|ui| {
        ui.label(RichText::new(snap.show(w.amount)).strong().color(pal.text));
        ui.label(
            RichText::new(format!("from {} to {to}", who(w)))
                .size(SUBHEAD)
                .color(pal.text_muted),
        );
    });
    let line = match w.status {
        WatchedStatus::CanBeUndone { secs_left } => {
            format!("Can be cancelled for {}", time_left_label(secs_left))
        }
        WatchedStatus::WindowClosed => String::from("Can no longer be cancelled"),
        WatchedStatus::Undone => String::from("Cancelled: the money is back with them"),
        WatchedStatus::Final => String::from("Final"),
        WatchedStatus::Unconfirmed => String::new(),
    };
    if w.status == WatchedStatus::Unconfirmed {
        widgets::callout(
            ui,
            pal,
            Tone::Danger,
            "No node confirms that anyone you look after made this payment. Don't act on it, and don't trust a message asking you to.",
        );
        return None;
    }
    widgets::note(ui, pal, &line);
    if w.asked {
        widgets::ok_line(ui, pal, "You asked them to cancel it.");
    }
    let WatchedStatus::CanBeUndone { secs_left } = w.status else {
        return None;
    };
    let mut review = None;
    // The stronger action first and large; asking is the gentler fallback beside it.
    if widgets::danger(ui, pal, "Cancel this payment", snap.busy.is_none()).clicked() {
        review = Some(cancel_review(snap, w, secs_left));
    }
    if !w.asked {
        let (label, can) = if !w.whole {
            ("Waiting for the rest of the note", false)
        } else if fee().saturating_add(Amount::from_bits(NOTE_CARRIER_BITS)) > snap.available() {
            ("Not enough XCR to ask", false)
        } else {
            ("Ask them to cancel", true)
        };
        if widgets::secondary(ui, pal, label).clicked() && can {
            review = Some(ask_review(snap, w));
        }
    }
    review
}

fn cancel_review(snap: &Snapshot, w: &WatchedRow, secs_left: u64) -> Review {
    let name = who(w);
    let shown = snap.show(w.amount);
    Review::new(
        format!("You're cancelling {name}'s payment"),
        "Cancel payment",
        cmd(ShieldCommand::CancelWatched(w.send_id)),
    )
    .hero(shown.clone())
    .summary(format!("{shown} goes back to {name}'s wallet."))
    .detail("It can't be sent anywhere else: you can stop a payment, never direct one.")
    .line("Can be cancelled for", time_left_label(secs_left))
    .line("Network fee", "None")
    .warn(format!(
        "This works only if {name} registered your co-pilot code on the network before paying. If not, ask them to cancel instead."
    ))
    .warn(format!(
        "Call {name} too: someone pressing them may ask them to pay again."
    ))
}

fn ask_review(snap: &Snapshot, w: &WatchedRow) -> Review {
    let name = who(w);
    let carrier = Amount::from_bits(NOTE_CARRIER_BITS);
    Review::new(
        format!("You're asking {name} to cancel"),
        "Ask",
        cmd(ShieldCommand::AskToCancel(w.send_id)),
    )
    .summary(format!(
        "{name}'s app shows your request, and they cancel with one tap."
    ))
    .detail("The request rides on a tiny private payment to them.")
    .line("Payment", snap.show(w.amount))
    .line("Sent with the request", snap.show(carrier))
    .line("Network fee", snap.show(fee()))
    .total("Total", snap.show(carrier.saturating_add(fee())))
    .warn(format!(
        "Call {name} as well. A request can wait unread while the window closes."
    ))
}

/// The people this wallet looks after, and adding one.
fn wards_card(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let v = &snap.shield;
    widgets::group_header(ui, pal, "People you look after");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if v.wards.is_empty() {
            widgets::note(
                ui,
                pal,
                "When someone names you as their co-pilot, add them here. Your app then checks each payment their shield holds with the network before showing it, so nobody can fake one.",
            );
        }
        for (i, w) in v.wards.iter().enumerate() {
            ui.push_id(("ward", i), |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&w.name).strong().color(pal.text));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if widgets::pill(ui, pal, "Remove").clicked() {
                            ctrl.send(cmd(ShieldCommand::RemoveWard(w.address)));
                        }
                    });
                });
                ui.label(
                    RichText::new(w.address.short_hex())
                        .size(CAPTION)
                        .monospace()
                        .color(pal.text_muted),
                );
                widgets::row_divider(ui, pal, 0.0);
            });
        }
        let f = &mut st.shield;
        widgets::field(ui, pal, "Their name", &mut f.ward_name, "e.g. Mum");
        let paste_who = widgets::field_with_action(
            ui,
            pal,
            "Their @handle or address",
            &mut f.ward_who,
            "@handle",
            Some("Paste"),
        )
        .1;
        let paste_private = widgets::field_with_action(
            ui,
            pal,
            "Their private address (only without an @handle)",
            &mut f.ward_private,
            "Starts with address/private:",
            Some("Paste"),
        )
        .1;
        if paste_who {
            st.paste = Some(PasteField::WardWho);
        } else if paste_private {
            st.paste = Some(PasteField::WardPrivate);
        }
        let f = &mut st.shield;
        let handle = f.ward_who.trim().starts_with('@');
        let (label, can) = if f.ward_name.trim().is_empty() {
            ("Enter their name", false)
        } else if f.ward_who.trim().is_empty() {
            ("Enter their @handle or address", false)
        } else if !handle && f.ward_private.trim().is_empty() {
            ("Enter their private address too", false)
        } else if snap.busy.is_some() {
            ("Please wait…", false)
        } else {
            ("Look after them", true)
        };
        if widgets::primary(ui, pal, label, can).clicked() {
            ctrl.send(cmd(ShieldCommand::AddWard {
                name: std::mem::take(&mut f.ward_name),
                who: std::mem::take(&mut f.ward_who),
                private_address: std::mem::take(&mut f.ward_private),
            }));
        }
    });
}

/// Cancelling with the code a person handed over for one payment.
fn code_card(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let mut review = None;
    widgets::group_header(ui, pal, "Cancel with a code");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::note(
            ui,
            pal,
            "Someone can send you a cancel code for one payment from their Shield screen. It sends that payment back to them while its window is open, and does nothing else.",
        );
        let paste = widgets::field_with_action(
            ui,
            pal,
            "Cancel code",
            &mut st.shield.cancel_code,
            "Starts with xcrundo1_",
            Some("Paste"),
        )
        .1;
        if paste {
            st.paste = Some(PasteField::UndoCode);
        }
        let text = st.shield.cancel_code.trim().to_owned();
        let parsed = UndoCode::parse(&text);
        let (label, can) = match &parsed {
            _ if text.is_empty() => ("Paste the code", false),
            None => ("That isn't a cancel code", false),
            Some(c) if !c.verify(&snap.network.profile().chain_domain()) => {
                ("That code isn't signed by its wallet", false)
            }
            Some(_) if snap.busy.is_some() => ("Please wait…", false),
            Some(_) => ("Review", true),
        };
        if widgets::primary(ui, pal, label, can).clicked()
            && let Some(c) = parsed
        {
            st.shield.cancel_code.clear();
            review = Some(
                Review::new(
                    "You're cancelling a payment with a code",
                    "Cancel payment",
                    cmd(ShieldCommand::UseUndoCode(text)),
                )
                .summary("The money goes back to the wallet that made the payment.")
                .detail("The code can cancel this one payment and nothing else.")
                .line("Their wallet", c.sender.short_hex())
                .line("Network fee", "None")
                .warn("Only use a code the person sent you themselves."),
            );
        }
    });
    review
}

/// What someone needs from this wallet to name it as their co-pilot.
fn my_codes_card(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) {
    widgets::group_header(ui, pal, "Be someone's co-pilot");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::note(
            ui,
            pal,
            "To name you, they need your @handle or private address. To let you cancel by yourself, they register your co-pilot code. Neither lets anyone spend from your wallet or theirs.",
        );
        if !snap.handle.is_empty() {
            widgets::kv(ui, pal, "Your @handle", snap.handle.clone());
        }
        // Progressive disclosure: the long codes stay folded until asked for.
        if !st.shield.show_my_code {
            if widgets::secondary(ui, pal, "Show my codes").clicked() {
                st.shield.show_my_code = true;
            }
            return;
        }
        copy_row(ui, pal, "Your private address", &snap.stealth_uri);
        copy_row(ui, pal, "Your co-pilot code", &snap.shield.my_code);
        if widgets::pill(ui, pal, "Hide").clicked() {
            st.shield.show_my_code = false;
        }
    });
}

fn copy_row(ui: &mut Ui, pal: &Palette, label: &str, code: &str) {
    if code.is_empty() {
        return;
    }
    widgets::kv(ui, pal, label, RichText::new(short_code(code)).monospace());
    if widgets::pill_icon(
        ui,
        pal,
        xcr_ui::Icon::Copy,
        &format!("Copy {}", label.to_lowercase()),
    )
    .clicked()
    {
        ui.ctx().copy_text(code.to_owned());
    }
}
