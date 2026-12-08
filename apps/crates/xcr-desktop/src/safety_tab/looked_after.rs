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

//! "People I look after", under Security and recovery, Family and recovery: the co-pilot's
//! side of the scam shield and the guardian's side of Silent SOS.
//!
//! A co-pilot never holds a key that moves someone else's money anywhere but back to them:
//! they are told, they can ask, they can use a cancel code they were handed, and, if the person
//! registered this wallet's code on the network, they can cancel by themselves.
//!
//! Says what Credits Mobile's "I look after" says (`xcr-mobile`, `ui/safety/co_pilot.rs`).

use std::sync::mpsc::Sender;

use eframe::egui;
use xcr_primitives::Amount;
use xcr_sdk::recipient_shield::UndoCode;
use xcr_ui::{Banner, Button, Icon, TextField, Theme, Tone, space};
use xcr_wallet::cancellable::time_left_label;
use xcr_wallet::recipient_shield::{NOTE_CARRIER_BITS, WatchedStatus};

use crate::backend::shield::{ShieldCommand, WatchedRow};
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::theme_qr::ThemePalette;
use crate::untrusted::shown_or;

use super::shield_card::{act, keep_fresh, send};
use super::shield_sends::fee;
use super::view::SafetyUi;

fn cmd(c: ShieldCommand) -> UserCommand {
    UserCommand::Shield(c)
}

/// The "People I look after" section.
pub fn render_looked_after(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let th = kit::theme(pal);
    keep_fresh(ui, snap, tx, &mut st.shield);
    let r = kit::subheading(ui, &th, "People I look after");
    kit::focus_here(ui, "People I look after", &r);
    ui.add_space(space::XS);
    // An SOS can't wait: before anything else.
    super::sos_guard_card::alerts(ui, snap, &th);
    // What needs acting on comes first, before setup (recognition over recall: the person does
    // not have to remember where a held payment is listed).
    watched_card(ui, snap, &th);
    kit::split(
        ui,
        st,
        |ui, st| wards_card(ui, snap, &th, st, tx),
        |ui, st| super::sos_guard_card::wards(ui, snap, &th, &mut st.sos, tx),
    );
    kit::split(
        ui,
        st,
        |ui, st| code_card(ui, snap, &th, st),
        |ui, st| my_codes_card(ui, snap, &th, st),
    );
}

fn who(w: &WatchedRow) -> String {
    shown_or(w.from.as_deref().unwrap_or(""), 40, "Someone")
}

/// Payments by the people this wallet looks after, the open ones on top.
fn watched_card(ui: &mut egui::Ui, snap: &UiSnapshot, th: &Theme) {
    let v = &snap.shield;
    if v.wards.is_empty() {
        return;
    }
    kit::card(ui, th, "Payments to new recipients", |ui| {
        if v.watched.is_empty() {
            kit::note(
                ui,
                th,
                "Nothing yet. When the shield of someone you look after holds a payment, it shows here and this computer tells you.",
            );
            return;
        }
        let open = v.watched_open().count();
        if open > 0 {
            // Specific, not generic: what is happening and the one thing to do first.
            let _ = Banner::warning(&format!(
                "{open} payment{} can still be cancelled",
                if open == 1 { "" } else { "s" }
            ))
            .message("Call them first: if anyone is telling them to pay, or to keep it secret, cancel it.")
            .show(ui, th);
        }
        let mut rows: Vec<&WatchedRow> = v.watched.iter().collect();
        rows.sort_by_key(|w| !matches!(w.status, WatchedStatus::CanBeUndone { .. }));
        for (i, w) in rows.into_iter().enumerate() {
            ui.push_id(("watched", i), |ui| {
                watched_row(ui, snap, th, w);
                kit::divider(ui, th);
            });
        }
    });
}

fn watched_row(ui: &mut egui::Ui, snap: &UiSnapshot, th: &Theme, w: &WatchedRow) {
    if w.status == WatchedStatus::Unconfirmed {
        let _ = Banner::danger("No node confirms that anyone you look after made this payment")
            .message("Don't act on it, and don't trust a message asking you to.")
            .show(ui, th);
        return;
    }
    let to = w.to.map_or_else(
        || String::from("a recipient not known yet"),
        |a| a.short_hex(),
    );
    ui.horizontal_wrapped(|ui| {
        ui.label(kit::figure(snap.display_amount(w.amount), th.pal.text));
        ui.label(
            xcr_ui::TextRole::Subhead
                .text(format!("from {} to {to}", who(w)))
                .color(th.pal.text_muted),
        );
    });
    let line = match w.status {
        WatchedStatus::CanBeUndone { secs_left } => {
            format!("Can be cancelled for {}", time_left_label(secs_left))
        }
        WatchedStatus::WindowClosed => String::from("Can no longer be cancelled"),
        WatchedStatus::Undone => String::from("Cancelled: the money is back with them"),
        WatchedStatus::Final | WatchedStatus::Unconfirmed => String::from("Final"),
    };
    kit::note(ui, th, &line);
    if w.asked {
        kit::status_line(
            ui,
            th,
            Tone::Success,
            Icon::Check,
            "You asked them to cancel it.",
        );
    }
    let WatchedStatus::CanBeUndone { secs_left } = w.status else {
        return;
    };
    kit::button_row(ui, |ui| {
        // The stronger action first; asking is the gentler fallback beside it.
        if Button::destructive("Cancel this payment")
            .show(ui, th)
            .clicked()
        {
            review::request(ui.ctx(), cancel_review(snap, w, secs_left));
        }
        if !w.asked {
            let blocked = if !w.whole {
                Some("Waiting for the rest of the note")
            } else if fee().saturating_add(Amount::from_bits(NOTE_CARRIER_BITS))
                > snap.available_wallet_balance()
            {
                Some("Not enough XCR to ask")
            } else {
                None
            };
            if act(ui, th, Button::secondary("Ask them to cancel"), blocked) {
                review::request(ui.ctx(), ask_review(snap, w));
            }
        }
    });
}

fn cancel_review(snap: &UiSnapshot, w: &WatchedRow, secs_left: u64) -> Review {
    let name = who(w);
    let shown = snap.display_amount(w.amount);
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

fn ask_review(snap: &UiSnapshot, w: &WatchedRow) -> Review {
    let name = who(w);
    let carrier = Amount::from_bits(NOTE_CARRIER_BITS);
    Review::new(
        format!("You're asking {name} to cancel"),
        "Ask",
        cmd(ShieldCommand::AskToCancel(w.send_id)),
    )
    .summary(format!(
        "{name}'s app shows your request, and they cancel with one click."
    ))
    .detail("The request rides on a tiny private payment to them.")
    .line("Payment", snap.display_amount(w.amount))
    .line("Sent with the request", snap.display_amount(carrier))
    .line("Network fee", snap.display_amount(fee()))
    .line("Total", snap.display_amount(carrier.saturating_add(fee())))
    .warn(format!(
        "Call {name} as well. A request can wait unread while the window closes."
    ))
}

/// The people this wallet looks after as their co-pilot, and adding one.
fn wards_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    st: &mut SafetyUi,
    tx: &Sender<UserCommand>,
) {
    let v = &snap.shield;
    let f = &mut st.shield;
    kit::card(ui, th, "People you are co-pilot for", |ui| {
        if v.wards.is_empty() {
            kit::note(
                ui,
                th,
                "When someone names you as their co-pilot, add them here. Your app then checks each payment their shield holds with the network before showing it, so nobody can fake one.",
            );
        }
        for (i, w) in v.wards.iter().enumerate() {
            ui.push_id(("ward", i), |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        xcr_ui::TextRole::Body
                            .text(shown_or(&w.name, 40, "Someone"))
                            .color(th.pal.text),
                    );
                    ui.label(
                        xcr_ui::TextRole::Caption
                            .text(w.address.short_hex())
                            .color(th.pal.text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if Button::tertiary("Remove").compact().show(ui, th).clicked() {
                            send(tx, ShieldCommand::RemoveWard(w.address));
                        }
                    });
                });
            });
        }
        TextField::new("Their name", &mut f.ward_name)
            .hint("e.g. Mum")
            .show(ui, th);
        TextField::new("Their @handle or address", &mut f.ward_who)
            .hint("@handle")
            .mono()
            .show(ui, th);
        TextField::new(
            "Their private address (only without an @handle)",
            &mut f.ward_private,
        )
        .hint("Starts with address/private:")
        .mono()
        .show(ui, th);
        let handle = f.ward_who.trim().starts_with('@');
        let blocked = if f.ward_name.trim().is_empty() {
            Some("Enter their name")
        } else if f.ward_who.trim().is_empty() {
            Some("Enter their @handle or address")
        } else if !handle && f.ward_private.trim().is_empty() {
            Some("Enter their private address too")
        } else {
            None
        };
        if act(ui, th, Button::primary("Look after them"), blocked) {
            send(
                tx,
                ShieldCommand::AddWard {
                    name: std::mem::take(&mut f.ward_name),
                    who: std::mem::take(&mut f.ward_who),
                    private_address: std::mem::take(&mut f.ward_private),
                },
            );
        }
    });
}

/// Cancelling with the code a person handed over for one payment.
fn code_card(ui: &mut egui::Ui, snap: &UiSnapshot, th: &Theme, st: &mut SafetyUi) {
    let chain = snap.active_mode.chain_domain();
    let f = &mut st.shield;
    kit::card(ui, th, "Cancel with a code", |ui| {
        kit::note(
            ui,
            th,
            "Someone can send you a cancel code for one payment from their Scam shield card. It sends that payment back to them while its window is open, and does nothing else.",
        );
        TextField::new("Cancel code", &mut f.cancel_code)
            .hint("Starts with xcrundo1_")
            .mono()
            .show(ui, th);
        let text = f.cancel_code.trim().to_owned();
        let parsed = UndoCode::parse(&text);
        let blocked = match &parsed {
            _ if text.is_empty() => Some("Paste the code"),
            None => Some("That isn't a cancel code"),
            Some(c) if !c.verify(&chain) => Some("That code isn't signed by its wallet"),
            Some(_) => None,
        };
        if act(ui, th, Button::primary("Review"), blocked)
            && let Some(c) = parsed
        {
            f.cancel_code.clear();
            review::request(
                ui.ctx(),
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
}

/// What someone needs from this wallet to name it as their co-pilot.
fn my_codes_card(ui: &mut egui::Ui, snap: &UiSnapshot, th: &Theme, st: &mut SafetyUi) {
    let f = &mut st.shield;
    kit::card(ui, th, "Be someone's co-pilot", |ui| {
        kit::note(
            ui,
            th,
            "To name you, they need your @handle or private address. To let you cancel by yourself, they register your co-pilot code. Neither lets anyone spend from your wallet or theirs.",
        );
        if !snap.claimed_handle.is_empty() {
            kit::kv(ui, th, "Your @handle", &snap.claimed_handle);
        }
        // Progressive disclosure: the long codes stay folded until asked for.
        if !f.show_my_code {
            if Button::secondary("Show my codes").show(ui, th).clicked() {
                f.show_my_code = true;
            }
            return;
        }
        if !snap.stealth_uri.is_empty() {
            kit::copy_field(ui, th, "Your private address", &snap.stealth_uri, true);
        }
        if !snap.shield.my_code.is_empty() {
            kit::copy_field(ui, th, "Your co-pilot code", &snap.shield.my_code, true);
        }
        if kit::tertiary(ui, th, "Hide").clicked() {
            f.show_my_code = false;
        }
    });
}
