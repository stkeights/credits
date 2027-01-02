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

//! Receive: a QR code for the private or public address with the address in groups under it,
//! an optional requested amount, and (on its own screen) your `@handle`.

use std::time::{Duration, Instant};

use egui::Ui;
use xcr_sdk::{PaymentRequestUri, parse_decimal_xcr};
use xcr_ui::{Button, Card, Icon, TextField, TextRole};

use super::Review;
use super::theme::Palette;
use super::widgets;
use crate::core::{Command, Snapshot};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Kind {
    #[default]
    Private,
    Public,
}

#[derive(Default)]
pub struct State {
    kind: Kind,
    request: bool,
    amount: String,
    note: String,
    handle: String,
    qr: Option<(String, xcr_sdk::QrCode)>,
    copied_at: Option<Instant>,
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) {
    let theme = widgets::th(ui, pal);
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::segmented(
            ui,
            pal,
            &mut st.kind,
            &[(Kind::Private, "Private"), (Kind::Public, "Public")],
        );

        let target = match st.kind {
            // The short code once published (a small QR code); the full address until then.
            Kind::Private if !snap.stealth_code.is_empty() => snap.stealth_code.clone(),
            Kind::Private => snap.stealth_uri.clone(),
            Kind::Public if !snap.handle.is_empty() => snap.handle.clone(),
            Kind::Public => snap.short_address.clone(),
        };
        let mut req = PaymentRequestUri::new(target.clone());
        if st.request
            && let Some(a) = parse_decimal_xcr(st.amount.trim()).filter(|a| !a.is_zero())
        {
            req = req.with_amount(a);
        }
        if st.request {
            req = req.with_memo(st.note.trim());
        }
        let payload = req.to_uri();

        if st.qr.as_ref().is_none_or(|(p, _)| *p != payload) {
            st.qr = xcr_sdk::QrCode::encode_str(&payload)
                .ok()
                .map(|q| (payload.clone(), q));
        }
        ui.vertical_centered(|ui| {
            let size = ui.available_width().min(240.0);
            widgets::qr(ui, st.qr.as_ref().map(|(_, q)| q), size, pal.border);
            if let Some(a) = req.amount {
                ui.label(
                    TextRole::Headline
                        .text(format!("Requesting {}", snap.show(a)))
                        .color(pal.text),
                );
            }
        });

        // Copy and share under the code, the address in groups under that.
        let copied = st
            .copied_at
            .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
        let label = if copied { "Copied" } else { "Copy" };
        let icon = if copied { Icon::Check } else { Icon::Copy };
        let copy = Button::primary(label)
            .icon(icon)
            .blocked(target.is_empty().then_some("No address yet"))
            .full_width()
            .show(ui, &theme);
        if copy.clicked() {
            ui.ctx().copy_text(payload.clone());
            st.copied_at = Some(Instant::now());
            ui.ctx().request_repaint_after(Duration::from_secs(2));
        }
        widgets::address_groups(ui, pal, &target);
        let blurb = match st.kind {
            Kind::Private => {
                "Every payment lands at a fresh one-time address, so nobody can link them to you. They're picked up automatically while the app is open."
            }
            Kind::Public => "Anyone can see payments to your public address.",
        };
        widgets::note(ui, pal, blurb);
    });

    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::switch_row(
            ui,
            pal,
            "Request an amount",
            "Put the amount and a note in the code",
            &mut st.request,
        );
        if st.request {
            let bad = (!st.amount.trim().is_empty()
                && parse_decimal_xcr(st.amount.trim()).is_none())
            .then_some("Enter an amount like 5 or 2.50");
            let _ = xcr_ui::AmountInput::new("Amount", &mut st.amount, "XCR")
                .error(bad)
                .show(ui, &theme);
            let _ = TextField::new("What it's for (optional)", &mut st.note)
                .hint("Concert tickets")
                .show(ui, &theme);
        }
    });
}

/// Live registration fee for `name`, using the active network's launch Dutch-decay schedule.
/// Falls back to the launch-hour upper bound (`0`) when offline so scarce 3–4 character handles
/// never surprise the user with a higher charge on submission (`IFR-21`).
pub(crate) fn live_handle_registration_fee(
    name: &str,
    snap: &Snapshot,
) -> Option<xcr_primitives::Amount> {
    let live_step = if snap.online { snap.epoch } else { 0 };
    xcr_contracts::handles::handle_registration_fee_at(
        name,
        live_step,
        xcr_contracts::handles::DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS,
        0,
    )
}

/// Your `@handle`: claim one, or see the one you have.
pub fn handle(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let mut review = None;
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        if snap.handle.is_empty() {
            let short_fee = live_handle_registration_fee("abc", snap)
                .map(|a| a.format_display())
                .unwrap_or_else(|| String::from("50.00 XCR"));
            let long_fee = live_handle_registration_fee("alice", snap)
                .map(|a| a.format_display())
                .unwrap_or_else(|| String::from("0.10 XCR"));
            widgets::note(
                ui,
                pal,
                &format!(
                    "A short name people can pay instead of a long address. 3–24 letters, numbers, _ or -. Costs {short_fee} right now for 3–4 characters (steps down from 50.00 XCR to 1.00 XCR over the first 30 days), {long_fee} for longer."
                ),
            );
            let normal = xcr_sdk::normalize_xcr_handle(&st.handle);
            let valid = normal.is_some();
            let err = (!st.handle.trim().is_empty() && !valid)
                .then_some("Use 3–24 letters, numbers, _ or -");
            let _ = TextField::new("Handle", &mut st.handle)
                .hint("@alice")
                .error(err)
                .show(ui, &theme);
            let fee = normal
                .as_deref()
                .and_then(|h| live_handle_registration_fee(h, snap));
            let (label, can) = if st.handle.trim().is_empty() {
                ("Choose a handle", false)
            } else if !valid {
                ("Use 3–24 letters, numbers, _ or -", false)
            } else if fee.is_some_and(|f| f > snap.available()) {
                ("Not enough XCR for the fee", false)
            } else if snap.busy.is_some() {
                ("Please wait…", false)
            } else {
                ("Claim handle", true)
            };
            if widgets::primary(ui, pal, label, can).clicked()
                && let (Some(h), Some(f)) = (normal, fee)
            {
                let cost = f.format_display();
                let shown = format!("@{}", h.trim_start_matches('@'));
                review = Some(
                    Review::new(
                        "You're claiming a handle",
                        format!("Claim {shown}"),
                        Command::ClaimHandle(st.handle.trim().to_owned()),
                    )
                    .summary(format!("{shown} becomes your name for payments."))
                    .detail("People can pay you by typing it. It's public and points at your public address.")
                    .line("Handle", shown)
                    .total("Cost", cost),
                );
                st.handle.clear();
            }
        } else {
            ui.label(TextRole::Title2.text(&snap.handle).color(pal.primary));
            widgets::note(ui, pal, "People can pay you by typing this handle.");
            if widgets::pill_icon(ui, pal, Icon::Copy, "Copy handle").clicked() {
                ui.ctx().copy_text(snap.handle.clone());
            }
        }
    });
    review
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_primitives::Amount;

    #[test]
    fn handle_fee_reflects_launch_dutch_decay_and_offline_upper_bound() {
        let mut snap = Snapshot {
            online: false,
            epoch: 50_000,
            ..Snapshot::default()
        };
        assert_eq!(
            live_handle_registration_fee("bob", &snap),
            Some(Amount::from_credits(50).unwrap())
        );
        assert_eq!(
            live_handle_registration_fee("alice", &snap),
            Some(Amount::from_chips(10).unwrap())
        );

        snap.online = true;
        snap.epoch = xcr_contracts::handles::DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS / 2;
        let mid = live_handle_registration_fee("bob", &snap).unwrap();
        assert!(mid > Amount::from_credits(1).unwrap());
        assert!(mid < Amount::from_credits(50).unwrap());

        snap.epoch = xcr_contracts::handles::DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS;
        assert_eq!(
            live_handle_registration_fee("bob", &snap),
            Some(Amount::from_credits(1).unwrap())
        );
    }
}
