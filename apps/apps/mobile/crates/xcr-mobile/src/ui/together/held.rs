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

//! Held payments.

use egui::{RichText, Ui};
use xcr_primitives::Amount;
use xcr_sdk::parse_decimal_xcr;
use xcr_wallet::community::HeldStatus;

use super::{PasteField, State, copy_line, days_chip, paste_field, when, who};
use crate::core::controller::together::{MAX_DAYS, TogetherCommand};
use crate::core::{Command, Controller, Snapshot, fee};
use crate::ui::Review;
use crate::ui::theme::{Palette, SUBHEAD};
use crate::ui::widgets::{self, Leading, Tone};

pub(super) fn held(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    now: u64,
) -> Option<Review> {
    let mut review = None;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Pay someone who may not have a wallet yet. They collect it with a claim ID you send them. If they don't by the deadline, you take it back.",
    );

    widgets::group_header(ui, pal, "Claim one sent to you");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "Claim ID or drop link",
            &mut st.claim,
            "64 characters or xcrdrop1_…",
            PasteField::Claim,
            &mut st.paste,
        );
        let c = st.claim.trim();
        let ok = c.len() == 64 || c.starts_with("xcrdrop1_");
        if widgets::success(
            ui,
            pal,
            if ok {
                "Claim it"
            } else {
                "Paste what they sent"
            },
            ok,
        )
        .clicked()
        {
            ctrl.send(Command::Together(TogetherCommand::Claim(c.to_owned())));
            st.claim.clear();
        }
        widgets::note(
            ui,
            pal,
            "Claiming is free, and works even if this wallet is brand new.",
        );
    });

    widgets::group_header(ui, pal, "Hold a payment");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "Their full address or @handle",
            &mut st.held_to,
            "address:… or @name",
            PasteField::HeldTo,
            &mut st.paste,
        );
        widgets::amount(ui, pal, "Amount", &mut st.held_amount, "XCR", None);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Claimable for").size(SUBHEAD).color(pal.text_muted));
            days_chip(ui, pal, "held_days", &mut st.held_days, &[1, 3, 7, 30, MAX_DAYS]);
        });
        let amount = parse_decimal_xcr(st.held_amount.trim()).filter(|a| !a.is_zero());
        let missing = if st.held_to.trim().is_empty() {
            Some("Enter who it's for".to_owned())
        } else if amount.is_none() {
            Some("Enter an amount".to_owned())
        } else {
            None
        };
        let label = missing
            .clone()
            .unwrap_or_else(|| format!("Hold {}", amount.unwrap_or(Amount::ZERO).format_display()));
        if widgets::primary(ui, pal, &label, missing.is_none()).clicked()
            && let Some(a) = amount
        {
            let cmd = Command::Together(TogetherCommand::CreateHeld {
                recipient: st.held_to.trim().to_owned(),
                amount: a,
                days: st.held_days,
            });
            let r = Review::new("You're holding a payment", format!("Hold {}", a.format_display()), cmd)
                .hero(format!("−{}", a.format_display()));
            review = Some(
                who(r, "For", &st.held_to)
                    .line("They can claim it", format!("for {} days", st.held_days))
                    .line("If they don't", "you can take it back")
                    .line("Network fee", fee().format_display())
                    .warn("Only they can claim it, with the claim ID. Send it to them yourself once it's made.")
                    .warn("Check the address carefully: a payment held for the wrong address only comes back after the deadline."),
            );
        }
        if let Some(id) = snap.together.latest_held {
            copy_line(ui, pal, "Claim ID to send them", &id.to_hex());
        }
    });

    if !snap.together.held.is_empty() {
        widgets::group_header(ui, pal, "Your held payments");
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            for (i, h) in snap.together.held.iter().take(20).enumerate() {
                if i > 0 {
                    widgets::row_divider(ui, pal, 52.0);
                }
                let r = &h.record;
                use xcr_ui::{Icon as I, StatusChip as C, Tone as T};
                let chip = match h.status {
                    HeldStatus::Claimed => C::new(T::Success, I::Confirmed, "Claimed"),
                    HeldStatus::Reclaimed => C::new(T::Neutral, I::Undo, "Taken back"),
                    _ if h.can_take_back(now) => {
                        C::new(T::Warning, I::Warning, "Expired · tap to take back")
                    }
                    HeldStatus::Waiting => {
                        C::expires(format!("Expires {}", when(r.expiry_unix, now)))
                    }
                    HeldStatus::Unknown => C::new(T::Neutral, I::Info, h.status.label()),
                };
                let row = widgets::status_row(
                    ui,
                    pal,
                    Leading::Icon(xcr_ui::Icon::Held, xcr_ui::Tone::Info),
                    &format!("For {}", r.recipient.short_hex()),
                    "",
                    &snap.show(r.amount),
                    chip,
                );
                if row.clicked() {
                    if h.can_take_back(now) {
                        let cmd = Command::Together(TogetherCommand::TakeBack(r.claim_id));
                        review = Some(
                            Review::new(
                                "You're taking back a held payment",
                                format!("Take back {}", r.amount.format_display()),
                                cmd,
                            )
                            .hero(format!("+{}", r.amount.format_display()))
                            .line("It was for", r.recipient.short_hex())
                            .line("It expired", when(r.expiry_unix, now))
                            .line("Network fee", "None"),
                        );
                    } else if h.status == HeldStatus::Waiting {
                        ui.ctx().copy_text(r.claim_id.to_hex());
                    }
                }
            }
        });
        widgets::note(
            ui,
            pal,
            "Tap one that's waiting to copy its claim ID again.",
        );
    }
    review
}
