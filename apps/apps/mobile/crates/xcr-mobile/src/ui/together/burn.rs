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

//! Burn receipts.

use egui::{RichText, Ui};
use xcr_primitives::Amount;
use xcr_sdk::parse_decimal_xcr;
use xcr_wallet::community::MAX_TITLE_BYTES;

use super::{PasteField, State, copy_line, paste_field};
use crate::core::controller::together::TogetherCommand;
use crate::core::{Command, Controller, Snapshot, fee};
use crate::ui::Review;
use crate::ui::theme::{Palette, SUBHEAD};
use crate::ui::widgets::{self, Leading, Tone};

pub(super) fn burn(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let mut review = None;
    let t = &snap.together;
    widgets::callout(
        ui,
        pal,
        Tone::Danger,
        "Burning destroys XCR or some of a token's supply for good. You get a receipt anyone can check against the chain.",
    );

    widgets::group_header(ui, pal, "Burn");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let held: Vec<_> = snap
            .market
            .assets
            .iter()
            .filter(|a| a.owner_balance > 0)
            .collect();
        let mut names = vec![String::from("XCR")];
        names.extend(held.iter().map(|a| a.ticker.clone()));
        let current = st
            .burn_token
            .as_ref()
            .map_or_else(|| String::from("XCR"), |(_, t)| t.clone());
        ui.horizontal(|ui| {
            ui.label(RichText::new("What").size(SUBHEAD).color(pal.text_muted));
            if let Some(i) = widgets::chip_picker(ui, pal, "burn_what", &current, &names) {
                st.burn_token = (i > 0).then(|| (held[i - 1].asset_id, held[i - 1].ticker.clone()));
            }
        });
        let unit = st
            .burn_token
            .as_ref()
            .map_or_else(|| String::from("XCR"), |(_, t)| t.clone());
        widgets::amount(ui, pal, "Amount", &mut st.burn_amount, &unit, None);
        widgets::field(
            ui,
            pal,
            &format!("Public memo (up to {MAX_TITLE_BYTES} characters)"),
            &mut st.burn_memo,
            "e.g. Retiring the unsold tickets",
        );
        ui.horizontal(|ui| {
            widgets::switch(ui, pal, &mut st.burn_understood, "I understand this destroys it for good");
            ui.add(
                egui::Label::new(
                    RichText::new("I understand this destroys it for good.")
                        .size(SUBHEAD)
                        .color(pal.text),
                )
                .wrap(),
            );
        });
        let amount: Option<u128> = match &st.burn_token {
            None => parse_decimal_xcr(st.burn_amount.trim())
                .filter(|a| !a.is_zero())
                .map(Amount::bits),
            Some(_) => st
                .burn_amount
                .trim()
                .replace(',', "")
                .parse::<u128>()
                .ok()
                .filter(|u| *u > 0),
        };
        let what = amount.map(|a| match &st.burn_token {
            None => Amount::from_bits(a).format_display(),
            Some((_, tk)) => format!("{a} {tk}"),
        });
        let missing = if amount.is_none() {
            Some(String::from("Enter an amount"))
        } else if st.burn_memo.trim().len() > MAX_TITLE_BYTES {
            Some(String::from("Shorten the memo"))
        } else if !st.burn_understood {
            Some(String::from("Turn on the switch to continue"))
        } else {
            None
        };
        let label = missing
            .clone()
            .unwrap_or_else(|| format!("Burn {} forever", what.clone().unwrap_or_default()));
        if widgets::danger(ui, pal, &label, missing.is_none()).clicked()
            && let (Some(a), Some(w)) = (amount, what)
        {
            let memo = st.burn_memo.trim().to_owned();
            let cmd = Command::Together(TogetherCommand::Burn {
                token: st.burn_token.clone(),
                amount: a,
                memo: memo.clone(),
            });
            review = Some(
                Review::new("You're destroying this for good", format!("Burn {w} forever"), cmd)
                    .hero(w.clone())
                    .line("Public memo", if memo.is_empty() { String::from("(none)") } else { memo })
                    .line("Network fee", fee().format_display())
                    .warn("This can't be undone. Nobody, not you and not the network, can bring burned money back.")
                    .warn("The amount, memo and your address are public: anyone with the receipt can check them."),
            );
            st.burn_understood = false;
        }
        if let Some(r) = &t.latest_burn {
            copy_line(ui, pal, "Your receipt", r);
        }
    });

    widgets::group_header(ui, pal, "Check a receipt");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "Receipt or burn ID",
            &mut st.lookup,
            "xcrburn1_…",
            PasteField::Lookup,
            &mut st.paste,
        );
        let ok = !st.lookup.trim().is_empty();
        if widgets::primary(ui, pal, "Check it", ok).clicked() {
            ctrl.send(Command::Together(TogetherCommand::CheckBurn(
                st.lookup.trim().to_owned(),
            )));
        }
        match &t.burn_check {
            Some(Ok(c)) if c.on_chain => widgets::ok_line(ui, pal, &c.summary()),
            Some(Ok(c)) => widgets::error(ui, pal, &c.summary()),
            Some(Err(e)) => widgets::error(ui, pal, e),
            None => {}
        }
    });

    if !t.burns.is_empty() {
        widgets::group_header(ui, pal, "Your burn receipts");
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            for (i, r) in t.burns.iter().take(20).enumerate() {
                if i > 0 {
                    widgets::row_divider(ui, pal, 52.0);
                }
                let what = match r.asset_id {
                    None => Amount::from_bits(r.amount).format_display(),
                    Some(_) => format!("{} token units", r.amount),
                };
                if widgets::list_row(
                    ui,
                    pal,
                    Leading::Icon(xcr_ui::Icon::Receipt, xcr_ui::Tone::Danger),
                    &what,
                    if r.memo.is_empty() {
                        "No memo"
                    } else {
                        &r.memo
                    },
                    "Copy",
                    None,
                )
                .clicked()
                {
                    ui.ctx().copy_text(r.to_uri());
                }
            }
        });
    }
    review
}
