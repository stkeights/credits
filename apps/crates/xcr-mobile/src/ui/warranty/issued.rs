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

//! The shop's list of cards it issued, under Pay › Merchant tools › Warranties: copy one to
//! give it again, or mark one void as a note for the shop alone.

use egui::Ui;

use super::IssueState;
use crate::core::controller::warranty::WarrantyCommand;
use crate::core::untrusted;
use crate::core::warranty::{
    ITEM_BYTES, IssuedCard, VOID_NOTE_CHARS, WarrantyView, share_text, today,
};
use crate::core::{Command, Controller};
use crate::ui::theme::Palette;
use crate::ui::widgets::{self, Tone};

pub(super) fn issued(
    ui: &mut Ui,
    pal: &Palette,
    ctrl: &Controller,
    view: &WarrantyView,
    st: &mut IssueState,
) {
    widgets::group_header(ui, pal, "Cards you issued");
    if view.issued.is_empty() {
        widgets::note(
            ui,
            pal,
            "Cards you issue show here, so you can give one again.",
        );
    }
    let today = today();
    for i in view.issued.iter().take(20) {
        issued_row(ui, pal, ctrl, i, today, st);
    }
}

fn issued_row(
    ui: &mut Ui,
    pal: &Palette,
    ctrl: &Controller,
    i: &IssuedCard,
    today: u32,
    st: &mut IssueState,
) {
    let sub = match &i.void {
        Some(v) => format!(
            "Marked void here on {}{}",
            xcr_sdk::utc_date_string(v.at_unix),
            if v.note.is_empty() {
                String::new()
            } else {
                format!(": {}", v.note)
            }
        ),
        None => i.card.standing_words(today),
    };
    let title = format!(
        "{} · {}",
        untrusted::shown(&i.card.item, ITEM_BYTES),
        untrusted::shown(&i.customer, 32)
    );
    let _ = widgets::list_row(
        ui,
        pal,
        widgets::Leading::Icon(xcr_ui::Icon::Deed, xcr_ui::Tone::Info),
        &title,
        &sub,
        "",
        None,
    );
    ui.horizontal(|ui| {
        if widgets::pill(ui, pal, "Copy card").clicked() {
            ui.ctx().copy_text(share_text(&i.card, &i.deed_id));
        }
        if i.void.is_none() && widgets::pill(ui, pal, "Mark void").clicked() {
            st.voiding = Some((i.deed_id, String::new()));
        }
    });
    if let Some((id, note)) = st.voiding.as_mut().filter(|(id, _)| *id == i.deed_id) {
        // Said before the shop relies on it: the mark changes nothing for the customer, and
        // revoking a card isn't built (honest limits, no false sense of control).
        widgets::callout(
            ui,
            pal,
            Tone::Warning,
            "Only a note on this phone. The customer keeps the deed, nothing tells them, and \
             anyone checking the card elsewhere still finds it genuine. Revoking a card on the \
             network isn't built.",
        );
        widgets::field(ui, pal, "Why (optional)", note, "Returned for a refund");
        let too_long = note.chars().count() > VOID_NOTE_CHARS;
        if too_long {
            widgets::error(ui, pal, &format!("Up to {VOID_NOTE_CHARS} characters"));
        }
        let (id, note) = (*id, note.trim().to_owned());
        let label = if too_long {
            "Shorten the note"
        } else {
            "Mark void here"
        };
        if widgets::primary(ui, pal, label, !too_long).clicked() {
            ctrl.send(Command::Warranty(WarrantyCommand::Void {
                deed_id: id,
                note,
            }));
            st.voiding = None;
        }
        if widgets::secondary(ui, pal, "Cancel").clicked() {
            st.voiding = None;
        }
    }
}
