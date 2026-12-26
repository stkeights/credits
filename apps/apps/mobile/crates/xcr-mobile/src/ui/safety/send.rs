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

//! The send screen's contact and envelope chips, and the review sheet's recipient check.

use egui::Ui;
use xcr_primitives::Amount;
use xcr_sdk::{RecipientCheck, check_recipient};
use xcr_wallet::wallet_safety::{SafetyAction, review_notes};

use super::{act, mainnet};
use crate::core::{Controller, Snapshot};
use crate::ui::Review;
use crate::ui::theme::Palette;
use crate::ui::widgets;

/// Above the send form: pay a contact, choose an envelope, and see whether the recipient is
/// known, new or a look-alike.
pub fn send_extras(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    to: &mut String,
) {
    let nb = &snap.safety.notebook;
    if nb.contacts.is_empty() && nb.envelopes.is_empty() && to.trim().is_empty() {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        if !nb.contacts.is_empty() {
            let names: Vec<String> = nb
                .contacts
                .iter()
                .map(|c| {
                    if c.confirmed {
                        format!("{} (confirmed)", c.name)
                    } else {
                        c.name.clone()
                    }
                })
                .collect();
            if let Some(i) = widgets::chip_picker(ui, pal, "send_contact", "Contacts", &names) {
                *to = nb.contacts[i].address.clone();
            }
        }
        if !nb.envelopes.is_empty() {
            let mut names = vec!["No envelope".to_owned()];
            names.extend(nb.envelopes.iter().map(|e| e.name.clone()));
            let current = snap
                .safety
                .send_envelope
                .clone()
                .unwrap_or_else(|| "No envelope".to_owned());
            if let Some(i) = widgets::chip_picker(ui, pal, "send_envelope", &current, &names) {
                let pick = (i > 0).then(|| names[i].clone());
                act(ctrl, SafetyAction::ChooseEnvelope(pick));
            }
        }
    });
    if xcr_sdk::parse_recipient(to).is_err() {
        return;
    }
    match check_recipient(to, &nb.known_recipients()) {
        RecipientCheck::Known(k) => widgets::ok_line(
            ui,
            pal,
            &match (k.name, k.confirmed) {
                (Some(n), true) => format!("{n}, confirmed with check words"),
                (Some(n), false) => format!("Contact: {n}"),
                (None, _) => "You've paid this address before".to_owned(),
            },
        ),
        RecipientCheck::New => widgets::note(
            ui,
            pal,
            "New recipient: check the whole address with them before sending.",
        ),
        RecipientCheck::LookAlike { like, .. } => widgets::error(
            ui,
            pal,
            &format!(
                "Looks like {} but isn't the same address.",
                like.name
                    .map_or_else(|| "an address you've paid".to_owned(), |n| format!("{n}'s"))
            ),
        ),
    }
}

/// Adds the recipient check and the envelope to a send's review. A look-alike recipient puts its
/// warning first and renames the button.
pub(crate) fn annotate(mut r: Review, snap: &Snapshot, to: &str, amount: Amount) -> Review {
    let notes = review_notes(&snap.safety, to, amount, mainnet(snap));
    for (k, v) in notes.lines {
        r = r.line(k, v);
    }
    for w in notes.warnings.into_iter().rev() {
        r.warnings.insert(0, w);
    }
    if notes.look_alike {
        r.confirm = "Send anyway".to_owned();
    }
    r
}
