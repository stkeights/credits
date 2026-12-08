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

//! What Safeguards adds to the Send screen and to the review dialog.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_primitives::Amount;
use xcr_sdk::{RecipientCheck, check_recipient};
use xcr_wallet::wallet_safety::{SafetyAction, review_notes};

use crate::backend::{UiSnapshot, UserCommand};
use crate::review::Review;
use crate::theme_qr::ThemePalette;

use super::command::SafetyCommand;
use super::session::mainnet;

pub(super) fn send(cmd_tx: &Sender<UserCommand>, a: SafetyAction) {
    let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::Notebook(a)));
}

/// Under the send form: pay a contact, choose an envelope, and see at once whether the
/// recipient is known, new or a look-alike.
pub fn send_extras(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
    send_to: &mut String,
) {
    let nb = &snap.safety.notebook;
    ui.horizontal_wrapped(|ui| {
        if !nb.contacts.is_empty() {
            egui::ComboBox::from_id_salt("send_contact")
                .selected_text("Pay a contact…")
                .show_ui(ui, |ui| {
                    for c in &nb.contacts {
                        let label = if c.confirmed {
                            format!("{} ", c.name)
                        } else {
                            c.name.clone()
                        };
                        if ui.selectable_label(false, label).clicked() {
                            *send_to = c.address.clone();
                        }
                    }
                });
        }
        if !nb.envelopes.is_empty() {
            let current = snap.safety.send_envelope.clone();
            let mut chosen = current.clone();
            egui::ComboBox::from_id_salt("send_envelope")
                .selected_text(match &current {
                    Some(e) => format!("Envelope: {e}"),
                    None => "No envelope".to_owned(),
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut chosen, None, "No envelope");
                    for e in &nb.envelopes {
                        ui.selectable_value(&mut chosen, Some(e.name.clone()), &e.name);
                    }
                });
            if chosen != current {
                send(cmd_tx, SafetyAction::ChooseEnvelope(chosen));
            }
        }
    });
    if xcr_sdk::parse_recipient(send_to).is_ok() {
        let (text, color) = match check_recipient(send_to, &nb.known_recipients()) {
            RecipientCheck::Known(k) => (
                match (k.name, k.confirmed) {
                    (Some(n), true) => format!("{n}, confirmed with check words"),
                    (Some(n), false) => format!("Contact: {n}"),
                    (None, _) => "You've paid this address before".to_owned(),
                },
                pal.success,
            ),
            RecipientCheck::New => (
                "New recipient: check the whole address with them before sending.".to_owned(),
                pal.text_muted,
            ),
            RecipientCheck::LookAlike { like, .. } => (
                format!(
                    "Looks like {} but isn't the same address.",
                    like.name
                        .map_or_else(|| "an address you've paid".to_owned(), |n| format!("{n}'s"))
                ),
                pal.danger,
            ),
        };
        ui.label(RichText::new(text).small().color(color));
    }
}

/// Adds the recipient check and the envelope to a send's review. A look-alike recipient puts
/// its warning first and renames the button.
pub fn annotate_review(mut r: Review, snap: &UiSnapshot, to: &str, amount: Amount) -> Review {
    let notes = review_notes(&snap.safety, to, amount, mainnet(snap));
    for (k, v) in notes.lines {
        r = r.line(k, v);
    }
    for w in notes.warnings.into_iter().rev() {
        r = r.warn_first(w);
    }
    if notes.look_alike {
        r = r.confirm_label("Send anyway");
    }
    r
}

// ---------------------------------------------------------------------------------------------
// The Safeguards tab
// ---------------------------------------------------------------------------------------------
