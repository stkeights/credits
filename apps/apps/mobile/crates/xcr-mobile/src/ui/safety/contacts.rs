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

//! Contacts and check words.

use egui::{RichText, Ui};
use xcr_sdk::{check_words, check_words_match};
use xcr_wallet::wallet_safety::SafetyAction;

use super::{State, act};
use crate::core::{Controller, Snapshot};
use crate::ui::theme::{Palette, SPACE_S};
use crate::ui::widgets::{self, Leading, Tone};

fn my_addresses(snap: &Snapshot) -> Vec<(String, String)> {
    let mut v = vec![("My address".to_owned(), snap.short_address.clone())];
    if !snap.handle.is_empty() {
        v.push(("My handle".to_owned(), snap.handle.clone()));
    }
    if !snap.stealth_code.is_empty() {
        v.push(("My private code".to_owned(), snap.stealth_code.clone()));
    }
    if !snap.stealth_uri.is_empty() {
        v.push(("My private address".to_owned(), snap.stealth_uri.clone()));
    }
    v
}

pub(super) fn contacts(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) {
    let nb = &snap.safety.notebook;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Scammers plant addresses that start and end like ones you know. Before you send, the \
         review warns about a new recipient, and loudly about a look-alike of a contact or anyone \
         you've paid.",
    );
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Contacts");
        if nb.contacts.is_empty() {
            widgets::note(ui, pal, "No contacts yet.");
        }
        for c in &nb.contacts {
            let sub = if c.confirmed {
                format!("Confirmed · {}", c.address)
            } else {
                c.address.clone()
            };
            if widgets::list_row(
                ui,
                pal,
                Leading::Person(&c.name),
                &c.name,
                &sub,
                "Check ›",
                None,
            )
            .clicked()
            {
                st.check_their = c.address.clone();
            }
        }
        widgets::field(ui, pal, "Name", &mut st.contact_name, "Maya");
        widgets::field(
            ui,
            pal,
            "Address",
            &mut st.contact_address,
            "@handle, address:… or private address",
        );
        let ok = !st.contact_name.trim().is_empty()
            && xcr_sdk::parse_recipient(&st.contact_address).is_ok();
        let label = if st.contact_name.trim().is_empty() {
            "Enter a name"
        } else if !ok {
            "Enter their address"
        } else {
            "Save contact"
        };
        if widgets::primary(ui, pal, label, ok).clicked() {
            act(
                ctrl,
                SafetyAction::AddContact {
                    name: std::mem::take(&mut st.contact_name),
                    address: std::mem::take(&mut st.contact_address),
                },
            );
        }
    });
    check_words_card(ui, pal, snap, ctrl, st);
}

fn check_words_card(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) {
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Check words");
        widgets::note(
            ui,
            pal,
            "Confirm each other's address without reading it out. You both enter your own \
             address and the other's; if both are right, you both see the same four words.",
        );
        let mine = my_addresses(snap);
        st.check_mine = st.check_mine.min(mine.len() - 1);
        let names: Vec<String> = mine.iter().map(|(l, _)| l.clone()).collect();
        if let Some(i) = widgets::chip_picker(ui, pal, "check_mine", &mine[st.check_mine].0, &names)
        {
            st.check_mine = i;
        }
        widgets::field(
            ui,
            pal,
            "Their address",
            &mut st.check_their,
            "Exactly as they gave it",
        );
        if xcr_sdk::parse_recipient(&st.check_their).is_err() {
            return;
        }
        let words = check_words(&mine[st.check_mine].1, &st.check_their);
        ui.add_space(SPACE_S);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new(&words).size(24.0).strong().color(pal.text));
        });
        widgets::field(
            ui,
            pal,
            "Or type the words they read out",
            &mut st.check_typed,
            "four words",
        );
        if !st.check_typed.trim().is_empty() {
            if check_words_match(&words, &st.check_typed) {
                widgets::ok_line(ui, pal, "Same words");
            } else {
                widgets::error(ui, pal, "Different words: don't pay this address");
            }
        }
        let canon = xcr_sdk::canonical_address(&st.check_their);
        if snap
            .safety
            .notebook
            .contacts
            .iter()
            .any(|c| c.address == canon)
        {
            if widgets::success(ui, pal, "The words match: mark confirmed", true).clicked() {
                act(ctrl, SafetyAction::ConfirmContact(canon));
                st.check_typed.clear();
            }
        } else {
            widgets::note(
                ui,
                pal,
                "Save this address as a contact to mark it confirmed.",
            );
        }
    });
}
