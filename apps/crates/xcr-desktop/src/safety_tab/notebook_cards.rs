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

//! The notebook cards: payment alerts, contacts, check words and envelopes.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_cli::wallet_safety::{SafetyAction, envelope_rows, unassigned_spends};
use xcr_sdk::{LimitStatus, check_words, check_words_match, parse_decimal_xcr, utc_date_string};

use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::theme_qr::ThemePalette;

use super::send_review::send;
use super::session::mainnet;
use super::view::SafetyUi;

pub(super) fn alerts_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
) {
    let v = &snap.safety;
    if v.unseen > 0 {
        send(cmd_tx, SafetyAction::MarkAlertsSeen);
    }
    kit::card(ui, &kit::theme(pal), "Alerts", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Money in and out of this wallet while the app is open, and envelopes nearing their limits.",
        );
        ui.add_space(xcr_ui::space::XS);
        let mut a = v.notebook.alerts;
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut a.incoming, "Money in");
            ui.checkbox(&mut a.outgoing, "Money out");
            ui.checkbox(&mut a.limits, "Envelope limits");
        });
        if a != v.notebook.alerts {
            send(cmd_tx, SafetyAction::SetAlerts(a));
        }
        if v.alerts.is_empty() {
            ui.label(RichText::new("No alerts yet.").color(pal.text_muted));
        } else {
            for line in v.alerts.iter().take(12) {
                ui.label(RichText::new(line).color(pal.text));
            }
            if ui.small_button("Clear").clicked() {
                send(cmd_tx, SafetyAction::ClearAlerts);
            }
        }
    });
}

pub(super) fn contacts_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Contacts", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Scammers plant addresses that start and end like ones you know. The send review \
             warns about a new recipient, and loudly about a look-alike of a contact or anyone \
             you've paid.",
        );
        ui.add_space(xcr_ui::space::XS);
        for c in &snap.safety.notebook.contacts {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&c.name).strong());
                ui.label(RichText::new(&c.address).monospace().color(pal.text_muted));
                if c.confirmed {
                    ui.label(RichText::new("confirmed").small().color(pal.success));
                } else if ui.small_button("Check words").clicked() {
                    st.check_their = c.address.clone();
                }
                if ui.small_button("Remove").clicked() {
                    send(cmd_tx, SafetyAction::RemoveContact(c.address.clone()));
                }
            });
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut st.contact_name)
                    .hint_text("Name")
                    .desired_width(120.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut st.contact_address)
                    .hint_text("@handle, xcr1_… or private address")
                    .desired_width(260.0),
            );
            let ok = !st.contact_name.trim().is_empty()
                && xcr_sdk::parse_recipient(&st.contact_address).is_ok();
            if ui.add_enabled(ok, egui::Button::new("Add")).clicked() {
                send(
                    cmd_tx,
                    SafetyAction::AddContact {
                        name: std::mem::take(&mut st.contact_name),
                        address: std::mem::take(&mut st.contact_address),
                    },
                );
            }
        });
    });
}

/// The addresses this wallet can give out, for the check words.
fn my_addresses(snap: &UiSnapshot) -> Vec<(&'static str, String)> {
    let mut v = vec![("My address", snap.short_address.clone())];
    if !snap.claimed_handle.is_empty() {
        v.push(("My handle", snap.claimed_handle.clone()));
    }
    if !snap.stealth_uri.is_empty() {
        v.push(("My private address", snap.stealth_uri.clone()));
    }
    v
}

pub(super) fn check_words_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Check words", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Confirm each other's address without reading it out. You both enter your own address \
             and the other's; if both are right, you both see the same four words. Read them \
             aloud or compare screens.",
        );
        ui.add_space(xcr_ui::space::XS);
        let mine = my_addresses(snap);
        st.check_mine = st.check_mine.min(mine.len() - 1);
        egui::ComboBox::from_id_salt("check_mine")
            .selected_text(mine[st.check_mine].0)
            .show_ui(ui, |ui| {
                for (i, (label, _)) in mine.iter().enumerate() {
                    ui.selectable_value(&mut st.check_mine, i, *label);
                }
            });
        ui.add(
            egui::TextEdit::singleline(&mut st.check_their)
                .hint_text("Their address, exactly as they gave it")
                .desired_width(ui.available_width() - 16.0),
        );
        if xcr_sdk::parse_recipient(&st.check_their).is_ok() {
            let words = check_words(&mine[st.check_mine].1, &st.check_their);
            ui.add_space(4.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new(&words).size(22.0).strong().color(pal.text));
                });
            });
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut st.check_typed)
                        .hint_text("Or type the words they read out")
                        .desired_width(260.0),
                );
                if !st.check_typed.trim().is_empty() {
                    if check_words_match(&words, &st.check_typed) {
                        ui.label(RichText::new("Same words").color(pal.success));
                    } else {
                        ui.label(
                            RichText::new("Different words: don't pay this address")
                                .color(pal.danger),
                        );
                    }
                }
            });
            let canon = xcr_sdk::canonical_address(&st.check_their);
            let is_contact = snap
                .safety
                .notebook
                .contacts
                .iter()
                .any(|c| c.address == canon);
            if is_contact {
                if ui.button("The words match: mark confirmed").clicked() {
                    send(cmd_tx, SafetyAction::ConfirmContact(canon));
                    st.check_typed.clear();
                }
            } else {
                ui.label(
                    RichText::new("Save this address as a contact to mark it confirmed.")
                        .small()
                        .color(pal.text_muted),
                );
            }
        }
    });
}

pub(super) fn envelopes_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let main = mainnet(snap);
    kit::card(ui, &kit::theme(pal), "Budgets", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Budget envelopes for what you send. Pick one on the Send form, or sort this month's \
             sends below. A limit warns you before a send would take an envelope near or over it. \
             Kept on this computer, encrypted with your wallet.",
        );
        ui.add_space(xcr_ui::space::XS);
        for (name, spent, limit, status) in envelope_rows(&snap.safety, main) {
            let text = match limit {
                Some(l) => format!(
                    "{} of {} this month",
                    snap.display_amount(spent),
                    snap.display_amount(l)
                ),
                None => format!("{} this month", snap.display_amount(spent)),
            };
            ui.horizontal(|ui| {
                ui.label(RichText::new(&name).strong());
                ui.label(RichText::new(&text).color(pal.text_muted));
                if ui.small_button("Remove").clicked() {
                    send(cmd_tx, SafetyAction::RemoveEnvelope(name.clone()));
                }
            });
            if let Some(l) = limit {
                let frac = (spent.bits() as f32 / l.bits().max(1) as f32).min(1.0);
                let tone = match status {
                    LimitStatus::Over { .. } | LimitStatus::Reached => xcr_ui::Tone::Danger,
                    LimitStatus::Near { .. } => xcr_ui::Tone::Warning,
                    _ => xcr_ui::Tone::Success,
                };
                let th = kit::theme(pal);
                // The bar's name is the line above it ("Food: 40.00 of 50.00 this month"); a
                // near or over limit also says so in words below, never by colour alone
                // (WCAG 1.4.1).
                kit::meter(ui, &th, frac, &format!("{name}: {text}"), tone);
                if let Some(w) = status.warning(&name, limit) {
                    ui.label(
                        RichText::new(w.to_string())
                            .small()
                            .color(th.pal.tone(tone).0),
                    );
                }
            }
        }
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut st.env_name)
                    .hint_text("Envelope, e.g. Food")
                    .desired_width(150.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut st.env_limit)
                    .hint_text("Monthly limit (optional)")
                    .desired_width(150.0),
            );
            let limit = parse_decimal_xcr(st.env_limit.trim());
            let ok = !st.env_name.trim().is_empty()
                && (st.env_limit.trim().is_empty() || limit.is_some());
            if ui.add_enabled(ok, egui::Button::new("Add")).clicked() {
                send(
                    cmd_tx,
                    SafetyAction::AddEnvelope {
                        name: std::mem::take(&mut st.env_name),
                        limit,
                    },
                );
                st.env_limit.clear();
            }
        });
        let open = unassigned_spends(&snap.safety, main);
        if !open.is_empty() && !snap.safety.notebook.envelopes.is_empty() {
            ui.add_space(6.0);
            ui.label(RichText::new("This month's sends without an envelope").strong());
            for (index, s) in open.into_iter().take(15) {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{}  {}  to {}",
                        utc_date_string(s.at_unix),
                        snap.display_amount(s.amount),
                        s.to
                    ));
                    egui::ComboBox::from_id_salt(("assign", index))
                        .selected_text("Put in…")
                        .show_ui(ui, |ui| {
                            for e in &snap.safety.notebook.envelopes {
                                if ui.selectable_label(false, &e.name).clicked() {
                                    send(
                                        cmd_tx,
                                        SafetyAction::AssignSpend {
                                            index,
                                            envelope: Some(e.name.clone()),
                                        },
                                    );
                                }
                            }
                        });
                });
            }
        }
    });
}
