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

//! Two ways back into a wallet when the 24 words alone won't do, offered under the restore
//! box at setup: a metal plate typed group by group ([`plate_entry`]), and a phrase with
//! words missing or half legible ([`phrase_fix`]). Both end by handing the 24 words to the
//! normal restore, where the person still chooses a password. What is typed here is wiped on
//! leaving, on Back and when the wallet locks, and nothing is saved or sent. The words, the
//! flow and the checks match Credits Mobile's.

mod phrase_fix;
mod phrase_found;
mod plate_entry;
mod plate_found;

use eframe::egui;
use xcr_consensus::NetworkProfile;
use xcr_ui::{Button, ButtonKind, Icon, TextRole, Theme, Tone};

use crate::kit;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Open {
    #[default]
    Closed,
    Plate,
    Phrase,
}

#[derive(Default)]
pub struct RecoverUi {
    open: Open,
    plate: plate_entry::State,
    phrase: phrase_fix::State,
    /// Where the words in the restore box came from, said under it.
    pub came_from: Option<&'static str>,
}

impl RecoverUi {
    pub fn is_open(&self) -> bool {
        self.open != Open::Closed
    }

    /// Opens the plate entry, filled from a whole code if one is given.
    pub fn open_plate(&mut self, code: Option<&str>) {
        self.scrub();
        self.open = Open::Plate;
        if let Some(c) = code {
            self.plate.take_code(c);
        }
    }

    /// Opens the phrase fixer with what was typed so far.
    pub fn open_phrase(&mut self, typed: &str) {
        self.scrub();
        self.open = Open::Phrase;
        self.phrase.prefill(typed);
    }

    /// Closes whichever is open and wipes what was typed in it.
    pub fn scrub(&mut self) {
        self.plate.scrub();
        self.phrase.scrub();
        self.open = Open::Closed;
    }

    /// True while anything typed or found is held.
    pub fn holds_input(&self) -> bool {
        self.plate.holds_input() || self.phrase.holds_input()
    }
}

/// The two ways in, under the 24-word box. `typed` is what the box holds.
pub fn entry(ui: &mut egui::Ui, th: &Theme, st: &mut RecoverUi, typed: &str) {
    kit::button_row(ui, |ui| {
        if kit::secondary(ui, th, Icon::Phrase, "Restore from a metal plate").clicked() {
            st.open_plate(None);
        }
        if kit::secondary(ui, th, Icon::Help, "Some words are missing or hard to read").clicked() {
            st.open_phrase(typed);
        }
    });
}

/// Draws the open helper with its title and a way back. Returns the 24 words once found.
pub fn show(
    ui: &mut egui::Ui,
    th: &Theme,
    network: NetworkProfile,
    st: &mut RecoverUi,
) -> Option<String> {
    let title = match st.open {
        Open::Plate => "Restore from a metal plate",
        Open::Phrase => "Fix a damaged phrase",
        Open::Closed => return None,
    };
    ui.label(TextRole::Title2.text(title).color(th.pal.text));
    let found = match st.open {
        Open::Plate => plate_entry::show(ui, th, network, &mut st.plate),
        Open::Phrase => phrase_fix::show(ui, th, network, &mut st.phrase),
        Open::Closed => None,
    };
    if let Some(words) = found {
        st.came_from = Some(match st.open {
            Open::Plate => {
                "Words from your plate. Add a password below if you want one, then restore."
            }
            _ => {
                "Words from the phrase you fixed. Add a password below if you want one, then restore."
            }
        });
        st.scrub();
        return Some(words);
    }
    ui.add_space(xcr_ui::space::XS);
    // Escape closes, as everywhere on desktop.
    let escape = ui.input(|i| i.key_pressed(egui::Key::Escape));
    if kit::tertiary(ui, th, "Back").clicked() || escape {
        st.scrub();
    }
    None
}

/// A selectable chip: primary when on, announced as selected or not.
fn chip(ui: &mut egui::Ui, th: &Theme, text: &str, on: bool) -> egui::Response {
    let kind = if on {
        ButtonKind::Primary
    } else {
        ButtonKind::Secondary
    };
    let mut b = Button::new(kind, text).compact();
    if on {
        b = b.icon(Icon::Check);
    }
    let r = b.show(ui, th);
    let label = text.to_owned();
    r.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Button, true, on, &label));
    r
}

fn ok_line(ui: &mut egui::Ui, th: &Theme, text: &str) {
    kit::status_line(ui, th, Tone::Success, Icon::Confirmed, text);
}

fn error(ui: &mut egui::Ui, th: &Theme, text: &str) {
    kit::status_line(ui, th, Tone::Danger, Icon::Alert, text);
}

/// The full-width primary action; when blocked, `label` says what is missing.
fn primary(ui: &mut egui::Ui, th: &Theme, label: &str, ok: bool) -> egui::Response {
    Button::primary(label)
        .blocked((!ok).then_some(label))
        .full_width()
        .show(ui, th)
}

/// A network's name as the app says it.
fn network_name(n: NetworkProfile) -> &'static str {
    if n == NetworkProfile::Mainnet {
        "Mainnet"
    } else {
        "Practice network"
    }
}

#[cfg(test)]
mod tests;
