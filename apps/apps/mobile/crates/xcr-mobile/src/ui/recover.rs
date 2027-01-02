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

//! Two ways back into a wallet when the 24 words alone won't do, offered under the restore
//! box: a metal plate typed group by group ([`plate_entry`]), and a phrase with words
//! missing or half legible ([`phrase_fix`]). Both end by handing the 24 words to the normal
//! restore, where the person still chooses a passcode. What is typed here is wiped on
//! leaving, on Back and on lock, and nothing is saved or sent.

mod phrase_fix;
mod phrase_found;
mod plate_entry;
mod plate_found;

use egui::Ui;
use xcr_ui::{Icon, TextRole};

use super::theme::Palette;
use super::widgets;
use crate::core::Network;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Open {
    #[default]
    Closed,
    Plate,
    Phrase,
}

#[derive(Default)]
pub struct State {
    open: Open,
    plate: plate_entry::State,
    phrase: phrase_fix::State,
    /// Where the words in the restore box came from, said under it.
    pub(super) came_from: Option<&'static str>,
}

impl State {
    pub(super) fn is_open(&self) -> bool {
        self.open != Open::Closed
    }

    /// Opens the plate entry, filled from a whole code if one is given.
    pub(super) fn open_plate(&mut self, code: Option<&str>) {
        self.scrub();
        self.open = Open::Plate;
        if let Some(c) = code {
            self.plate.take_code(c);
        }
    }

    /// Opens the phrase fixer with what was typed so far.
    pub(super) fn open_phrase(&mut self, typed: &str) {
        self.scrub();
        self.open = Open::Phrase;
        self.phrase.prefill(typed);
    }

    /// Closes whichever is open and wipes what was typed in it.
    pub(super) fn scrub(&mut self) {
        self.plate.scrub();
        self.phrase.scrub();
        self.open = Open::Closed;
    }

    /// True while anything typed or found is held.
    pub(super) fn holds_input(&self) -> bool {
        self.plate.holds_input() || self.phrase.holds_input()
    }

    pub(super) fn take_plate_paste(&mut self) -> bool {
        std::mem::take(&mut self.plate.paste_code)
    }

    pub(super) fn take_phrase_paste(&mut self) -> bool {
        std::mem::take(&mut self.phrase.paste_address)
    }

    pub(super) fn deliver_plate_code(&mut self, code: &str) {
        self.plate.take_code(code);
    }

    pub(super) fn deliver_phrase_address(&mut self, addr: &str) {
        self.phrase.deliver_address(addr);
    }
}

/// The two ways in, under the 24-word box. `typed` is what the box holds.
pub(super) fn entry(ui: &mut Ui, pal: &Palette, st: &mut State, typed: &str) {
    if widgets::pill_icon(ui, pal, Icon::Phrase, "Restore from a metal plate").clicked() {
        st.open_plate(None);
    }
    if widgets::pill_icon(
        ui,
        pal,
        Icon::Help,
        "Some words are missing or hard to read",
    )
    .clicked()
    {
        st.open_phrase(typed);
    }
}

/// Draws the open helper with its title and a way back. Returns the 24 words once found.
pub(super) fn show(ui: &mut Ui, pal: &Palette, network: Network, st: &mut State) -> Option<String> {
    let title = match st.open {
        Open::Plate => "Restore from a metal plate",
        Open::Phrase => "Fix a damaged phrase",
        Open::Closed => return None,
    };
    ui.add_space(xcr_ui::space::MD);
    ui.label(TextRole::Title2.text(title).color(pal.text));
    let found = match st.open {
        Open::Plate => plate_entry::show(ui, pal, network, &mut st.plate),
        Open::Phrase => phrase_fix::show(ui, pal, network, &mut st.phrase),
        Open::Closed => None,
    };
    if let Some(words) = found {
        st.came_from = Some(match st.open {
            Open::Plate => "Words from your plate. Choose a passcode to finish.",
            _ => "Words from the phrase you fixed. Choose a passcode to finish.",
        });
        st.scrub();
        return Some(words);
    }
    if widgets::tertiary(ui, pal, "Back").clicked() {
        st.scrub();
    }
    None
}

#[cfg(test)]
mod tests;
