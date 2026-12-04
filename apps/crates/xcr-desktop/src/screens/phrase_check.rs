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

//! Checking the written recovery phrase, after "I've saved my words" at setup and on Security
//! and recovery: the app asks for three of the 24 words by their number, and the person picks
//! each one from four.
//!
//! Why it works this way:
//!
//! - Recognition, not recall (WCAG 2.2, 3.3.8 accessible authentication; Nielsen 6): the
//!   person compares their copy with a few choices instead of typing words from memory.
//! - A wrong pick says which number to look at again and costs nothing; there is no limit and
//!   no score, so it reads as a check of the paper, not a test of the person.
//! - The words are never on screen while it asks, or it would check nothing.

use eframe::egui;
use xcr_ui::{Button, Icon, Tone, space};

use crate::backend::UserCommand;
use crate::kit;
use crate::shell::Cx;

/// How many words are asked for.
const ASKED: usize = 3;
/// Choices offered for each.
const CHOICES: usize = 4;

/// A check in progress: which words are asked for, the choices for each, and how far it got.
#[derive(Default)]
pub struct PhraseCheck {
    /// `(position from 0, choices)`; the right word is among the choices.
    asked: Vec<(usize, Vec<String>)>,
    step: usize,
    /// The last pick was wrong.
    wrong: bool,
}

impl PhraseCheck {
    pub fn active(&self) -> bool {
        !self.asked.is_empty()
    }

    /// Forgets the words it held.
    pub fn scrub(&mut self) {
        *self = Self::default();
    }

    /// Starts a check of `words`: [`ASKED`] positions, each with the right word and other
    /// words of the same phrase as choices, in a random order. `rand` supplies the choices.
    pub fn start(&mut self, words: &[&str], mut rand: impl FnMut() -> usize) {
        self.scrub();
        let n = words.len();
        if n < CHOICES {
            return;
        }
        let mut positions: Vec<usize> = Vec::new();
        while positions.len() < ASKED.min(n) {
            let p = rand() % n;
            if !positions.contains(&p) {
                positions.push(p);
            }
        }
        positions.sort_unstable();
        for p in positions {
            let mut choices = vec![words[p].to_owned()];
            let mut guard = 0;
            while choices.len() < CHOICES && guard < 1_000 {
                guard += 1;
                let w = words[rand() % n];
                if !choices.iter().any(|c| c == w) {
                    choices.push(w.to_owned());
                }
            }
            // Shuffle, so the right word isn't always first.
            for i in (1..choices.len()).rev() {
                choices.swap(i, rand() % (i + 1));
            }
            self.asked.push((p, choices));
        }
    }

    /// The person picked `word` for the current position. `Some(true)` once every word asked
    /// for was right.
    pub fn pick(&mut self, words: &[&str], word: &str) -> Option<bool> {
        let (pos, _) = self.asked.get(self.step)?;
        if words.get(*pos) == Some(&word) {
            self.wrong = false;
            self.step += 1;
            if self.step == self.asked.len() {
                self.scrub();
                return Some(true);
            }
            return Some(false);
        }
        self.wrong = true;
        None
    }
}

/// The 24 words and the printable card, asked of the wallet once when they're needed (shown,
/// or a check started) instead of on every frame, and held only while on screen.
/// [`HeldPhrase::forget`] overwrites them before letting go; so does dropping it.
#[derive(Default)]
pub struct HeldPhrase(Option<(String, String)>);

impl HeldPhrase {
    /// The words and card, fetched now if not held yet. `None` while the wallet can't give them.
    pub fn get(&mut self, cx: &Cx) -> Option<&(String, String)> {
        if self.0.is_none() {
            self.0 = cx.host.secrets.recovery_words();
        }
        self.0.as_ref()
    }

    pub fn held(&self) -> bool {
        self.0.is_some()
    }

    /// Overwrites the words and card and lets them go.
    pub fn forget(&mut self) {
        if let Some((mut words, mut card)) = self.0.take() {
            crate::recovery::scrub(&mut words);
            crate::recovery::scrub(&mut card);
        }
    }
}

impl Drop for HeldPhrase {
    fn drop(&mut self) {
        self.forget();
    }
}

/// A random index for [`PhraseCheck::start`], from the operating system.
pub fn random_index() -> usize {
    let r = xcr_crypto::os_random_32();
    usize::from_le_bytes(r[..8].try_into().unwrap_or([0; 8]))
}

/// The check, inside the Recovery phrase card. The words are asked of the wallet only when a
/// check starts, and `phrase` holds them while it runs; the caller forgets them after.
pub fn show(ui: &mut egui::Ui, cx: &Cx, st: &mut PhraseCheck, phrase: &mut HeldPhrase) {
    let th = cx.th;
    if !st.active() {
        if cx.snap.phrase_checked {
            kit::status_line(
                ui,
                &th,
                Tone::Success,
                Icon::Confirmed,
                "Your written copy was checked against this wallet.",
            );
        }
        let label = if cx.snap.phrase_checked {
            "Check it again"
        } else {
            "Check my written copy"
        };
        if Button::secondary(label)
            .icon(Icon::Check)
            .compact()
            .show(ui, &th)
            .on_hover_text("Have your written words ready: you pick 3 of them from a few choices.")
            .clicked()
            && let Some((words, _)) = phrase.get(cx)
        {
            let list: Vec<&str> = words.split_whitespace().collect();
            st.start(&list, random_index);
        }
        return;
    }
    let Some((words, _)) = phrase.get(cx) else {
        st.scrub();
        return;
    };
    let list: Vec<&str> = words.split_whitespace().collect();
    ask(ui, cx, st, &list);
    if kit::tertiary(ui, &th, "Stop checking").clicked() {
        st.scrub();
    }
}

/// The question now asked and its choices, while a check is active. `true` once the last
/// word was right: the check is over and [`UserCommand::ConfirmPhraseChecked`] is sent, so
/// only a finished check is ever recorded.
pub fn ask(ui: &mut egui::Ui, cx: &Cx, st: &mut PhraseCheck, list: &[&str]) -> bool {
    let th = cx.th;
    let Some((pos, choices)) = st.asked.get(st.step).cloned() else {
        st.scrub();
        return false;
    };
    kit::subheading(
        ui,
        &th,
        &format!(
            "Word {} of {}: which is word {} on your copy?",
            st.step + 1,
            st.asked.len(),
            pos + 1
        ),
    );
    ui.add_space(space::XXS);
    let mut picked = None;
    kit::button_row(ui, |ui| {
        for c in &choices {
            if Button::secondary(c.as_str())
                .compact()
                .show(ui, &th)
                .clicked()
            {
                picked = Some(c.clone());
            }
        }
    });
    if st.wrong {
        kit::status_line(
            ui,
            &th,
            Tone::Warning,
            Icon::Info,
            &format!(
                "That's not word {} here. Look at your copy again; nothing is lost.",
                pos + 1
            ),
        );
    }
    if let Some(w) = picked
        && st.pick(list, &w) == Some(true)
    {
        cx.send(UserCommand::ConfirmPhraseChecked);
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words() -> Vec<String> {
        (0..24).map(|i| format!("word{i}")).collect()
    }

    #[test]
    fn three_words_with_four_choices_each_and_the_right_one_among_them() {
        let w = words();
        let list: Vec<&str> = w.iter().map(String::as_str).collect();
        let mut seq = (0..).map(|i: usize| i.wrapping_mul(7919));
        let mut c = PhraseCheck::default();
        c.start(&list, || seq.next().unwrap());
        assert_eq!(c.asked.len(), ASKED);
        for (pos, choices) in &c.asked {
            assert_eq!(choices.len(), CHOICES);
            assert!(choices.contains(&list[*pos].to_owned()));
        }
        // A wrong pick keeps the step; the right ones finish it.
        let (first, _) = c.asked[0].clone();
        let wrong = list[(first + 1) % 24];
        assert_eq!(c.pick(&list, wrong), None);
        assert!(c.wrong);
        let positions: Vec<usize> = c.asked.iter().map(|(p, _)| *p).collect();
        assert_eq!(c.pick(&list, list[positions[0]]), Some(false));
        assert_eq!(c.pick(&list, list[positions[1]]), Some(false));
        assert_eq!(c.pick(&list, list[positions[2]]), Some(true));
        assert!(!c.active(), "the words it held are gone");
    }
}
