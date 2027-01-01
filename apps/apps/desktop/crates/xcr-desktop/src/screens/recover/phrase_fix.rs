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

//! Fixing a damaged 24-word phrase: for each word, the person says how much they can read
//! (all of it, the start, the end, or none) and picks from the words that fit, so they
//! recognise words instead of recalling them. The checksum then narrows each missing word to
//! about 8 phrases to choose from; two missing words need an address to compare with, worked
//! out on this computer. The search runs on its own thread and can be stopped. Enter in the
//! word box moves on to the next word.

use eframe::egui;
use xcr_consensus::NetworkProfile;
use xcr_ui::{TextField, Theme, space};

use super::phrase_found::{outcome, running};
use super::{chip, error, ok_line, primary};
use crate::kit;
use crate::recovery::phrase::{self, Fix, Options, Plan, Read, WORDS};
use crate::recovery::scrub;
use crate::recovery::search::{Outcome, Search};

/// Suggestions shown under a word.
const SUGGEST: usize = 12;

/// How much of a word can be read, in the order of the picker.
const READS: [(Read, &str); 4] = [
    (Read::Whole, "All of it"),
    (Read::Start, "The start"),
    (Read::End, "The end"),
    (Read::Missing, "None"),
];

#[derive(Default)]
pub(super) struct State {
    texts: Vec<String>,
    reads: Vec<Read>,
    /// The word open for editing (0-based).
    current: usize,
    address: String,
    pub(super) search: Option<Search>,
    pub(super) outcome: Option<Outcome>,
}

impl State {
    fn ensure(&mut self) {
        if self.texts.len() != WORDS {
            self.texts = vec![String::new(); WORDS];
            self.reads = vec![Read::Whole; WORDS];
        }
    }

    /// Starts from what was typed in the 24-word box. `?` stands for a word that can't be
    /// read, and `map?` or `?leaf` for its start or end.
    pub(super) fn prefill(&mut self, typed: &str) {
        self.ensure();
        for (i, tok) in typed.split_whitespace().take(WORDS).enumerate() {
            let (text, read) = match (tok.strip_suffix('?'), tok.strip_prefix('?')) {
                _ if tok.chars().all(|c| c == '?') => (String::new(), Read::Missing),
                (Some(start), _) => (start.to_owned(), Read::Start),
                (_, Some(end)) => (end.to_owned(), Read::End),
                _ => (tok.to_owned(), Read::Whole),
            };
            scrub(&mut self.texts[i]);
            self.texts[i] = text;
            self.reads[i] = read;
        }
        self.current = self.first_unknown().unwrap_or(0);
    }

    pub(super) fn scrub(&mut self) {
        for t in &mut self.texts {
            scrub(t);
        }
        scrub(&mut self.address);
        // Dropping the search stops it; dropping candidates wipes their words.
        *self = Self::default();
    }

    fn options(&self) -> Vec<Options> {
        self.texts
            .iter()
            .zip(&self.reads)
            .map(|(t, &r)| phrase::options(t, r))
            .collect()
    }

    fn first_unknown(&self) -> Option<usize> {
        self.options()
            .iter()
            .position(|o| !matches!(o, Options::Known(_)))
    }

    pub(super) fn holds_input(&self) -> bool {
        self.texts.iter().any(|t| !t.is_empty())
            || !self.address.is_empty()
            || self.search.is_some()
            || self.outcome.is_some()
    }

    /// Something changed: what was found no longer applies.
    fn changed(&mut self) {
        self.search = None;
        self.outcome = None;
    }
}

/// Draws the phrase fixer. Returns the 24 words once the person uses a phrase.
pub(super) fn show(
    ui: &mut egui::Ui,
    th: &Theme,
    network: NetworkProfile,
    st: &mut State,
) -> Option<String> {
    st.ensure();
    kit::para(
        ui,
        th,
        "Fill in each word you can read. For the others, say what you can see: the start, the end, or nothing. The app works out the rest on this computer; nothing is sent.",
    );
    ui.add_space(space::SM);
    let opts = st.options();
    word_grid(ui, th, st, &opts);
    ui.add_space(space::SM);
    editor(ui, th, st, &opts);
    ui.add_space(space::MD);
    let opts = st.options();
    if let Some(search) = &st.search {
        if let Some(o) = search.outcome() {
            st.outcome = Some(o);
            st.search = None;
        } else {
            running(ui, th, st);
            return None;
        }
    }
    if let Some(o) = st.outcome.clone()
        && let Some(words) = outcome(ui, th, &o)
    {
        st.scrub();
        return Some(words);
    }
    search_box(ui, th, st, &opts, network);
    None
}

/// The 24 places in order: what is known shows as the word, the rest as what can be read
/// of it, so the state of the whole phrase is visible at once (Nielsen 1, 6).
fn word_grid(ui: &mut egui::Ui, th: &Theme, st: &mut State, opts: &[Options]) {
    th.pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        kit::button_row(ui, |ui| {
            for (i, o) in opts.iter().enumerate().take(WORDS) {
                let shown = match (o, st.reads[i]) {
                    (Options::Known(w), _) => phrase::word(*w).to_owned(),
                    (_, Read::Missing) => "?".to_owned(),
                    (_, Read::Start) => format!("{}…", phrase::letters(&st.texts[i])),
                    (_, Read::End) => format!("…{}", phrase::letters(&st.texts[i])),
                    (_, Read::Whole) => {
                        let l = phrase::letters(&st.texts[i]);
                        if l.is_empty() {
                            "?".to_owned()
                        } else {
                            format!("{l} (not in list)")
                        }
                    }
                };
                let text = format!("{} {shown}", i + 1);
                if ui
                    .push_id(("fix-word", i), |ui| chip(ui, th, &text, st.current == i))
                    .inner
                    .clicked()
                {
                    st.current = i;
                }
            }
        });
    });
}

/// The open word: how much can be read, the letters, and the words that fit.
fn editor(ui: &mut egui::Ui, th: &Theme, st: &mut State, opts: &[Options]) {
    let i = st.current.min(WORDS - 1);
    let mut changed = false;
    kit::subheading(ui, th, &format!("Word {}: how much can you read?", i + 1));
    // Four peers, one choice (Hick's law): the person describes the damage, the app does
    // the narrowing.
    let mut sel = READS
        .iter()
        .position(|(r, _)| *r == st.reads[i])
        .unwrap_or(0);
    let labels: Vec<&str> = READS.iter().map(|(_, l)| *l).collect();
    let before = sel;
    kit::segments(ui, th, &mut sel, &labels);
    if sel != before {
        st.reads[i] = READS[sel].0;
        changed = true;
    }
    ui.add_space(space::XS);
    if st.reads[i] != Read::Missing {
        let label = match st.reads[i] {
            Read::Start => "The first letters",
            Read::End => "The last letters",
            _ => "The word",
        };
        let r = ui
            .push_id(("fix-text", i), |ui| {
                TextField::new(label, &mut st.texts[i]).mono().show(ui, th)
            })
            .inner;
        changed |= r.changed();
        if r.lost_focus() && ui.input(|k| k.key_pressed(egui::Key::Enter)) && i + 1 < WORDS {
            st.current = i + 1;
        }
    }
    let o = &opts[i];
    match o {
        Options::Known(_) if st.reads[i] == Read::Whole => ok_line(ui, th, "In the word list"),
        Options::Known(w) => ok_line(ui, th, &format!("Only one word fits: {}", phrase::word(*w))),
        Options::Some(v) => {
            kit::note(
                ui,
                th,
                &format!("{} words fit. Click yours if you recognise it.", v.len()),
            );
        }
        Options::Any => {
            kit::note(
                ui,
                th,
                "Any of the 2,048 words. With the other words, only about 8 fit.",
            );
        }
        Options::NotInList => error(ui, th, "Not in the word list. Is it one of these?"),
        Options::NoMatch => error(
            ui,
            th,
            "No word in the list fits those letters. Check them, or choose None.",
        ),
        Options::Blank => {
            kit::note(ui, th, "Type the word, or say how much you can read.");
        }
    }
    let picks = phrase::suggestions(&st.texts[i], st.reads[i], SUGGEST);
    if !picks.is_empty() && !matches!(o, Options::Known(_) if st.reads[i] == Read::Whole) {
        kit::button_row(ui, |ui| {
            for w in picks {
                if ui
                    .push_id(("fix-pick", w), |ui| chip(ui, th, w, false))
                    .inner
                    .clicked()
                {
                    scrub(&mut st.texts[i]);
                    st.texts[i] = w.to_owned();
                    st.reads[i] = Read::Whole;
                    changed = true;
                }
            }
        });
    }
    kit::button_row(ui, |ui| {
        if i > 0 && kit::tertiary(ui, th, "Previous word").clicked() {
            st.current = i - 1;
        }
        if i + 1 < WORDS && kit::tertiary(ui, th, "Next word").clicked() {
            st.current = i + 1;
        }
    });
    if changed {
        st.changed();
    }
}

fn networks(network: NetworkProfile) -> Vec<NetworkProfile> {
    let other = if network == NetworkProfile::Mainnet {
        NetworkProfile::TestnetBeta
    } else {
        NetworkProfile::Mainnet
    };
    vec![network, other]
}

fn search_box(
    ui: &mut egui::Ui,
    th: &Theme,
    st: &mut State,
    opts: &[Options],
    network: NetworkProfile,
) {
    let plan = phrase::plan(opts);
    let address = phrase::parse_address(&st.address);
    let typed_address = !st.address.trim().is_empty();
    kit::subheading(ui, th, "Find your phrase");
    match plan {
        Plan::Fix(..) | Plan::Check => {}
        Plan::Show(n) => {
            kit::para(
                ui,
                th,
                &format!(
                    "{} possible phrases. Only a few fit together; you choose yours.",
                    kit::count(n)
                ),
            );
        }
        Plan::NeedsAddress(n) => {
            kit::para(
                ui,
                th,
                &format!(
                    "{} possible phrases: too many fit to choose from. Give an address of this wallet and the app finds the phrase that has it.",
                    kit::count(n)
                ),
            );
        }
        Plan::TooMany(_) => error(
            ui,
            th,
            "Too many words are unknown to search. Read what you can of one more: even its first letters help.",
        ),
    }
    if matches!(plan, Plan::Show(_) | Plan::NeedsAddress(_)) {
        let label = if matches!(plan, Plan::NeedsAddress(_)) {
            "Your public address"
        } else {
            "Your public address (optional)"
        };
        let bad = (typed_address && address.is_none()).then_some(
            "Enter it as the app shows it: address: and 12 letters and numbers, or the full address.",
        );
        if TextField::new(label, &mut st.address)
            .hint("address:…")
            .mono()
            .helper("Compared on this computer, never sent. It can be from the practice network or mainnet.")
            .error(bad)
            .show(ui, th)
            .changed()
        {
            st.outcome = None;
        }
    }
    ui.add_space(space::SM);
    let (label, ok) = match plan {
        Plan::Fix(i, Fix::NotInList) => (format!("Check word {}", i + 1), false),
        Plan::Fix(i, Fix::NoMatch) => (format!("Check the letters of word {}", i + 1), false),
        Plan::Fix(i, Fix::Blank) => (format!("Fill in word {}", i + 1), false),
        Plan::Check => ("Check these 24 words".to_owned(), true),
        Plan::Show(_) if typed_address && address.is_none() => {
            ("Check the address".to_owned(), false)
        }
        Plan::Show(_) => ("Find the missing words".to_owned(), true),
        Plan::NeedsAddress(_) if address.is_none() => {
            ("Enter your address to search".to_owned(), false)
        }
        Plan::NeedsAddress(_) => ("Find my phrase".to_owned(), true),
        Plan::TooMany(_) => ("Fill in more words".to_owned(), false),
    };
    if primary(ui, th, &label, ok).clicked() {
        let lists = opts.iter().map(Options::indices).collect();
        st.outcome = None;
        st.search = Some(Search::start(lists, address, networks(network)));
    }
}
