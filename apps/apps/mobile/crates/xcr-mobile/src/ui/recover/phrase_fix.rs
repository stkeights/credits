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

//! Fixing a damaged 24-word phrase: for each word, the person says how much they can read
//! (all of it, the start, the end, or none) and picks from the words that fit, so they
//! recognise words instead of recalling them. The checksum then narrows each missing word to
//! about 8 phrases to choose from; two missing words need an address to compare with, worked
//! out on this phone. The search runs on its own thread and can be stopped.

use egui::Ui;
use xcr_consensus::NetworkProfile;
use xcr_ui::Card;

use super::super::theme::Palette;
use super::super::widgets;
use crate::core::Network;
use crate::core::recovery::phrase::{self, Fix, Options, Plan, Read, WORDS};
use crate::core::recovery::scrub;
use crate::core::recovery::search::{Outcome, Search};

use super::phrase_found::{outcome, running};

/// Suggestions shown under a word.
const SUGGEST: usize = 12;

#[derive(Default)]
pub(super) struct State {
    texts: Vec<String>,
    reads: Vec<Read>,
    /// The word open for editing (0-based).
    current: usize,
    address: String,
    pub(super) paste_address: bool,
    pub(super) search: Option<Search>,
    pub(super) outcome: Option<Outcome>,
}

impl State {
    pub(super) fn deliver_address(&mut self, addr: &str) {
        scrub(&mut self.address);
        self.address = addr.trim().to_owned();
        self.outcome = None;
    }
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

    /// Anything typed or found is held (tests).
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
pub(super) fn show(ui: &mut Ui, pal: &Palette, network: Network, st: &mut State) -> Option<String> {
    st.ensure();
    widgets::note(
        ui,
        pal,
        "Fill in each word you can read. For the others, say what you can see: the start, the end, or nothing. The app works out the rest on this phone; nothing is sent.",
    );
    let opts = st.options();
    word_grid(ui, pal, st, &opts);
    editor(ui, pal, st, &opts);
    let opts = st.options();
    if let Some(search) = &st.search {
        if let Some(o) = search.outcome() {
            st.outcome = Some(o);
            st.search = None;
        } else {
            running(ui, pal, st);
            return None;
        }
    }
    if let Some(o) = st.outcome.clone()
        && let Some(words) = outcome(ui, pal, &o)
    {
        st.scrub();
        return Some(words);
    }
    search_card(ui, pal, st, &opts, network);
    None
}

/// The 24 places in order: what is known shows as the word, the rest as what can be read
/// of it, so the state of the whole phrase is visible at once (Nielsen 1, 6). Chips wrap to
/// the width, so long words never push the row off a small screen.
fn word_grid(ui: &mut Ui, pal: &Palette, st: &mut State, opts: &[Options]) {
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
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
                    .push_id(("fix-word", i), |ui| {
                        widgets::chip(ui, pal, &text, st.current == i)
                    })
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
fn editor(ui: &mut Ui, pal: &Palette, st: &mut State, opts: &[Options]) {
    let theme = widgets::th(ui, pal);
    let i = st.current.min(WORDS - 1);
    let title = format!("Word {}", i + 1);
    let mut changed = false;
    let _ = Card::new().title(&title).show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::label(ui, pal, "How much can you read?");
        // Four peers, one choice (Hick's law): the person describes the damage, the app
        // does the narrowing.
        changed |= widgets::segmented(
            ui,
            pal,
            &mut st.reads[i],
            &[
                (Read::Whole, "All"),
                (Read::Start, "Start"),
                (Read::End, "End"),
                (Read::Missing, "None"),
            ],
        );
        if st.reads[i] != Read::Missing {
            let label = match st.reads[i] {
                Read::Start => "The first letters",
                Read::End => "The last letters",
                _ => "The word",
            };
            changed |= ui
                .push_id(("fix-text", i), |ui| {
                    widgets::field(ui, pal, label, &mut st.texts[i], "")
                })
                .inner
                .changed();
        }
        let o = &opts[i];
        match o {
            Options::Known(_) if st.reads[i] == Read::Whole => {
                widgets::ok_line(ui, pal, "In the word list");
            }
            Options::Known(w) => {
                widgets::ok_line(
                    ui,
                    pal,
                    &format!("Only one word fits: {}", phrase::word(*w)),
                );
            }
            Options::Some(v) => widgets::note(
                ui,
                pal,
                &format!("{} words fit. Tap yours if you recognise it.", v.len()),
            ),
            Options::Any => widgets::note(
                ui,
                pal,
                "Any of the 2,048 words. With the other words, only about 8 fit.",
            ),
            Options::NotInList => {
                widgets::error(ui, pal, "Not in the word list. Is it one of these?")
            }
            Options::NoMatch => widgets::error(
                ui,
                pal,
                "No word in the list fits those letters. Check them, or choose None.",
            ),
            Options::Blank => {
                widgets::note(ui, pal, "Type the word, or say how much you can read.")
            }
        }
        let picks = phrase::suggestions(&st.texts[i], st.reads[i], SUGGEST);
        if !picks.is_empty() && !matches!(o, Options::Known(_) if st.reads[i] == Read::Whole) {
            ui.horizontal_wrapped(|ui| {
                for w in picks {
                    if ui
                        .push_id(("fix-pick", w), |ui| widgets::chip(ui, pal, w, false))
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
        ui.horizontal(|ui| {
            if i > 0 && widgets::pill(ui, pal, "Previous word").clicked() {
                st.current = i - 1;
            }
            if i + 1 < WORDS && widgets::pill(ui, pal, "Next word").clicked() {
                st.current = i + 1;
            }
        });
    });
    if changed {
        st.changed();
    }
}

fn networks(network: Network) -> Vec<NetworkProfile> {
    let other = match network {
        Network::Mainnet => Network::Testnet,
        Network::Testnet => Network::Mainnet,
    };
    vec![network.profile(), other.profile()]
}

fn search_card(ui: &mut Ui, pal: &Palette, st: &mut State, opts: &[Options], network: Network) {
    let theme = widgets::th(ui, pal);
    let plan = phrase::plan(opts);
    let address = phrase::parse_address(&st.address);
    let typed_address = !st.address.trim().is_empty();
    let _ = Card::new().title("Find your phrase").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        match plan {
            Plan::Fix(..) | Plan::Check => {}
            Plan::Show(n) => widgets::note(
                ui,
                pal,
                &format!(
                    "{} possible phrases. Only a few fit together; you choose yours.",
                    xcr_primitives::group_thousands(u128::from(n))
                ),
            ),
            Plan::NeedsAddress(n) => widgets::note(
                ui,
                pal,
                &format!(
                    "{} possible phrases: too many fit to choose from. Give an address of this wallet and the app finds the phrase that has it.",
                    xcr_primitives::group_thousands(u128::from(n))
                ),
            ),
            Plan::TooMany(_) => widgets::error(
                ui,
                pal,
                "Too many words are unknown to search. Read what you can of one more: even its first letters help.",
            ),
        }
        if matches!(plan, Plan::Show(_) | Plan::NeedsAddress(_)) {
            let label = if matches!(plan, Plan::NeedsAddress(_)) {
                "Your public address"
            } else {
                "Your public address (optional)"
            };
            let (r, pasted) = widgets::field_with_action(
                ui,
                pal,
                label,
                &mut st.address,
                "address:…",
                Some("Paste"),
            );
            if pasted {
                st.paste_address = true;
            }
            if r.changed() {
                st.outcome = None;
            }
            if typed_address && address.is_none() {
                widgets::error(ui, pal, "Enter it as the app shows it: address: and 12 letters and numbers, or the full address.");
            } else {
                widgets::note(ui, pal, "Compared on this phone, never sent. It can be from the practice network or mainnet.");
            }
        }
    });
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
    if widgets::primary(ui, pal, &label, ok).clicked() {
        let lists = opts.iter().map(Options::indices).collect();
        st.outcome = None;
        st.search = Some(Search::start(lists, address, networks(network)));
    }
}
