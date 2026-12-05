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

//! Together: hold a payment for someone, pool money towards a goal (all at once or in stages),
//! split shared costs with friends, burn with a public receipt, and (on networks whose rules
//! allow them, never mainnet) advisory polls.
//!
//! Everything that signs goes through the review sheet (`docs/DESIGN.md`).

use std::time::{Duration, Instant};

use egui::{RichText, Ui};
use xcr_types::Hash32;

use super::Review;
use super::theme::{CAPTION, Palette, SUBHEAD};
use super::widgets;
use crate::core::controller::group_tabs::GroupTabCommand;
use crate::core::controller::milestones::MilestoneCommand;
use crate::core::controller::together::TogetherCommand;
use crate::core::{Command, Controller, Network, Snapshot, now_secs};

mod burn;
mod held;
mod pledges;
mod polls;
mod split;
mod staged;
mod stages_form;

use burn::burn;
use held::held;
use pledges::pledges;
use polls::polls;
use split::split;
use staged::staged;

const REFRESH_EVERY: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Section {
    #[default]
    Held,
    Pledges,
    /// Splitting shared costs with friends.
    Split,
    Burn,
    Polls,
}

/// Which field a Paste button fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    Claim,
    HeldTo,
    PledgeFor,
    JoinId,
    Lookup,
    Delegate,
    /// A group's invitation, to join it.
    GroupInvite,
    /// Codes other members sent: entries, agreements, rosters.
    GroupCodes,
    /// The ID of a pledge paid in stages, to follow it.
    StagedLookup,
}

pub struct State {
    section: Section,
    held_to: String,
    held_amount: String,
    held_days: u32,
    claim: String,
    pledge_title: String,
    pledge_for: String,
    pledge_goal: String,
    pledge_days: u32,
    join_id: String,
    join_amount: String,
    burn_token: Option<(Hash32, String)>,
    burn_amount: String,
    burn_memo: String,
    burn_understood: bool,
    lookup: String,
    poll_title: String,
    poll_topic: usize,
    poll_value: String,
    poll_days: u32,
    delegate: String,
    last_refresh: Option<(Instant, Network)>,
    /// A Paste button was tapped; the runner fetches the clipboard for this field.
    pub paste: Option<PasteField>,
    /// Splitting costs: the forms and what is open.
    split: split::Form,
    /// Pledges paid in stages: the stages being written and the ID to look up.
    staged: staged::Form,
    /// A Scan button was tapped: the app opens the camera, and a group code it reads comes back
    /// here through [`State::accept_code`].
    pub scan_requested: bool,
    split_refresh: Option<(Instant, Network)>,
    staged_refresh: Option<(Instant, Network)>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            section: Section::Held,
            held_to: String::new(),
            held_amount: String::new(),
            held_days: 7,
            claim: String::new(),
            pledge_title: String::new(),
            pledge_for: String::new(),
            pledge_goal: String::new(),
            pledge_days: 30,
            join_id: String::new(),
            join_amount: String::new(),
            burn_token: None,
            burn_amount: String::new(),
            burn_memo: String::new(),
            burn_understood: false,
            lookup: String::new(),
            poll_title: String::new(),
            poll_topic: 0,
            poll_value: String::from("0"),
            poll_days: 7,
            delegate: String::new(),
            last_refresh: None,
            paste: None,
            split: Default::default(),
            staged: Default::default(),
            scan_requested: false,
            split_refresh: None,
            staged_refresh: None,
        }
    }
}

impl State {
    pub fn open(&mut self, section: Section) {
        self.section = section;
    }

    /// Shows one group's details under Split.
    pub fn open_group(&mut self, group: Hash32) {
        self.section = Section::Split;
        self.split.open_group(group);
    }

    pub fn deliver_paste(&mut self, f: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match f {
            PasteField::Claim => self.claim = t,
            PasteField::HeldTo => self.held_to = t,
            PasteField::PledgeFor => self.pledge_for = t,
            PasteField::JoinId => self.join_id = t,
            PasteField::Lookup => self.lookup = t,
            PasteField::Delegate => self.delegate = t,
            PasteField::GroupInvite => self.split.invite = t,
            PasteField::GroupCodes => self.split.take_codes(t),
            PasteField::StagedLookup => self.staged.lookup = t,
        }
    }

    /// Takes a scanned group code (an invitation, an entry, an agreement) to Split. Returns
    /// true if it was one.
    pub fn accept_code(&mut self, text: &str) -> bool {
        if split::is_group_code(text) {
            self.section = Section::Split;
            self.split.take_codes(text.trim().to_owned());
            true
        } else {
            false
        }
    }
}

/// Whether a refresh of one part is due: every [`REFRESH_EVERY`], and at once on another network.
fn refresh_due(last: &mut Option<(Instant, Network)>, network: Network) -> bool {
    let due = last.is_none_or(|(t, n)| t.elapsed() >= REFRESH_EVERY || n != network);
    if due {
        *last = Some((Instant::now(), network));
    }
    due
}

/// "in 3 days", "in 5 hours", "2 days ago".
fn when(unix: u64, now: u64) -> String {
    let (d, future) = if unix >= now {
        (unix - now, true)
    } else {
        (now - unix, false)
    };
    let span = match d {
        0..=89 => String::from("a minute"),
        90..=5_399 => format!("{} minutes", d.div_ceil(60)),
        5_400..=129_599 => format!("{} hours", d.div_ceil(3_600)),
        _ => format!("{} days", d.div_ceil(86_400)),
    };
    if future {
        format!("in {span}")
    } else {
        format!("{span} ago")
    }
}

/// A full address in groups of four; anything else (an @handle) on one line.
fn who(r: Review, label: &str, text: &str) -> Review {
    let t = text.trim();
    let hex = t.strip_prefix("address:").unwrap_or(t);
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        r.address(label, format!("address:{hex}"))
    } else {
        r.line(label, t)
    }
}

fn days_chip(ui: &mut Ui, pal: &Palette, id: &str, days: &mut u32, choices: &[u32]) {
    let labels: Vec<String> = choices.iter().map(|d| format!("{d} days")).collect();
    if let Some(i) = widgets::chip_picker(ui, pal, id, &format!("{days} days"), &labels) {
        *days = choices[i];
    }
}

fn paste_field(
    ui: &mut Ui,
    pal: &Palette,
    label: &str,
    text: &mut String,
    hint: &str,
    field: PasteField,
    paste: &mut Option<PasteField>,
) {
    if widgets::field_with_action(ui, pal, label, text, hint, Some("Paste")).1 {
        *paste = Some(field);
    }
}

fn copy_line(ui: &mut Ui, pal: &Palette, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(SUBHEAD).color(pal.text_muted));
        if widgets::pill(ui, pal, "Copy").clicked() {
            ui.ctx().copy_text(value.to_owned());
        }
    });
    ui.label(
        RichText::new(value)
            .size(CAPTION)
            .monospace()
            .color(pal.text),
    );
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let due = st
        .last_refresh
        .is_none_or(|(t, n)| t.elapsed() >= REFRESH_EVERY || n != snap.network);
    if due {
        st.last_refresh = Some((Instant::now(), snap.network));
        ctrl.send(Command::Together(TogetherCommand::Refresh));
    }
    ui.ctx().request_repaint_after(REFRESH_EVERY);
    let t = &snap.together;
    // Polls exist only where the network's rules accept them. Mainnet never does.
    if !t.polls_allowed && st.section == Section::Polls {
        st.section = Section::Held;
    }
    // At most four segments (DESIGN.md §6; Hick's law: each extra peer option slows the choice,
    // and five labels no longer fit a phone's width at a readable size). Burn receipts and
    // polls are both public acts on the network, so where polls exist they share the last
    // segment, one under the other: nothing is hidden, and both stay three taps from You.
    let last = if t.polls_allowed {
        "Burn, polls"
    } else {
        "Burn"
    };
    let mut segment = match st.section {
        Section::Polls => Section::Burn,
        s => s,
    };
    if widgets::segmented(
        ui,
        pal,
        &mut segment,
        &[
            (Section::Held, "Held"),
            (Section::Pledges, "Pledges"),
            (Section::Split, "Split"),
            (Section::Burn, last),
        ],
    ) {
        st.section = segment;
    }
    if let Some(e) = &t.error {
        widgets::error(ui, pal, &format!("Couldn't refresh everything: {e}"));
    }
    let now = now_secs();
    match st.section {
        Section::Held => held(ui, pal, snap, ctrl, st, now),
        Section::Pledges => {
            if refresh_due(&mut st.staged_refresh, snap.network) {
                ctrl.send(Command::Milestones(MilestoneCommand::Refresh));
            }
            let all_at_once = pledges(ui, pal, snap, st, now);
            staged(ui, pal, snap, ctrl, st, now).or(all_at_once)
        }
        Section::Split => {
            if refresh_due(&mut st.split_refresh, snap.network) {
                ctrl.send(Command::GroupTabs(GroupTabCommand::Refresh));
            }
            split(ui, pal, snap, ctrl, st)
        }
        // Opened on Polls (a deep link): the polls first, then burn.
        Section::Polls => {
            let p = polls(ui, pal, snap, st, now);
            burn(ui, pal, snap, ctrl, st).or(p)
        }
        Section::Burn if t.polls_allowed => {
            let b = burn(ui, pal, snap, ctrl, st);
            polls(ui, pal, snap, st, now).or(b)
        }
        Section::Burn => burn(ui, pal, snap, ctrl, st),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn when_reads_naturally() {
        assert_eq!(when(1_000 + 86_400 * 3, 1_000), "in 3 days");
        assert_eq!(when(1_000, 1_000 + 7_200), "2 hours ago");
    }

    #[test]
    fn paste_lands_in_the_field_that_asked() {
        let mut st = State::default();
        st.deliver_paste(PasteField::Claim, "  abc ");
        st.deliver_paste(PasteField::JoinId, "def");
        assert_eq!(st.claim, "abc");
        assert_eq!(st.join_id, "def");
    }

    #[test]
    fn scanned_group_codes_open_split_and_others_pass_by() {
        let mut st = State::default();
        assert!(!st.accept_code("address:abc"));
        assert_eq!(st.section, Section::Held);
        assert!(st.accept_code(" xcrgroupiou1_abc "));
        assert_eq!(st.section, Section::Split);
        st.deliver_paste(PasteField::StagedLookup, " 00ff ");
        assert_eq!(st.staged.lookup, "00ff");
    }
}
