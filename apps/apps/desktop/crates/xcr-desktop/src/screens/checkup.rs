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

//! The security checkup on Security and recovery: what is in place and what is left, as calm
//! completion states (`docs/DESIGN.md` §1.8: "a security checkup shows what's done and what's
//! left instead of nagging"). Says what Credits Mobile's checkup says (`xcr-mobile`,
//! `ui/checkup.rs`), with this computer's password where the phone has its secure storage.
//!
//! Why it looks the way it does:
//!
//! - Positive reinforcement for safe habits only. A finished step turns into a quiet "Done"
//!   with a check and the meter fills (the goal-gradient effect: visible progress helps people
//!   finish a short list). No points, streaks, badges or celebrations, and no step asks the
//!   person to move money: the Safety Vault is listed with the safeguards, not here.
//! - No nagging. A step not taken reads "Not yet" or "Optional" in a neutral tone with no
//!   warning icon, and the order never changes, so nothing jumps around as steps are done.
//!   People choose when (self-determination theory: autonomy, not pressure).
//! - Recognition over recall (Nielsen 6): each step that can be done in the app opens the card
//!   that does it.
//!
//! **The duress PIN and Silent SOS are never steps here.** The wallet the duress PIN opens must
//! look like an ordinary wallet that never set them up (`backend/sos.rs`). A step reading
//! "Duress PIN: done" in the real wallet would have to read differently there, and one that is
//! always "Not yet" there would invite someone holding the computer to ask about it. So the
//! steps are the same in every session and depend only on what any wallet may or may not have
//! set up (`backend/checkup_decoy_tests.rs`).

use eframe::egui;
use xcr_ui::{Avatar, Icon, ListRow, StatusChip, Tone, space};

use crate::backend::UiSnapshot;
use crate::kit;
use crate::nav::{Screen, Target, security};
use crate::shell::Cx;
use crate::untrusted::shown_or;

/// One step of the checkup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckItem {
    pub title: &'static str,
    pub done: bool,
    /// Worth doing, but a wallet is fine without it.
    pub optional: bool,
    /// One line: what it means now it's done, or what doing it takes.
    pub detail: String,
    icon: Icon,
    /// Where it is done in the app, when it can be.
    pub fix: Option<Target>,
}

impl CheckItem {
    /// The step's state in a word, as its chip says it.
    pub fn status(&self) -> &'static str {
        if self.done {
            "Done"
        } else if self.optional {
            "Optional"
        } else {
            "Not yet"
        }
    }
}

fn pick(done: bool, yes: &str, no: &str) -> String {
    String::from(if done { yes } else { no })
}

/// The steps, in a fixed order.
pub fn checkup(snap: &UiSnapshot, now: u64) -> Vec<CheckItem> {
    let checkup_page = Target::segment(Screen::Security, security::CHECKUP);
    let mut items = vec![
        CheckItem {
            title: "Recovery phrase checked",
            done: snap.phrase_checked,
            optional: false,
            detail: pick(
                snap.phrase_checked,
                "Your written copy matches this wallet",
                "Pick 3 of your 24 words from a few choices, with your copy beside you",
            ),
            icon: Icon::Phrase,
            fix: Some(checkup_page.card("Recovery phrase")),
        },
        CheckItem {
            title: "Password on this computer",
            done: snap.encrypted_on_disk,
            optional: false,
            detail: pick(
                snap.encrypted_on_disk,
                "Needed to open the wallet and to spend",
                "The wallet opens without one. Add one here",
            ),
            icon: Icon::Lock,
            fix: Some(checkup_page.card(super::password::TITLE)),
        },
        CheckItem {
            title: "Strong wallet keys",
            done: !snap.seed_outdated,
            optional: false,
            detail: pick(
                !snap.seed_outdated,
                "Made by this version of Credits",
                "Move to a new wallet: the steps are at the top of this page",
            ),
            icon: Icon::Key,
            fix: Some(checkup_page),
        },
    ];

    // The scam shield counts once it is on and someone is there to stop a payment with you.
    let shield = &snap.shield;
    let on = shield.policy_at(now).enabled;
    let co_pilot = shield
        .co_pilot
        .as_ref()
        .map(|(name, _)| shown_or(name, 24, "your co-pilot"));
    let (done, detail) = match (on, co_pilot) {
        (true, Some(name)) => (true, format!("On, with {name} as your co-pilot")),
        (true, None) => (
            false,
            String::from("On. Add someone you trust as your co-pilot"),
        ),
        (false, _) => (
            false,
            String::from("Holds big payments to new people, so a scam can be stopped"),
        ),
    };
    items.push(CheckItem {
        title: "Scam shield with a co-pilot",
        done,
        optional: true,
        detail,
        icon: Icon::Security,
        fix: Some(
            Target::segment(Screen::Security, security::PAYMENTS).card("Scam shield settings"),
        ),
    });

    // A plan for the money if this wallet goes quiet: the Legacy plan, which estate cards also
    // claim through.
    let status = snap.legacy.owner_status.as_ref();
    let planned = status.is_some_and(|s| s.has_policy);
    items.push(CheckItem {
        title: "A plan for your heirs",
        done: planned,
        optional: true,
        detail: if planned {
            String::from("Set: your heirs can claim if the wallet goes quiet")
        } else if status.is_none() && snap.node_online {
            String::from("Checking with the network\u{2026}")
        } else {
            String::from("Who receives your money if this wallet goes quiet for a long time")
        },
        icon: Icon::Family,
        fix: Some(Target::segment(Screen::Security, security::SAVINGS).card("Legacy plan")),
    });
    items
}

/// "4 of 5 in place", or "Everything's in place".
pub fn summary(items: &[CheckItem]) -> String {
    let done = items.iter().filter(|c| c.done).count();
    if done == items.len() {
        String::from("Everything's in place")
    } else {
        format!("{done} of {} in place", items.len())
    }
}

/// The checkup card.
pub fn card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let items = checkup(cx.snap, kit::now_unix());
    let done = items.iter().filter(|c| c.done).count();
    let all = done == items.len();
    let words = summary(&items);
    let mut go = None;
    kit::card(ui, &th, "Checkup", |ui| {
        // The bar fills as steps are done; the same words sit under it, so it never speaks by
        // colour or length alone (WCAG 1.4.1).
        kit::progress(
            ui,
            &th,
            done as f32 / items.len().max(1) as f32,
            &words,
            if all { Tone::Success } else { Tone::Info },
        );
        ui.add_space(space::XXS);
        kit::note(
            ui,
            &th,
            &if all {
                String::from("It shows here if anything changes.")
            } else {
                String::from("The rest is up to you, whenever suits you.")
            },
        );
        ui.add_space(space::XS);
        for c in &items {
            let chip = if c.done {
                StatusChip::new(Tone::Success, Icon::Check, "Done")
            } else if c.optional {
                StatusChip::new(Tone::Neutral, Icon::Info, "Optional")
            } else {
                StatusChip::new(Tone::Neutral, Icon::Pending, "Not yet")
            };
            let (icon, tone) = if c.done {
                (Icon::Confirmed, Tone::Success)
            } else {
                (c.icon, Tone::Neutral)
            };
            let fix = c.fix.filter(|_| !c.done);
            let mut row = ListRow::new(c.title)
                .avatar(Avatar::Icon(icon, tone))
                .subtitle(&c.detail)
                .chip(chip);
            row = if fix.is_some() {
                row.chevron()
            } else {
                row.static_row()
            };
            let r = row.show(ui, &th);
            kit::name_row(&r, fix.is_some(), &[c.title, c.status(), &c.detail]);
            if r.clicked()
                && let Some(t) = fix
            {
                go = Some(t);
            }
        }
    });
    if go.is_some() {
        cx.go = go;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checkup_never_names_the_duress_pin_or_sos() {
        let snap = crate::screenshots::sample(false);
        for c in checkup(&snap, kit::now_unix()) {
            let text = format!("{} {}", c.title, c.detail).to_lowercase();
            for word in ["duress", "sos", "decoy", "pin", "guardian"] {
                assert!(!text.contains(word), "{text}");
            }
        }
    }

    #[test]
    fn steps_not_taken_are_calm_and_the_order_never_changes() {
        let empty = UiSnapshot {
            initialized: true,
            ..UiSnapshot::default()
        };
        let sample = crate::screenshots::sample(false);
        let titles = |s: &UiSnapshot| {
            checkup(s, kit::now_unix())
                .iter()
                .map(|c| c.title)
                .collect::<Vec<_>>()
        };
        assert_eq!(titles(&empty), titles(&sample));
        let steps = checkup(&empty, kit::now_unix());
        assert_eq!(summary(&steps), "1 of 5 in place");
        for c in steps.iter().filter(|c| !c.done) {
            assert!(matches!(c.status(), "Not yet" | "Optional"), "{c:?}");
        }
    }
}
