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

//! The security checkup on the Security screen: what is in place and what is left, as calm
//! completion states (`docs/DESIGN.md` §1.8, "a security checkup shows what's done and what's
//! left instead of nagging").
//!
//! Why it looks the way it does:
//!
//! - Positive reinforcement for safe habits only. A finished step turns into a quiet "Done"
//!   with a check, and the meter fills (the goal-gradient effect: visible progress helps people
//!   finish a short list). There are no points, streaks, badges or celebrations, and nothing
//!   here ever rewards moving money.
//! - No nagging. A step not taken is "Not yet", in a neutral tone with no warning icon, and
//!   the optional ones say "Optional". It shows here only, never as a banner elsewhere, except
//!   the recovery phrase, which Home asks for until it's done (§8, onboarding). People keep
//!   control of when (self-determination: autonomy, not pressure).
//! - Recognition over recall (Nielsen 6): each step that can be done in the app opens the
//!   place that does it.
//!
//! **The duress PIN and Silent SOS are never steps here.** The wallet the duress PIN opens must
//! look like an ordinary wallet that never set them up (`controller/safety/sos.rs`). A step
//! that read "Duress PIN: done" in the real wallet would have to read differently there, and a
//! step that is always "Not yet" there would invite someone holding the phone to ask about it.
//! So the list of steps is the same in every session and depends on nothing that differs
//! between a real wallet and a decoy except what any wallet may or may not have set up
//! (`tests/checkup_decoy.rs`).

use egui::Ui;
use xcr_ui::{Avatar, Card, Icon, ListRow, StatusChip, Tone};

use super::theme::Palette;
use super::widgets;
use super::{Go, Route, Tab};
use crate::core::{Snapshot, now_secs, untrusted};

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
    /// Where to do it in the app, when it can be done there.
    fix: Option<Go>,
}

/// The steps, in a fixed order, so nothing jumps around as they are done.
pub fn checkup(snap: &Snapshot) -> Vec<CheckItem> {
    let now = now_secs();
    let mut items = vec![
        CheckItem {
            title: "Recovery phrase backed up",
            done: snap.backup_confirmed,
            optional: false,
            detail: pick(
                snap.backup_confirmed,
                "Written down and checked",
                "Write down your 24 words, then check them",
            ),
            icon: Icon::Phrase,
            fix: Some(Go::Push(Route::Backup)),
        },
        CheckItem {
            title: "Locked to this phone",
            done: snap.device_bound,
            optional: false,
            detail: pick(
                snap.device_bound,
                "A copy of the wallet file won't open elsewhere",
                "This phone has no secure storage the app can use",
            ),
            icon: Icon::Phone,
            fix: None,
        },
        CheckItem {
            title: "Strong wallet keys",
            done: !snap.seed_outdated,
            optional: false,
            detail: pick(
                !snap.seed_outdated,
                "Made by this version",
                "Move to a new wallet: Home shows how",
            ),
            icon: Icon::Key,
            fix: Some(Go::Tab(Tab::Home)),
        },
    ];
    if let Some(b) = snap.biometric {
        items.push(CheckItem {
            title: match b.label() {
                "Face ID" => "Face ID unlock",
                _ => "Biometric unlock",
            },
            done: snap.biometric_unlock,
            optional: false,
            detail: pick(
                snap.biometric_unlock,
                "On",
                "Turn it on under Unlock and lock",
            ),
            icon: Icon::Biometric,
            fix: None,
        });
    }

    // The scam shield counts once it is on and someone is there to stop a payment with you.
    let shield = &snap.shield;
    let on = shield.policy_at(now).enabled;
    let co_pilot = shield
        .co_pilot
        .as_ref()
        .map(|(name, _)| untrusted::shown_or(name, 24, "your co-pilot"));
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
        fix: Some(Go::Safeguards(super::SafeguardsSection::Shield)),
    });

    // A plan for the money if this wallet goes quiet: the Legacy plan, which estate cards
    // also claim through.
    let legacy = &snap.legacy;
    let planned = legacy.synced && legacy.status.has_policy;
    items.push(CheckItem {
        title: "A plan for your heirs",
        done: planned,
        optional: true,
        detail: if planned {
            String::from("Set: your heirs can claim if the wallet goes quiet")
        } else if !legacy.synced {
            String::from("Checking with the network…")
        } else {
            String::from("Who receives your money if this wallet goes quiet for a long time")
        },
        icon: Icon::Family,
        fix: Some(Go::Safeguards(super::SafeguardsSection::Legacy)),
    });
    items
}

fn pick(done: bool, yes: &str, no: &str) -> String {
    String::from(if done { yes } else { no })
}

/// How many steps are done, out of how many.
pub fn score(snap: &Snapshot) -> (usize, usize) {
    let c = checkup(snap);
    (c.iter().filter(|c| c.done).count(), c.len())
}

/// "4 of 6 in place", or "Everything's in place".
pub fn summary(snap: &Snapshot) -> String {
    match score(snap) {
        (d, t) if d == t => String::from("Everything's in place"),
        (d, t) => format!("{d} of {t} in place"),
    }
}

/// The checkup card.
pub fn card(ui: &mut Ui, pal: &Palette, snap: &Snapshot, nav: &mut Option<Go>) {
    let theme = widgets::th(ui, pal);
    let items = checkup(snap);
    let (done, total) = (items.iter().filter(|c| c.done).count(), items.len());
    let _ = Card::new()
        .title("Security checkup")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            let words = summary(snap);
            // The bar fills as steps are done; the same words sit beside it, so it never
            // speaks by colour or length alone (WCAG 1.4.1).
            let fill = if done == total {
                pal.success
            } else {
                pal.primary
            };
            widgets::meter(ui, done as f32 / total.max(1) as f32, fill, &words);
            let line = if done == total {
                String::from("Everything here is in place. It shows here if anything changes.")
            } else {
                format!("{words}. The rest is up to you, whenever suits you.")
            };
            widgets::note(ui, pal, &line);
            ui.spacing_mut().item_spacing.y = 0.0;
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
                let mut row = ListRow::new(c.title)
                    .avatar(Avatar::Icon(icon, tone))
                    .subtitle(&c.detail)
                    .chip(chip);
                let fix = c.fix.filter(|_| !c.done);
                row = if fix.is_some() {
                    row.chevron()
                } else {
                    row.static_row()
                };
                let resp = row.show(ui, &theme);
                if resp.clicked()
                    && let Some(go) = fix
                {
                    *nav = Some(go);
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checkup_never_names_the_duress_pin_or_sos() {
        let snap = crate::core::demo::demo_snapshot(crate::core::Appearance::Light);
        for c in checkup(&snap) {
            let text = format!("{} {}", c.title, c.detail).to_lowercase();
            for word in ["duress", "sos", "decoy", "pin"] {
                assert!(!text.contains(word), "{text}");
            }
        }
    }

    #[test]
    fn steps_not_taken_are_calm_and_the_order_never_changes() {
        let empty = Snapshot {
            initialized: true,
            ..Snapshot::default()
        };
        let demo = crate::core::demo::demo_snapshot(crate::core::Appearance::Light);
        let titles = |s: &Snapshot| checkup(s).iter().map(|c| c.title).collect::<Vec<_>>();
        let mut with_biometric = empty.clone();
        with_biometric.biometric = demo.biometric;
        assert_eq!(titles(&with_biometric), titles(&demo));
        assert_eq!(summary(&empty), "1 of 5 in place");
        assert!(score(&demo).0 >= 5, "{:?}", checkup(&demo));
    }
}
