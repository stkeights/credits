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

//! The estate seal, beside Legacy and Shamir: the owner splits their inheritance key into
//! `K`-of-`N` cards for people they trust, and an heir brings `K` cards together to claim through
//! the owner's Legacy plan once the network has made it final. The network begins the claim and
//! makes the plan final by itself, and tells nobody but the owner how a plan stands before
//! then, so the heir sees only "not final yet" or "final".

use egui::{RichText, Ui};
use xcr_sdk::QrCode;
use xcr_sdk::estate_seal::{ESTATE_CARD_PREFIX, MAX_ESTATE_LETTER_BYTES};
use xcr_wallet::cancellable::time_left_label;
use xcr_wallet::estate_seal::EstateStage;

use super::{PasteField, State};
use crate::core::controller::safety::SafetyCommand;
use crate::core::controller::safety::estate::{EstateCommand, EstateView, MadeCard, epochs_secs};
use crate::core::{Command, Controller, Snapshot};
use crate::ui::Review;
use crate::ui::theme::{CAPTION, Palette, SUBHEAD};
use crate::ui::widgets::{self, Tone};

/// What the owner and the heir are typing, and which card is being handed over.
pub struct Form {
    threshold: u8,
    total: u8,
    letter: String,
    /// The card on screen (0-based) and which of its QR parts.
    card: usize,
    part: usize,
    /// Cards ticked "Handed over", by position.
    handed: Vec<bool>,
    pub(super) input: String,
    /// A Forget was sent for cards that are no longer on screen.
    forgot: bool,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            threshold: 2,
            total: 3,
            letter: String::new(),
            card: 0,
            part: 0,
            handed: Vec::new(),
            input: String::new(),
            forgot: false,
        }
    }
}

fn cmd(c: EstateCommand) -> Command {
    Command::Safety(SafetyCommand::Estate(c))
}

fn holds_cards(v: &EstateView) -> bool {
    !v.made.is_empty() || !v.cards.is_empty() || !v.loose_parts.is_empty()
}

/// Cards are kept only while the estate screen shows them: called every frame, it forgets them
/// once the person has left it (`shown` is false).
pub fn forget_unless_shown(snap: &Snapshot, shown: bool, ctrl: &Controller, st: &mut State) {
    let holds = holds_cards(&snap.estate);
    if !holds {
        st.estate.forgot = false;
        st.estate.handed.clear();
        return;
    }
    if !shown && !st.estate.forgot {
        st.estate.forgot = true;
        st.estate.input.clear();
        ctrl.send(cmd(EstateCommand::Forget));
    }
}

pub(super) fn estate(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Your inheritance key, split into cards for people you trust. Any few of them together can claim your private funds for the people in your Legacy plan, once you have been inactive for its full period.",
    );
    let mut review = if snap.estate.made.is_empty() {
        make_card(ui, pal, snap, st)
    } else {
        hand_over(ui, pal, snap, ctrl, st);
        None
    };
    if let Some(r) = heir_card(ui, pal, snap, ctrl, st) {
        review = Some(r);
    }
    review
}

fn make_card(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let mut review = None;
    let f = &mut st.estate;
    widgets::group_header(ui, pal, "Make estate cards");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        // Hick's law: two presets cover nearly everyone; the steppers are for the rest.
        ui.horizontal_wrapped(|ui| {
            for (k, n, label) in [(2u8, 3u8, "2 of 3"), (3, 5, "3 of 5")] {
                if widgets::chip(ui, pal, label, f.threshold == k && f.total == n).clicked() {
                    f.threshold = k;
                    f.total = n;
                }
            }
        });
        stepper(ui, pal, "Cards", &mut f.total, f.threshold, 16);
        let total = f.total;
        stepper(ui, pal, "Needed to open", &mut f.threshold, 2, total);
        widgets::label(ui, pal, "A letter to your heirs (optional)");
        pal.well().show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut f.letter)
                    .frame(false)
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .hint_text("Who to call, where the papers are"),
            );
        });
        let too_long = f.letter.trim().len() > MAX_ESTATE_LETTER_BYTES;
        if too_long {
            widgets::error(
                ui,
                pal,
                &format!("The letter can be up to {MAX_ESTATE_LETTER_BYTES} characters."),
            );
        }
        let legacy = &snap.legacy;
        let no_plan = legacy.synced && !legacy.status.has_policy;
        if no_plan {
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                "Save a Legacy plan first, under Legacy. The cards claim through it: without one they open nothing that can be paid out.",
            );
        }
        let (label, can) = if no_plan {
            ("Save a Legacy plan first", false)
        } else if too_long {
            ("Shorten the letter", false)
        } else if snap.busy.is_some() {
            ("Please wait…", false)
        } else {
            ("Review", true)
        };
        if widgets::primary(ui, pal, label, can).clicked() {
            review = Some(make_review(f));
        }
    });
    review
}

fn stepper(ui: &mut Ui, pal: &Palette, label: &str, value: &mut u8, min: u8, max: u8) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!("{label}: {value}"))
                .size(SUBHEAD)
                .color(pal.text),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if widgets::pill(ui, pal, "+").clicked() && *value < max {
                *value += 1;
            }
            if widgets::pill(ui, pal, "-").clicked() && *value > min {
                *value -= 1;
            }
        });
    });
}

fn make_review(f: &Form) -> Review {
    let (k, n) = (f.threshold, f.total);
    let letter = f.letter.trim().to_owned();
    Review::new(
        "You're making estate cards",
        "Make cards",
        cmd(EstateCommand::Make {
            threshold: k,
            total: n,
            letter: letter.clone(),
        }),
    )
    .hero(format!("{k} of {n}"))
    .summary(format!(
        "Your inheritance key is split into {n} cards. Any {k} of them together open it."
    ))
    .detail("One card alone shows nothing: no address, no balance, no key.")
    .line("Cards", n.to_string())
    .line("Needed to open", k.to_string())
    .line(
        "Letter",
        if letter.is_empty() {
            "None"
        } else {
            "Sealed inside"
        },
    )
    .line("Kept on this phone", "No")
    // Said plainly, as the brief and the core module both require: this is the seal's limit.
    .warn(format!(
        "Any {k} card holders who put their cards together can see your private payments from that moment on, even while you are alive. They can never spend or move anything."
    ))
    .warn("Give each card to a different person, and ask them to keep it private until you have died.")
}

/// Shows the cards one at a time, each with a "Handed over" tick.
fn hand_over(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let made = &snap.estate.made;
    let f = &mut st.estate;
    if f.handed.len() != made.len() {
        f.handed = vec![false; made.len()];
        f.card = 0;
        f.part = 0;
    }
    let f_card = f.card.min(made.len() - 1);
    let c: &MadeCard = &made[f_card];
    let done = f.handed.iter().filter(|h| **h).count();
    widgets::group_header(ui, pal, "Hand over the cards");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::note(
            ui,
            pal,
            &format!(
                "{done} of {} handed over. The cards are not kept on this phone: leaving this screen clears them.",
                made.len()
            ),
        );
        widgets::card_title(
            ui,
            pal,
            &format!("Card {} of {} (any {} open it)", c.index, c.total, c.threshold),
        );
        widgets::kv(
            ui,
            pal,
            "Estate",
            RichText::new(c.estate_id.clone()).monospace(),
        );
        let parts = c.parts.len().max(1);
        let part = f.part.min(parts - 1);
        if let Some(text) = c.parts.get(part) {
            let qr = QrCode::encode_str(text).ok();
            ui.vertical_centered(|ui| widgets::qr(ui, qr.as_ref(), 240.0, pal.border));
        }
        if parts > 1 {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Part {} of {parts}: scan them all", part + 1))
                        .size(CAPTION)
                        .color(pal.text_muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::pill(ui, pal, "Next part").clicked() {
                        f.part = (part + 1) % parts;
                    }
                });
            });
        }
        if widgets::pill_icon(ui, pal, xcr_ui::Icon::Copy, "Copy card as text").clicked() {
            ui.ctx().copy_text(c.printable.clone());
        }
        let mut ticked = f.handed[f_card];
        if widgets::switch_row(
            ui,
            pal,
            "Handed over",
            "Tick once its keeper has it",
            &mut ticked,
        ) {
            f.handed[f_card] = ticked;
            // On to the next card still to hand over (recognition over recall: the person
            // never has to remember which card is next).
            if ticked && let Some(next) = f.handed.iter().position(|h| !*h) {
                f.card = next;
                f.part = 0;
            }
        }
        ui.horizontal(|ui| {
            if widgets::pill(ui, pal, "Previous card").clicked() {
                f.card = (f_card + made.len() - 1) % made.len();
                f.part = 0;
            }
            if widgets::pill(ui, pal, "Next card").clicked() {
                f.card = (f_card + 1) % made.len();
                f.part = 0;
            }
        });
        let all = done == made.len();
        // Calm completion, no celebration: a safe habit finished.
        if all {
            widgets::ok_line(
                ui,
                pal,
                "Every card has a keeper. Tell them to keep it private until it's needed.",
            );
        }
        let label = if all { "Done" } else { "Clear the cards" };
        if widgets::secondary(ui, pal, label).clicked() {
            ctrl.send(cmd(EstateCommand::Forget));
        }
    });
}

/// Where the estate stands, and whether the heirs can claim now. The network tells the heirs
/// only whether the plan is final ([`EstateStage::NotFinalized`] or
/// [`EstateStage::Finalized`]); the other stages are the owner's own view of their plan and say
/// what the network does next by itself.
fn stage_text(stage: EstateStage) -> (String, bool) {
    match stage {
        EstateStage::NoPlan => (
            String::from(
                "This account has no Legacy plan, so the cards can't claim anything. The owner may have removed it.",
            ),
            false,
        ),
        EstateStage::NotFinalized => (
            String::from(
                "The owner's plan isn't final yet, or there is none. While the owner may be alive, the network tells nobody else more. If they have died, the network begins the claim once they have been inactive for their plan's full period and makes the plan final after a grace period, when they could still stop it. Check again later.",
            ),
            false,
        ),
        EstateStage::OwnerActive { epochs_left } => (
            format!(
                "The owner has been active recently. If they stay inactive, the network begins a claim in {}.",
                time_left_label(epochs_secs(epochs_left))
            ),
            false,
        ),
        EstateStage::ClaimCanBegin => (
            String::from(
                "The owner has been inactive for their plan's full period. The network begins the claim within a minute.",
            ),
            false,
        ),
        EstateStage::InGrace { epochs_left } => (
            format!(
                "A claim has begun. The owner can still stop it for {}; after that the network makes the plan final.",
                time_left_label(epochs_secs(epochs_left))
            ),
            false,
        ),
        EstateStage::CanFinalize => (
            String::from(
                "The grace period has passed. The network makes the plan final within a minute. Check again then.",
            ),
            false,
        ),
        EstateStage::Finalized { .. } => (
            String::from(
                "The plan is final, and the network has paid out the owner's public balance to the people in it. Anything still in their private funds can be paid out now.",
            ),
            true,
        ),
    }
}

/// Letters come from a card someone pasted: shown as plain text, without control characters.
fn plain(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect()
}

fn heir_card(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let v = &snap.estate;
    let mut review = None;
    widgets::group_header(ui, pal, "Claim an estate");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::note(
            ui,
            pal,
            "When someone who gave out estate cards has died, their card keepers bring enough cards together here, one at a time.",
        );
        if let (Some(k), Some(first)) = (v.threshold(), v.cards.first()) {
            widgets::kv(
                ui,
                pal,
                "Estate",
                RichText::new(first.estate_id_hex()).monospace(),
            );
            let have = v.cards.len().min(k);
            let line = match v.still_needed() {
                Some(0) | None => format!("{have} of {k} cards: enough"),
                Some(more) => format!("{have} of {k} cards: add {more} more"),
            };
            widgets::ok_line(ui, pal, &line);
        }
        if let Some((have, of)) = v.partial {
            widgets::note(
                ui,
                pal,
                &format!("{have} of {of} parts of the next card are in. Add the rest."),
            );
        }
        if v.opened.is_none() {
            let paste = widgets::field_with_action(
                ui,
                pal,
                "A card, or some of its parts",
                &mut st.estate.input,
                "Starts with xcrestate1_ (or scan it with Scan)",
                Some("Paste"),
            )
            .1;
            if paste {
                st.paste = Some(PasteField::EstateCard);
            }
            let text = st.estate.input.trim().to_owned();
            let (label, can) = if text.is_empty() {
                ("Paste or scan a card", false)
            } else if snap.busy.is_some() {
                ("Please wait…", false)
            } else {
                ("Add card", true)
            };
            if widgets::primary(ui, pal, label, can).clicked() {
                st.estate.input.clear();
                st.estate.forgot = false;
                ctrl.send(cmd(EstateCommand::AddCards(text)));
            }
        }
        if let Some(o) = &v.opened {
            widgets::row_divider(ui, pal, 0.0);
            widgets::kv(ui, pal, "Their account", o.owner.short_hex());
            if !o.letter.is_empty() {
                widgets::label(ui, pal, "Their letter");
                pal.well().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(egui::Label::new(RichText::new(plain(&o.letter)).color(pal.text)).wrap());
                });
            }
            match v.stage {
                None => widgets::note(ui, pal, "Asking the network where the estate stands…"),
                Some(stage) => {
                    let (text, can_claim) = stage_text(stage);
                    if can_claim {
                        widgets::callout(ui, pal, Tone::Info, &text);
                    } else {
                        widgets::note(ui, pal, &text);
                    }
                    if can_claim
                        && widgets::primary(ui, pal, "Review the claim", snap.busy.is_none())
                            .clicked()
                    {
                        review = Some(claim_review());
                    }
                }
            }
            if let Some(said) = &v.claimed {
                widgets::ok_line(ui, pal, said);
            }
            if widgets::pill(ui, pal, "Check again").clicked() {
                ctrl.send(cmd(EstateCommand::Stage));
            }
        }
        if holds_cards(v) && widgets::pill(ui, pal, "Clear the cards").clicked() {
            ctrl.send(cmd(EstateCommand::Forget));
        }
    });
    review
}

/// The claim is offered only once the plan is final: the network paid the public balance out
/// then, so what the heirs sign for is the private funds.
fn claim_review() -> Review {
    Review::new(
        "You're claiming an estate",
        "Claim",
        cmd(EstateCommand::Claim),
    )
    .summary(
        "What is left in the owner's private funds is paid out to the people in their Legacy plan.",
    )
    .detail("The network already paid out their public balance when the plan became final.")
    .line("Paid to", "The people in the owner's plan")
    .line("Network fees", "Paid from the estate")
    .warn("This can't be undone. You receive something only if the owner named you in their plan.")
}

impl State {
    /// A scanned or pasted estate card opens the estate screen with it filled in. True if it
    /// was one.
    pub fn accept_code(&mut self, text: &str) -> bool {
        let t = text.trim();
        if !t.starts_with(ESTATE_CARD_PREFIX) {
            return false;
        }
        self.section = super::Section::Estate;
        if !self.estate.input.trim().is_empty() {
            self.estate.input.push('\n');
        }
        self.estate.input.push_str(t);
        true
    }
}
