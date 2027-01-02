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

//! Estate cards, beside the Legacy plan: the owner splits their inheritance key into `K`-of-`N`
//! cards for people they trust, and an heir brings `K` cards together to claim through the
//! owner's Legacy plan once the network allows it.
//!
//! Cards are kept in memory only, while Security and recovery shows them: leaving the screen
//! or locking the wallet forgets them ([`forget_unless_shown`], and the backend on lock).
//!
//! Says what Credits Mobile's Estate screen says (`xcr-mobile`, `ui/safety/estate.rs`).

use std::sync::mpsc::Sender;

use eframe::egui;
use xcr_sdk::QrCode;
use xcr_sdk::estate_seal::MAX_ESTATE_LETTER_BYTES;
use xcr_ui::{Banner, Button, Icon, TextField, Theme, Tone, space};
use xcr_wallet::cancellable::time_left_label;
use xcr_wallet::estate_seal::EstateStage;

use crate::backend::estate::{EstateCommand, EstateView, MadeCard, epochs_secs};
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::theme_qr::draw_qr_code;

use super::shield_card::{act, chip};

/// What the owner and the heir are typing, and which card is being handed over.
pub struct EstateForm {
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
    /// The QR code on screen, for the text it shows.
    qr: Option<(String, QrCode)>,
}

impl Default for EstateForm {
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
            qr: None,
        }
    }
}

impl EstateForm {
    /// Drops what was typed and shown: on lock.
    pub fn scrub(&mut self) {
        self.input.clear();
        self.letter.clear();
        self.qr = None;
        self.handed.clear();
    }
}

fn cmd(c: EstateCommand) -> UserCommand {
    UserCommand::Estate(c)
}

fn holds_cards(v: &EstateView) -> bool {
    !v.made.is_empty() || !v.cards.is_empty() || !v.loose_parts.is_empty()
}

/// Cards are kept only while the estate card is on screen: called every frame, it forgets them
/// once the person has left Security and recovery (`shown` is false).
pub fn forget_unless_shown(
    snap: &UiSnapshot,
    shown: bool,
    tx: &Sender<UserCommand>,
    f: &mut EstateForm,
) {
    if !holds_cards(&snap.estate) {
        f.forgot = false;
        f.handed.clear();
        f.qr = None;
        return;
    }
    if !shown && !f.forgot {
        f.forgot = true;
        f.input.clear();
        f.qr = None;
        let _ = tx.send(cmd(EstateCommand::Forget));
    }
}

pub(super) fn estate_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    f: &mut EstateForm,
    tx: &Sender<UserCommand>,
) {
    kit::card(ui, th, "Estate cards", |ui| {
        kit::para(
            ui,
            th,
            "Your inheritance key, split into cards for people you trust. Any few of them together can claim your private funds for the people in your Legacy plan, once you have been inactive for its full period.",
        );
        ui.add_space(space::XS);
        // The owner's side and the heir's side next to each other on a wide window: they are
        // separate jobs, and an heir should not have to scroll past the owner's form.
        kit::split(
            ui,
            f,
            |ui, f| {
                if snap.estate.made.is_empty() {
                    make(ui, snap, th, f);
                } else {
                    hand_over(ui, snap, th, f, tx);
                }
            },
            |ui, f| heir(ui, snap, th, f, tx),
        );
    });
}

fn make(ui: &mut egui::Ui, snap: &UiSnapshot, th: &Theme, f: &mut EstateForm) {
    kit::subheading(ui, th, "Make estate cards");
    // Hick's law: two presets cover nearly everyone; the steppers are for the rest.
    ui.horizontal_wrapped(|ui| {
        for (k, n, label) in [(2u8, 3u8, "2 of 3"), (3, 5, "3 of 5")] {
            if chip(ui, label, f.threshold == k && f.total == n) {
                f.threshold = k;
                f.total = n;
            }
        }
    });
    stepper(
        ui,
        th,
        "Cards",
        &mut f.total,
        (f.threshold, 16),
        ("Fewer cards", "More cards"),
    );
    let total = f.total;
    stepper(
        ui,
        th,
        "Needed to open",
        &mut f.threshold,
        (2, total),
        ("Fewer needed to open", "More needed to open"),
    );
    ui.label(
        xcr_ui::TextRole::Subhead
            .text("A letter to your heirs (optional)")
            .color(th.pal.text_muted),
    );
    th.pal.well().show(ui, |ui| {
        ui.add(
            kit::input_multiline(&mut f.letter)
                .frame(false)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .hint_text("Who to call, where the papers are"),
        );
    });
    let too_long = f.letter.trim().len() > MAX_ESTATE_LETTER_BYTES;
    if too_long {
        kit::status_line(
            ui,
            th,
            Tone::Danger,
            Icon::Warning,
            &format!("The letter can be up to {MAX_ESTATE_LETTER_BYTES} characters."),
        );
    }
    let no_plan = snap
        .legacy
        .owner_status
        .as_ref()
        .is_some_and(|s| !s.has_policy);
    if no_plan {
        let _ = Banner::warning("Save a Legacy plan first")
            .message("The cards claim through your Legacy plan, above: without one they open nothing that can be paid out.")
            .show(ui, th);
    }
    let blocked = if no_plan {
        Some("Save a Legacy plan first")
    } else if too_long {
        Some("Shorten the letter")
    } else {
        None
    };
    if act(ui, th, Button::primary("Review"), blocked) {
        review::request(ui.ctx(), make_review(f));
    }
}

/// A label on the left and its number with − and + on the right, each step a full 32-pixel
/// target (`kit::stepper`).
fn stepper(
    ui: &mut egui::Ui,
    th: &Theme,
    label: &str,
    value: &mut u8,
    range: (u8, u8),
    (fewer, more): (&str, &str),
) {
    ui.horizontal(|ui| {
        ui.label(xcr_ui::TextRole::Subhead.text(label).color(th.pal.text));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            kit::stepper(ui, th, value, range, fewer, more);
        });
    });
}

fn make_review(f: &EstateForm) -> Review {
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
    .line("Kept on this computer", "No")
    // Said plainly, as core's module says: this is the seal's limit.
    .warn(format!(
        "Any {k} card holders who put their cards together can see your private payments from that moment on, even while you are alive. They can never spend or move anything."
    ))
    .warn("Give each card to a different person, and ask them to keep it private until you have died.")
}

/// Shows the cards one at a time, each with a "Handed over" tick.
fn hand_over(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    f: &mut EstateForm,
    tx: &Sender<UserCommand>,
) {
    let made = &snap.estate.made;
    if f.handed.len() != made.len() {
        f.handed = vec![false; made.len()];
        f.card = 0;
        f.part = 0;
    }
    let at = f.card.min(made.len() - 1);
    let c: &MadeCard = &made[at];
    let done = f.handed.iter().filter(|h| **h).count();
    kit::subheading(ui, th, "Hand over the cards");
    kit::note(
        ui,
        th,
        &format!(
            "{done} of {} handed over. The cards are not kept on this computer: leaving this screen clears them.",
            made.len()
        ),
    );
    kit::subheading(
        ui,
        th,
        &format!(
            "Card {} of {} (any {} open it)",
            c.index, c.total, c.threshold
        ),
    );
    kit::kv(ui, th, "Estate", &c.estate_id);
    let parts = c.parts.len().max(1);
    let part = f.part.min(parts - 1);
    if let Some(text) = c.parts.get(part) {
        if f.qr.as_ref().is_none_or(|(s, _)| s != text) {
            f.qr = QrCode::encode_str(text).ok().map(|q| (text.clone(), q));
        }
        ui.vertical_centered(|ui| {
            draw_qr_code(ui, f.qr.as_ref().map(|(_, q)| q), 220.0, th.pal.border);
        });
    }
    kit::button_row(ui, |ui| {
        if parts > 1 {
            ui.label(
                xcr_ui::TextRole::Caption
                    .text(format!("Part {} of {parts}: scan them all", part + 1))
                    .color(th.pal.text_muted),
            );
            if kit::tertiary(ui, th, "Next part").clicked() {
                f.part = (part + 1) % parts;
            }
        }
        if kit::secondary(ui, th, Icon::Copy, "Copy card as text").clicked() {
            ui.ctx().copy_text(c.printable.clone());
        }
    });
    let mut ticked = f.handed[at];
    if kit::toggle_row(
        ui,
        th,
        &mut ticked,
        "Handed over",
        "Tick once its keeper has it",
    )
    .changed()
    {
        f.handed[at] = ticked;
        // On to the next card still to hand over (recognition over recall: the person never
        // has to remember which card is next).
        if ticked && let Some(next) = f.handed.iter().position(|h| !*h) {
            f.card = next;
            f.part = 0;
        }
    }
    kit::button_row(ui, |ui| {
        if kit::tertiary(ui, th, "Previous card").clicked() {
            f.card = (at + made.len() - 1) % made.len();
            f.part = 0;
        }
        if kit::tertiary(ui, th, "Next card").clicked() {
            f.card = (at + 1) % made.len();
            f.part = 0;
        }
    });
    let all = done == made.len();
    // Calm completion, no celebration: a safe habit finished.
    if all {
        kit::status_line(
            ui,
            th,
            Tone::Success,
            Icon::Check,
            "Every card has a keeper. Tell them to keep it private until it's needed.",
        );
    }
    let label = if all { "Done" } else { "Clear the cards" };
    if Button::secondary(label).show(ui, th).clicked() {
        let _ = tx.send(cmd(EstateCommand::Forget));
    }
}

pub(super) fn stage_text(stage: EstateStage) -> (String, bool) {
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
                "The owner has been active recently. A claim can begin in {} if they stay inactive.",
                time_left_label(epochs_secs(epochs_left))
            ),
            false,
        ),
        EstateStage::ClaimCanBegin => (
            String::from(
                "The owner has been inactive for their plan's full period. A claim can begin now.",
            ),
            true,
        ),
        EstateStage::InGrace { epochs_left } => (
            format!(
                "A claim has begun. The owner can still stop it for {}; after that it can be paid out.",
                time_left_label(epochs_secs(epochs_left))
            ),
            false,
        ),
        EstateStage::CanFinalize => (
            String::from("The grace period has passed. The estate can be paid out now."),
            true,
        ),
        EstateStage::Finalized { .. } => (
            String::from(
                "The plan is final. Anything still in the owner's private funds can be paid out.",
            ),
            true,
        ),
    }
}

/// The owner's letter comes from a card someone pasted: plain text, line breaks kept, nothing
/// that hides or reorders the text around it, each line made safe as any other such text.
pub(super) fn plain_letter(text: &str) -> String {
    text.lines()
        .map(|l| crate::untrusted::shown(l, 400))
        .collect::<Vec<_>>()
        .join("\n")
}

fn heir(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    f: &mut EstateForm,
    tx: &Sender<UserCommand>,
) {
    let v = &snap.estate;
    kit::subheading(ui, th, "Claim an estate");
    kit::note(
        ui,
        th,
        "When someone who gave out estate cards has died, their card keepers bring enough cards together here, one at a time.",
    );
    if let (Some(k), Some(first)) = (v.threshold(), v.cards.first()) {
        kit::kv(ui, th, "Estate", &first.estate_id_hex());
        let have = v.cards.len().min(k);
        let line = match v.still_needed() {
            Some(0) | None => format!("{have} of {k} cards: enough"),
            Some(more) => format!("{have} of {k} cards: add {more} more"),
        };
        kit::status_line(ui, th, Tone::Info, Icon::Info, &line);
    }
    if let Some((have, of)) = v.partial {
        kit::note(
            ui,
            th,
            &format!("{have} of {of} parts of the next card are in. Add the rest."),
        );
    }
    if v.opened.is_none() {
        TextField::new("A card, or some of its parts", &mut f.input)
            .hint("Starts with xcrestate1_")
            .mono()
            .show(ui, th);
        let text = f.input.trim().to_owned();
        let blocked = text.is_empty().then_some("Paste a card");
        if act(ui, th, Button::primary("Add card"), blocked) {
            f.input.clear();
            f.forgot = false;
            let _ = tx.send(cmd(EstateCommand::AddCards(text)));
        }
    }
    if let Some(o) = &v.opened {
        kit::divider(ui, th);
        kit::kv(ui, th, "Their account", &o.owner.short_hex());
        if !o.letter.is_empty() {
            ui.label(
                xcr_ui::TextRole::Subhead
                    .text("Their letter")
                    .color(th.pal.text_muted),
            );
            th.pal.well().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(
                    egui::Label::new(
                        xcr_ui::TextRole::Body
                            .text(plain_letter(&o.letter))
                            .color(th.pal.text),
                    )
                    .wrap(),
                );
            });
        }
        match v.stage {
            None => {
                kit::note(ui, th, "Asking the network where the estate stands…");
            }
            Some(stage) => {
                let (text, can_claim) = stage_text(stage);
                if can_claim {
                    let _ = Banner::info(&text).show(ui, th);
                    if Button::primary("Review the claim").show(ui, th).clicked() {
                        review::request(ui.ctx(), claim_review(stage));
                    }
                } else {
                    kit::note(ui, th, &text);
                }
            }
        }
        if let Some(said) = &v.claimed {
            kit::status_line(ui, th, Tone::Success, Icon::Check, said);
        }
        if kit::tertiary(ui, th, "Check again").clicked() {
            let _ = tx.send(cmd(EstateCommand::Stage));
        }
    }
    if holds_cards(v) && kit::tertiary(ui, th, "Clear the cards").clicked() {
        let _ = tx.send(cmd(EstateCommand::Forget));
    }
}

fn claim_review(stage: EstateStage) -> Review {
    let r = Review::new(
        "You're claiming an estate",
        "Claim",
        cmd(EstateCommand::Claim),
    );
    match stage {
        EstateStage::ClaimCanBegin => r
            .summary("The claim begins. Nothing is paid out yet.")
            .detail("The owner's grace period starts now: if they are alive, they can stop it.")
            .line("Paid to", "Nobody yet")
            .warn("Only start a claim when you know the owner has died. Starting one tells their wallet."),
        _ => r
            .summary("The estate is paid out to the people in the owner's Legacy plan.")
            .detail("Their public balance goes first, then their private funds.")
            .line("Paid to", "The people in the owner's plan")
            .line("Network fees", "Paid from the estate")
            .warn("This can't be undone. You receive something only if the owner named you in their plan."),
    }
}
