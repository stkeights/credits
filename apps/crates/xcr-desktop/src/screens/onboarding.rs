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

//! First run (create or restore, save the phrase, start earning) and the unlock screen. Both
//! sit centred on the canvas without the sidebar: there's nothing to navigate to yet.

use eframe::egui::{self, Align, Layout, RichText, Vec2};
use xcr_ui::{Banner, Button, Icon, TextField, TextRole, Theme, Tone, space};

use crate::backend::{UserCommand, mainnet_opens_text};
use crate::kit;
use crate::shell::Cx;

/// What the setup steps remember.
pub struct OnboardingUi {
    step: u8,
    restore: usize,
    password: String,
    /// The password typed a second time; it is hidden while typed.
    password_again: String,
    words: String,
    enable_earning: bool,
    arm_mainnet: bool,
    gift_code: String,
    copied_card: bool,
    unlock_password: String,
    /// The check of the written words, once the person says they saved them.
    check: super::phrase_check::PhraseCheck,
    /// The words, fetched once for the phrase step and forgotten when setup moves on.
    phrase: super::phrase_check::HeldPhrase,
    /// Restoring from a metal plate or a damaged phrase.
    pub(crate) recover: super::recover::RecoverUi,
}

impl Default for OnboardingUi {
    fn default() -> Self {
        Self {
            step: 1,
            restore: 0,
            password: String::new(),
            password_again: String::new(),
            words: String::new(),
            enable_earning: true,
            arm_mainnet: true,
            gift_code: String::new(),
            copied_card: false,
            unlock_password: String::new(),
            check: Default::default(),
            phrase: Default::default(),
            recover: Default::default(),
        }
    }
}

impl OnboardingUi {
    /// Opens Restore on typing in a metal plate, or on fixing a phrase from `typed` (tests).
    #[cfg(test)]
    pub(crate) fn open_recover(&mut self, plate: bool, typed: &str) {
        self.restore = 1;
        if plate {
            self.recover.open_plate(None);
        } else {
            self.recover.open_phrase(typed);
        }
    }

    /// The words in the restore box (tests).
    #[cfg(test)]
    pub(crate) fn words(&self) -> &str {
        &self.words
    }
}

/// Setup while there's no wallet (or it isn't finished), the unlock card while it's locked.
pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut OnboardingUi) {
    let th = cx.th;
    let snap = cx.snap;
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let w = 520.0_f32.min(ui.available_width() - 2.0 * space::XL);
            ui.add_space(((ui.available_height() - 560.0) / 3.0).max(space::XXL));
            ui.vertical_centered(|ui| {
                ui.allocate_ui_with_layout(Vec2::new(w, 0.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(w);
                    brand(ui, &th);
                    ui.add_space(space::LG);
                    let card = th.pal.sheet().inner_margin(egui::Margin::same(space::XL as i8));
                    card.show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if !snap.initialized || !snap.onboarding_done {
                            let step = if snap.initialized { st.step.max(2) } else { 1 };
                            steps(ui, &th, step);
                            match step {
                                1 => create(ui, cx, st),
                                2 => phrase(ui, cx, st),
                                _ => earning(ui, cx, st),
                            }
                            // The words are held only while the phrase step is on screen.
                            if !snap.initialized || st.step.max(2) != 2 {
                                st.check.scrub();
                                st.phrase.forget();
                            }
                        } else {
                            // Nothing typed while restoring outlives a lock.
                            if st.recover.is_open() || st.recover.holds_input() {
                                st.recover.scrub();
                            }
                            st.check.scrub();
                            st.phrase.forget();
                            ui.label(TextRole::Title2.text("Unlock your wallet").color(th.pal.text));
                            kit::para(
                                ui,
                                &th,
                                "Your computer keeps earning while the wallet is locked. Unlock it to send, trade or change your savings.",
                            );
                            ui.add_space(space::MD);
                            if unlock_form(ui, &th, &mut st.unlock_password) {
                                cx.send(UserCommand::UnlockWallet {
                                    password: std::mem::take(&mut st.unlock_password),
                                });
                            }
                        }
                    });
                });
            });
            ui.add_space(space::XXL);
        });
}

/// The Credits mark and name.
fn brand(ui: &mut egui::Ui, th: &Theme) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(40.0), egui::Sense::hover());
        xcr_ui::paint_mark(ui.painter(), r);
        ui.label(TextRole::Title2.text("Credits").color(th.pal.text));
    });
}

/// "Step 2 of 3" and three bars.
fn steps(ui: &mut egui::Ui, th: &Theme, step: u8) {
    let pal = &th.pal;
    ui.label(
        TextRole::Caption
            .text(format!("Step {step} of 3"))
            .color(pal.text_muted),
    );
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 4.0), egui::Sense::hover());
    let gap = space::XS;
    let seg = (r.width() - 2.0 * gap) / 3.0;
    for i in 0..3u8 {
        let x = r.left() + f32::from(i) * (seg + gap);
        let rr = egui::Rect::from_min_size(egui::pos2(x, r.top()), Vec2::new(seg, 4.0));
        let c = if i < step {
            pal.primary
        } else {
            pal.surface_sunken
        };
        ui.painter().rect_filled(rr, egui::CornerRadius::same(2), c);
    }
    ui.add_space(space::MD);
}

fn create(ui: &mut egui::Ui, cx: &mut Cx, st: &mut OnboardingUi) {
    let th = cx.th;
    let pal = th.pal;
    if st.restore == 1 && st.recover.is_open() {
        let network = cx.snap.active_mode.network();
        if let Some(words) = super::recover::show(ui, &th, network, &mut st.recover) {
            crate::recovery::scrub(&mut st.words);
            st.words = words;
        }
        return;
    }
    // A whole plate code pasted into the words box belongs to the plate.
    if st.restore == 1
        && st
            .words
            .trim_start()
            .starts_with(xcr_sdk::CENTURY_BACKUP_URI_PREFIX)
    {
        let mut code = std::mem::take(&mut st.words);
        st.recover.open_plate(Some(&code));
        crate::recovery::scrub(&mut code);
        return;
    }
    ui.label(TextRole::Title2.text("Set up your wallet").color(pal.text));
    kit::para(
        ui,
        &th,
        "Your wallet lives on this computer. No email, phone number or ID.",
    );
    ui.add_space(space::MD);
    xcr_ui::SegmentedControl::new(
        &mut st.restore,
        &["Create a new wallet", "Restore from 24 words"],
    )
    .full_width()
    .show(ui, &th);
    ui.add_space(space::MD);
    let restoring = st.restore == 1;
    let word_count = st.words.split_whitespace().count();
    if restoring {
        ui.label(
            TextRole::Caption
                .text("Your 24 recovery words")
                .color(pal.text_muted),
        );
        pal.well().show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut st.words)
                    .frame(false)
                    .font(xcr_ui::mono(14.0))
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .hint_text(RichText::new("word1 word2 word3 …").color(pal.text_faint)),
            );
        });
        kit::note(
            ui,
            &th,
            &format!("{word_count} of 24 words. Separate them with spaces; pasting is fine."),
        );
        if let Some(from) = st.recover.came_from {
            kit::status_line(ui, &th, Tone::Success, Icon::Confirmed, from);
        }
        // Recognition over recall: the ways round a damaged backup are offered where the
        // person gets stuck, not in a help page.
        ui.add_space(space::XS);
        super::recover::entry(ui, &th, &mut st.recover, &st.words);
        ui.add_space(space::SM);
    }
    // The same guidance as Security's password card (NIST SP 800-63B: length only, paste
    // welcome). The password stays optional, as the checkup can add one later; the second
    // field and the banner appear once one is being typed (progressive disclosure).
    let helper = format!(
        "Locks the wallet on this computer; leave it blank to open without one. {}",
        super::password::length_guidance()
    );
    let field = TextField::new("Password (optional)", &mut st.password)
        .password()
        .hint("Leave blank to open without one")
        .helper(&helper)
        .show(ui, &th);
    let mut enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    if st.password.is_empty() {
        crate::recovery::scrub(&mut st.password_again);
    } else {
        let again = super::password::confirm_new(ui, &th, &st.password, &mut st.password_again);
        enter |= again.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    }
    ui.add_space(space::LG);
    let blocked = if restoring && word_count != 24 {
        Some("Enter all 24 words")
    } else if st.password.is_empty() {
        None
    } else {
        super::password::new_blocked(&st.password, &st.password_again)
    };
    let label = if restoring {
        "Restore my wallet"
    } else {
        "Create my wallet"
    };
    let clicked = Button::primary(label)
        .blocked(blocked)
        .full_width()
        .show(ui, &th)
        .clicked();
    if (clicked || enter) && blocked.is_none() {
        let pw = std::mem::take(&mut st.password);
        crate::recovery::scrub(&mut st.password_again);
        let rw = std::mem::take(&mut st.words);
        cx.send(UserCommand::CreateOrSetupWallet {
            password: (!pw.is_empty()).then_some(pw),
            recovery_words: restoring.then_some(rw),
        });
        st.step = 2;
    }
}

fn phrase(ui: &mut egui::Ui, cx: &mut Cx, st: &mut OnboardingUi) {
    let th = cx.th;
    let pal = th.pal;
    if st.check.active() {
        check_copy(ui, cx, st);
        return;
    }
    ui.label(
        TextRole::Title2
            .text("Save your recovery phrase")
            .color(pal.text),
    );
    kit::para(
        ui,
        &th,
        "These 24 words are your wallet. Write them down on paper or store them in an offline password manager. Anyone who has them can spend your money; nobody, including Credits, can restore them for you.",
    );
    ui.add_space(space::MD);
    let mut copied_card = st.copied_card;
    match st.phrase.get(cx) {
        Some((words, card)) => {
            word_grid(ui, &th, words);
            ui.add_space(space::SM);
            kit::button_row(ui, |ui| {
                if kit::secondary(ui, &th, Icon::Copy, "Copy words").clicked() {
                    ui.ctx().copy_text(words.clone());
                }
                if kit::secondary(ui, &th, Icon::Copy, "Copy printable card").clicked() {
                    ui.ctx().copy_text(card.clone());
                    copied_card = true;
                }
            });
            if st.copied_card {
                kit::status_line(
                    ui,
                    &th,
                    Tone::Success,
                    Icon::Check,
                    "Copied the recovery card. Paste it into offline storage or print it, then clear your clipboard.",
                );
            }
        }
        None => {
            let _ = Banner::info("Your words appear once the wallet is ready")
                .message("This takes a moment after creating it.")
                .show(ui, &th);
        }
    }
    st.copied_card = copied_card;
    ui.add_space(space::LG);
    let words = st.phrase.get(cx).map(|(w, _)| w);
    // Saying the words are saved starts a short check of the written copy; only a finished
    // check is recorded, never the click alone (`backend/phrase_check.rs`).
    if Button::primary("I've saved my words")
        .blocked(words.is_none().then_some("Your words aren't ready yet"))
        .full_width()
        .show(ui, &th)
        .clicked()
        && let Some(words) = words
    {
        let list: Vec<&str> = words.split_whitespace().collect();
        st.check.start(&list, super::phrase_check::random_index);
    }
}

/// Three of the words, each picked from four, with the words hidden: recognition, not recall
/// (WCAG 2.2, 3.3.8). Checking later is a calm choice, not a failure: the checkup shows "Not
/// yet" until it is done on Security and recovery.
fn check_copy(ui: &mut egui::Ui, cx: &mut Cx, st: &mut OnboardingUi) {
    let th = cx.th;
    ui.label(
        TextRole::Title2
            .text("Check your written copy")
            .color(th.pal.text),
    );
    kit::para(
        ui,
        &th,
        "With your copy beside you, pick each word it asks for. This makes sure the paper can restore this wallet.",
    );
    ui.add_space(space::MD);
    let Some((words, _)) = st.phrase.get(cx) else {
        st.check.scrub();
        return;
    };
    let list: Vec<&str> = words.split_whitespace().collect();
    if super::phrase_check::ask(ui, cx, &mut st.check, &list) {
        st.step = 3;
        return;
    }
    ui.add_space(space::LG);
    kit::button_row(ui, |ui| {
        if kit::tertiary(ui, &th, "Show the words again").clicked() {
            st.check.scrub();
        }
        if kit::tertiary(ui, &th, "Check it later")
            .on_hover_text("Any time on Security and recovery, Checkup.")
            .clicked()
        {
            st.check.scrub();
            st.step = 3;
        }
    });
}

/// The 24 words, numbered, in four columns.
pub fn word_grid(ui: &mut egui::Ui, th: &Theme, words: &str) {
    let pal = &th.pal;
    let list: Vec<&str> = words.split_whitespace().collect();
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::Grid::new("recovery_words")
            .num_columns(4)
            .spacing(Vec2::new(space::MD, space::XS))
            .show(ui, |ui| {
                for (i, w) in list.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(
                            TextRole::Caption
                                .text(format!("{:>2}", i + 1))
                                .color(pal.text_faint),
                        );
                        ui.label(RichText::new(*w).font(xcr_ui::mono(14.0)).color(pal.text));
                    });
                    if i % 4 == 3 {
                        ui.end_row();
                    }
                }
            });
    });
}

fn earning(ui: &mut egui::Ui, cx: &mut Cx, st: &mut OnboardingUi) {
    let th = cx.th;
    let pal = th.pal;
    ui.label(TextRole::Title2.text("Start earning").color(pal.text));
    kit::para(
        ui,
        &th,
        "Every new XCR is earned by computers like yours, every 60 seconds. There was no premine.",
    );
    ui.add_space(space::MD);
    kit::toggle_row(
        ui,
        &th,
        &mut st.enable_earning,
        "Earn in the background",
        "Your computer helps run the network while Credits is open. You can pause it any time.",
    );
    ui.add_space(space::XS);
    kit::toggle_row(
        ui,
        &th,
        &mut st.arm_mainnet,
        "Move to mainnet when it opens",
        &format!(
            "{} Earning then moves to real XCR on its own.",
            mainnet_opens_text(cx.snap.seconds_to_mainnet)
        ),
    );
    ui.add_space(space::MD);
    TextField::new("Drop code from a friend (optional)", &mut st.gift_code)
        .hint("xcrdrop1_…")
        .mono()
        .show(ui, &th);
    ui.add_space(space::LG);
    if Button::primary("Open my wallet")
        .full_width()
        .show(ui, &th)
        .clicked()
    {
        cx.send(UserCommand::CompleteOnboarding {
            enable_earning: st.enable_earning,
            arm_mainnet: st.arm_mainnet,
        });
        if !st.gift_code.trim().is_empty() {
            cx.send(UserCommand::RedeemGiftOrHeldPayment {
                code_or_id: std::mem::take(&mut st.gift_code),
            });
        }
    }
}

/// The password field and Unlock button. Returns true when the user asks to unlock, by
/// clicking the button or pressing Enter in the field, with something typed. The field takes
/// keyboard focus as soon as it appears, so people can type straight away.
pub fn unlock_form(ui: &mut egui::Ui, th: &Theme, password: &mut String) -> bool {
    let field = TextField::new("Password", password).password().show(ui, th);
    // Check Enter before refocusing: pressing Enter makes the field give up focus, and grabbing
    // it back first would hide that it was ever pressed.
    let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    if !field.has_focus() && ui.memory(|m| m.focused().is_none()) {
        field.request_focus();
    }
    ui.add_space(space::MD);
    let blocked = password.is_empty().then_some("Enter your password");
    let clicked = Button::primary("Unlock")
        .icon(Icon::Unlock)
        .blocked(blocked)
        .full_width()
        .show(ui, th)
        .clicked();
    (clicked || enter) && !password.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{Key as KKey, Queryable};
    use xcr_ui::Palette;

    /// Renders the unlock form and counts how many times it asks to unlock.
    fn form() -> Harness<'static, (String, u32)> {
        Harness::new_ui_state(
            |ui, (pw, n): &mut (String, u32)| {
                if !kit::fonts_ready(ui.ctx()) {
                    return;
                }
                if unlock_form(ui, &kit::theme(&Palette::light()), pw) {
                    *n += 1;
                    pw.clear();
                }
            },
            (String::new(), 0),
        )
    }

    #[test]
    fn enter_after_typing_the_passcode_unlocks() {
        let mut h = form();
        h.run();
        h.get_by_role(egui::accesskit::Role::PasswordInput)
            .type_text("hunter22");
        h.run();
        assert_eq!(h.state().0, "hunter22", "typing didn't reach the field");
        h.get_by_role(egui::accesskit::Role::PasswordInput)
            .press_keys(&[KKey::Enter]);
        h.run();
        assert_eq!(h.state().1, 1, "Enter didn't unlock");
        assert!(h.state().0.is_empty(), "passcode wasn't cleared");
    }

    #[test]
    fn enter_with_an_empty_field_does_nothing() {
        let mut h = form();
        h.run();
        h.get_by_role(egui::accesskit::Role::PasswordInput)
            .press_keys(&[KKey::Enter]);
        h.run();
        assert_eq!(h.state().1, 0);
        assert!(h.query_by_label("Enter your password").is_some());
    }

    #[test]
    fn the_field_has_focus_without_clicking() {
        let mut h = form();
        h.run();
        h.run();
        assert!(
            h.get_by_role(egui::accesskit::Role::PasswordInput)
                .is_focused()
        );
    }

    /// A wallet's 24 words, for the phrase step.
    struct Words;

    const WORDS: [&str; 24] = [
        "apple", "brave", "cloud", "dance", "eagle", "flame", "grape", "house", "ivory", "jolly",
        "koala", "lemon", "mango", "noble", "ocean", "piano", "quilt", "river", "solar", "tiger",
        "urban", "vivid", "whale", "zebra",
    ];

    impl crate::shell::Secrets for Words {
        fn recovery_words(&self) -> Option<(String, String)> {
            Some((WORDS.join(" "), String::new()))
        }

        fn recovery_plate(&self) -> Option<String> {
            None
        }

        fn prove_ownership(&self, _challenge: &str) -> Option<Result<String, String>> {
            None
        }
    }

    struct Phrase {
        ui: OnboardingUi,
        snap: crate::backend::UiSnapshot,
        tx: std::sync::mpsc::Sender<UserCommand>,
        ready: bool,
    }

    /// The phrase step of a new wallet, and what it sends.
    fn phrase_step() -> (
        Harness<'static, Phrase>,
        std::sync::mpsc::Receiver<UserCommand>,
    ) {
        setup_at(
            OnboardingUi {
                step: 2,
                ..OnboardingUi::default()
            },
            true,
        )
    }

    /// Setup drawn from `ui`, with or without a wallet yet, and what it sends.
    fn setup_at(
        ui: OnboardingUi,
        initialized: bool,
    ) -> (
        Harness<'static, Phrase>,
        std::sync::mpsc::Receiver<UserCommand>,
    ) {
        let (tx, rx) = std::sync::mpsc::channel();
        let h = Harness::builder()
            .with_size(Vec2::new(900.0, 1000.0))
            .build_state(
                |ctx, s: &mut Phrase| {
                    if !s.ready {
                        crate::theme_qr::install_fonts(ctx);
                        s.ready = true;
                        ctx.request_repaint();
                        return;
                    }
                    let host = crate::shell::Host {
                        cmd_tx: &s.tx,
                        app_dir: std::path::Path::new("."),
                        secrets: &Words,
                    };
                    let mut cx = Cx {
                        th: kit::theme(&Palette::light()),
                        snap: &s.snap,
                        host: &host,
                        go: None,
                        ask_update: false,
                    };
                    egui::CentralPanel::default().show(ctx, |ui| show(ui, &mut cx, &mut s.ui));
                },
                Phrase {
                    ui,
                    snap: crate::backend::UiSnapshot {
                        initialized,
                        ..Default::default()
                    },
                    tx,
                    ready: false,
                },
            );
        (h, rx)
    }

    fn checked(rx: &std::sync::mpsc::Receiver<UserCommand>) -> bool {
        rx.try_iter()
            .any(|c| matches!(c, UserCommand::ConfirmPhraseChecked))
    }

    #[test]
    fn saved_words_are_recorded_only_after_the_three_word_check() {
        let (mut h, rx) = phrase_step();
        h.run();
        assert!(
            h.query_by_label("tiger").is_some(),
            "the words are shown first"
        );
        h.get_by_label("I've saved my words").click();
        h.run();
        assert!(!checked(&rx), "the click alone records nothing");
        assert_eq!(h.state().ui.step, 2);
        assert!(
            h.query_all_by_label_contains("which is word")
                .next()
                .is_some(),
            "a check follows"
        );
        // The words are hidden while it asks: only the four choices are on screen.
        let on_screen = WORDS
            .iter()
            .filter(|w| h.query_by_label(w).is_some())
            .count();
        assert_eq!(on_screen, 4, "only the choices show");
        for _ in 0..3 {
            let q = h
                .query_all_by_label_contains("which is word")
                .next()
                .and_then(|n| n.label().or_else(|| n.value()))
                .expect("a question");
            let n: usize = q
                .split("which is word ")
                .nth(1)
                .and_then(|r| r.split(' ').next())
                .and_then(|d| d.parse().ok())
                .expect("a word number");
            h.get_by_label(WORDS[n - 1]).click();
            h.run();
        }
        assert!(checked(&rx), "a finished check is recorded");
        assert_eq!(h.state().ui.step, 3, "and setup moves on");
    }

    #[test]
    fn checking_later_moves_on_without_recording_it() {
        let (mut h, rx) = phrase_step();
        h.run();
        h.get_by_label("I've saved my words").click();
        h.run();
        h.get_by_label("Check it later").click();
        h.run();
        assert_eq!(h.state().ui.step, 3);
        assert!(!checked(&rx), "nothing is recorded for a check not done");
    }

    fn type_password(h: &mut Harness<'static, Phrase>, nth: usize, text: &str) {
        h.query_all_by_role(egui::accesskit::Role::PasswordInput)
            .nth(nth)
            .expect("the field is there")
            .type_text(text);
        h.run();
    }

    fn created(rx: &std::sync::mpsc::Receiver<UserCommand>) -> Option<Option<String>> {
        rx.try_iter().find_map(|c| match c {
            UserCommand::CreateOrSetupWallet { password, .. } => Some(password),
            _ => None,
        })
    }

    #[test]
    fn a_new_wallet_password_follows_the_same_rules_as_the_password_card() {
        let (mut h, rx) = setup_at(OnboardingUi::default(), false);
        h.run();
        assert!(
            h.query_all_by_label_contains("Pasting from a password manager is fine")
                .next()
                .is_some()
        );
        // Blank is allowed: no second field, and the wallet opens without a password.
        assert_eq!(
            h.query_all_by_role(egui::accesskit::Role::PasswordInput)
                .count(),
            1
        );
        type_password(&mut h, 0, "hunter");
        assert!(h.query_by_label("2 more characters").is_some());
        h.get_by_label("Use at least 8 characters.").click();
        h.run();
        assert_eq!(created(&rx), None, "a short password makes nothing");
        type_password(&mut h, 0, "22");
        type_password(&mut h, 1, "hunter2");
        h.get_by_label("Type the new password the same way twice")
            .click();
        h.run();
        assert_eq!(created(&rx), None, "two different passwords make nothing");
        type_password(&mut h, 1, "2");
        assert!(h.query_by_label("These match").is_some());
        assert!(
            h.query_all_by_label("Nobody can recover this password")
                .next()
                .is_some()
        );
        h.get_by_label("Create my wallet").click();
        h.run();
        assert_eq!(created(&rx), Some(Some(String::from("hunter22"))));
        assert!(
            h.state().ui.password_again.is_empty(),
            "nothing typed stays"
        );
    }

    #[test]
    fn a_wallet_can_still_be_made_without_a_password() {
        let (mut h, rx) = setup_at(OnboardingUi::default(), false);
        h.run();
        h.get_by_label("Create my wallet").click();
        h.run();
        assert_eq!(created(&rx), Some(None));
    }
}
