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

//! Security and recovery (`docs/DESIGN.md` §7 and §9), in four parts:
//!
//! - **Checkup**: what is in place and what is left (`checkup.rs`), the recovery phrase and
//!   checking the written copy, the password on this computer (`password.rs`), moving away from
//!   an outdated wallet, and every safeguard listed by what it is for, one click from its card.
//! - **Everyday payments**: the scam shield and co-pilot, alerts, contacts with check words and
//!   budgets.
//! - **Savings and heirs**: the Legacy plan, estate cards, backup shares and the vault's quick
//!   controls.
//! - **Family and emergencies**: the people this wallet looks after, family accounts, the duress
//!   PIN and Silent SOS.
//!
//! Twelve cards on one long page asked people to scroll and scan them all (Hick's law); four
//! peers in a segmented control keep each page short, and the list of safeguards on Checkup
//! says where each one is, so nothing is hidden. What can't wait (an SOS from someone guarded,
//! a co-pilot's request, a Legacy claim) shows above every part.

use eframe::egui;
use xcr_ui::{Avatar, Banner, Button, Icon, ListRow, Tone, space};

use crate::backend::UserCommand;
use crate::kit;
use crate::nav::{SECURITY_SEGMENTS, Screen, Target, security};
use crate::shell::Cx;
use crate::wallet_move::{self, MoveUi};

use super::checkup;
use super::password::{self, PasswordForm};
use super::phrase_check::{HeldPhrase, PhraseCheck};

#[derive(Default)]
pub struct SecurityUi {
    show_words: bool,
    ask_words_password: bool,
    words_password: String,
    words_password_wrong: bool,
    /// The words, fetched once when shown or checked, and forgotten when hidden, when the
    /// check ends, on leaving Checkup and on lock.
    phrase: HeldPhrase,
    /// Which part is open ([`SECURITY_SEGMENTS`]).
    pub segment: usize,
    check: PhraseCheck,
    password: PasswordForm,
    /// The metal plate backup, next to the phrase.
    pub plate: super::plate::PlateUi,
    pub move_ui: MoveUi,
    pub safety: crate::safety_tab::SafetyUi,
    /// Post-quantum account key rotation & FORS escape key.
    pub key_rotation: crate::key_rotation_tab::KeyRotationUi,
    /// Multisig accounts (`m`-of-`n`).
    pub multisig: crate::multisig_tab::MultisigUi,
    /// Air-gapped cold signing and watch-only (`xcrwatch1:`).
    pub cold_sign: crate::cold_sign_tab::ColdSignUi,
}

impl SecurityUi {
    /// Forgets what must not outlive the session: typed secrets and the words a phrase check
    /// held.
    pub fn scrub_secrets(&mut self) {
        self.safety.scrub_secrets();
        self.check.scrub();
        self.password.scrub();
        self.plate.scrub();
        self.forget_phrase();
    }

    /// True while the recovery phrase is on screen or held for a check.
    pub fn holds_phrase(&self) -> bool {
        self.show_words
            || self.ask_words_password
            || !self.words_password.is_empty()
            || self.check.active()
            || self.phrase.held()
    }

    /// Hides the phrase, stops a check and overwrites the words held for either.
    pub fn forget_phrase(&mut self) {
        self.show_words = false;
        self.ask_words_password = false;
        self.words_password_wrong = false;
        crate::recovery::scrub(&mut self.words_password);
        self.check.scrub();
        self.phrase.forget();
    }
}

/// One safeguard in the list on Checkup: its title (the card's), where it is, and one line on
/// when to use it.
/// A safeguard's row: its card's title, icon, the screen and part the card is on, and one line.
type Safeguard = (&'static str, Icon, Screen, usize, &'static str);

/// Every safeguard, grouped by what a person is trying to do (recognition over recall: the
/// choice is first "what for", then "which"). The same in every session: what is listed never
/// depends on what is set up (`backend/sos.rs`).
pub const SAFEGUARDS: [(&str, &[Safeguard]); 4] = [
    (
        "Everyday payments",
        &[
            (
                crate::daily_limit_card::TITLE,
                Icon::Wallet,
                Screen::Security,
                security::PAYMENTS,
                "Caps what your everyday Pocket can spend in a day; raising it waits 24 hours",
            ),
            (
                "Scam shield settings",
                Icon::Security,
                Screen::Security,
                security::PAYMENTS,
                "Holds big payments to new people; a co-pilot you trust can stop a scam",
            ),
            (
                "Contacts",
                Icon::Contacts,
                Screen::Security,
                security::PAYMENTS,
                "People you pay, with words to check it's really them",
            ),
            (
                "Budgets",
                Icon::Coins,
                Screen::Security,
                security::PAYMENTS,
                "Monthly limits for what you send",
            ),
            (
                "Alerts",
                Icon::Notifications,
                Screen::Security,
                security::PAYMENTS,
                "What this wallet noticed and told you about",
            ),
        ],
    ),
    (
        "Vault and heirs",
        &[
            (
                "Safety Vault",
                Icon::Vault,
                Screen::Security,
                security::SAVINGS,
                "Savings that take 24 hours to leave, so a theft can be stopped",
            ),
            (
                "Legacy plan",
                Icon::Family,
                Screen::Security,
                security::SAVINGS,
                "Who receives your money if the wallet goes quiet for a long time",
            ),
            (
                "Estate cards",
                Icon::Deed,
                Screen::Security,
                security::SAVINGS,
                "Cards your heirs bring together to claim",
            ),
            (
                "Backup shares",
                Icon::Phrase,
                Screen::Security,
                security::SAVINGS,
                "Split your recovery phrase between people you trust",
            ),
        ],
    ),
    (
        "Keys and cold sign",
        &[
            (
                crate::key_rotation_tab::TITLE,
                Icon::Key,
                Screen::Security,
                security::KEYS,
                "Rotate to ML-DSA-87 or SLH-DSA-256s and register a FORS escape key",
            ),
            (
                crate::multisig_tab::TITLE,
                Icon::Together,
                Screen::Security,
                security::KEYS,
                "Create m-of-n shared custody accounts and combine member shares",
            ),
            (
                crate::cold_sign_tab::TITLE,
                Icon::Security,
                Screen::Security,
                security::KEYS,
                "Air-gapped offline signing and xcrwatch1: watch-only auditing",
            ),
        ],
    ),
    (
        "Family and emergencies",
        &[
            (
                "People I look after",
                Icon::Together,
                Screen::Security,
                security::FAMILY,
                "Their payments to new people, and their SOS if they send one",
            ),
            (
                "Family pockets",
                Icon::Family,
                Screen::Security,
                security::FAMILY,
                "Money a child can spend within limits you set",
            ),
            (
                "Duress PIN",
                Icon::Lock,
                Screen::Security,
                security::FAMILY,
                "A second PIN that opens a different, smaller wallet",
            ),
            (
                "Silent SOS",
                Icon::Support,
                Screen::Security,
                security::FAMILY,
                "Quietly tells people you trust if that PIN is used to move money",
            ),
        ],
    ),
];

pub fn show(
    ui: &mut egui::Ui,
    cx: &mut Cx,
    st: &mut SecurityUi,
    grow: &mut super::grow::GrowUi,
    family: &mut crate::family_tab::FamilyUi,
) {
    let th = cx.th;
    let snap = cx.snap;
    kit::page_header(
        ui,
        &th,
        "Security and recovery",
        Screen::Security.blurb(),
        |ui| {
            if snap.encrypted_on_disk
                && Button::secondary("Lock now")
                    .icon(Icon::Lock)
                    .compact()
                    .show(ui, &th)
                    .on_hover_text(format!("Lock ({})", crate::nav::shortcut_label("L")))
                    .clicked()
            {
                cx.send(UserCommand::LockWallet);
            }
        },
    );
    crate::safety_tab::keep_loaded(snap, &mut st.safety, cx.host.cmd_tx);
    // An SOS from someone this wallet guards, a co-pilot's request or a Legacy claim can't
    // wait: above every part, so it is seen whichever one is open.
    crate::safety_tab::urgent_banners(ui, snap, &th);
    crate::safety_tab::urgent(ui, snap, &th.pal, cx.host.cmd_tx);
    st.segment = st.segment.min(SECURITY_SEGMENTS.len() - 1);
    kit::segments(ui, &th, &mut st.segment, &SECURITY_SEGMENTS);
    ui.add_space(space::MD);
    let (pal, tx) = (&th.pal, cx.host.cmd_tx);
    match st.segment {
        security::PAYMENTS => {
            crate::safety_tab::render_payments(ui, cx.snap, pal, &mut st.safety, tx);
        }
        security::SAVINGS => {
            super::grow::render_vault_section(ui, cx, grow, family);
            crate::safety_tab::render_savings(ui, cx.snap, pal, &mut st.safety, tx);
        }
        security::KEYS => {
            kit::split(
                ui,
                &mut (&mut *cx, &mut *st),
                |ui, (cx, st)| {
                    crate::key_rotation_tab::render(ui, cx, &mut st.key_rotation);
                    crate::multisig_tab::render(ui, cx, &mut st.multisig);
                },
                |ui, (cx, st)| {
                    crate::cold_sign_tab::render(ui, cx, &mut st.cold_sign);
                },
            );
        }
        security::FAMILY => {
            crate::safety_tab::render_looked_after(ui, cx.snap, pal, &mut st.safety, tx);
            ui.add_space(space::MD);
            crate::family_tab::render(ui, cx.snap, family, tx, pal);
            ui.add_space(space::MD);
            kit::subheading(ui, &th, "If someone forces you");
            ui.add_space(space::XS);
            crate::safety_tab::render_emergencies(ui, cx.snap, pal, &mut st.safety, tx);
        }
        _ => {
            wallet_move::render(ui, cx, &mut st.move_ui);
            kit::split(
                ui,
                &mut (&mut *cx, &mut *st),
                |ui, (cx, _)| {
                    checkup::card(ui, cx);
                },
                |ui, (cx, st)| phrase_card(ui, cx, st),
            );
            password::card(ui, cx, &mut st.password);
            safeguards(ui, cx);
        }
    }
}

/// Every safeguard by what it's for, three groups side by side on a wide window. A click opens
/// its part of this screen on its card.
fn safeguards(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let mut go = None;
    kit::card(ui, &th, "Safeguards", |ui| {
        kit::para(
            ui,
            &th,
            "Each one is optional. Open one to see what it does and set it up.",
        );
        ui.add_space(space::XS);
        let group =
            |ui: &mut egui::Ui, (title, rows): (&str, &[Safeguard]), go: &mut Option<Target>| {
                kit::subheading(ui, &th, title);
                for &(card, icon, screen, segment, sub) in rows {
                    let r = ListRow::new(card)
                        .avatar(Avatar::Icon(icon, Tone::Info))
                        .subtitle(sub)
                        .chevron()
                        .show(ui, &th);
                    kit::name_row(&r, true, &[card, sub]);
                    if r.clicked() {
                        *go = Some(Target::segment(screen, segment).card(card));
                    }
                }
            };
        if kit::wide(ui) {
            for pair in SAFEGUARDS.chunks(2) {
                kit::columns(ui, pair.len(), |c| {
                    for (col, g) in c.iter_mut().zip(pair) {
                        group(col, *g, &mut go);
                    }
                });
                ui.add_space(space::SM);
            }
        } else {
            for g in SAFEGUARDS {
                group(ui, g, &mut go);
                ui.add_space(space::XS);
            }
        }
    });
    if go.is_some() {
        cx.go = go;
    }
}

fn phrase_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut SecurityUi) {
    let th = cx.th;
    kit::card(ui, &th, "Recovery phrase", |ui| {
        kit::para(
            ui,
            &th,
            "Anyone with these 24 words can spend your money. Show them only where nobody can see your screen.",
        );
        ui.add_space(space::SM);
        if !st.show_words {
            if st.ask_words_password {
                let err = st
                    .words_password_wrong
                    .then_some("That password didn't match this wallet.");
                let resp = xcr_ui::TextField::new("Wallet password", &mut st.words_password)
                    .id_salt("reveal_words_password")
                    .password()
                    .error(err)
                    .show(ui, &th);
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.add_space(space::XS);
                kit::button_row(ui, |ui| {
                    let can = !st.words_password.is_empty();
                    if Button::primary("Confirm")
                        .compact()
                        .blocked((!can).then_some("Enter your password"))
                        .show(ui, &th)
                        .clicked()
                        || (enter && can)
                    {
                        if cx.host.secrets.verify_passphrase(&st.words_password) {
                            st.show_words = true;
                            st.ask_words_password = false;
                            st.words_password_wrong = false;
                        } else {
                            st.words_password_wrong = true;
                        }
                        crate::recovery::scrub(&mut st.words_password);
                    }
                    if Button::tertiary("Cancel").compact().show(ui, &th).clicked() {
                        st.ask_words_password = false;
                        st.words_password_wrong = false;
                        crate::recovery::scrub(&mut st.words_password);
                    }
                });
                return;
            }
            if !st.check.active()
                && Button::secondary("Show recovery phrase")
                    .icon(Icon::Show)
                    .show(ui, &th)
                    .clicked()
            {
                if cx.snap.encrypted_on_disk {
                    st.ask_words_password = true;
                    st.words_password_wrong = false;
                } else {
                    st.show_words = true;
                }
            }
            ui.add_space(space::XS);
            super::phrase_check::show(ui, cx, &mut st.check, &mut st.phrase);
            // Hidden and not being checked: nothing of the phrase stays in memory.
            if !st.show_words && !st.check.active() {
                st.phrase.forget();
            }
            return;
        }
        match st.phrase.get(cx) {
            Some((words, _)) => {
                super::onboarding::word_grid(ui, &th, words);
                ui.add_space(space::SM);
                // Shown to be written down, never copied: other programs can read the clipboard.
                kit::button_row(ui, |ui| {
                    if kit::secondary(ui, &th, Icon::Hide, "Hide").clicked() {
                        st.show_words = false;
                    }
                });
                if !st.show_words {
                    st.phrase.forget();
                }
                kit::note(
                    ui,
                    &th,
                    "Never keep an unencrypted recovery file next to your wallet on this computer; store it offline.",
                );
            }
            None => {
                let _ = Banner::info("Unlock to see your phrase")
                    .message("The words are only available while the wallet is unlocked.")
                    .show(ui, &th);
            }
        }
    });
    super::plate::card(ui, cx, &mut st.plate);
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use std::cell::Cell;
    use std::rc::Rc;

    /// A wallet that counts how often its words are asked for.
    struct Counting(Rc<Cell<u32>>);

    impl crate::shell::Secrets for Counting {
        fn recovery_words(&self) -> Option<(String, String)> {
            self.0.set(self.0.get() + 1);
            let words: Vec<String> = (0..24).map(|i| format!("word{i}")).collect();
            Some((words.join(" "), String::from("card")))
        }

        fn recovery_plate(&self) -> Option<String> {
            None
        }

        fn prove_ownership(&self, _challenge: &str) -> Option<Result<String, String>> {
            None
        }

        fn verify_passphrase(&self, password: &str) -> bool {
            password == "correct horse battery staple"
        }
    }

    struct Scene {
        ui: SecurityUi,
        snap: crate::backend::UiSnapshot,
        tx: std::sync::mpsc::Sender<UserCommand>,
        secrets: Counting,
        ready: bool,
    }

    fn card() -> (Harness<'static, Scene>, Rc<Cell<u32>>) {
        let asked = Rc::new(Cell::new(0));
        let (tx, _rx) = std::sync::mpsc::channel();
        let h = Harness::builder()
            .with_size(egui::vec2(900.0, 1200.0))
            .build_state(
                |ctx, s: &mut Scene| {
                    if !s.ready {
                        crate::theme_qr::install_fonts(ctx);
                        s.ready = true;
                        ctx.request_repaint();
                        return;
                    }
                    let host = crate::shell::Host {
                        cmd_tx: &s.tx,
                        app_dir: std::path::Path::new("."),
                        secrets: &s.secrets,
                    };
                    let mut cx = Cx {
                        th: kit::theme(&xcr_ui::Palette::light()),
                        snap: &s.snap,
                        host: &host,
                        go: None,
                        ask_update: false,
                    };
                    egui::CentralPanel::default()
                        .show(ctx, |ui| phrase_card(ui, &mut cx, &mut s.ui));
                },
                Scene {
                    ui: SecurityUi::default(),
                    snap: crate::backend::UiSnapshot::default(),
                    tx,
                    secrets: Counting(asked.clone()),
                    ready: false,
                },
            );
        (h, asked)
    }

    /// The words are asked of the wallet once when shown, not on every frame, and nothing of
    /// them is held once hidden or after a lock.
    #[test]
    fn the_phrase_is_fetched_once_when_shown_and_forgotten_when_hidden() {
        let (mut h, asked) = card();
        h.run();
        h.run();
        assert_eq!(asked.get(), 0, "nothing is fetched while hidden");
        h.get_by_label("Show recovery phrase").click();
        for _ in 0..5 {
            h.run();
        }
        assert!(h.query_by_label("word23").is_some(), "the words show");
        assert_eq!(asked.get(), 1, "fetched once, not every frame");
        h.get_by_label("Hide").click();
        h.run();
        assert!(!h.state().ui.holds_phrase(), "hidden means forgotten");

        // A check holds the words while it runs; a lock forgets them.
        h.get_by_label("Check my written copy").click();
        h.run();
        h.run();
        assert_eq!(asked.get(), 2);
        assert!(h.state().ui.holds_phrase());
        h.state_mut().ui.scrub_secrets();
        assert!(!h.state().ui.holds_phrase(), "a lock forgets them");
    }

    #[test]
    fn encrypted_wallet_requires_password_confirmation_before_revealing_phrase() {
        let (mut h, asked) = card();
        h.state_mut().snap.encrypted_on_disk = true;
        h.run();
        h.get_by_label("Show recovery phrase").click();
        h.run();
        assert_eq!(
            asked.get(),
            0,
            "phrase must not be fetched before password check"
        );
        assert!(h.query_by_label("word23").is_none());

        h.state_mut().ui.words_password = String::from("wrong");
        h.run();
        h.get_by_label("Confirm").click();
        h.run();
        assert_eq!(asked.get(), 0);
        assert!(h.state().ui.words_password.is_empty());
        assert!(h.state().ui.words_password_wrong);

        h.state_mut().ui.words_password = String::from("correct horse battery staple");
        h.run();
        h.get_by_label("Confirm").click();
        for _ in 0..3 {
            h.run();
        }
        assert_eq!(asked.get(), 1);
        assert!(h.query_by_label("word23").is_some());
        assert!(h.state().ui.words_password.is_empty());
    }
}
