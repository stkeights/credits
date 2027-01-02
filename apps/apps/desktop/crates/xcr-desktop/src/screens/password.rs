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

//! The "Password" card on Security's Checkup part: add a password to a wallet that opens
//! without one, or change it (`backend/password_ops.rs` does the work through core's keystore).
//!
//! Guidance follows NIST SP 800-63B: a minimum length and nothing else, no rules about digits
//! or symbols, and pasting from a password manager is welcome (WCAG 2.2, 3.3.8, accessible
//! authentication). The new password is typed twice because it is hidden while typed, and the
//! card says plainly that nobody can recover it.
//!
//! The card is the same in the duress PIN's decoy: there its password is the PIN that opened
//! it, and a change re-seals only the decoy's own part of the file.

use eframe::egui;
use xcr_ui::{Banner, Button, Icon, TextField, Theme, Tone, space};

use crate::backend::{MIN_PASSWORD_LEN, PasswordRefusal, UserCommand};
use crate::kit;
use crate::shell::Cx;

/// The card's title, which the checkup step links to.
pub const TITLE: &str = "Password";

/// What is typed into the card. Cleared when it closes, when the request is sent and when the
/// wallet locks ([`crate::screens::security::SecurityUi::scrub_secrets`]).
#[derive(Default)]
pub struct PasswordForm {
    open: bool,
    current: String,
    new: String,
    again: String,
}

impl PasswordForm {
    pub fn scrub(&mut self) {
        self.open = false;
        crate::recovery::scrub(&mut self.current);
        crate::recovery::scrub(&mut self.new);
        crate::recovery::scrub(&mut self.again);
    }

    /// Why the request can't be sent yet, in the words the button shows.
    fn blocked(&self, has_one: bool) -> Option<&'static str> {
        if has_one && self.current.is_empty() {
            Some("Enter the current password")
        } else {
            new_blocked(&self.new, &self.again)
        }
    }
}

/// What a new password needs, under its field: length and nothing else (NIST SP 800-63B), and
/// pasting is welcome. Setup (`onboarding.rs`) says the same.
pub fn length_guidance() -> String {
    format!(
        "At least {MIN_PASSWORD_LEN} characters. A few unrelated words are easy to remember and hard to guess. Pasting from a password manager is fine."
    )
}

/// Why a new password typed twice can't be used yet, in the words a button shows.
pub fn new_blocked(new: &str, again: &str) -> Option<&'static str> {
    if new.chars().count() < MIN_PASSWORD_LEN {
        Some(PasswordRefusal::TooShort.words())
    } else if again != new {
        Some("Type the new password the same way twice")
    } else {
        None
    }
}

/// Under the new password: "Type it again", then how many characters are still missing or that
/// the two match, then the banner that nobody can recover it. Shared with setup so a password
/// is chosen the same way everywhere. Returns the second field's response.
pub fn confirm_new(ui: &mut egui::Ui, th: &Theme, new: &str, again: &mut String) -> egui::Response {
    let mismatch = !again.is_empty() && again != new;
    let r = TextField::new("Type it again", again)
        .password()
        .error(mismatch.then_some("These don't match yet"))
        .show(ui, th);
    // Feedback as you type (Nielsen 1): a count of what's left, not a strength meter.
    let short = MIN_PASSWORD_LEN.saturating_sub(new.chars().count());
    if !new.is_empty() && short > 0 {
        let more = if short == 1 {
            String::from("1 more character")
        } else {
            format!("{short} more characters")
        };
        kit::status_line(ui, th, Tone::Neutral, Icon::Info, &more);
    } else if short == 0 && again == new {
        kit::status_line(ui, th, Tone::Success, Icon::Check, "These match");
    }
    ui.add_space(space::XS);
    let _ = Banner::info("Nobody can recover this password")
        .message(
            "If you forget it, your 24 recovery words still restore the wallet. Keep them somewhere safe and apart from this computer.",
        )
        .show(ui, th);
    r
}

pub fn card(ui: &mut egui::Ui, cx: &mut Cx, f: &mut PasswordForm) {
    let th = cx.th;
    let has_one = cx.snap.encrypted_on_disk;
    kit::card(ui, &th, TITLE, |ui| {
        if has_one {
            kit::status_line(
                ui,
                &th,
                Tone::Success,
                Icon::Lock,
                "The wallet asks for its password when it opens on this computer.",
            );
        } else {
            kit::para(
                ui,
                &th,
                "The wallet opens without a password, so anyone who uses this computer can open it and spend. A password keeps it locked until you type it.",
            );
        }
        ui.add_space(space::SM);
        let action = if has_one {
            "Change password"
        } else {
            "Add a password"
        };
        if !f.open {
            let b = if has_one {
                Button::secondary(action)
            } else {
                Button::primary(action)
            };
            if b.icon(Icon::Lock).show(ui, &th).clicked() {
                f.open = true;
            }
            return;
        }
        kit::form(ui, |ui| {
            if has_one {
                TextField::new("Current password", &mut f.current)
                    .password()
                    .show(ui, &th);
            }
            let guidance = length_guidance();
            TextField::new("New password", &mut f.new)
                .password()
                .helper(&guidance)
                .show(ui, &th);
            confirm_new(ui, &th, &f.new, &mut f.again);
            ui.add_space(space::SM);
            let blocked = f.blocked(has_one);
            kit::button_row(ui, |ui| {
                let send = Button::primary(action)
                    .blocked(blocked)
                    .show(ui, &th)
                    .clicked()
                    && blocked.is_none();
                if send {
                    let current = std::mem::take(&mut f.current);
                    cx.send(UserCommand::ChangeWalletPassword {
                        current: has_one.then_some(current),
                        new: std::mem::take(&mut f.new),
                    });
                    f.scrub();
                }
                if kit::tertiary(ui, &th, "Cancel").clicked() {
                    f.scrub();
                }
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::UiSnapshot;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use std::sync::mpsc::{Receiver, Sender, channel};

    struct Scene {
        snap: UiSnapshot,
        form: PasswordForm,
        tx: Sender<UserCommand>,
    }

    fn card_with(encrypted_on_disk: bool) -> (Harness<'static, Scene>, Receiver<UserCommand>) {
        let (tx, rx) = channel();
        let mut h = Harness::builder()
            .with_size(egui::vec2(1200.0, 900.0))
            .build_state(
                |ctx, s: &mut Scene| {
                    if !crate::kit::fonts_ready(ctx) {
                        return;
                    }
                    egui::CentralPanel::default().show(ctx, |ui| {
                        crate::shell::with_cx(&s.snap, &s.tx, |cx| card(ui, cx, &mut s.form));
                    });
                },
                Scene {
                    snap: UiSnapshot {
                        encrypted_on_disk,
                        ..UiSnapshot::default()
                    },
                    form: PasswordForm::default(),
                    tx,
                },
            );
        h.run();
        (h, rx)
    }

    fn type_into(h: &mut Harness<'static, Scene>, nth: usize, text: &str) {
        h.query_all_by_role(egui::accesskit::Role::PasswordInput)
            .nth(nth)
            .expect("the field is there")
            .type_text(text);
        h.run();
    }

    #[test]
    fn a_wallet_without_one_adds_a_password_typed_twice() {
        let (mut h, rx) = card_with(false);
        h.get_by_label("Add a password").click();
        h.run();
        assert_eq!(
            h.query_all_by_role(egui::accesskit::Role::PasswordInput)
                .count(),
            2,
            "no current password to ask for"
        );
        // Each step the button can't take yet says what's missing, and sends nothing.
        h.get_by_label("Use at least 8 characters.").click();
        h.run();
        type_into(&mut h, 0, "short");
        assert!(h.query_by_label("3 more characters").is_some());
        type_into(&mut h, 0, " and longer");
        type_into(&mut h, 1, "short and");
        h.get_by_label("Type the new password the same way twice")
            .click();
        h.run();
        assert!(rx.try_recv().is_err());
        type_into(&mut h, 1, " longer");
        assert!(h.query_by_label("These match").is_some());
        h.get_by_label("Add a password").click();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::ChangeWalletPassword { current: None, new }) if new == "short and longer"
        ));
        assert!(h.state().form.new.is_empty(), "nothing typed is kept");
        assert!(!h.state().form.open);
    }

    #[test]
    fn a_change_asks_for_the_current_password_first() {
        let (mut h, rx) = card_with(true);
        h.get_by_label("Change password").click();
        h.run();
        type_into(&mut h, 1, "a much longer passphrase");
        type_into(&mut h, 2, "a much longer passphrase");
        h.get_by_label("Enter the current password").click();
        h.run();
        assert!(rx.try_recv().is_err());
        type_into(&mut h, 0, "correct horse battery");
        h.get_by_label("Change password").click();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::ChangeWalletPassword { current: Some(c), new })
                if c == "correct horse battery" && new == "a much longer passphrase"
        ));
        assert!(h.state().form.current.is_empty());
    }
}
