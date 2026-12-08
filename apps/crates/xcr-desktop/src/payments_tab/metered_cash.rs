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

//! The payee's side of a metered cheque: open the cheque and the latest reading, see what will
//! be paid, and cash it once.

use eframe::egui;
use xcr_sdk::{MeterReading, MeteredCheque, format_utc_minute};
use xcr_ui::{Banner, Icon, TextField, Tone, space};

use crate::backend::UserCommand;
use crate::backend::metered::MeteredCommand;
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::primary_button;

use super::metered::{MeterState, send};
use super::view::{network_label, now_unix};

/// A reason from the rules as a sentence.
fn sentence(why: &str) -> String {
    let mut c = why.trim().chars();
    let mut s: String = match c.next() {
        Some(first) => first.to_uppercase().chain(c).collect(),
        None => return String::new(),
    };
    if !s.ends_with(['.', '!', '?']) {
        s.push('.');
    }
    s
}

/// A cheque and a reading someone passed over, read once: checking their signatures is too
/// slow to repeat every frame.
pub(super) struct Opened {
    cheque_text: String,
    reading_text: String,
    cheque: Option<MeteredCheque>,
    /// The reading, or why it does not go with this cheque.
    reading: Option<Result<MeterReading, String>>,
}

impl Opened {
    fn read(chain: &xcr_primitives::ChainDomain, cheque_text: &str, reading_text: &str) -> Self {
        let cheque = MeteredCheque::from_uri(chain, cheque_text);
        let reading = (!reading_text.is_empty()).then(|| {
            let r = MeterReading::from_uri(reading_text)
                .ok_or("That isn't a meter reading. Ask the payer for it again.")?;
            if let Some(c) = &cheque {
                r.verify_for(chain, c)
                    .map_err(|e| sentence(&e.to_string()))?;
            }
            Ok(r)
        });
        Self {
            cheque_text: cheque_text.to_owned(),
            reading_text: reading_text.to_owned(),
            cheque,
            reading,
        }
    }
}

pub(super) fn get_paid(ui: &mut egui::Ui, cx: &Cx, m: &mut MeterState) {
    let (snap, th) = (cx.snap, &cx.th);
    if let Some((_, amount)) = snap.metered.cashed {
        kit::status_line(
            ui,
            th,
            Tone::Success,
            Icon::Confirmed,
            &format!(
                "Cashed {}. It shows in your balance once the network confirms it, usually within a minute.",
                snap.display_amount(amount)
            ),
        );
        if kit::secondary(ui, th, Icon::Check, "Done").clicked() {
            m.cheque_in.clear();
            m.reading_in.clear();
            m.opened = None;
            send(cx, MeteredCommand::DismissCashed);
        }
        return;
    }
    TextField::new("Metered cheque", &mut m.cheque_in)
        .hint("xcrmeter1_…")
        .mono()
        .show(ui, th);
    TextField::new("Latest reading", &mut m.reading_in)
        .hint("xcrreading1_…")
        .mono()
        .show(ui, th);
    let (cheque_text, reading_text) = (m.cheque_in.trim(), m.reading_in.trim());
    if m.opened
        .as_ref()
        .is_none_or(|o| o.cheque_text != cheque_text || o.reading_text != reading_text)
    {
        m.opened = Some(Opened::read(
            &snap.active_mode.chain_domain(),
            cheque_text,
            reading_text,
        ));
    }
    let Some(opened) = m.opened.as_ref() else {
        return;
    };
    let now = now_unix();
    let Some(cheque) = &opened.cheque else {
        if !cheque_text.is_empty() {
            kit::status_line(
                ui,
                th,
                Tone::Danger,
                Icon::Failed,
                "That isn't a metered cheque, or it was changed on the way.",
            );
        }
        ui.add_space(space::SM);
        let label = if cheque_text.is_empty() {
            "Paste the cheque"
        } else {
            "Check the cheque"
        };
        let _ = primary_button(ui, &th.pal, label, false);
        return;
    };
    if m.looked_for != Some(cheque.check_id) {
        m.looked_for = Some(cheque.check_id);
        send(cx, MeteredCommand::Look(cheque_text.to_owned()));
    }
    ui.add_space(space::XS);
    kit::kv(ui, th, "From", &cheque.drawer.short_hex());
    kit::kv(ui, th, "Limit", &snap.display_amount(cheque.max_amount));
    kit::kv(ui, th, "Good until", &format_utc_minute(cheque.expiry_unix));
    let closed = snap
        .metered
        .looked
        .is_some_and(|(id, closed)| id == cheque.check_id && closed);
    let danger = |ui: &mut egui::Ui, text: &str| {
        kit::status_line(ui, th, Tone::Danger, Icon::Failed, text);
    };
    let blocked: Option<&'static str> = if cheque.payee != snap.account_address {
        danger(
            ui,
            "This cheque is made out to another wallet. Only that wallet can cash it.",
        );
        Some("Not made out to this wallet")
    } else if closed {
        danger(
            ui,
            "This cheque was already cashed or cancelled. It pays nothing more.",
        );
        Some("Already cashed or cancelled")
    } else if now > cheque.expiry_unix {
        danger(ui, "This cheque has expired and can't be cashed.");
        Some("This cheque has expired")
    } else {
        let _ = Banner::info(
            "Nothing is locked for a cheque. It can bounce if the payer's wallet is empty when \
             you cash it, or be cancelled first, so decide how much to provide against that.",
        )
        .show(ui, th);
        None
    };
    let reading = match &opened.reading {
        Some(Ok(r)) => {
            kit::kv(ui, th, "Reading", &snap.display_amount(r.cumulative_amount));
            kit::kv(
                ui,
                th,
                "You'll be paid",
                &snap.display_amount(r.cumulative_amount),
            );
            Some(r)
        }
        Some(Err(e)) => {
            danger(ui, e);
            None
        }
        None => {
            kit::note(
                ui,
                th,
                "Add the latest reading the payer signed. Cash once, when the service is over.",
            );
            None
        }
    };
    let (label, can) = match (blocked, &opened.reading, reading) {
        (Some(why), _, _) => (why, false),
        (None, None, _) => ("Add the latest reading", false),
        (None, Some(Err(_)), _) | (None, _, None) => ("Check the reading", false),
        (None, _, Some(_)) => ("Review", true),
    };
    ui.add_space(space::SM);
    if !primary_button(ui, &th.pal, label, can).clicked() {
        return;
    }
    let Some(r) = reading else { return };
    let amount = r.cumulative_amount;
    review::request(
        ui.ctx(),
        Review::new(
            "You're cashing a metered cheque",
            format!("Cash {}", snap.display_amount(amount)),
            UserCommand::Metered(MeteredCommand::Cash {
                cheque: cheque_text.to_owned(),
                reading: reading_text.to_owned(),
                amount,
            }),
        )
        .hero(format!("+{}", snap.display_amount(amount)))
        .line("From", cheque.drawer.short_hex())
        .line("Into", "This wallet")
        .line("Meter reading", snap.display_amount(amount))
        .line("Cheque limit", snap.display_amount(cheque.max_amount))
        .line("Network fee", "Paid by the payer")
        .line("Network", network_label(snap.active_mode))
        .warn("A cheque is cashed once. Cash it when the service is over: a later reading can't be cashed afterwards."),
    );
}
