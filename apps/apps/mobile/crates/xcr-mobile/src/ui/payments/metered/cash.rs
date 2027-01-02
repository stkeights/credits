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

//! The payee's side of a metered cheque: open the cheque and the latest reading, see what will
//! be paid, and cash it once.

use egui::Ui;
use xcr_primitives::ChainDomain;
use xcr_sdk::{MeterReading, MeteredCheque, format_utc_minute};

use super::{send, sentence};
use crate::core::controller::metered::MeteredCommand;
use crate::core::{Command, Controller, Snapshot, now_secs};
use crate::ui::Review;
use crate::ui::payments::{PasteField, State};
use crate::ui::theme::{Palette, SPACE_S};
use crate::ui::widgets::{self, Tone};

/// A cheque and a reading someone passed over, read once: checking their signatures is too
/// slow to repeat every frame.
pub(super) struct Opened {
    cheque_text: String,
    reading_text: String,
    /// The network both were checked for: the one of the node in use.
    chain: ChainDomain,
    cheque: Option<MeteredCheque>,
    /// The reading, or why it does not go with this cheque.
    reading: Option<Result<MeterReading, String>>,
}

impl Opened {
    fn read(chain: ChainDomain, cheque_text: &str, reading_text: &str) -> Self {
        let cheque = MeteredCheque::from_uri(&chain, cheque_text);
        let reading = (!reading_text.is_empty()).then(|| {
            let r = MeterReading::from_uri(reading_text)
                .ok_or("That isn't a meter reading. Ask the payer for it again.")?;
            if let Some(c) = &cheque {
                r.verify_for(&chain, c)
                    .map_err(|e| sentence(&e.to_string()))?;
            }
            Ok(r)
        });
        Self {
            cheque_text: cheque_text.to_owned(),
            reading_text: reading_text.to_owned(),
            chain,
            cheque,
            reading,
        }
    }
}

pub(super) fn get_paid(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    if let Some((_, amount)) = snap.metered.cashed {
        widgets::ok_line(
            ui,
            pal,
            &format!(
                "Cashed {}. It shows in your balance once the network confirms it, usually within a minute.",
                snap.show(amount)
            ),
        );
        if widgets::secondary(ui, pal, "Done").clicked() {
            st.meter.cheque_in.clear();
            st.meter.reading_in.clear();
            st.meter.opened = None;
            send(ctrl, MeteredCommand::DismissCashed);
        }
        return None;
    }
    for (label, hint, field) in [
        ("Metered cheque", "xcrmeter1_…", PasteField::MeterCheque),
        ("Latest reading", "xcrreading1_…", PasteField::MeterReading),
    ] {
        let text = if field == PasteField::MeterCheque {
            &mut st.meter.cheque_in
        } else {
            &mut st.meter.reading_in
        };
        if widgets::field_with_action(ui, pal, label, text, hint, Some("Paste")).1 {
            st.paste = Some(field);
        }
    }
    if st.can_scan && widgets::pill_icon(ui, pal, xcr_ui::Icon::Scan, "Scan QR code").clicked() {
        st.scan_requested = true;
    }
    let m = &mut st.meter;
    let (cheque_text, reading_text) = (m.cheque_in.trim(), m.reading_in.trim());
    let chain = snap.network.profile().chain_domain();
    if m.opened.as_ref().is_none_or(|o| {
        o.cheque_text != cheque_text || o.reading_text != reading_text || o.chain != chain
    }) {
        m.opened = Some(Opened::read(chain, cheque_text, reading_text));
    }
    let opened = m.opened.as_ref()?;
    let now = now_secs();
    let mut blocked: Option<&'static str> = None;
    let Some(cheque) = &opened.cheque else {
        if !cheque_text.is_empty() {
            widgets::error(
                ui,
                pal,
                "That isn't a metered cheque, or it was changed on the way.",
            );
        }
        ui.add_space(SPACE_S);
        let label = if cheque_text.is_empty() {
            "Paste or scan the cheque"
        } else {
            "Check the cheque"
        };
        let _ = widgets::primary(ui, pal, label, false);
        return None;
    };
    if m.looked_for != Some(cheque.check_id) {
        m.looked_for = Some(cheque.check_id);
        send(ctrl, MeteredCommand::Look(cheque_text.to_owned()));
    }
    widgets::kv(ui, pal, "From", cheque.drawer.short_hex());
    widgets::kv(ui, pal, "Limit", snap.show(cheque.max_amount));
    widgets::kv(ui, pal, "Good until", format_utc_minute(cheque.expiry_unix));
    let closed = snap
        .metered
        .looked
        .is_some_and(|(id, closed)| id == cheque.check_id && closed);
    if cheque.payee != snap.address {
        blocked = Some("Not made out to this wallet");
        widgets::error(
            ui,
            pal,
            "This cheque is made out to another wallet. Only that wallet can cash it.",
        );
    } else if closed {
        blocked = Some("Already cashed or cancelled");
        widgets::error(
            ui,
            pal,
            "This cheque was already cashed or cancelled. It pays nothing more.",
        );
    } else if now > cheque.expiry_unix {
        blocked = Some("This cheque has expired");
        widgets::error(ui, pal, "This cheque has expired and can't be cashed.");
    } else {
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            "Nothing is locked for a cheque. It can bounce if the payer's wallet is empty when you cash it, or be cancelled first, so decide how much to provide against that.",
        );
    }
    let reading = match &opened.reading {
        Some(Ok(r)) => {
            widgets::kv(ui, pal, "Reading", snap.show(r.cumulative_amount));
            widgets::kv(ui, pal, "You'll be paid", snap.show(r.cumulative_amount));
            Some(r)
        }
        Some(Err(e)) => {
            widgets::error(ui, pal, e);
            None
        }
        None => {
            widgets::note(
                ui,
                pal,
                "Add the latest reading the payer signed. Cash once, when the service is over.",
            );
            None
        }
    };
    let (label, can) = match (blocked, &opened.reading, reading) {
        (Some(why), _, _) => (why, false),
        (None, None, _) => ("Add the latest reading", false),
        (None, Some(Err(_)), _) | (None, _, None) => ("Check the reading", false),
        (None, _, Some(_)) if snap.busy.is_some() => ("Please wait…", false),
        (None, _, Some(_)) => ("Review", true),
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let r = reading?;
    let amount = r.cumulative_amount;
    Some(
        Review::new(
            "You're cashing a metered cheque",
            format!("Cash {}", snap.show(amount)),
            Command::Metered(MeteredCommand::Cash {
                cheque: cheque_text.to_owned(),
                reading: reading_text.to_owned(),
                amount,
            }),
        )
        .hero(format!("+{}", snap.show(amount)))
        .line("From", cheque.drawer.short_hex())
        .line("Into", "This wallet")
        .line("Meter reading", snap.show(amount))
        .line("Cheque limit", snap.show(cheque.max_amount))
        .line("Network fee", "Paid by the payer")
        .line("Network", snap.network.label())
        .warn("A cheque is cashed once. Cash it when the service is over: a later reading can't be cashed afterwards."),
    )
}
