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

//! Limited keys: issuing a key that can spend up to a limit for a while, and revoking it.

use egui::{RichText, Ui};
use xcr_primitives::{Address, Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::{Recipient, format_utc_minute, parse_decimal_xcr, parse_recipient};
use xcr_wallet::payments::{IssuedKey, KeyStatus, PaymentsAction};

use super::trade_keys::{KeyKind, trade_keys};
use super::{PasteField, State, act};
use crate::core::{Command, Controller, Snapshot, now_secs};
use crate::ui::Review;
use crate::ui::theme::{BODY, Palette, SPACE_S, SUBHEAD};
use crate::ui::widgets::{self, Tone};

/// How long a new limited key lasts.
const KEY_DURATIONS: [(&str, u64); 4] = [
    ("1 hour", 3_600),
    ("1 day", 86_400),
    ("7 days", 7 * 86_400),
    ("30 days", 30 * 86_400),
];

pub(super) fn limited_keys(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let mut review = None;
    ui.add_space(SPACE_S);
    // Two kinds of key, one choice at the top (Hick's law); each shows only its own form.
    widgets::segmented(
        ui,
        pal,
        &mut st.trade.kind,
        &[
            (KeyKind::Spending, "Spending key"),
            (KeyKind::Trading, "Trading key"),
        ],
    );
    if st.trade.kind == KeyKind::Trading {
        return trade_keys(ui, pal, snap, st);
    }
    widgets::note(
        ui,
        pal,
        "Give an app its own key with a spending limit, one place it can pay and an end date. \
         Your wallet's key stays on this phone, and you can revoke a limited key any time.",
    );

    if let Some(new) = &snap.payments.new_limited_key {
        widgets::callout(
            ui,
            pal,
            Tone::Warning,
            &format!(
                "Copy the \"{}\" key into the app now. It holds the key's secret, so it isn't \
                 shown again or saved on this phone.",
                new.label
            ),
        );
        ui.horizontal(|ui| {
            if widgets::pill(ui, pal, "Copy key").clicked() {
                ui.ctx().copy_text(new.uri.clone());
            }
            if widgets::pill(ui, pal, "Done, it's copied").clicked() {
                act(ctrl, PaymentsAction::DismissNewLimitedKey);
            }
        });
    }

    widgets::field(ui, pal, "Name", &mut st.key_label, "Arcade app");
    widgets::amount(ui, pal, "Spending limit", &mut st.key_limit, "XCR", None);
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Can pay (empty for anyone)",
        &mut st.key_recipient,
        "@arcade or address:…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::KeyRecipient);
    }
    widgets::label(ui, pal, "Lasts");
    ui.horizontal_wrapped(|ui| {
        for (i, (label, _)) in KEY_DURATIONS.iter().enumerate() {
            if widgets::chip(ui, pal, label, st.key_duration == i).clicked() {
                st.key_duration = i;
            }
        }
    });

    let limit = parse_decimal_xcr(st.key_limit.trim()).filter(|a| !a.is_zero());
    let recipient = st.key_recipient.trim().to_owned();
    let recipient_ok = recipient.is_empty()
        || matches!(
            parse_recipient(&recipient).map(|p| p.recipient),
            Ok(Recipient::Account(_) | Recipient::Handle(_))
        );
    let (label, can) = if limit.is_none() {
        ("Enter a spending limit", false)
    } else if !recipient_ok {
        ("Use an @handle or address: string", false)
    } else if snap.busy.is_some() {
        ("Please wait…", false)
    } else {
        ("Review key", true)
    };
    ui.add_space(SPACE_S);
    if widgets::primary(ui, pal, label, can).clicked()
        && let Some(limit) = limit
    {
        let (dur_label, secs) = KEY_DURATIONS[st.key_duration.min(KEY_DURATIONS.len() - 1)];
        let name = if st.key_label.trim().is_empty() {
            String::from("Limited key")
        } else {
            st.key_label.trim().to_owned()
        };
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let mut r = Review::new(
            "You're issuing a limited key",
            "Issue key",
            Command::Payments(PaymentsAction::IssueLimitedKey {
                label: name.clone(),
                max_spend: limit,
                recipient: recipient.clone(),
                valid_for_secs: secs,
            }),
        )
        .hero(format!("Up to {}", snap.show(limit)))
        .line("Name", name)
        .line("Lasts", dur_label)
        .line("Ends", format_utc_minute(now_secs().saturating_add(secs)))
        .line("Fee per payment", snap.show(fee))
        .line("Network", snap.network.label());
        r = if recipient.is_empty() {
            r.line("Can pay", "Anyone").warn(
                "With no fixed recipient, whoever holds the key can send up to the limit anywhere.",
            )
        } else {
            r.address("Can pay only", recipient)
        };
        review = Some(r.warn(
            "Anyone holding this key can spend up to the limit from your wallet until it ends or you revoke it.",
        ));
    }

    if !snap.payments.limited_keys.is_empty() {
        ui.add_space(SPACE_S);
        widgets::group_header(ui, pal, "Keys you've issued");
    }
    let now = now_secs();
    for k in &snap.payments.limited_keys {
        if let Some(r) = key_row(ui, pal, snap, k, now) {
            review = Some(r);
        }
    }
    review
}

fn key_row(ui: &mut Ui, pal: &Palette, snap: &Snapshot, k: &IssuedKey, now: u64) -> Option<Review> {
    let status = k.status(now);
    let mut review = None;
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(&k.label).size(BODY).strong().color(pal.text));
            let col = match status {
                KeyStatus::Active => pal.success,
                KeyStatus::UsedUp => pal.warning,
                KeyStatus::Expired | KeyStatus::Revoked => pal.text_muted,
            };
            ui.label(
                RichText::new(status.label())
                    .size(SUBHEAD)
                    .strong()
                    .color(col),
            );
        });
        let spent = match k.spent {
            Some(s) => format!("Spent {} of {}", snap.show(s), snap.show(k.max_spend)),
            None => format!("Limit {}", snap.show(k.max_spend)),
        };
        let pays = k
            .allowed_recipient
            .as_ref()
            .map_or_else(|| String::from("anyone"), Address::short_hex);
        widgets::note(
            ui,
            pal,
            &format!(
                "{spent} · Pays {pays} · Ends {}",
                format_utc_minute(k.expiry_unix)
            ),
        );
        if matches!(status, KeyStatus::Active | KeyStatus::UsedUp)
            && widgets::pill(ui, pal, "Revoke").clicked()
        {
            review = Some(
                Review::new(
                    "You're revoking a limited key",
                    "Revoke key",
                    Command::Payments(PaymentsAction::RevokeLimitedKey {
                        session_id: k.session_id,
                    }),
                )
                .hero(k.label.clone())
                .line("Still allowed", snap.show(k.remaining()))
                .line("Network fee", "None")
                .warn("The app holding this key can't spend anything more. This can't be undone."),
            );
        }
    });
    review
}
