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

//! Claiming a cash link someone sent: paste it, see what it says, enter the PIN they told
//! you, and review.

use eframe::egui;
use xcr_cli::cash_links::{CashLinkState, read_cash_link};
use xcr_sdk::cash_links::normalize_cash_link_pin;
use xcr_sdk::format_utc_minute;
use xcr_ui::{Banner, Icon, TextField, Tone, space};

use crate::backend::UserCommand;
use crate::backend::cash_links::CashLinkCommand;
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::primary_button;

use super::cash_links::{CashState, send};
use super::view::{fee, network_label, now_unix};

pub(super) fn claim(ui: &mut egui::Ui, cx: &Cx, st: &mut CashState) {
    let (snap, th) = (cx.snap, &cx.th);
    if let Some((_, amount)) = snap.cash_links.claimed {
        kit::status_line(
            ui,
            th,
            Tone::Success,
            Icon::Confirmed,
            &format!(
                "Claimed {}. It's in your wallet.",
                snap.display_amount(amount)
            ),
        );
        if kit::secondary(ui, th, Icon::Check, "Done").clicked() {
            st.link_in.clear();
            st.pin_in.clear();
            send(cx, CashLinkCommand::DismissClaimed);
        }
        return;
    }
    TextField::new("Cash link", &mut st.link_in)
        .hint("xcrcash1_… or https://…/claim#k=…")
        .mono()
        .show(ui, th);
    let text = st.link_in.trim().to_owned();
    let link = (!text.is_empty()).then(|| read_cash_link(&text));
    let now = now_unix();
    let mut dead = false;
    match &link {
        Some(Err(e)) => {
            kit::status_line(ui, th, Tone::Danger, Icon::Failed, &e.to_string());
        }
        Some(Ok(l)) => {
            if st.looked_for != Some(l.claim_id) {
                st.looked_for = Some(l.claim_id);
                send(cx, CashLinkCommand::Look(text.clone()));
            }
            // Everything below is the sender's word until the network pays. Before the PIN is
            // asked for, the network is asked whether the money is still there, so a dead link
            // is explained before anyone types (Nielsen 1, visibility of system status).
            ui.add_space(space::XS);
            kit::kv(ui, th, "From", &l.sender.short_hex());
            match l.net_amount(fee()) {
                Some(net) => kit::kv(ui, th, "You receive", &snap.display_amount(net)),
                None => {
                    dead = true;
                    kit::status_line(
                        ui,
                        th,
                        Tone::Danger,
                        Icon::Failed,
                        "This link holds less than the network fee.",
                    );
                }
            }
            kit::kv(
                ui,
                th,
                "Claimable until",
                &format!("{} UTC", format_utc_minute(l.expiry_unix)),
            );
            kit::note(
                ui,
                th,
                "These are what the link says. The network pays what it really holds for it.",
            );
            let looked = snap
                .cash_links
                .looked
                .filter(|(id, _)| *id == l.claim_id)
                .map(|(_, s)| s);
            match looked {
                Some(CashLinkState::TakenBack) => {
                    dead = true;
                    kit::status_line(
                        ui,
                        th,
                        Tone::Danger,
                        Icon::Failed,
                        "This link expired and its money went back to the sender.",
                    );
                }
                Some(CashLinkState::NotFound) => {
                    let _ = Banner::warning(
                        "The network has no payment for this link yet. It may be for another \
                         network, or too new: try again in a minute.",
                    )
                    .show(ui, th);
                }
                _ if now >= l.expiry_unix => {
                    let _ = Banner::warning(
                        "This link has expired. The network returns its money to the sender \
                         within about a minute.",
                    )
                    .show(ui, th);
                }
                _ => {}
            }
            if l.pin_required {
                TextField::new("PIN from the sender", &mut st.pin_in)
                    .hint("They told you this separately")
                    .show(ui, th);
            }
        }
        None => {}
    }
    let pin = st.pin_in.trim().to_owned();
    let pin_ok = normalize_cash_link_pin(&pin).is_ok();
    let (label, can) = match &link {
        None => ("Paste a cash link", false),
        Some(Err(_)) => ("Check the link", false),
        Some(Ok(_)) if dead => ("Nothing to claim", false),
        Some(Ok(l)) if l.pin_required && !pin_ok => ("Enter the PIN", false),
        Some(Ok(_)) => ("Review", true),
    };
    ui.add_space(space::SM);
    if !primary_button(ui, &th.pal, label, can).clicked() {
        return;
    }
    let Some(Ok(l)) = link else { return };
    let Some(net) = l.net_amount(fee()) else {
        return;
    };
    review::request(
        ui.ctx(),
        Review::new(
            "You're claiming a cash link",
            "Claim",
            UserCommand::CashLinks(CashLinkCommand::Claim {
                link: text,
                pin: if l.pin_required { pin } else { String::new() },
            }),
        )
        .hero(format!("+{}", snap.display_amount(net)))
        .line("From", l.sender.short_hex())
        .line("Into", "This wallet")
        .line("The link holds", snap.display_amount(l.amount))
        .line("Fee to move it to your wallet", snap.display_amount(fee()))
        .line("Network", network_label(snap.active_mode))
        .warn("The sender and the amount are what the link says. A wrong PIN takes nothing: you can try again."),
    );
}
