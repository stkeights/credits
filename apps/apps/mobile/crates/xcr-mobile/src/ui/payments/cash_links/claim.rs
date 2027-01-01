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

//! Claiming a cash link someone sent: paste or scan it, see what it says, enter the PIN they
//! told you, and review.

use egui::Ui;
use xcr_sdk::cash_links::normalize_cash_link_pin;
use xcr_sdk::format_utc_minute;
use xcr_wallet::cash_links::{CashLinkState, read_cash_link};

use super::send;
use crate::core::controller::cash_links::{CashLinkCommand, link_problem};
use crate::core::{Command, Controller, Snapshot, fee, now_secs};
use crate::ui::Review;
use crate::ui::payments::{PasteField, State};
use crate::ui::theme::{Palette, SPACE_S};
use crate::ui::widgets::{self, Tone};

pub(super) fn claim(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    if let Some((_, amount)) = snap.cash_links.claimed {
        widgets::ok_line(
            ui,
            pal,
            &format!("Claimed {}. It's in your wallet.", snap.show(amount)),
        );
        if widgets::secondary(ui, pal, "Done").clicked() {
            st.cash.link_in.clear();
            st.cash.pin_in.clear();
            send(ctrl, CashLinkCommand::DismissClaimed);
        }
        return None;
    }
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Cash link",
        &mut st.cash.link_in,
        "xcrcash1_… or https://…/claim#k=…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::CashLink);
    }
    if st.can_scan && widgets::pill_icon(ui, pal, xcr_ui::Icon::Scan, "Scan QR code").clicked() {
        st.scan_requested = true;
    }
    let text = st.cash.link_in.trim().to_owned();
    let link = (!text.is_empty()).then(|| read_cash_link(&text));
    let now = now_secs();
    let mut dead = false;
    match &link {
        Some(Err(e)) => widgets::error(ui, pal, &link_problem(e)),
        Some(Ok(l)) => {
            if st.cash.looked_for != Some(l.claim_id) {
                st.cash.looked_for = Some(l.claim_id);
                send(ctrl, CashLinkCommand::Look(text.clone()));
            }
            // Everything below is the sender's word until the network pays. Before the PIN is
            // asked for, the network is asked whether the money is still there, so a dead link is
            // explained before anyone types (Nielsen 1, visibility of system status).
            widgets::kv(ui, pal, "From", l.sender.short_hex());
            match l.net_amount(fee()) {
                Some(net) => widgets::kv(ui, pal, "You receive", snap.show(net)),
                None => {
                    dead = true;
                    widgets::error(ui, pal, "This link holds less than the network fee.");
                }
            }
            widgets::kv(ui, pal, "Claimable until", format_utc_minute(l.expiry_unix));
            widgets::note(
                ui,
                pal,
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
                    widgets::error(
                        ui,
                        pal,
                        "This link expired and its money went back to the sender.",
                    );
                }
                Some(CashLinkState::NotFound) => widgets::callout(
                    ui,
                    pal,
                    Tone::Warning,
                    "The network has no payment for this link yet. It may be for another network, or too new: try again in a minute.",
                ),
                _ if now >= l.expiry_unix => widgets::callout(
                    ui,
                    pal,
                    Tone::Warning,
                    "This link has expired. The network returns its money to the sender within about a minute.",
                ),
                _ => {}
            }
            if l.pin_required {
                widgets::field(
                    ui,
                    pal,
                    "PIN from the sender",
                    &mut st.cash.pin_in,
                    "They told you this separately",
                );
            }
        }
        None => {}
    }
    let pin = st.cash.pin_in.trim().to_owned();
    let pin_ok = normalize_cash_link_pin(&pin).is_ok();
    let (label, can) = match &link {
        None => ("Paste or scan a cash link", false),
        Some(Err(_)) => ("Check the link", false),
        Some(Ok(_)) if dead => ("Nothing to claim", false),
        Some(Ok(l)) if l.pin_required && !pin_ok => ("Enter the PIN", false),
        Some(Ok(_)) if snap.busy.is_some() => ("Please wait…", false),
        Some(Ok(_)) => ("Review", true),
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let Some(Ok(l)) = link else { return None };
    let net = l.net_amount(fee())?;
    Some(
        Review::new(
            "You're claiming a cash link",
            "Claim",
            Command::CashLinks(CashLinkCommand::Claim {
                link: text,
                pin: if l.pin_required { pin } else { String::new() },
            }),
        )
        .hero(format!("+{}", snap.show(net)))
        .line("From", l.sender.short_hex())
        .line("Into", "This wallet")
        .line("The link holds", snap.show(l.amount))
        .line("Fee to move it to your wallet", snap.show(fee()))
        .line("Network", snap.network.label())
        .warn("The sender and the amount are what the link says. A wrong PIN takes nothing: you can try again."),
    )
}
