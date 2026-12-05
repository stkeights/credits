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

//! One group in Split: where everyone stands, who pays whom, what still waits for someone,
//! recording a cost, and settling up.

use eframe::egui;
use xcr_sdk::hex_encode;
use xcr_types::Amount;
use xcr_ui::{Banner, Icon, TextRole, space};

use super::{SplitUi, expense, send};
use crate::backend::UiSnapshot;
use crate::backend::UserCommand;
use crate::backend::group_tabs::view::{PendingRow, magnitude};
use crate::backend::group_tabs::{GroupTabCommand, ShareWhat, TabCard};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::primary_button;

fn fee() -> Amount {
    Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS)
}

/// "You owe 12.00 XCR", "You're owed 5.00 XCR", "You're settled up".
pub(super) fn my_standing(snap: &UiSnapshot, net_bits: i128) -> String {
    let size = snap.display_amount(magnitude(net_bits));
    match net_bits {
        0 => String::from("You're settled up"),
        n if n < 0 => format!("You owe {size}"),
        _ => format!("You're owed {size}"),
    }
}

/// "owes 12.00 XCR", "is owed 5.00 XCR", "settled up".
pub(super) fn standing(snap: &UiSnapshot, net_bits: i128) -> String {
    let size = snap.display_amount(magnitude(net_bits));
    match net_bits {
        0 => String::from("settled up"),
        n if n < 0 => format!("owes {size}"),
        _ => format!("is owed {size}"),
    }
}

pub(super) fn card(ui: &mut egui::Ui, cx: &Cx, st: &mut SplitUi, tab: &TabCard) {
    kit::card(ui, &cx.th, &tab.name, |ui| {
        if let Some(e) = &tab.error {
            let text = format!(
                "This group's costs don't add up on this computer, so no balances are shown. {e}."
            );
            let _ = Banner::danger(&text).show(ui, &cx.th);
        }
        balances(ui, cx, tab);
        settle(ui, cx, tab);
        waiting(ui, cx, tab);
        if tab.members.len() > 1 && tab.error.is_none() {
            kit::divider(ui, &cx.th);
            expense::form(ui, cx, &mut st.expense, tab);
        } else if tab.members.len() == 1 {
            kit::note(
                ui,
                &cx.th,
                "Invite the others first. Once they join, add what they send back so this computer knows them.",
            );
        }
        kit::divider(ui, &cx.th);
        kit::button_row(ui, |ui| {
            let share = |what| GroupTabCommand::Share {
                group: tab.id,
                what,
            };
            if kit::secondary(ui, &cx.th, Icon::Share, "Invite").clicked() {
                send(cx, share(ShareWhat::Invite));
            }
            if tab.counted + tab.pending.len() > 0
                && kit::secondary(ui, &cx.th, Icon::Share, "Send everything")
                    .on_hover_text(
                        "The members and every entry, to bring someone's device up to date",
                    )
                    .clicked()
            {
                send(cx, share(ShareWhat::Everything));
            }
        });
        if !tab.history.is_empty() {
            let label = if st.history {
                String::from("Hide what's counted")
            } else {
                format!("Show what's counted ({})", tab.counted)
            };
            if kit::tertiary(ui, &cx.th, &label).clicked() {
                st.history = !st.history;
            }
            if st.history {
                for line in &tab.history {
                    kit::note(ui, &cx.th, line);
                }
            }
        }
    });
}

fn balances(ui: &mut egui::Ui, cx: &Cx, tab: &TabCard) {
    let snap = cx.snap;
    kit::subheading(ui, &cx.th, &my_standing(snap, tab.my_net_bits));
    for m in &tab.members {
        let who = if m.me {
            format!("{} (you)", m.name)
        } else {
            m.name.clone()
        };
        kit::kv(ui, &cx.th, &who, &standing(snap, m.net_bits));
    }
    if tab.plan.is_empty() {
        return;
    }
    ui.add_space(space::XS);
    kit::subheading(ui, &cx.th, "Who pays whom");
    for p in &tab.plan {
        let line = match (p.from_me, p.to_me) {
            (true, _) => format!("You pay {} {}", p.to, snap.display_amount(p.amount)),
            (_, true) => format!("{} pays you {}", p.from, snap.display_amount(p.amount)),
            _ => format!("{} pays {} {}", p.from, p.to, snap.display_amount(p.amount)),
        };
        kit::para(ui, &cx.th, &line);
    }
    if !tab.fewest {
        kit::note(
            ui,
            &cx.th,
            "This group is large, so this may take a few more payments than the fewest possible.",
        );
    }
}

fn full(a: &xcr_types::Address) -> String {
    format!("address:{}", hex_encode(a.as_bytes()))
}

/// Settling up: what this wallet owes, paid in one all-or-nothing payment.
fn settle(ui: &mut egui::Ui, cx: &Cx, tab: &TabCard) {
    let snap = cx.snap;
    if tab.my_payments.is_empty() {
        return;
    }
    let total = tab.my_total();
    let fees = Amount::from_bits(fee().bits().saturating_mul(tab.my_bundles.max(1) as u64));
    let paid_before = tab.my_unconfirmed().count() > 0;
    ui.add_space(space::XS);
    // Core's limit, said plainly: one payment can only ever spend from one wallet.
    kit::note(
        ui,
        &cx.th,
        "Settling pays only what you owe, all or nothing. Everyone else settles their own share from their own device.",
    );
    if paid_before {
        let _ = Banner::info(
            "You've paid already. Your balance clears when the people you paid confirm it on their devices. Settling again only checks: it never pays the same debt twice.",
        )
        .show(ui, &cx.th);
    }
    let missing =
        (total.saturating_add(fees) > snap.available_wallet_balance()).then_some("Not enough XCR");
    let label = if paid_before {
        String::from("Check my payment")
    } else {
        format!("Settle up {}", snap.display_amount(total))
    };
    if !primary_button(ui, &cx.th.pal, missing.unwrap_or(&label), missing.is_none()).clicked() {
        return;
    }
    let cmd = UserCommand::GroupTabs(GroupTabCommand::Settle { group: tab.id });
    let mut r = Review::new(format!("You're settling up in {}", tab.name), "Pay", cmd)
        .hero(format!("−{}", snap.display_amount(total)))
        .summary(match tab.my_payments.as_slice() {
            [one] => format!("You pay {} {}.", one.name, snap.display_amount(one.amount)),
            many => format!(
                "You pay {} people {} in one payment: either all of it goes through or none of it does.",
                many.len(),
                snap.display_amount(total)
            ),
        })
        .detail("Your balance in the group clears when each person you pay confirms it on their device.");
    r = match tab.my_payments.as_slice() {
        [one] => r.recipient(one.name.clone()).address("To", full(&one.to)),
        many => many.iter().fold(r, |r, p| {
            r.line(format!("To {}", p.name), snap.display_amount(p.amount))
                .line(format!("{}'s address", p.name), full(&p.to))
        }),
    };
    r = r
        .line("Group", tab.name.clone())
        .line("Network fee", snap.display_amount(fees))
        .line("Total", snap.display_amount(total.saturating_add(fees)));
    if paid_before {
        r = r.warn("You sent a payment for this already. If the network has it, nothing more is paid. If it never arrived, it is paid now.");
    }
    if tab.my_bundles > 1 {
        r = r.warn(format!(
            "You owe more than 16 people, so this takes {} separate payments. Each is all or nothing on its own.",
            tab.my_bundles
        ));
    }
    review::request(
        ui.ctx(),
        r.warn("A payment can't be undone once it's sent."),
    );
}

/// Entries that don't count yet, and what this wallet can do about each.
fn waiting(ui: &mut egui::Ui, cx: &Cx, tab: &TabCard) {
    if tab.pending.is_empty() {
        return;
    }
    let pal = &cx.th.pal;
    let me = tab.members.iter().find(|m| m.me).map(|m| m.name.as_str());
    ui.add_space(space::XS);
    kit::subheading(ui, &cx.th, "Waiting for someone to agree");
    for p in &tab.pending {
        pal.well().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(TextRole::Subhead.text(&p.summary).color(pal.text)).wrap());
            let names: Vec<&str> = p
                .waiting_for
                .iter()
                .map(|n| if Some(n.as_str()) == me { "you" } else { n })
                .collect();
            ui.label(
                TextRole::Caption
                    .text(format!("Waiting for {}", names.join(", ")))
                    .color(pal.text_muted),
            );
            kit::button_row(ui, |ui| {
                if p.waits_for_me {
                    agree(ui, cx, tab, p);
                }
                if kit::tertiary(ui, &cx.th, "Send again")
                    .on_hover_text("Shows this entry's code again, for whoever still has to agree")
                    .clicked()
                {
                    send(
                        cx,
                        GroupTabCommand::Share {
                            group: tab.id,
                            what: ShareWhat::Entry(p.id),
                        },
                    );
                }
            });
        });
        ui.add_space(space::XXS);
    }
}

/// Agreeing to a share, or confirming a payment made to this wallet: both sign.
fn agree(ui: &mut egui::Ui, cx: &Cx, tab: &TabCard, p: &PendingRow) {
    let snap = cx.snap;
    let pal = &cx.th.pal;
    let cmd = || {
        UserCommand::GroupTabs(GroupTabCommand::Agree {
            group: tab.id,
            entry: p.id,
        })
    };
    if p.payment.is_some() {
        // Confirming clears their debt for good, so it is offered only once the network has
        // the payment (error prevention, Nielsen 5).
        match p.on_chain {
            Some(true) => {}
            Some(false) => {
                ui.label(
                    TextRole::Caption
                        .text("Not on the network yet")
                        .color(pal.warning),
                );
                return;
            }
            None => {
                ui.label(
                    TextRole::Caption
                        .text("Checking the network…")
                        .color(pal.text_muted),
                );
                return;
            }
        }
        if !kit::secondary(ui, &cx.th, Icon::Confirmed, "Confirm").clicked() {
            return;
        }
        review::request(
            ui.ctx(),
            Review::new("You're confirming a payment to you", "Confirm", cmd())
                .hero(snap.display_amount(p.amount))
                .summary(format!("{} paid you {}.", p.payer, snap.display_amount(p.amount)))
                .line("Group", tab.name.clone())
                .line("What", p.summary.clone())
                .line("Network fee", "None")
                .warn("Check that the money is in your activity first. Confirming clears what they owe you, and it can't be taken back."),
        );
        return;
    }
    if !kit::secondary(ui, &cx.th, Icon::Check, "Agree").clicked() {
        return;
    }
    let share = p
        .my_share
        .map_or_else(String::new, |s| snap.display_amount(s));
    review::request(
        ui.ctx(),
        Review::new("You're agreeing to your share", "Agree", cmd())
            .hero(share.clone())
            .summary(format!("You agree you owe {} {share}.", p.payer))
            .detail("Nothing is paid now. It adds to what you owe in the group, which you pay when you settle up.")
            .line("Group", tab.name.clone())
            .line("What", p.summary.clone())
            .line("Network fee", "None")
            .warn("Once everyone has agreed, it counts in the balances and can't be taken back."),
    );
}
