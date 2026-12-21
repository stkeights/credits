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

use egui::{RichText, Ui};
use xcr_primitives::Amount;
use xcr_sdk::hex_encode;
use xcr_ui::Icon;

use super::super::State;
use super::expense;
use crate::core::controller::group_tabs::view::{PendingRow, magnitude};
use crate::core::controller::group_tabs::{GroupTabCommand, ShareWhat, TabCard};
use crate::core::{Command, Controller, Snapshot, fee};
use crate::ui::Review;
use crate::ui::theme::{CAPTION, Palette, SUBHEAD};
use crate::ui::widgets::{self, Leading, Tone};

/// "You owe 12.00 XCR", "You're owed 5.00 XCR", "You're settled up".
pub(super) fn my_standing(snap: &Snapshot, net_bits: i128) -> String {
    let size = snap.show(magnitude(net_bits));
    match net_bits {
        0 => String::from("You're settled up"),
        n if n < 0 => format!("You owe {size}"),
        _ => format!("You're owed {size}"),
    }
}

/// "owes 12.00 XCR", "is owed 5.00 XCR", "settled up".
fn standing(snap: &Snapshot, net_bits: i128) -> String {
    let size = snap.show(magnitude(net_bits));
    match net_bits {
        0 => String::from("settled up"),
        n if n < 0 => format!("owes {size}"),
        _ => format!("is owed {size}"),
    }
}

pub(super) fn card(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    tab: &TabCard,
) -> Option<Review> {
    let mut review = None;
    let open = st.split.open == Some(tab.id);
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let people = match tab.members.len() {
            1 => String::from("Just you so far"),
            n => format!("{n} people"),
        };
        // The whole row opens the group: the details stay one tap away (progressive
        // disclosure), and only one group is open at a time.
        let row = widgets::list_row(
            ui,
            pal,
            Leading::Icon(Icon::Together, xcr_ui::Tone::Info),
            &tab.name,
            &format!("{people} · {}", my_standing(snap, tab.my_net_bits)),
            if open { "" } else { "›" },
            None,
        );
        if row.clicked() {
            st.split.open = if open { None } else { Some(tab.id) };
        }
        if !open {
            return;
        }
        if let Some(e) = &tab.error {
            widgets::callout(
                ui,
                pal,
                Tone::Danger,
                &format!("This group's costs don't add up on this phone, so no balances are shown. {e}."),
            );
        }
        balances(ui, pal, snap, tab);
        if let Some(r) = settle(ui, pal, snap, tab) {
            review = Some(r);
        }
        if let Some(r) = waiting(ui, pal, snap, ctrl, tab) {
            review = Some(r);
        }
        if tab.members.len() > 1 && tab.error.is_none() {
            ui.separator();
            if let Some(r) = expense::form(ui, pal, snap, &mut st.split.expense, tab) {
                review = Some(r);
            }
        } else if tab.members.len() == 1 {
            widgets::note(
                ui,
                pal,
                "Invite the others first. Once they join, send this phone what they send back so it knows them.",
            );
        }
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            let share = |what| Command::GroupTabs(GroupTabCommand::Share { group: tab.id, what });
            if widgets::pill_icon(ui, pal, Icon::Share, "Invite").clicked() {
                ctrl.send(share(ShareWhat::Invite));
            }
            if tab.counted + tab.pending.len() > 0
                && widgets::pill_icon(ui, pal, Icon::Share, "Send everything").clicked()
            {
                ctrl.send(share(ShareWhat::Everything));
            }
        });
        if !tab.history.is_empty() {
            let label = if st.split.history {
                String::from("Hide what's counted")
            } else {
                format!("Show what's counted ({})", tab.counted)
            };
            if widgets::tertiary(ui, pal, &label).clicked() {
                st.split.history = !st.split.history;
            }
            if st.split.history {
                for line in &tab.history {
                    widgets::note(ui, pal, line);
                }
            }
        }
    });
    review
}

fn balances(ui: &mut Ui, pal: &Palette, snap: &Snapshot, tab: &TabCard) {
    widgets::card_title(ui, pal, &my_standing(snap, tab.my_net_bits));
    for m in &tab.members {
        let who = if m.me {
            format!("{} (you)", m.name)
        } else {
            m.name.clone()
        };
        widgets::kv(ui, pal, &who, standing(snap, m.net_bits));
    }
    if tab.plan.is_empty() {
        return;
    }
    widgets::label(ui, pal, "Who pays whom");
    for p in &tab.plan {
        let line = match (p.from_me, p.to_me) {
            (true, _) => format!("You pay {} {}", p.to, snap.show(p.amount)),
            (_, true) => format!("{} pays you {}", p.from, snap.show(p.amount)),
            _ => format!("{} pays {} {}", p.from, p.to, snap.show(p.amount)),
        };
        widgets::note(ui, pal, &line);
    }
    if !tab.fewest {
        widgets::note(
            ui,
            pal,
            "This group is large, so this may take a few more payments than the fewest possible.",
        );
    }
}

fn full(a: &xcr_primitives::Address) -> String {
    hex_encode(a.as_bytes())
}

/// Settling up: what this wallet owes, paid in one all-or-nothing payment.
fn settle(ui: &mut Ui, pal: &Palette, snap: &Snapshot, tab: &TabCard) -> Option<Review> {
    if tab.my_payments.is_empty() {
        return None;
    }
    let total = tab.my_total();
    let fees = Amount::from_bits(fee().bits().saturating_mul(tab.my_bundles.max(1) as u128));
    let paid_before = tab.my_unconfirmed().count() > 0;
    // Core's limit, said plainly: one payment can only ever spend from one wallet.
    widgets::note(
        ui,
        pal,
        "Settling pays only what you owe, all or nothing. Everyone else settles their own share from their own phone.",
    );
    if paid_before {
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            "You've paid already. Your balance clears when the people you paid confirm it on their phones. Settling again only checks: it never pays the same debt twice.",
        );
    }
    let missing = (total.saturating_add(fees) > snap.available()).then_some("Not enough XCR");
    let label = if paid_before {
        String::from("Check my payment")
    } else {
        format!("Settle up {}", snap.show(total))
    };
    if !widgets::primary(ui, pal, missing.unwrap_or(&label), missing.is_none()).clicked() {
        return None;
    }
    let cmd = Command::GroupTabs(GroupTabCommand::Settle { group: tab.id });
    let mut r = Review::new(
        format!("You're settling up in {}", tab.name),
        "Pay",
        cmd,
    )
    .hero(format!("−{}", snap.show(total)))
    .summary(match tab.my_payments.as_slice() {
        [one] => format!("You pay {} {}.", one.name, snap.show(one.amount)),
        many => format!(
            "You pay {} people {} in one payment: either all of it goes through or none of it does.",
            many.len(),
            snap.show(total)
        ),
    })
    .detail("Your balance in the group clears when each person you pay confirms it on their phone.");
    r = match tab.my_payments.as_slice() {
        [one] => r.recipient(one.name.clone()).address("To", full(&one.to)),
        many => many.iter().fold(r, |r, p| {
            r.line(format!("To {}", p.name), snap.show(p.amount))
                .line(format!("{}'s address", p.name), full(&p.to))
        }),
    };
    r = r
        .line("Group", tab.name.clone())
        .line("Network fee", snap.show(fees))
        .total("Total", snap.show(total.saturating_add(fees)));
    if paid_before {
        r = r.warn("You sent a payment for this already. If the network has it, nothing more is paid. If it never arrived, it is paid now.");
    }
    if tab.my_bundles > 1 {
        r = r.warn(format!(
            "You owe more than 16 people, so this takes {} separate payments. Each is all or nothing on its own.",
            tab.my_bundles
        ));
    }
    Some(r.warn("A payment can't be undone once it's sent."))
}

/// Entries that don't count yet, and what this wallet can do about each.
fn waiting(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    tab: &TabCard,
) -> Option<Review> {
    if tab.pending.is_empty() {
        return None;
    }
    let mut review = None;
    let me = tab.members.iter().find(|m| m.me).map(|m| m.name.as_str());
    widgets::label(ui, pal, "Waiting for someone to agree");
    for p in &tab.pending {
        ui.separator();
        ui.add(egui::Label::new(RichText::new(&p.summary).size(SUBHEAD).color(pal.text)).wrap());
        let names: Vec<&str> = p
            .waiting_for
            .iter()
            .map(|n| if Some(n.as_str()) == me { "you" } else { n })
            .collect();
        ui.label(
            RichText::new(format!("Waiting for {}", names.join(", ")))
                .size(CAPTION)
                .color(pal.text_muted),
        );
        ui.horizontal_wrapped(|ui| {
            if p.waits_for_me
                && let Some(r) = agree(ui, pal, snap, tab, p)
            {
                review = Some(r);
            }
            if widgets::pill(ui, pal, "Send again").clicked() {
                ctrl.send(Command::GroupTabs(GroupTabCommand::Share {
                    group: tab.id,
                    what: ShareWhat::Entry(p.id),
                }));
            }
        });
    }
    review
}

/// Agreeing to a share, or confirming a payment made to this wallet: both sign.
fn agree(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    tab: &TabCard,
    p: &PendingRow,
) -> Option<Review> {
    let cmd = || {
        Command::GroupTabs(GroupTabCommand::Agree {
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
                    RichText::new("Not on the network yet")
                        .size(CAPTION)
                        .color(pal.warning),
                );
                return None;
            }
            None => {
                ui.label(
                    RichText::new("Checking the network…")
                        .size(CAPTION)
                        .color(pal.text_muted),
                );
                return None;
            }
        }
        if !widgets::pill(ui, pal, "Confirm").clicked() {
            return None;
        }
        return Some(
            Review::new("You're confirming a payment to you", "Confirm", cmd())
                .hero(snap.show(p.amount))
                .summary(format!("{} paid you {}.", p.payer, snap.show(p.amount)))
                .line("Group", tab.name.clone())
                .line("What", p.summary.clone())
                .line("Network fee", "None")
                .warn("Check that the money is in your activity first. Confirming clears what they owe you, and it can't be taken back."),
        );
    }
    if !widgets::pill(ui, pal, "Agree").clicked() {
        return None;
    }
    let share = p.my_share.map_or_else(String::new, |s| snap.show(s));
    Some(
        Review::new("You're agreeing to your share", "Agree", cmd())
            .hero(share.clone())
            .summary(format!("You agree you owe {} {share}.", p.payer))
            .detail("Nothing is paid now. It adds to what you owe in the group, which you pay when you settle up.")
            .line("Group", tab.name.clone())
            .line("What", p.summary.clone())
            .line("Network fee", "None")
            .warn("Once everyone has agreed, it counts in the balances and can't be taken back."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Appearance;
    use crate::core::demo::demo_snapshot;

    #[test]
    fn standings_read_as_sentences_and_respect_hidden_figures() {
        let mut snap = demo_snapshot(Appearance::Light);
        let five = 5 * (xcr_primitives::BITS_PER_CREDIT as i128);
        assert_eq!(my_standing(&snap, 0), "You're settled up");
        assert!(my_standing(&snap, -five).starts_with("You owe 5"));
        assert!(my_standing(&snap, five).starts_with("You're owed 5"));
        assert!(standing(&snap, -1).starts_with("owes "));
        snap.hide_figures = true;
        assert_eq!(my_standing(&snap, -five), "You owe •••• XCR");
    }
}
