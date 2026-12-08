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

//! Recording a cost this wallet paid for, split evenly or by custom amounts. The checks are
//! core's (`xcr_sdk::group_tabs`), made as the person types so the button can say what's
//! missing instead of the network refusing afterwards (Nielsen 5, error prevention).

use std::collections::{BTreeMap, BTreeSet};

use eframe::egui;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::group_tabs::MAX_EXPENSE_MEMO_BYTES;
use xcr_sdk::parse_decimal_xcr;
use xcr_ui::{TextField, space};

use crate::backend::group_tabs::{GroupTabCommand, SplitChoice, TabCard};
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::primary_button;

/// The cost being written down, for one group at a time.
#[derive(Default)]
pub(super) struct Form {
    pub(super) group: Option<Hash32>,
    pub(super) amount: String,
    pub(super) memo: String,
    pub(super) custom: bool,
    /// Members left out of an even split. Everyone shares by default, as in core.
    pub(super) left_out: BTreeSet<Address>,
    /// Each member's share as typed, for a custom split.
    pub(super) shares: BTreeMap<Address, String>,
}

/// The amount and split the form describes, or what is missing, in the button's words.
pub(super) fn choose(f: &Form, tab: &TabCard) -> Result<(Amount, SplitChoice), String> {
    let amount = parse_decimal_xcr(f.amount.trim())
        .filter(|a| !a.is_zero())
        .ok_or("Enter an amount")?;
    if f.memo.trim().len() > MAX_EXPENSE_MEMO_BYTES {
        return Err("Shorten what it's for".into());
    }
    let me = tab.members.iter().find(|m| m.me).map(|m| m.address);
    if !f.custom {
        let who: Vec<Address> = tab
            .members
            .iter()
            .map(|m| m.address)
            .filter(|a| !f.left_out.contains(a))
            .collect();
        if who.iter().all(|a| Some(*a) == me) {
            return Err("Pick someone besides you".into());
        }
        // Core gives everyone at least one bit.
        if amount.bits() < who.len() as u64 {
            return Err("Too small to split".into());
        }
        return Ok((amount, SplitChoice::Even(who)));
    }
    let mut shares = Vec::new();
    let mut sum = Amount::ZERO;
    for m in &tab.members {
        let text = f.shares.get(&m.address).map_or("", |s| s.trim());
        if text.is_empty() {
            continue;
        }
        let share = parse_decimal_xcr(text).ok_or_else(|| format!("Check {}'s share", m.name))?;
        if share.is_zero() {
            continue;
        }
        sum = sum.checked_add(share).ok_or("Check the amounts")?;
        shares.push((m.address, share));
    }
    if shares.iter().all(|(a, _)| Some(*a) == me) {
        return Err("Give someone besides you a share".into());
    }
    if sum != amount {
        return Err(if sum < amount {
            format!(
                "Shares are {} short",
                amount
                    .checked_sub(sum)
                    .unwrap_or(Amount::ZERO)
                    .format_display()
            )
        } else {
            format!(
                "Shares are {} over",
                sum.checked_sub(amount)
                    .unwrap_or(Amount::ZERO)
                    .format_display()
            )
        });
    }
    Ok((amount, SplitChoice::Exact(shares)))
}

pub(super) fn form(ui: &mut egui::Ui, cx: &Cx, f: &mut Form, tab: &TabCard) {
    let snap = cx.snap;
    if f.group != Some(tab.id) {
        *f = Form {
            group: Some(tab.id),
            ..Form::default()
        };
    }
    kit::subheading(ui, &cx.th, "Add a cost you paid");
    ui.columns(2, |c| {
        TextField::new("You paid (XCR)", &mut f.amount)
            .hint("90.00")
            .show(&mut c[0], &cx.th);
        TextField::new("What for", &mut f.memo)
            .hint("e.g. Dinner on Friday")
            .show(&mut c[1], &cx.th);
    });
    ui.horizontal(|ui| {
        if ui.selectable_label(!f.custom, "Evenly").clicked() {
            f.custom = false;
        }
        if ui.selectable_label(f.custom, "Custom amounts").clicked() {
            f.custom = true;
        }
    });
    ui.add_space(space::XXS);
    if f.custom {
        for m in &tab.members {
            let label = if m.me {
                format!("{} (you)", m.name)
            } else {
                m.name.clone()
            };
            let text = f.shares.entry(m.address).or_default();
            ui.push_id(m.address.0, |ui| {
                TextField::new(&label, text)
                    .hint("0 if they don't share it")
                    .show(ui, &cx.th);
            });
        }
    } else {
        kit::note(ui, &cx.th, "Shared by");
        ui.horizontal_wrapped(|ui| {
            for m in &tab.members {
                let mut on = !f.left_out.contains(&m.address);
                let label = if m.me { "You" } else { m.name.as_str() };
                if ui.checkbox(&mut on, label).changed() {
                    if on {
                        f.left_out.remove(&m.address);
                    } else {
                        f.left_out.insert(m.address);
                    }
                }
            }
        });
    }
    let chosen = choose(f, tab);
    if let Ok((amount, SplitChoice::Even(who))) = &chosen {
        let each = Amount::from_bits(amount.bits() / who.len().max(1) as u64);
        kit::note(
            ui,
            &cx.th,
            &format!("About {} each.", snap.display_amount(each)),
        );
    }
    ui.add_space(space::XS);
    let missing = chosen.as_ref().err().map(String::as_str);
    let clicked = primary_button(
        ui,
        &cx.th.pal,
        missing.unwrap_or("Record"),
        missing.is_none(),
    )
    .clicked();
    if let Some((amount, split)) = chosen.ok().filter(|_| clicked) {
        review::request(ui.ctx(), review(snap, tab, amount, split, f.memo.trim()));
    }
}

pub(super) fn review(
    snap: &UiSnapshot,
    tab: &TabCard,
    amount: Amount,
    split: SplitChoice,
    memo: &str,
) -> Review {
    let name = |a: &Address| {
        tab.members.iter().find(|m| m.address == *a).map_or_else(
            || a.short_hex(),
            |m| {
                if m.me {
                    String::from("You")
                } else {
                    m.name.clone()
                }
            },
        )
    };
    let how = match &split {
        SplitChoice::Even(who) => format!(
            "Evenly between {}",
            who.iter().map(name).collect::<Vec<_>>().join(", ")
        ),
        SplitChoice::Exact(_) => String::from("By the amounts below"),
    };
    let mut r = Review::new(
        "You're recording a cost you paid",
        "Record",
        UserCommand::GroupTabs(GroupTabCommand::AddExpense {
            group: tab.id,
            amount,
            split: split.clone(),
            memo: memo.to_owned(),
        }),
    )
    .hero(snap.display_amount(amount))
    .summary(if memo.is_empty() {
        format!("You paid {} for the group.", snap.display_amount(amount))
    } else {
        format!("You paid {} for {memo}.", snap.display_amount(amount))
    })
    .detail("Nothing is paid now. Each person who shares it agrees on their own device, and then it counts in the balances.")
    .line("Group", tab.name.clone())
    .line("Split", how);
    if let SplitChoice::Exact(shares) = &split {
        for (a, share) in shares {
            r = r.line(name(a), snap.display_amount(*share));
        }
    }
    r.line("Network fee", "None").warn(
        "Once everyone who shares it has agreed, it can't be taken back. If it's wrong, ask them not to agree and record it again.",
    )
}
