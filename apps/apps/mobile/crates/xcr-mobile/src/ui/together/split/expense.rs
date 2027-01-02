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

//! Recording a cost this wallet paid for, split evenly or by custom amounts. The checks are
//! core's (`xcr_sdk::group_tabs`), made as the person types so the button can say what's
//! missing instead of the phone refusing afterwards (Nielsen 5, error prevention).

use std::collections::{BTreeMap, BTreeSet};

use egui::Ui;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::group_tabs::MAX_EXPENSE_MEMO_BYTES;
use xcr_sdk::parse_decimal_xcr;

use crate::core::controller::group_tabs::{GroupTabCommand, SplitChoice, TabCard};
use crate::core::{Command, Snapshot};
use crate::ui::Review;
use crate::ui::theme::Palette;
use crate::ui::widgets;

/// The cost being written down, for one group at a time.
#[derive(Default)]
pub(in crate::ui::together) struct Form {
    group: Option<Hash32>,
    amount: String,
    memo: String,
    custom: bool,
    /// Members left out of an even split. Everyone shares by default, as in core.
    left_out: BTreeSet<Address>,
    /// Each member's share as typed, for a custom split.
    shares: BTreeMap<Address, String>,
}

/// The amount and split the form describes, or what is missing, in the button's words.
fn choose(f: &Form, tab: &TabCard) -> Result<(Amount, SplitChoice), String> {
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
        if amount.bits() < who.len() as u128 {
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

pub(super) fn form(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    f: &mut Form,
    tab: &TabCard,
) -> Option<Review> {
    if f.group != Some(tab.id) {
        *f = Form {
            group: Some(tab.id),
            ..Form::default()
        };
    }
    widgets::card_title(ui, pal, "Add a cost you paid");
    widgets::amount(ui, pal, "You paid", &mut f.amount, "XCR", None);
    widgets::field(ui, pal, "What for", &mut f.memo, "e.g. Dinner on Friday");
    ui.horizontal(|ui| {
        if widgets::chip(ui, pal, "Evenly", !f.custom).clicked() {
            f.custom = false;
        }
        if widgets::chip(ui, pal, "Custom amounts", f.custom).clicked() {
            f.custom = true;
        }
    });
    if f.custom {
        for m in &tab.members {
            let label = if m.me {
                format!("{} (you)", m.name)
            } else {
                m.name.clone()
            };
            let text = f.shares.entry(m.address).or_default();
            widgets::field(ui, pal, &label, text, "0 if they don't share it");
        }
    } else {
        widgets::label(ui, pal, "Shared by");
        ui.horizontal_wrapped(|ui| {
            for m in &tab.members {
                let on = !f.left_out.contains(&m.address);
                let label = if m.me { "You" } else { m.name.as_str() };
                if widgets::chip(ui, pal, label, on).clicked() {
                    if on {
                        f.left_out.insert(m.address);
                    } else {
                        f.left_out.remove(&m.address);
                    }
                }
            }
        });
    }
    let chosen = choose(f, tab);
    if let Ok((amount, SplitChoice::Even(who))) = &chosen {
        let each = Amount::from_bits(amount.bits() / who.len().max(1) as u128);
        widgets::note(ui, pal, &format!("About {} each.", snap.show(each)));
    }
    let missing = chosen.as_ref().err().map(String::as_str);
    let clicked =
        widgets::primary(ui, pal, missing.unwrap_or("Record"), missing.is_none()).clicked();
    let (amount, split) = chosen.ok().filter(|_| clicked)?;
    Some(review(snap, tab, amount, split, f.memo.trim()))
}

fn review(
    snap: &Snapshot,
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
        Command::GroupTabs(GroupTabCommand::AddExpense {
            group: tab.id,
            amount,
            split: split.clone(),
            memo: memo.to_owned(),
        }),
    )
    .hero(snap.show(amount))
    .summary(if memo.is_empty() {
        format!("You paid {} for the group.", snap.show(amount))
    } else {
        format!("You paid {} for {memo}.", snap.show(amount))
    })
    .detail("Nothing is paid now. Each person who shares it agrees on their own phone, and then it counts in the balances.")
    .line("Group", tab.name.clone())
    .line("Split", how);
    if let SplitChoice::Exact(shares) = &split {
        for (a, share) in shares {
            r = r.line(name(a), snap.show(*share));
        }
    }
    r.line("Network fee", "None").warn(
        "Once everyone who shares it has agreed, it can't be taken back. If it's wrong, ask them not to agree and record it again.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::controller::group_tabs::view::MemberRow;

    fn tab() -> TabCard {
        let member = |b: u8, name: &str, me: bool| MemberRow {
            address: Address::from_bytes([b; 32]),
            name: name.into(),
            net_bits: 0,
            me,
        };
        TabCard {
            id: Hash32([7; 32]),
            name: "Flat".into(),
            members: vec![
                member(1, "Sam", true),
                member(2, "Maya", false),
                member(3, "Jon", false),
            ],
            counted: 0,
            my_net_bits: 0,
            plan: Vec::new(),
            fewest: true,
            my_payments: Vec::new(),
            my_bundles: 0,
            pending: Vec::new(),
            history: Vec::new(),
            error: None,
        }
    }

    fn form(amount: &str) -> Form {
        Form {
            amount: amount.into(),
            ..Form::default()
        }
    }

    #[test]
    fn an_even_split_needs_someone_besides_the_payer() {
        let t = tab();
        assert_eq!(choose(&form(""), &t).unwrap_err(), "Enter an amount");
        let (a, s) = choose(&form("90"), &t).unwrap();
        assert_eq!(a, parse_decimal_xcr("90").unwrap());
        assert!(matches!(s, SplitChoice::Even(ref w) if w.len() == 3));
        let mut f = form("90");
        f.left_out.insert(t.members[1].address);
        f.left_out.insert(t.members[2].address);
        assert_eq!(choose(&f, &t).unwrap_err(), "Pick someone besides you");
        assert_eq!(
            choose(&form("0.000000000002"), &t).unwrap_err(),
            "Too small to split"
        );
        let mut f = form("1");
        f.memo = "x".repeat(MAX_EXPENSE_MEMO_BYTES + 1);
        assert_eq!(choose(&f, &t).unwrap_err(), "Shorten what it's for");
    }

    #[test]
    fn custom_shares_must_add_up_exactly() {
        let t = tab();
        let mut f = form("30");
        f.custom = true;
        f.shares.insert(t.members[0].address, "10".into());
        assert_eq!(
            choose(&f, &t).unwrap_err(),
            "Give someone besides you a share"
        );
        f.shares.insert(t.members[2].address, "15".into());
        assert!(choose(&f, &t).unwrap_err().contains("short"));
        f.shares.insert(t.members[2].address, "25".into());
        assert!(choose(&f, &t).unwrap_err().contains("over"));
        f.shares.insert(t.members[2].address, "lots".into());
        assert_eq!(choose(&f, &t).unwrap_err(), "Check Jon's share");
        f.shares.insert(t.members[2].address, "20".into());
        f.shares.insert(t.members[1].address, "0".into());
        let (_, s) = choose(&f, &t).unwrap();
        assert_eq!(
            s,
            SplitChoice::Exact(vec![
                (t.members[0].address, parse_decimal_xcr("10").unwrap()),
                (t.members[2].address, parse_decimal_xcr("20").unwrap()),
            ])
        );
    }
}
