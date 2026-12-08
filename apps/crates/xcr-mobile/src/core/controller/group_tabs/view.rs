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

//! What the "Split" section draws: each group's members, balances, the payments that would
//! settle them and the entries still waiting for someone, read from the wallet's sealed book
//! of group tabs (`xcr_wallet::group_tabs`).
//!
//! Every name and memo here was written by someone else and arrived in a code, so each is
//! passed through [`crate::core::untrusted::shown`] before it reaches the snapshot.

use std::collections::BTreeMap;
use std::path::Path;

use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::group_tabs::{
    ExpenseKind, Group, GroupTabBook, SettlementMethod, SignedExpense, Split, code_parts,
};
use xcr_sdk::multipart_qr::QR_PART_CHARS;
use xcr_wallet::group_tabs::{TabView, view_tab};

use crate::core::net::Network;
use crate::core::untrusted::shown_or;

/// Longest name or memo shown, in characters (core stores at most 48 and 140 bytes).
const NAME_CHARS: usize = 48;
const MEMO_CHARS: usize = 140;
/// Most QR codes one shared code is shown as. Longer codes are copied as text instead.
pub const MAX_QR_PARTS: usize = 40;
/// Most recorded entries listed for one group.
const HISTORY_ROWS: usize = 30;

/// One member of a group, with where they stand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberRow {
    pub address: Address,
    pub name: String,
    /// Positive if the group owes them, negative if they owe.
    pub net_bits: i128,
    pub me: bool,
}

/// One payment of the plan that settles the group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanRow {
    pub from: String,
    pub to: String,
    pub amount: Amount,
    pub from_me: bool,
    pub to_me: bool,
}

/// One payment this wallet would make when it settles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MyPayment {
    pub to: Address,
    pub name: String,
    pub amount: Amount,
}

/// An entry that doesn't count yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingRow {
    pub id: Hash32,
    /// "Maya paid 90.00 XCR, split evenly between 3: dinner".
    pub summary: String,
    pub payer: String,
    pub amount: Amount,
    /// What this wallet would owe the payer once the entry counts.
    pub my_share: Option<Amount>,
    /// The members who still have to agree.
    pub waiting_for: Vec<String>,
    pub waits_for_me: bool,
    /// This wallet made the entry.
    pub mine: bool,
    /// The network payment a settlement entry records.
    pub payment: Option<Hash32>,
    /// For a payment made to this wallet: whether the network has it (`None` until checked).
    pub on_chain: Option<bool>,
}

/// One group as the screen shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabCard {
    pub id: Hash32,
    pub name: String,
    pub members: Vec<MemberRow>,
    /// Entries everyone has agreed to, which the balances count.
    pub counted: usize,
    pub my_net_bits: i128,
    pub plan: Vec<PlanRow>,
    /// The plan is the fewest payments possible (false for very large groups).
    pub fewest: bool,
    pub my_payments: Vec<MyPayment>,
    /// How many all-or-nothing payments settling takes: one, unless this wallet owes more
    /// than 16 people.
    pub my_bundles: usize,
    pub pending: Vec<PendingRow>,
    /// The latest counted entries, newest first.
    pub history: Vec<String>,
    /// The group couldn't be worked out (its entries don't add up).
    pub error: Option<String>,
}

impl TabCard {
    pub fn my_total(&self) -> Amount {
        self.my_payments
            .iter()
            .fold(Amount::ZERO, |sum, p| sum.saturating_add(p.amount))
    }

    /// Payments this wallet made that their recipients haven't confirmed yet.
    pub fn my_unconfirmed(&self) -> impl Iterator<Item = &PendingRow> {
        self.pending
            .iter()
            .filter(|p| p.mine && p.payment.is_some())
    }
}

/// A code to pass to other members, as text and as QR codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareCode {
    pub title: String,
    pub hint: String,
    pub text: String,
    /// One QR code, or a sequence the other phone's scanner reads in any order. Empty when
    /// the code is too long to show this way.
    pub qr_parts: Vec<String>,
}

impl ShareCode {
    /// `codes` to send, one per line. A single code is also offered as QR codes.
    pub fn new(title: impl Into<String>, hint: impl Into<String>, codes: &[String]) -> Self {
        let qr_parts = match codes {
            [one] => code_parts(one, QR_PART_CHARS)
                .filter(|p| p.len() <= MAX_QR_PARTS)
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        Self {
            title: title.into(),
            hint: hint.into(),
            text: codes.join("\n"),
            qr_parts,
        }
    }
}

/// What one pasted or scanned code did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportLine {
    pub ok: bool,
    pub text: String,
}

/// The "Split" section of Together.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupTabsView {
    pub loaded: bool,
    /// The wallet and network everything here belongs to.
    pub owner: Option<(Address, Network)>,
    /// The saved groups can't be read.
    pub error: Option<String>,
    pub tabs: Vec<TabCard>,
    pub share: Option<ShareCode>,
    pub imported: Vec<ImportLine>,
}

/// What is shown for a wallet and network whose groups haven't been read yet.
static NOT_READ: GroupTabsView = GroupTabsView {
    loaded: false,
    owner: None,
    error: None,
    tabs: Vec::new(),
    share: None,
    imported: Vec::new(),
};

impl GroupTabsView {
    pub fn tab(&self, id: &Hash32) -> Option<&TabCard> {
        self.tabs.iter().find(|t| t.id == *id)
    }

    /// This view if it was read for `here`, otherwise an empty one: groups read for another
    /// wallet or network are never shown.
    pub fn of(&self, here: (Address, Network)) -> &Self {
        if self.owner == Some(here) {
            self
        } else {
            &NOT_READ
        }
    }

    /// The view to change for `here`, emptied first if it was read for another wallet or
    /// network.
    pub fn here(&mut self, here: (Address, Network)) -> &mut Self {
        if self.owner != Some(here) {
            *self = Self {
                owner: Some(here),
                ..Self::default()
            };
        }
        self
    }
}

/// The names a group's members are shown by: cleaned, and with the short address added where
/// two members would otherwise read the same.
pub fn member_names(group: &Group) -> BTreeMap<Address, String> {
    let clean: Vec<(Address, String)> = group
        .members()
        .iter()
        .map(|m| {
            (
                m.address,
                shown_or(&m.name, NAME_CHARS, &m.address.short_hex()),
            )
        })
        .collect();
    clean
        .iter()
        .map(|(address, name)| {
            let twice = clean
                .iter()
                .filter(|(_, n)| n.to_lowercase() == name.to_lowercase())
                .count()
                > 1;
            let label = if twice {
                format!("{name} ({})", address.short_hex())
            } else {
                name.clone()
            };
            (*address, label)
        })
        .collect()
}

fn label(names: &BTreeMap<Address, String>, a: &Address) -> String {
    names.get(a).cloned().unwrap_or_else(|| a.short_hex())
}

pub fn group_name(group: &Group) -> String {
    shown_or(&group.name, NAME_CHARS, "Unnamed group")
}

/// One line describing an entry, in the members' cleaned names.
pub fn describe(names: &BTreeMap<Address, String>, entry: &SignedExpense) -> String {
    let e = &entry.expense;
    let payer = label(names, &e.payer);
    let amount = e.amount.format_display();
    let mut line = match (&e.kind, &e.split) {
        (ExpenseKind::Settlement { .. }, Split::Exact(list)) if list.len() == 1 => {
            return format!(
                "{payer} paid {} {amount} to settle up",
                label(names, &list[0].0)
            );
        }
        (_, Split::Equal(list)) => {
            format!("{payer} paid {amount}, split evenly between {}", list.len())
        }
        (_, Split::Exact(list)) => format!("{payer} paid {amount}, shared by {}", list.len()),
    };
    let memo = shown_or(&e.memo, MEMO_CHARS, "");
    if !memo.is_empty() {
        line.push_str(": ");
        line.push_str(&memo);
    }
    line
}

fn card(view: &TabView, history: Vec<String>) -> TabCard {
    let names = member_names(&view.group);
    let me = view.me;
    let net = |a: &Address| {
        view.balances
            .iter()
            .find(|b| b.member == *a)
            .map_or(0, |b| b.net_bits)
    };
    let pending = view
        .pending
        .iter()
        .map(|p| {
            let e = &p.entry.expense;
            let payment = match &e.kind {
                ExpenseKind::Settlement { bundle_id, .. } => Some(*bundle_id),
                ExpenseKind::Expense => None,
            };
            PendingRow {
                id: p.entry.id(),
                summary: describe(&names, &p.entry),
                payer: label(&names, &e.payer),
                amount: e.amount,
                my_share: e
                    .debtors()
                    .ok()
                    .and_then(|d| d.into_iter().find(|(a, _)| *a == me))
                    .map(|(_, share)| share),
                waiting_for: p.missing.iter().map(|a| label(&names, a)).collect(),
                waits_for_me: p.waits_for_me,
                mine: e.payer == me,
                payment,
                on_chain: None,
            }
        })
        .collect();
    let my_payments: Vec<MyPayment> = view
        .my_bundles
        .iter()
        .flat_map(|b| &b.transfers)
        .map(|t| MyPayment {
            to: t.to,
            name: label(&names, &t.to),
            amount: t.amount,
        })
        .collect();
    TabCard {
        id: view.group.id,
        name: group_name(&view.group),
        members: view
            .group
            .members()
            .iter()
            .map(|m| MemberRow {
                address: m.address,
                name: label(&names, &m.address),
                net_bits: net(&m.address),
                me: m.address == me,
            })
            .collect(),
        counted: view.entries,
        my_net_bits: view.my_balance(),
        plan: view
            .plan
            .transfers
            .iter()
            .map(|t| PlanRow {
                from: label(&names, &t.from),
                to: label(&names, &t.to),
                amount: t.amount,
                from_me: t.from == me,
                to_me: t.to == me,
            })
            .collect(),
        fewest: view.plan.method == SettlementMethod::Exact,
        my_payments,
        my_bundles: view.my_bundles.len(),
        pending,
        history,
        error: None,
    }
}

/// A group whose entries can't be folded into balances: shown with its members and why.
fn broken(group: &Group, me: Address, why: String) -> TabCard {
    let names = member_names(group);
    TabCard {
        id: group.id,
        name: group_name(group),
        members: group
            .members()
            .iter()
            .map(|m| MemberRow {
                address: m.address,
                name: label(&names, &m.address),
                net_bits: 0,
                me: m.address == me,
            })
            .collect(),
        counted: 0,
        my_net_bits: 0,
        plan: Vec::new(),
        fewest: true,
        my_payments: Vec::new(),
        my_bundles: 0,
        pending: Vec::new(),
        history: Vec::new(),
        error: Some(why),
    }
}

/// Reads every group in the book at `book_path`. A missing book is a wallet with no groups.
pub fn build(book_path: &Path, seed: &[u8; 32]) -> GroupTabsView {
    let book = match GroupTabBook::load(book_path, seed) {
        Ok(b) => b,
        Err(e) => {
            return GroupTabsView {
                loaded: true,
                error: Some(format!(
                    "This phone's saved groups can't be read ({e}). Nothing was changed."
                )),
                ..GroupTabsView::default()
            };
        }
    };
    let me = xcr_sdk::account_keypair(seed).address();
    let tabs = book
        .tabs
        .iter()
        .map(|tab| {
            let names = member_names(&tab.group);
            let history = tab
                .entries()
                .iter()
                .rev()
                .filter(|e| e.is_complete())
                .take(HISTORY_ROWS)
                .map(|e| describe(&names, e))
                .collect();
            match view_tab(book_path, seed, &tab.group.id.to_hex()) {
                Ok(view) => card(&view, history),
                Err(e) => broken(&tab.group, me, e.to_string()),
            }
        })
        .collect();
    GroupTabsView {
        loaded: true,
        tabs,
        ..GroupTabsView::default()
    }
}

/// "+12.00 XCR", "−3.50 XCR" or "0.00 XCR".
pub fn signed_amount(net_bits: i128) -> String {
    let sign = match net_bits {
        0 => "",
        n if n > 0 => "+",
        _ => "−",
    };
    match u64::try_from(net_bits.unsigned_abs()) {
        Ok(bits) => format!("{sign}{}", Amount::from_bits(bits).format_display()),
        Err(_) => format!("{sign}{} bits", net_bits.unsigned_abs()),
    }
}

/// The size of a balance as an amount (balances beyond every XCR there is show as the most).
pub fn magnitude(net_bits: i128) -> Amount {
    Amount::from_bits(u64::try_from(net_bits.unsigned_abs()).unwrap_or(u64::MAX))
}
