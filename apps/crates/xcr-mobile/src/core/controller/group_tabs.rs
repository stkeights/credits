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

//! Splitting shared costs with friends on the command thread: groups, expenses, the codes
//! members pass each other, and settling up.
//!
//! The rules and the sealed book are core's (`xcr_wallet::group_tabs`, `xcr_sdk::group_tabs`).
//! Nothing reaches the network until someone settles. Settling pays what this wallet owes in
//! one all-or-nothing payment; every other member settles their own share from their own
//! phone, because one payment can only ever spend from one wallet.

use std::path::PathBuf;

use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::format_payable_address;
use xcr_sdk::group_tabs::GroupTabBook;
use xcr_wallet::community::is_on_chain;
use xcr_wallet::group_tabs::{
    add_expense, create_group, export_tab, import_codes, invite_code, join_group,
};

use super::{Worker, mutate, network_error, now_secs, read};
use crate::core::plain_xcr;

mod codes;
mod settle;
pub mod view;

#[cfg(test)]
mod tests;

pub use codes::agree_to;
use codes::{payment_of, plain_refusal, report};
pub use view::{GroupTabsView, ShareCode, TabCard};
use view::{ImportLine, group_name};

/// How an expense is divided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SplitChoice {
    /// Evenly between these members (the payer too, if listed).
    Even(Vec<Address>),
    /// Each listed member's own share, which must add up to the amount.
    Exact(Vec<(Address, Amount)>),
}

impl SplitChoice {
    /// The split as core reads it (`xcr_wallet::group_tabs::parse_split`), naming every member by
    /// full address so two members with one name can't be mixed up.
    pub fn spec(&self) -> String {
        let full = |a: &Address| format_payable_address(a);
        match self {
            Self::Even(who) => who.iter().map(full).collect::<Vec<_>>().join(","),
            Self::Exact(shares) => shares
                .iter()
                .map(|(a, amount)| format!("{}:{}", full(a), plain_xcr(amount.bits())))
                .collect::<Vec<_>>()
                .join(","),
        }
    }
}

/// Which code of a group to show for sending on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareWhat {
    /// The invitation, carrying every member this phone knows.
    Invite,
    /// The invitation and every entry: what brings another member's phone up to date.
    Everything,
    /// One entry, with the signatures it has so far.
    Entry(Hash32),
}

/// What the "Split" section asks for. Amounts are parsed by the UI.
#[derive(Debug)]
pub enum GroupTabCommand {
    Refresh,
    Create {
        name: String,
        my_name: String,
    },
    Join {
        invite: String,
        my_name: String,
    },
    /// Records something this wallet paid for, signed by it.
    AddExpense {
        group: Hash32,
        amount: Amount,
        split: SplitChoice,
        memo: String,
    },
    /// Takes in codes other members sent. Signs nothing.
    Import(String),
    /// Signs this wallet's agreement to one entry it owes a share of, or confirms a payment
    /// made to it.
    Agree {
        group: Hash32,
        entry: Hash32,
    },
    Share {
        group: Hash32,
        what: ShareWhat,
    },
    DismissShare,
    /// Pays everything this wallet owes in a group, all or nothing.
    Settle {
        group: Hash32,
    },
}

impl GroupTabCommand {
    /// What the snackbar says while it runs.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh | Self::Share { .. } | Self::DismissShare => None,
            Self::Create { .. } => Some("Starting the group…"),
            Self::Join { .. } => Some("Joining…"),
            Self::AddExpense { .. } => Some("Recording…"),
            Self::Import(_) => Some("Reading the code…"),
            Self::Agree { .. } => Some("Signing…"),
            Self::Settle { .. } => Some("Settling up…"),
        }
    }
}

/// Where a wallet's group tabs are kept: one sealed file per wallet address and network.
pub fn group_tab_book_path(dir: &std::path::Path, wallet: &Address, net: &str) -> PathBuf {
    dir.join(format!("grouptabs-{}-{net}.dat", wallet.short_hex()))
}

impl Worker {
    fn group_tab_book(&self) -> PathBuf {
        let st = read(&self.state);
        group_tab_book_path(&self.paths.data(), &st.address, st.network.tag())
    }

    /// Reads the book again; what is being shared and the last import's report stay. With
    /// `check_payments`, asks the network whether payments made to this wallet have arrived.
    fn refresh_group_tabs(&self, seed: &[u8; 32], check_payments: bool) {
        let here = self.here();
        let mut fresh = view::build(&self.group_tab_book(), seed);
        // What was shown carries over only if it was read for this wallet and network.
        let old = read(&self.state).group_tabs.of(here).clone();
        let ep = self.endpoint();
        for tab in &mut fresh.tabs {
            let before = old.tab(&tab.id);
            for p in &mut tab.pending {
                let Some(payment) = p.payment.filter(|_| p.waits_for_me) else {
                    continue;
                };
                let known = before
                    .and_then(|t| t.pending.iter().find(|x| x.id == p.id))
                    .and_then(|x| x.on_chain);
                // A payment the network has stays there; only one not seen yet is asked about.
                p.on_chain = match known {
                    Some(true) => Some(true),
                    other if check_payments => is_on_chain(&payment, ep).ok().or(other),
                    other => other,
                };
            }
        }
        fresh.owner = Some(here);
        fresh.share = old.share;
        fresh.imported = old.imported;
        mutate(&self.state, |s| s.group_tabs = fresh);
    }

    fn share(&self, code: Option<ShareCode>) {
        let here = self.here();
        mutate(&self.state, |s| s.group_tabs.here(here).share = code);
    }

    fn imported(&self, lines: Vec<ImportLine>) {
        let here = self.here();
        mutate(&self.state, |s| s.group_tabs.here(here).imported = lines);
    }

    pub(super) fn handle_group_tabs(&self, cmd: GroupTabCommand) {
        let Some(seed) = self.seed() else { return };
        let book = self.group_tab_book();
        match cmd {
            GroupTabCommand::Refresh => self.refresh_group_tabs(&seed, true),

            GroupTabCommand::DismissShare => self.share(None),

            GroupTabCommand::Create { name, my_name } => {
                match create_group(&book, &seed, &name, &my_name, now_secs()) {
                    Ok(group) => {
                        self.share(Some(ShareCode::new(
                            format!("Invite people to {}", group_name(&group)),
                            "Send this to your friends. Anyone who has it can join, and being in a group never makes anyone owe anything.",
                            &[group.to_invite()],
                        )));
                        self.ok("Group started. Send your friends the invitation.");
                    }
                    Err(e) => self.fail(plain_refusal(&e)),
                }
                self.refresh_group_tabs(&seed, false);
            }

            GroupTabCommand::Join { invite, my_name } => {
                match join_group(&book, &seed, &invite, &my_name) {
                    Ok((group, _)) => {
                        self.share(Some(ShareCode::new(
                            format!("Tell {} you joined", group_name(&group)),
                            "Send this back to the group. Their phones learn of you when they add it.",
                            &[group.to_invite()],
                        )));
                        self.ok(format!("You're in {}.", group_name(&group)));
                    }
                    Err(e) => self.fail(plain_refusal(&e)),
                }
                self.refresh_group_tabs(&seed, false);
            }

            GroupTabCommand::AddExpense {
                group,
                amount,
                split,
                memo,
            } => {
                let res = add_expense(
                    &book,
                    &seed,
                    &group.to_hex(),
                    amount,
                    &split.spec(),
                    &memo,
                    now_secs(),
                );
                match res {
                    Ok(entry) => {
                        self.share(Some(ShareCode::new(
                            "Send this to everyone who shares the cost",
                            "Each of them agrees to their share on their own phone and sends a code back. Until they all have, nobody owes anything for it.",
                            &[entry.to_code()],
                        )));
                        self.ok("Recorded. It counts once everyone who shares it agrees.");
                    }
                    Err(e) => self.fail(plain_refusal(&e)),
                }
                self.refresh_group_tabs(&seed, false);
            }

            GroupTabCommand::Import(text) => {
                // Nothing is signed on import, so no node is asked about payments.
                match import_codes(&book, &seed, &text, false, None) {
                    Ok(results) => {
                        let after = GroupTabBook::load(&book, &seed).unwrap_or_default();
                        let lines: Vec<ImportLine> =
                            results.iter().map(|r| report(r, &after)).collect();
                        let good = lines.iter().filter(|l| l.ok).count();
                        if good == 0 {
                            self.fail("Nothing was added. See why under the code.");
                        } else if good == lines.len() {
                            self.ok("Added. Each code's result is shown under it.");
                        } else {
                            self.ok("Added what could be read. See the rest under the code.");
                        }
                        self.imported(lines);
                    }
                    Err(e) => {
                        self.imported(Vec::new());
                        self.fail(format!("{}.", plain_refusal(&e).trim_end_matches('.')));
                    }
                }
                self.refresh_group_tabs(&seed, true);
            }

            GroupTabCommand::Agree { group, entry } => {
                // Confirming a payment made to this wallet clears the payer's debt, so the
                // network is asked again that the payment is there before anything is signed.
                if let Some(payment) = payment_of(&book, &seed, &group, &entry) {
                    match is_on_chain(&payment, self.endpoint()) {
                        Ok(true) => {}
                        Ok(false) => {
                            return self.fail(
                                "That payment hasn't reached the network yet, so there's nothing to confirm. Try again later.",
                            );
                        }
                        Err(e) => return self.fail(network_error(&e)),
                    }
                }
                match agree_to(&book, &seed, &group, &entry, Some(self.endpoint())) {
                    Ok(share) => {
                        self.share(Some(share));
                        self.ok("Signed. Send the code back so everyone's phone knows.");
                    }
                    Err(e) => self.fail(e),
                }
                self.refresh_group_tabs(&seed, false);
            }

            GroupTabCommand::Share { group, what } => {
                let hex = group.to_hex();
                let res = match what {
                    ShareWhat::Invite => invite_code(&book, &seed, &hex).map(|code| {
                        ShareCode::new(
                            "Invitation",
                            "Send this to someone to let them join. It carries every member this phone knows.",
                            &[code],
                        )
                    }),
                    ShareWhat::Everything => export_tab(&book, &seed, &hex).map(|text| {
                        let codes: Vec<String> = text.lines().map(str::to_owned).collect();
                        ShareCode::new(
                            "Everything in this group",
                            "Send this to a member to bring their phone up to date: the members and every entry this phone has.",
                            &codes,
                        )
                    }),
                    ShareWhat::Entry(id) => GroupTabBook::load(&book, &seed).and_then(|b| {
                        b.tab(&group)
                            .and_then(|t| t.entry(&id))
                            .map(|e| {
                                ShareCode::new(
                                    "Send this entry again",
                                    "For whoever still has to agree to it.",
                                    &[e.to_code()],
                                )
                            })
                            .ok_or_else(|| std::io::Error::other("That entry isn't on this phone."))
                    }),
                };
                match res {
                    Ok(code) => self.share(Some(code)),
                    Err(e) => self.fail(plain_refusal(&e)),
                }
            }

            GroupTabCommand::Settle { group } => {
                self.settle(&seed, &group);
                self.refresh_group_tabs(&seed, false);
            }
        }
    }
}
