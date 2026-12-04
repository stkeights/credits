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

//! Warranty cards (`crate::core::warranty`) on the command thread: issuing one as a deed,
//! keeping a card's text once it matches a deed this wallet holds, checking a card someone
//! shows, and the shop's void note.
//!
//! A child of the controller, so it runs with the worker's own helpers. The deed itself is
//! core's (`xcr_cli::deeds_and_endorsements`): issued here rather than through the Ownership
//! screen's command because the warranty book needs the new deed's id, which that command keeps
//! to itself. The same steps and words as Credits Desktop's `backend/warranty.rs`.

use std::path::PathBuf;

use xcr_cli::deeds_and_endorsements::{
    DeedView, deed_fee, issue_deed_with_seed, list_deeds_and_endorsements,
    lookup_deed_or_endorsement,
};
use xcr_cli::ownership_panel::journal_file_name;
use xcr_net::NodeRpcResponse;
use xcr_types::Hash32;

use super::{Worker, mutate, network_error, now_secs, read};
use crate::core::warranty::{
    COLLECTION, Checked, HeldCard, HeldRow, IssuePlan, IssuedCard, ReadCard, Verdict, WarrantyBook,
    WarrantyView, book_file, judge, read_card,
};

/// What the warranty screens ask for. Issuing comes here only from the review sheet.
#[derive(Debug)]
pub enum WarrantyCommand {
    /// Reads the book and which warranty deeds this wallet holds.
    Refresh,
    /// Issues the card as a deed to the customer.
    Issue(IssuePlan),
    /// Keeps a card's text, once it matches a warranty deed this wallet holds.
    Keep { text: String },
    /// Checks a card someone shows against the network.
    Check { text: String },
    /// Clears the last check.
    DismissCheck,
    /// The shop marks a card it issued void, on this phone only.
    Void { deed_id: Hash32, note: String },
}

impl WarrantyCommand {
    /// What the snackbar says while it runs.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Issue(_) => Some("Issuing the card…"),
            Self::Keep { .. } | Self::Check { .. } => Some("Checking the card…"),
            Self::Refresh | Self::DismissCheck | Self::Void { .. } => None,
        }
    }
}

/// The deed id of an accepted issue, or the network's reason.
fn accepted(res: std::io::Result<NodeRpcResponse>) -> Result<Hash32, String> {
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            ..
        }) => Ok(contract_id),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(message),
        Ok(_) => Err(String::from(
            "The network gave an unexpected answer. Try again.",
        )),
        Err(e) => Err(network_error(&e)),
    }
}

const UNREADABLE: &str = "This phone's warranty cards can't be read. Nothing was changed; restore \
                          the file from a backup to see them.";

impl Worker {
    /// The warranty book of the wallet and network open now, where its data goes.
    fn warranty_book(&self) -> PathBuf {
        let st = read(&self.state);
        book_file(&self.paths.data(), &st.address, st.network.tag())
    }

    /// Reads the book, saying so when it can't be read (so nothing overwrites it).
    fn load_warranties(&self, seed: &[u8; 32]) -> Option<WarrantyBook> {
        match WarrantyBook::load(&self.warranty_book(), seed) {
            Ok(b) => Some(b),
            Err(_) => {
                self.fail(UNREADABLE);
                None
            }
        }
    }

    fn save_warranties(&self, seed: &[u8; 32], book: &WarrantyBook) -> bool {
        if book.save(&self.warranty_book(), seed).is_ok() {
            return true;
        }
        self.fail("Couldn't save to this phone. Try again.");
        false
    }

    pub(super) fn handle_warranty(&self, cmd: WarrantyCommand) {
        match cmd {
            WarrantyCommand::Refresh => self.refresh_warranties(),
            WarrantyCommand::Issue(plan) => self.issue_warranty(plan),
            WarrantyCommand::Keep { text } => self.keep_warranty(&text),
            WarrantyCommand::Check { text } => self.check_warranty(&text),
            WarrantyCommand::DismissCheck => mutate(&self.state, |s| s.warranty.check = None),
            WarrantyCommand::Void { deed_id, note } => {
                let Some(seed) = self.seed() else { return };
                let Some(mut book) = self.load_warranties(&seed) else {
                    return;
                };
                if !book.void(&deed_id, &note, now_secs()) {
                    return self.fail("This wallet didn't issue that card.");
                }
                if self.save_warranties(&seed, &book) {
                    self.ok(
                        "Marked void on this phone. The customer still holds the deed: a card \
                         can't be taken back on the network.",
                    );
                }
                self.refresh_warranties();
            }
        }
    }

    /// Warranty deeds this wallet holds now, or why the network couldn't say.
    fn held_warranty_deeds(&self) -> Result<Vec<DeedView>, String> {
        let me = read(&self.state).address;
        list_deeds_and_endorsements(Some(me), self.endpoint())
            .map(|(deeds, _)| {
                deeds
                    .into_iter()
                    .filter(|d| d.holder == me && d.collection == COLLECTION)
                    .collect()
            })
            .map_err(|e| network_error(&e))
    }

    /// Re-reads the view for the wallet and network open now.
    pub(super) fn refresh_warranties(&self) {
        let Some(seed) = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes()) else {
            return;
        };
        let here = self.here();
        let Ok(book) = WarrantyBook::load(&self.warranty_book(), &seed) else {
            return self.fail(UNREADABLE);
        };
        let deeds = self.held_warranty_deeds().ok();
        let held = book
            .held
            .iter()
            .rev()
            .map(|h| HeldRow {
                held: h.clone(),
                still_held: deeds.as_ref().map(|d| d.iter().any(|d| d.id == h.deed_id)),
            })
            .collect();
        let waiting = deeds
            .iter()
            .flatten()
            .filter(|d| !book.held.iter().any(|h| h.deed_id == d.id))
            .cloned()
            .collect();
        mutate(&self.state, |s| {
            if (s.address, s.network) != here {
                return;
            }
            let fresh = s.warranty.loaded_for != Some(here);
            s.warranty = WarrantyView {
                loaded_for: Some(here),
                held,
                waiting,
                issued: book.issued.iter().rev().cloned().collect(),
                online: deeds.is_some(),
                check: if fresh { None } else { s.warranty.check.take() },
                just_issued: if fresh {
                    None
                } else {
                    s.warranty.just_issued.take()
                },
            };
        });
        self.repaint();
    }

    fn issue_warranty(&self, plan: IssuePlan) {
        let Some(seed) = self.seed() else { return };
        if !self.spendable_check(deed_fee()) {
            return;
        }
        let Some(mut book) = self.load_warranties(&seed) else {
            return;
        };
        let text = plan.card.to_text();
        let salt = xcr_sdk::random_salt16("XCR.APP.WARRANTY_ISSUE.V1");
        let res = issue_deed_with_seed(
            &seed,
            &plan.customer,
            COLLECTION,
            plan.card.title(),
            &text,
            salt,
            self.endpoint(),
        );
        let id = match accepted(res) {
            Ok(id) => id,
            Err(e) => return self.fail(format!("Couldn't issue the card: {e}")),
        };
        // The same journal line the Ownership screen writes, so its record of this deed says
        // this wallet issued it.
        let (me, net) = self.here();
        let journal = self.paths.data().join(journal_file_name(&me, net.tag()));
        let note = format!("to {}", plan.customer);
        xcr_sdk::journal_record(&journal, &seed, xcr_sdk::DEED_ISSUED, &id, &note);
        let card = IssuedCard {
            deed_id: id,
            customer: plan.customer.clone(),
            card: plan.card,
            issued_unix: now_secs(),
            void: None,
        };
        book.add_issued(card.clone());
        let saved = book.save(&self.warranty_book(), &seed).is_ok();
        mutate(&self.state, |s| s.warranty.just_issued = Some(card));
        self.refresh_warranties();
        if saved {
            self.ok(format!(
                "Card issued to {}. Give them the card now: let them scan it or send the text. \
                 The deed is theirs and can't be taken back.",
                plan.customer
            ));
        } else {
            self.fail(
                "The card was issued, but this phone couldn't keep its text. Copy the card shown \
                 now and keep it somewhere safe.",
            );
        }
    }

    /// Finds the deed a card belongs to: by the id in its text, else in the book, else among
    /// the warranty deeds this wallet holds.
    fn deed_of(
        &self,
        read_card: &ReadCard,
        book: &WarrantyBook,
    ) -> Result<(Option<Hash32>, Option<DeedView>), String> {
        let Some(id) = read_card.deed_id.or_else(|| book.deed_for(&read_card.card)) else {
            let fp = read_card.card.fingerprint();
            let held = self.held_warranty_deeds()?;
            return Ok(match held.into_iter().find(|d| d.content_hash == fp) {
                Some(d) => (Some(d.id), Some(d)),
                None => (None, None),
            });
        };
        match lookup_deed_or_endorsement(id, self.endpoint()) {
            Ok((deed, _)) => Ok((Some(id), deed)),
            Err(e) => Err(network_error(&e)),
        }
    }

    fn keep_warranty(&self, text: &str) {
        let Some(seed) = self.seed() else { return };
        let read_card = match read_card(text) {
            Ok(r) => r,
            Err(e) => return self.fail(e.to_string()),
        };
        let Some(mut book) = self.load_warranties(&seed) else {
            return;
        };
        let (id, deed) = match self.deed_of(&read_card, &book) {
            Ok(found) => found,
            Err(e) => return self.fail(format!("Couldn't check the card: {e}")),
        };
        let (Some(id), Some(deed)) = (id, deed) else {
            return self.fail(
                "No warranty deed in this wallet matches this card. Ask the shop to issue it to \
                 this wallet, and to give you the card with its \"Deed id\" line.",
            );
        };
        let verdict = judge(&read_card.card, &deed);
        if !verdict.is_genuine() {
            return self.fail(verdict.words());
        }
        if deed.holder != read(&self.state).address {
            return self.fail(
                "This card's deed is held by another wallet. Only the wallet holding it can keep \
                 it as its own; use Check to look at it.",
            );
        }
        let item = read_card.card.item.clone();
        book.keep(HeldCard {
            deed_id: id,
            issuer: deed.issuer,
            card: read_card.card,
            saved_unix: now_secs(),
        });
        if self.save_warranties(&seed, &book) {
            self.ok(format!("Kept \"{item}\" with your warranties."));
        }
        self.refresh_warranties();
    }

    fn check_warranty(&self, text: &str) {
        let Some(seed) = self.seed() else { return };
        let read_card = match read_card(text) {
            Ok(r) => r,
            Err(e) => return self.fail(e.to_string()),
        };
        let book = WarrantyBook::load(&self.warranty_book(), &seed).unwrap_or_default();
        let (deed_id, deed, verdict) = match self.deed_of(&read_card, &book) {
            Ok((id, Some(deed))) => {
                let v = judge(&read_card.card, &deed);
                (id, Some(deed), v)
            }
            Ok((Some(id), None)) => (Some(id), None, Verdict::NoSuchDeed),
            Ok((None, _)) => (None, None, Verdict::NeedsId),
            Err(e) => (read_card.deed_id, None, Verdict::Unchecked(e)),
        };
        let void = deed_id.and_then(|id| book.void_note(&id).cloned());
        mutate(&self.state, |s| {
            s.warranty.check = Some(Checked {
                card: read_card.card,
                deed_id,
                deed,
                verdict,
                void,
            });
        });
        self.repaint();
    }
}
