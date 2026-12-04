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

//! Warranty cards (`crate::warranty`) on the command thread: issuing one as a deed, keeping a
//! card's text once it matches a deed this wallet holds, checking a card someone shows, and the
//! shop's void note.
//!
//! A child of `backend`, so it runs with the [`Worker`]'s helpers. The deed itself is core's
//! (`xcr_cli::deeds_and_endorsements`): issued here rather than through the Ownership panel's
//! command because the warranty book needs the new deed's id, which that command keeps to
//! itself. The same steps and words as Credits Mobile's `controller/warranty.rs`.

use std::path::PathBuf;

use xcr_cli::deeds_and_endorsements::{
    DeedView, deed_fee, issue_deed_with_seed, list_deeds_and_endorsements,
    lookup_deed_or_endorsement,
};
use xcr_cli::ownership_panel::journal_file_name;
use xcr_net::NodeRpcResponse;
use xcr_types::Hash32;

use super::mutate_state as mutate;
use super::worker::{Worker, network_error, now_secs};
use crate::warranty::{
    COLLECTION, Checked, HeldCard, HeldRow, IssuePlan, IssuedCard, Verdict, WarrantyBook,
    WarrantyView, book_file, judge, read_card,
};

/// What the warranty cards ask for. Issuing comes here only from the review dialog.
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
    /// The shop marks a card it issued void, on this device only.
    Void { deed_id: Hash32, note: String },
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

impl Worker<'_> {
    /// The warranty book of the wallet and network open now, where its data goes.
    fn warranty_book(&self) -> PathBuf {
        book_file(&self.data(), &self.address(), self.net_tag())
    }

    /// Reads the book, saying so when it can't be read (so nothing overwrites it).
    fn load_warranties(&self, seed: &[u8; 32]) -> Option<WarrantyBook> {
        match WarrantyBook::load(&self.warranty_book(), seed) {
            Ok(b) => Some(b),
            Err(_) => {
                self.fail(
                    "This computer's warranty cards can't be read. Nothing was changed; restore \
                     the file from a backup to see them.",
                );
                None
            }
        }
    }

    fn save_warranties(&self, seed: &[u8; 32], book: &WarrantyBook) -> bool {
        if book.save(&self.warranty_book(), seed).is_ok() {
            return true;
        }
        self.fail("Couldn't save to this computer. Try again.");
        false
    }

    pub(super) fn handle_warranty(&self, cmd: WarrantyCommand) {
        match cmd {
            WarrantyCommand::Refresh => self.refresh_warranties(),
            WarrantyCommand::Issue(plan) => self.issue_warranty(plan),
            WarrantyCommand::Keep { text } => self.keep_warranty(&text),
            WarrantyCommand::Check { text } => self.check_warranty(&text),
            WarrantyCommand::DismissCheck => mutate(self.state(), |s| s.warranty.check = None),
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
                        "Marked void on this computer. The customer still holds the deed: a \
                         card can't be taken back on the network.",
                    );
                }
                self.refresh_warranties();
            }
        }
    }

    /// Warranty deeds this wallet holds now, or why the network couldn't say.
    fn held_warranty_deeds(&self) -> Result<Vec<DeedView>, String> {
        let me = self.address();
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
    fn refresh_warranties(&self) {
        let Some(seed) = self.seed_quiet() else {
            return;
        };
        let here = (self.address(), self.mode());
        let Ok(book) = WarrantyBook::load(&self.warranty_book(), &seed) else {
            return self.fail(
                "This computer's warranty cards can't be read. Nothing was changed; restore the \
                 file from a backup to see them.",
            );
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
        mutate(self.state(), |s| {
            if (s.pocket_address, s.active_mode) != here {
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
        // The same journal line the Ownership screen writes, so "Your record of this deed"
        // there says this wallet issued it.
        let journal = self
            .data()
            .join(journal_file_name(&self.address(), self.net_tag()));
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
        mutate(self.state(), |s| s.warranty.just_issued = Some(card));
        self.refresh_warranties();
        if saved {
            self.ok(format!(
                "Card issued to {}. Give them the card now: copy it or let them scan it. The deed \
                 is theirs and can't be taken back.",
                plan.customer
            ));
        } else {
            self.fail(
                "The card was issued, but this computer couldn't keep its text. Copy the card \
                 shown now and keep it somewhere safe.",
            );
        }
    }

    /// Finds the deed a card belongs to: by the id in its text, else among the warranty deeds
    /// this wallet holds, else in the book.
    fn deed_of(
        &self,
        read: &crate::warranty::ReadCard,
        book: &WarrantyBook,
    ) -> Result<(Option<Hash32>, Option<DeedView>), String> {
        let id = match read.deed_id.or_else(|| book.deed_for(&read.card)) {
            Some(id) => id,
            None => {
                let fp = read.card.fingerprint();
                let held = self.held_warranty_deeds()?;
                match held.into_iter().find(|d| d.content_hash == fp) {
                    Some(d) => return Ok((Some(d.id), Some(d))),
                    None => return Ok((None, None)),
                }
            }
        };
        match lookup_deed_or_endorsement(id, self.endpoint()) {
            Ok((deed, _)) => Ok((Some(id), deed)),
            Err(e) => Err(network_error(&e)),
        }
    }

    fn keep_warranty(&self, text: &str) {
        let Some(seed) = self.seed() else { return };
        let read = match read_card(text) {
            Ok(r) => r,
            Err(e) => return self.fail(e.to_string()),
        };
        let Some(mut book) = self.load_warranties(&seed) else {
            return;
        };
        let (id, deed) = match self.deed_of(&read, &book) {
            Ok(found) => found,
            Err(e) => return self.fail(format!("Couldn't check the card: {e}")),
        };
        let (Some(id), Some(deed)) = (id, deed) else {
            return self.fail(
                "No warranty deed in this wallet matches this card. Ask the shop to issue it to \
                 this wallet, and to give you the card with its \"Deed id\" line.",
            );
        };
        let verdict = judge(&read.card, &deed);
        if !verdict.is_genuine() {
            return self.fail(verdict.words());
        }
        if deed.holder != self.address() {
            return self.fail(
                "This card's deed is held by another wallet. Only the wallet holding it can keep \
                 it as its own; use Check to look at it.",
            );
        }
        let item = read.card.item.clone();
        book.keep(HeldCard {
            deed_id: id,
            issuer: deed.issuer,
            card: read.card,
            saved_unix: now_secs(),
        });
        if self.save_warranties(&seed, &book) {
            self.ok(format!("Kept \"{item}\" with your warranties."));
        }
        self.refresh_warranties();
    }

    fn check_warranty(&self, text: &str) {
        let Some(seed) = self.seed() else { return };
        let read = match read_card(text) {
            Ok(r) => r,
            Err(e) => return self.fail(e.to_string()),
        };
        let book = WarrantyBook::load(&self.warranty_book(), &seed).unwrap_or_default();
        let (deed_id, deed, verdict) = match self.deed_of(&read, &book) {
            Ok((id, Some(deed))) => {
                let v = judge(&read.card, &deed);
                (id, Some(deed), v)
            }
            Ok((Some(id), None)) => (Some(id), None, Verdict::NoSuchDeed),
            Ok((None, _)) => (None, None, Verdict::NeedsId),
            Err(e) => (read.deed_id, None, Verdict::Unchecked(e)),
        };
        let void = deed_id.and_then(|id| book.void_note(&id).cloned());
        mutate(self.state(), |s| {
            s.warranty.check = Some(Checked {
                card: read.card,
                deed_id,
                deed,
                verdict,
                void,
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_app::{App, PASSWORD, PIN, in_decoy};
    use super::super::{UserCommand, guards_test_lock};
    use super::*;
    use crate::warranty::demo::card;

    fn files(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    fn issued(id: u8) -> IssuedCard {
        IssuedCard {
            deed_id: Hash32([id; 32]),
            customer: String::from("@maya.xcr"),
            card: card("Desk lamp", "Order 1043", 3, 1, "aa01bb02cc03"),
            issued_unix: 1,
            void: None,
        }
    }

    /// Through the command thread: each wallet's cards stay its own, a void note is kept, and
    /// the duress PIN's decoy keeps its own book that never reaches the real wallet's folder.
    #[test]
    fn a_decoys_warranties_are_its_own_and_leave_no_trace() {
        let _guards = guards_test_lock();
        let decoy = xcr_sdk::new_master_seed();
        let app = App::with_duress_pin("warranty-decoy", &decoy);
        app.run(UserCommand::UnlockWallet {
            password: PASSWORD.into(),
        });
        assert!(!in_decoy(&app));
        // A card this wallet issued, as the issue step leaves it.
        app.worker(|w| {
            let seed = w.seed_quiet().unwrap();
            let mut book = WarrantyBook::default();
            book.add_issued(issued(0xb1));
            assert!(w.save_warranties(&seed, &book));
        });
        app.run(UserCommand::Warranty(WarrantyCommand::Void {
            deed_id: Hash32([0xb1; 32]),
            note: String::from("Returned for a refund"),
        }));
        assert!(app.toast().starts_with("Marked void on this computer."));
        let s = app.snap();
        assert_eq!(
            s.warranty.loaded_for,
            Some((s.pocket_address, s.active_mode))
        );
        assert_eq!(s.warranty.issued.len(), 1);
        assert_eq!(
            s.warranty.issued[0].void.as_ref().map(|v| v.note.as_str()),
            Some("Returned for a refund")
        );
        // A card it didn't issue can't be voided.
        app.run(UserCommand::Warranty(WarrantyCommand::Void {
            deed_id: Hash32([0xee; 32]),
            note: String::new(),
        }));
        assert_eq!(app.toast(), "This wallet didn't issue that card.");
        app.run(UserCommand::LockWallet);
        let before = files(&app.dir);
        assert!(before.iter().any(|f| f.starts_with("warranties-")));

        app.run(UserCommand::UnlockWallet {
            password: PIN.into(),
        });
        assert!(in_decoy(&app));
        app.run(UserCommand::Warranty(WarrantyCommand::Refresh));
        // The decoy sees no card of the real wallet's, and its own stay out of the app's folder.
        let s = app.snap();
        assert_eq!(
            s.warranty.loaded_for,
            Some((s.pocket_address, s.active_mode))
        );
        assert!(s.warranty.issued.is_empty() && s.warranty.held.is_empty());
        app.worker(|w| {
            let seed = w.seed_quiet().unwrap();
            let mut book = WarrantyBook::default();
            book.add_issued(issued(0xd1));
            assert!(w.save_warranties(&seed, &book));
        });
        app.run(UserCommand::Warranty(WarrantyCommand::Refresh));
        assert_eq!(app.snap().warranty.issued[0].deed_id, Hash32([0xd1; 32]));
        assert_eq!(
            files(&app.dir),
            before,
            "the decoy wrote to the app's folder"
        );
        app.run(UserCommand::LockWallet);

        app.run(UserCommand::UnlockWallet {
            password: PASSWORD.into(),
        });
        app.run(UserCommand::Warranty(WarrantyCommand::Refresh));
        let s = app.snap();
        assert_eq!(s.warranty.issued.len(), 1);
        assert_eq!(s.warranty.issued[0].deed_id, Hash32([0xb1; 32]));
        app.run(UserCommand::LockWallet);
    }

    /// Text that isn't a card is refused before anything else happens.
    #[test]
    fn keeping_or_checking_text_that_isnt_a_card_says_so() {
        let _guards = guards_test_lock();
        let app = App::new("warranty-not-a-card");
        app.run(UserCommand::CreateOrSetupWallet {
            password: Some(PASSWORD.into()),
            recovery_words: None,
        });
        let _ = app.toast();
        app.run(UserCommand::Warranty(WarrantyCommand::Keep {
            text: String::from("xcrclaim1_00"),
        }));
        assert!(app.toast().starts_with("That isn't a warranty card."));
        app.run(UserCommand::Warranty(WarrantyCommand::Check {
            text: String::from("Credits warranty card 9\nItem: x"),
        }));
        assert!(
            app.toast()
                .starts_with("This card was made by a newer app.")
        );
        assert!(app.snap().warranty.check.is_none());
    }
}
