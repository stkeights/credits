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

//! Paying a Lightning invoice with XCR through someone who has Lightning (`core::lightning`):
//! the payer's lock, the other side's check and claim, and taking an unclaimed lock back.
//!
//! The lock is an ordinary Credits hash-locked payment signed on this command thread
//! (`xcr_wallet::cli_htlc_lock_with_seed`, which also runs core's co-pilot check), tied to the
//! invoice's payment hash with a time limit inside the invoice's expiry, as core's
//! `cli_lock_xcr_to_bolt11` does. The lock's ID is worked out and kept before it is sent, so a
//! lock whose answer never arrived is still followed.

use std::path::Path;

use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{htlc_lock_signing_digest, random_salt16};
use xcr_wallet::atomic_swaps::{self, HtlcView, map_wire_htlcs};

use super::shared::{Books, mutate, network_error, read, receipt, toast};
use super::{Shared, Worker, fee, now_secs};
use crate::core::lightning::{
    self, LightningView, LnItem, MakerCheck, Role, check_lock, date_words, decode_invoice,
    lock_expiry, parse_code, proof_fits,
};

/// What the Lightning screens ask for.
pub enum LightningCommand {
    /// Locks `xcr` for `invoice`, payable to `maker` with the invoice's payment proof.
    Lock {
        invoice: String,
        maker: Address,
        xcr: Amount,
    },
    /// The person with Lightning: checks a payer's code on the network and keeps it.
    Check { code: String },
    /// The person with Lightning: claims the XCR with the invoice's payment proof.
    Claim {
        escrow_id: Hash32,
        preimage: [u8; 32],
    },
    /// The payer: takes back a lock past its time limit now (the app also does it by itself).
    TakeBack(Hash32),
    /// Takes a finished lock, or one the network never saw, off this phone's list.
    Forget(Hash32),
}

impl std::fmt::Debug for LightningCommand {
    /// Preimages are bearer secrets and never reach logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lock { maker, xcr, .. } => f
                .debug_struct("Lock")
                .field("maker", maker)
                .field("xcr", xcr)
                .finish(),
            Self::Check { .. } => f.write_str("Check { .. }"),
            Self::Claim { escrow_id, .. } => f
                .debug_struct("Claim")
                .field("lock_id", escrow_id)
                .field("preimage", &"<redacted>")
                .finish(),
            Self::TakeBack(id) => f.debug_tuple("TakeBack").field(id).finish(),
            Self::Forget(id) => f.debug_tuple("Forget").field(id).finish(),
        }
    }
}

impl LightningCommand {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Lock { .. } => Some("Locking…"),
            Self::Check { .. } => Some("Checking the lock…"),
            Self::Claim { .. } => Some("Claiming…"),
            Self::TakeBack(_) => Some("Taking it back…"),
            Self::Forget(_) => None,
        }
    }
}

/// The words after a lock: what happened, what happens next and when.
pub fn locked_words(xcr: &str, expiry_unix: u64) -> String {
    format!(
        "Locked {xcr}. Now send the code to the person with Lightning. They can claim it until {}; if they don't pay the invoice by then, it comes back to you automatically.",
        date_words(expiry_unix)
    )
}

/// Takes back this wallet's locks that passed their time limit unclaimed. Called by the
/// poller after it reads the network's locks; an unclaimed lock only comes back when someone
/// asks for it, so the payer's app does.
pub(super) fn take_back_due(
    state: &Shared,
    books: &Books,
    dir: &Path,
    seed: &[u8; 32],
    node: std::net::SocketAddr,
) {
    let st = read(state);
    let items = st.lightning.items_for(st.address, st.network);
    for item in lightning::due_back(items, &st.swaps.htlcs, &st.address, now_secs()) {
        if receipt(atomic_swaps::refund_htlc(item.escrow_id, node)).is_ok() {
            books.current(dir, state, |b| {
                b.record(
                    seed,
                    "voucher_in",
                    item.xcr,
                    item.escrow_id.to_hex(),
                    "Lightning invoice not paid in time: XCR back",
                );
            });
            mutate(state, |s| {
                let shown = s.show(item.xcr);
                toast(
                    s,
                    format!(
                        "{shown} came back to you: nobody paid the Lightning invoice before the time limit."
                    ),
                    true,
                );
            });
        }
    }
}

impl Worker {
    /// Reads the open wallet's locks into the view, after an unlock or a network switch.
    pub(super) fn load_lightning(&self, seed: &[u8; 32]) {
        let (owner, network) = self.here();
        let path = lightning::book_path(&self.paths.data(), &owner, network);
        let (items, unreadable) = match lightning::load(&path, seed) {
            Ok(items) => (items, false),
            Err(_) => (Vec::new(), true),
        };
        mutate(&self.state, |st| {
            st.lightning = LightningView {
                scope: Some((owner, network)),
                items,
                unreadable,
            };
        });
    }

    /// Changes the open wallet's list and saves it. `false` (and a message) when its file
    /// can't be read or written, so nothing in it is overwritten.
    fn update_lightning(&self, seed: &[u8; 32], f: impl FnOnce(&mut Vec<LnItem>)) -> bool {
        let (owner, network) = self.here();
        let path = lightning::book_path(&self.paths.data(), &owner, network);
        let Ok(mut items) = lightning::load(&path, seed) else {
            mutate(&self.state, |st| st.lightning.unreadable = true);
            self.fail("This wallet's list of Lightning payments can't be read, so nothing new is kept in it.");
            return false;
        };
        f(&mut items);
        let saved = lightning::save(&path, seed, &items);
        mutate(&self.state, |st| {
            st.lightning = LightningView {
                scope: Some((owner, network)),
                items,
                unreadable: false,
            };
        });
        if let Err(e) = saved {
            self.fail(format!(
                "Couldn't save the list of Lightning payments ({e})."
            ));
            return false;
        }
        true
    }

    /// The network's locks, read now, and kept in the snapshot for the screens.
    fn fresh_htlcs(&self) -> Result<Vec<HtlcView>, String> {
        let list = xcr_wallet::cli_htlc_list(self.endpoint()).map_err(|e| network_error(&e))?;
        let htlcs = map_wire_htlcs(list);
        mutate(&self.state, |st| st.swaps.htlcs = htlcs.clone());
        Ok(htlcs)
    }

    pub(super) fn handle_lightning(&self, cmd: LightningCommand) {
        let Some(seed) = self.seed() else { return };
        match cmd {
            LightningCommand::Lock {
                invoice,
                maker,
                xcr,
            } => self.lock_for_invoice(&seed, &invoice, maker, xcr),
            LightningCommand::Check { code } => self.check_code(&seed, &code),
            LightningCommand::Claim {
                escrow_id,
                preimage,
            } => self.claim_with_proof(&seed, escrow_id, preimage),
            LightningCommand::TakeBack(id) => {
                match receipt(atomic_swaps::refund_htlc(id, self.endpoint())) {
                    Ok(_) => self.ok("Taken back. The XCR is in your wallet again."),
                    Err(e) => self.fail(format!("Couldn't take it back: {e}")),
                }
            }
            LightningCommand::Forget(id) => {
                if self.update_lightning(&seed, |items| items.retain(|i| i.escrow_id != id)) {
                    self.ok("Removed from this phone's list. Nothing on the network changed.");
                }
            }
        }
    }

    fn lock_for_invoice(&self, seed: &[u8; 32], text: &str, maker: Address, xcr: Amount) {
        let (me, network) = self.here();
        let inv = match decode_invoice(text, network) {
            Ok(i) => i,
            Err(e) => return self.fail(e.words()),
        };
        let now = now_secs();
        let expiry = match lock_expiry(&inv, now) {
            Ok(x) => x,
            Err(e) => return self.fail(e.words()),
        };
        if maker == me {
            return self.fail(
                "That's this wallet's own address. Enter the address of the person with Lightning.",
            );
        }
        if xcr.is_zero() || !self.spendable_check(xcr.saturating_add(fee())) {
            return;
        }
        // The lock's ID, worked out as core signs it, kept before anything is sent: an answer
        // lost on a poor connection never loses track of the XCR.
        let salt = random_salt16("XCR.MOBILE.LIGHTNING_LOCK.V1");
        let escrow_id = htlc_lock_signing_digest(
            &self.chain(),
            &me,
            &maker,
            xcr,
            fee(),
            &inv.payment_hash,
            expiry,
            &salt,
        );
        let item = LnItem {
            role: Role::Payer,
            escrow_id,
            other: maker,
            xcr,
            expiry_unix: expiry,
            kept_unix: now,
            invoice: inv.text.clone(),
        };
        if !self.update_lightning(seed, |items| lightning::upsert(items, item)) {
            return;
        }
        let res = xcr_wallet::cli_htlc_lock_with_seed(
            seed,
            &lightning::full_address(&maker),
            xcr,
            &inv.payment_hash.to_hex(),
            expiry,
            salt,
            self.endpoint(),
        );
        // Only a connection that failed leaves it unknown whether the lock went through.
        let unknown = matches!(&res, Err(e) if network_error(e) != e.to_string());
        match receipt(res) {
            Ok(_) => {
                self.books.current(&self.paths.data(), &self.state, |b| {
                    b.record(
                        seed,
                        "voucher_out",
                        xcr,
                        escrow_id.to_hex(),
                        "Lightning invoice, through someone with Lightning",
                    );
                });
                let shown = read(&self.state).show(xcr);
                self.ok(locked_words(&shown, expiry));
            }
            Err(e) if unknown => self.fail(format!(
                "{e} If the lock went through, it shows in your list within a minute; if not, nothing left your wallet."
            )),
            Err(e) => {
                // Refused: nothing was locked, so nothing to follow.
                self.update_lightning(seed, |items| items.retain(|i| i.escrow_id != escrow_id));
                self.fail(format!("Couldn't lock it: {e}"));
            }
        }
    }

    fn check_code(&self, seed: &[u8; 32], text: &str) {
        let (me, network) = self.here();
        let code = match parse_code(text) {
            Ok(c) => c,
            Err(e) => return self.fail(e.words()),
        };
        let inv = match decode_invoice(&code.invoice, network) {
            Ok(i) => i,
            Err(e) => return self.fail(e.words()),
        };
        let htlcs = match self.fresh_htlcs() {
            Ok(h) => h,
            Err(e) => return self.fail(e),
        };
        match check_lock(&code, &inv, &htlcs, &me, now_secs()) {
            MakerCheck::Ready {
                payer,
                expiry_unix,
                hurry,
            } => {
                let item = LnItem {
                    role: Role::Maker,
                    escrow_id: code.escrow_id,
                    other: payer,
                    xcr: code.xcr,
                    expiry_unix,
                    kept_unix: now_secs(),
                    invoice: inv.text.clone(),
                };
                if self.update_lightning(seed, |items| lightning::upsert(items, item)) {
                    let rush = if hurry {
                        " Don't wait: time is short."
                    } else {
                        ""
                    };
                    self.ok(format!(
                        "The lock is there and is for you. Pay the invoice in your Lightning wallet, then paste the payment proof here before {}.{rush}",
                        date_words(expiry_unix)
                    ));
                }
            }
            other => self.fail(other.refusal().unwrap_or_default()),
        }
    }

    fn claim_with_proof(&self, seed: &[u8; 32], escrow_id: Hash32, preimage: [u8; 32]) {
        let me = read(&self.state).address;
        let htlcs = match self.fresh_htlcs() {
            Ok(h) => h,
            Err(e) => return self.fail(e),
        };
        let Some(h) = htlcs.iter().find(|h| h.escrow_id == escrow_id) else {
            return self.fail("That lock isn't on the network this phone uses.");
        };
        if h.recipient != me {
            return self.fail("That lock pays a different wallet, not this one.");
        }
        // Checked here before anything is sent: a wrong proof is said plainly, not as the
        // network's refusal.
        if !proof_fits(&preimage, &h.hashlock) {
            return self.fail("That isn't the payment proof for this invoice. Copy the proof (also called preimage) your Lightning wallet shows for this payment.");
        }
        if !h.is_open() || now_secs() >= h.expiry_unix {
            return self.fail("This lock can't be claimed any more: it was claimed already, or its time limit passed.");
        }
        let amount = h.amount;
        match receipt(atomic_swaps::claim_htlc(
            escrow_id,
            preimage,
            self.endpoint(),
        )) {
            Ok(_) => {
                self.books.current(&self.paths.data(), &self.state, |b| {
                    b.record(
                        seed,
                        "voucher_in",
                        amount,
                        escrow_id.to_hex(),
                        "Paid a Lightning invoice for someone",
                    );
                });
                let shown = read(&self.state).show(amount);
                self.ok(format!(
                    "Claimed {shown}. It's in your wallet, and the payer's app now shows the invoice as paid."
                ));
            }
            Err(e) => self.fail(format!("Couldn't claim it: {e}")),
        }
    }
}
