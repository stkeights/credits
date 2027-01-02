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

//! Paying a Lightning invoice with XCR through someone who has Lightning, on the command
//! thread (`crate::lightning` holds the rules and the file): the payer's lock, the other side's
//! check and claim, and taking an unclaimed lock back. Said and done the same way as Credits
//! Mobile's.
//!
//! A child of `backend`, so it runs with the [`Worker`]'s helpers. The lock is an ordinary
//! Credits hash-locked payment signed here (`xcr_wallet::cli_htlc_lock_with_seed`, which also runs
//! core's co-pilot check), tied to the invoice's payment hash with a time limit inside the
//! invoice's expiry, as core's `cli_lock_xcr_to_bolt11` does. That core function opens a wallet
//! file by its path, which the app can't hand it, so its time-limit rule is applied here
//! ([`lock_expiry`]). The lock's ID is worked out and kept before it is sent, so a lock whose
//! answer never arrived is still followed.
//!
//! The network never gives an unclaimed lock back by itself: someone has to ask. The poller asks
//! for a round ([`tick`]) and this thread takes back this wallet's locks that passed their time
//! limit, so every write to the file happens here.

use std::sync::Mutex;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{htlc_lock_signing_digest, random_salt16};
use xcr_wallet::atomic_swaps::{self, HtlcView, map_wire_htlcs};

use super::snapshot::{ActiveNetworkMode, lock_unpoisoned};
use super::worker::{Worker, fee, network_error, now_secs};
use super::{SharedUiState, UiSnapshot, UserCommand, mutate_state, read_state};
use crate::lightning::{
    self, LightningView, LnItem, Role, date_words, decode_invoice, lock_expiry,
};

mod maker;

/// The poller asks for a take-back round at most this often.
const MIN_GAP: Duration = Duration::from_secs(60);

/// What the Lightning card and the poller ask for.
#[derive(Clone, PartialEq, Eq)]
pub enum LightningCommand {
    /// Reads the open wallet's list into the snapshot (a new wallet or network).
    Load,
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
    /// The poller: takes back every lock of this wallet past its time limit.
    TakeBackDue,
    /// Takes a finished lock, or one the network never saw, off this computer's list.
    Forget(Hash32),
}

impl std::fmt::Debug for LightningCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Load => f.write_str("Load"),
            Self::Lock {
                invoice,
                maker,
                xcr,
            } => f
                .debug_struct("Lock")
                .field("invoice", invoice)
                .field("maker", maker)
                .field("xcr", xcr)
                .finish(),
            Self::Check { code } => f.debug_struct("Check").field("code", code).finish(),
            Self::Claim { escrow_id, .. } => f
                .debug_struct("Claim")
                .field("id", escrow_id)
                .field("preimage", &"<redacted>")
                .finish(),
            Self::TakeBack(id) => f.debug_tuple("TakeBack").field(id).finish(),
            Self::TakeBackDue => f.write_str("TakeBackDue"),
            Self::Forget(id) => f.debug_tuple("Forget").field(id).finish(),
        }
    }
}

impl Drop for LightningCommand {
    fn drop(&mut self) {
        if let Self::Claim { preimage, .. } = self {
            xcr_crypto::zeroize_bytes(preimage);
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

/// Decides, on each poller tick, whether the list needs loading or a take-back round.
#[derive(Default)]
pub(crate) struct Trigger {
    scope: Option<(Address, ActiveNetworkMode)>,
    last: Option<Instant>,
}

impl Trigger {
    pub(crate) fn tick(&mut self, st: &UiSnapshot, now: u64) -> Option<LightningCommand> {
        if !st.initialized || st.locked {
            // The list is cleared on lock, so the next unlock reads it again.
            self.scope = None;
            return None;
        }
        let scope = Some((st.account_address, st.active_mode));
        if self.scope != scope {
            *self = Self { scope, last: None };
            return Some(LightningCommand::Load);
        }
        let items = st.lightning.items_for(st.account_address, st.active_mode);
        let due = !lightning::due_back(items, &st.atomic_swaps.htlcs, &st.account_address, now)
            .is_empty();
        let quiet = self.last.is_none_or(|t| t.elapsed() >= MIN_GAP);
        if st.node_online && due && quiet {
            self.last = Some(Instant::now());
            return Some(LightningCommand::TakeBackDue);
        }
        None
    }
}

/// Called by the poller thread after each tick: asks the command thread for what the list
/// needs, so its file is only ever written there.
pub(crate) fn tick(state: &SharedUiState, cmd_tx: &Sender<UserCommand>) {
    static TRIGGER: Mutex<Option<Trigger>> = Mutex::new(None);
    let mut t = lock_unpoisoned(&TRIGGER);
    if let Some(c) = t
        .get_or_insert_with(Trigger::default)
        .tick(&read_state(state), now_secs())
    {
        let _ = cmd_tx.send(UserCommand::Lightning(c));
    }
}

/// The node's answer to a signed or unsigned contract request: its message, or why not.
fn receipt(res: std::io::Result<NodeRpcResponse>) -> Result<String, String> {
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => Ok(message),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(message),
        Ok(other) => Err(format!("Unexpected reply from node: {other:?}")),
        Err(e) => Err(network_error(&e)),
    }
}

impl Worker<'_> {
    pub(super) fn handle_lightning(&self, cmd: LightningCommand) {
        let quiet = matches!(cmd, LightningCommand::Load | LightningCommand::TakeBackDue);
        let seed = if quiet {
            self.seed_quiet()
        } else {
            self.seed()
        };
        let Some(seed) = seed else { return };
        match &cmd {
            LightningCommand::Load => self.load_lightning(&seed),
            LightningCommand::Lock {
                invoice,
                maker,
                xcr,
            } => self.lock_for_invoice(&seed, invoice, *maker, *xcr),
            LightningCommand::Check { code } => self.check_code(&seed, code),
            LightningCommand::Claim {
                escrow_id,
                preimage,
            } => self.claim_with_proof(&seed, *escrow_id, *preimage),
            LightningCommand::TakeBack(id) => {
                match receipt(atomic_swaps::refund_htlc(*id, self.endpoint())) {
                    Ok(_) => {
                        let _ = self.fresh_htlcs();
                        self.ok("Taken back. The XCR is in your wallet again.");
                    }
                    Err(e) => self.fail(format!("Couldn't take it back: {e}")),
                }
            }
            LightningCommand::TakeBackDue => self.take_back_due(&seed),
            LightningCommand::Forget(id) => {
                let id = *id;
                if self.update_lightning(&seed, |items| items.retain(|i| i.escrow_id != id)) {
                    self.ok("Removed from this computer's list. Nothing on the network changed.");
                }
            }
        }
    }

    fn book(&self) -> std::path::PathBuf {
        lightning::book_path(&self.data(), &self.address(), self.mode())
    }

    /// Reads the open wallet's list into the view.
    fn load_lightning(&self, seed: &[u8; 32]) {
        let scope = Some((self.address(), self.mode()));
        let (items, unreadable) = match lightning::load(&self.book(), seed) {
            Ok(items) => (items, false),
            Err(_) => (Vec::new(), true),
        };
        mutate_state(self.state(), |st| {
            st.lightning = LightningView {
                scope,
                items,
                unreadable,
            };
        });
    }

    /// Changes the open wallet's list and saves it. `false` (and a message) when its file
    /// can't be read or written, so nothing in it is overwritten.
    pub(super) fn update_lightning(
        &self,
        seed: &[u8; 32],
        f: impl FnOnce(&mut Vec<LnItem>),
    ) -> bool {
        let scope = Some((self.address(), self.mode()));
        let path = self.book();
        let Ok(mut items) = lightning::load(&path, seed) else {
            mutate_state(self.state(), |st| st.lightning.unreadable = true);
            self.fail("This wallet's list of Lightning payments can't be read, so nothing new is kept in it.");
            return false;
        };
        f(&mut items);
        let saved = lightning::save(&path, seed, &items);
        mutate_state(self.state(), |st| {
            st.lightning = LightningView {
                scope,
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
    pub(super) fn fresh_htlcs(&self) -> Result<Vec<HtlcView>, String> {
        let list = xcr_wallet::cli_htlc_list(self.endpoint()).map_err(|e| network_error(&e))?;
        let htlcs = map_wire_htlcs(list);
        mutate_state(self.state(), |st| st.atomic_swaps.htlcs = htlcs.clone());
        Ok(htlcs)
    }

    /// Takes back this wallet's locks that passed their time limit unclaimed. An unclaimed lock
    /// only comes back when someone asks for it, so the payer's app does.
    fn take_back_due(&self, seed: &[u8; 32]) {
        let Ok(htlcs) = self.fresh_htlcs() else {
            return;
        };
        let st = read_state(self.state());
        let items = st.lightning.items_for(st.account_address, st.active_mode);
        let due: Vec<LnItem> = lightning::due_back(items, &htlcs, &st.account_address, now_secs())
            .into_iter()
            .cloned()
            .collect();
        drop(st);
        for item in due {
            if receipt(atomic_swaps::refund_htlc(item.escrow_id, self.endpoint())).is_ok() {
                self.record(
                    seed,
                    "voucher_in",
                    item.xcr,
                    &item.escrow_id.to_hex(),
                    "Lightning invoice not paid in time: XCR back",
                );
                self.ok(format!(
                    "{} came back to you: nobody paid the Lightning invoice before the time limit.",
                    self.show(item.xcr)
                ));
            }
        }
        let _ = self.fresh_htlcs();
    }

    fn lock_for_invoice(&self, seed: &[u8; 32], text: &str, maker: Address, xcr: Amount) {
        let me = self.address();
        let inv = match decode_invoice(text, self.mode()) {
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
        let salt = random_salt16("XCR.DESKTOP.LIGHTNING_LOCK.V1");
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
                self.record(
                    seed,
                    "voucher_out",
                    xcr,
                    &escrow_id.to_hex(),
                    "Lightning invoice, through someone with Lightning",
                );
                let _ = self.fresh_htlcs();
                self.ok(locked_words(&self.show(xcr), expiry));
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
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    #[test]
    fn lightning_claim_debug_redacts_preimage() {
        let cmd = LightningCommand::Claim {
            escrow_id: Hash32([0x11; 32]),
            preimage: [0xA5; 32],
        };
        let dbg = format!("{cmd:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("165"), "leaked preimage byte: {dbg}");
    }
}
