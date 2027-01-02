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

//! The scam shield and the co-pilot (`xcr_wallet::recipient_shield`, `xcr_wallet::cosigner_cancel`), on the
//! command thread.
//!
//! With the shield on, a payment above the owner's amount to someone the wallet has never
//! paid leaves with a cancel window, and the co-pilot is told. Core checks every send path it
//! covers once it knows where the wallet keeps its shield book. Desktop opens its wallet itself
//! (it never calls core's `load_wallet_seed`), so [`Worker::sync_guards`] tells core after every
//! command: unlocking, the decoy, switching network and moving to a new wallet all change the
//! wallet in use. The book is under the active wallet's data folder, so a decoy session's goes
//! to its throwaway folder.
//!
//! Says and does what Credits Mobile's does (`xcr-mobile`, `safety/shield.rs`).

use std::path::PathBuf;

use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::cosigner_cancel::parse_copilot_key_code;
use xcr_sdk::recipient_shield::{ChangeOutcome, ShieldPolicy, UndoCode};
use xcr_wallet::cancellable::{CancellableBook, time_left_label, window_label};
use xcr_wallet::cosigner_cancel;
use xcr_wallet::recipient_shield::{self, ShieldedOutcome};

use super::snapshot::{mutate_state as mutate, read_state as read};
use super::worker::{Worker, fee, network_error, now_secs};
use super::{cancellable, record_in_book};

/// The view, the book's place and the poller's pass.
mod view;
use view::refresh;
pub use view::{
    Registered, ShieldView, WatchedRow, is_protocol_note, plain_refusal, shield_book_path,
};
pub(super) use view::{keep_note, notes_log, notes_stub, poll};

/// What the shield and co-pilot cards ask for. Amounts are parsed by the UI.
#[derive(Debug)]
pub enum ShieldCommand {
    Refresh,
    /// Turns the shield on or off, or changes its amount and window.
    Set {
        on: bool,
        threshold: Amount,
        window_secs: u64,
    },
    /// Withdraws a change that is still waiting.
    KeepAsIs,
    /// Names who is told about each shielded payment: their private address or @handle.
    SetCoPilot {
        name: String,
        to: String,
    },
    RemoveCoPilot,
    Trust {
        name: String,
        address: String,
    },
    Untrust(String),
    /// Registers the co-pilot's code on the network, so they can cancel by themselves.
    Register(String),
    Unregister,
    /// Shows the code that cancels one of this wallet's payments, to hand to the co-pilot.
    ShowUndoCode(Hash32),
    HideUndoCode,
    /// Co-pilot side: starts looking after someone.
    AddWard {
        name: String,
        who: String,
        private_address: String,
    },
    RemoveWard(Address),
    /// Co-pilot side: asks the person to cancel a payment.
    AskToCancel(Hash32),
    /// Co-pilot side: cancels a payment with this wallet's own key.
    CancelWatched(Hash32),
    /// Co-pilot side: cancels with a code the person handed over.
    UseUndoCode(String),
}

/// What to say after a change core may hold back: `at_once` if it is in force, `later` (which
/// follows "In 4 hours ") if it waits.
fn outcome_text(outcome: ChangeOutcome, now: u64, at_once: &str, later: &str) -> Option<String> {
    match outcome {
        ChangeOutcome::Unchanged => None,
        ChangeOutcome::Immediate => Some(at_once.to_owned()),
        ChangeOutcome::Delayed { effective_unix } => Some(format!(
            "In {} {later} Until then nothing gets looser, so nobody can hurry you into it. You can withdraw the change while it waits.",
            time_left_label(effective_unix.saturating_sub(now))
        )),
    }
}

impl Worker<'_> {
    /// Where the open wallet keeps its shield book.
    fn shield_book(&self, seed: &[u8; 32]) -> PathBuf {
        let pin_wallet = self.handle_pin_wallet_path();
        let me = xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), seed).0;
        shield_book_path(&self.data(), &me, self.mode())
    }

    /// Tells core which network the app is on, which wallet is open and where its shield book
    /// is, so every send is checked against it; and which wallet core's Silent SOS watches
    /// (`sos.rs`). Runs at start and after every command.
    pub(super) fn sync_guards(&self) {
        // Core keeps one network per process; network-dependent limits (cancel windows, the SOS
        // kit's file) follow it. Set again here so nothing that changes the network can miss it.
        xcr_wallet::set_cli_network(self.mode().network());
        match self.seed_quiet() {
            Some(seed) => {
                recipient_shield::register_shield_store(&seed, self.shield_book(&seed));
                let pin_wallet = self.handle_pin_wallet_path();
                let me =
                    xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), &seed).0;
                let shown = read(self.state());
                if shown.account_address == me && (!shown.shield.loaded || shown.shield.owner != me)
                {
                    refresh(self.state(), &self.data(), &seed, None);
                }
            }
            None => {
                if read(self.state()).shield.loaded {
                    mutate(self.state(), |st| st.shield = ShieldView::default());
                }
            }
        }
        self.sync_sos();
    }

    /// After the shield sent a payment with a cancel window instead of at once.
    pub(super) fn shield_sent(&self, seed: &[u8; 32], to: &str, o: &ShieldedOutcome) {
        let me = self.address();
        let book = cancellable::book_path(&self.data(), &me, self.mode());
        CancellableBook::remember_made(&book, seed, &o.send);
        cancellable::remember_paid(&self.data(), self.state(), seed, to.trim());
        crate::safety_tab::after_send(&self.data(), self.state(), seed, to.trim(), o.send.amount);
        record_in_book(
            &self.data(),
            self.state(),
            seed,
            xcr_sdk::KIND_SENT,
            o.send.amount,
            to.trim(),
            &format!("cancellable for {}", window_label(o.window_secs)),
        );
        let told = match (&o.co_pilot, o.note_parts_sent) {
            (Some(name), 2) => format!(" {name} has been told."),
            (Some(name), _) => format!(" {name} couldn't be told yet; the app keeps trying."),
            (None, _) => String::new(),
        };
        self.ok_with_undo(
            format!(
                "Your scam shield sent {} with a cancel window because {}. You can cancel it for {}: Undo here, or under Pending payments on Pay.{told}",
                self.show(o.send.amount),
                o.reason.explain(),
                window_label(o.window_secs)
            ),
            super::Undo::CancelSend(o.send.send_id),
        );
        refresh(self.state(), &self.data(), seed, None);
    }

    pub(super) fn handle_shield(&self, cmd: ShieldCommand) {
        let Some(seed) = self.seed() else { return };
        let ep = self.endpoint();
        let path = self.shield_book(&seed);
        let now = now_secs();
        let io_err = |e: std::io::Error| network_error(&e);
        let mut network = false;
        match cmd {
            ShieldCommand::Refresh => network = true,
            ShieldCommand::Set {
                on,
                threshold,
                window_secs,
            } => {
                let wanted = ShieldPolicy {
                    enabled: on,
                    threshold,
                    window_secs,
                };
                match recipient_shield::set_shield(&path, &seed, wanted) {
                    Ok((outcome, book)) => {
                        let at_once = if book.policy_at(now).enabled {
                            "Your scam shield is on."
                        } else {
                            "Your scam shield is off."
                        };
                        let later = if on {
                            "your looser settings take effect."
                        } else {
                            "your scam shield turns off."
                        };
                        if let Some(m) = outcome_text(outcome, now, at_once, later) {
                            self.ok(m);
                        }
                    }
                    Err(e) => self.fail(io_err(e)),
                }
            }
            ShieldCommand::KeepAsIs => match recipient_shield::keep_shield(&path, &seed) {
                Ok(true) => self.ok("The waiting change is withdrawn. Nothing changes."),
                Ok(false) => {}
                Err(e) => self.fail(io_err(e)),
            },
            ShieldCommand::SetCoPilot { name, to } => {
                match recipient_shield::set_co_pilot(&path, &seed, &name, &to, ep) {
                    Ok(outcome) => {
                        let name = name.trim();
                        let at_once = format!(
                            "{name} is your co-pilot: their app is told when the shield holds a payment."
                        );
                        let later = format!("{name} becomes your co-pilot.");
                        if let Some(m) = outcome_text(outcome, now, &at_once, &later) {
                            self.ok(m);
                        }
                    }
                    Err(e) => self.fail(io_err(e)),
                }
            }
            ShieldCommand::RemoveCoPilot => match recipient_shield::clear_co_pilot(&path, &seed) {
                Ok(outcome) => {
                    if let Some(m) = outcome_text(
                        outcome,
                        now,
                        "You have no co-pilot now.",
                        "your co-pilot is removed.",
                    ) {
                        self.ok(m);
                    }
                }
                Err(e) => self.fail(io_err(e)),
            },
            ShieldCommand::Trust { name, address } => {
                match recipient_shield::trust_recipient(&path, &seed, &name, &address) {
                    Ok(()) => {
                        let window = read(self.state()).shield.policy.window_secs;
                        self.ok(format!(
                            "{} is trusted. It counts in {}, not before.",
                            name.trim(),
                            window_label(window)
                        ));
                    }
                    Err(e) => self.fail(e.to_string()),
                }
            }
            ShieldCommand::Untrust(address) => {
                match recipient_shield::untrust_recipient(&path, &seed, &address) {
                    Ok(_) => self.ok("No longer trusted."),
                    Err(e) => self.fail(io_err(e)),
                }
            }
            ShieldCommand::Register(code) => {
                network = true;
                if parse_copilot_key_code(code.trim()).is_none() {
                    return self.fail(
                        "That isn't a co-pilot code. Ask your co-pilot for the code their app shows under People I look after.",
                    );
                }
                if !self.spendable_check(fee()) {
                    return;
                }
                match cosigner_cancel::register_copilot(&seed, code.trim(), ep) {
                    Ok(_) => self.ok(
                        "Registered. Your co-pilot can now cancel a payment you make with a cancel window, while its window is open.",
                    ),
                    Err(why) => self.fail(format!("Couldn't register: {why}")),
                }
            }
            ShieldCommand::Unregister => {
                network = true;
                if !self.spendable_check(fee()) {
                    return;
                }
                match cosigner_cancel::unregister_copilot(&seed, ep) {
                    Ok(_) => self.ok(
                        "Asked the network to remove your co-pilot. It takes effect after the wait shown; payments made before then keep them.",
                    ),
                    Err(why) => self.fail(format!("Couldn't remove: {why}")),
                }
            }
            ShieldCommand::ShowUndoCode(send_id) => {
                let code = recipient_shield::undo_code_for(&seed, &send_id);
                mutate(self.state(), |st| {
                    st.shield.undo_code = Some((send_id, code))
                });
            }
            ShieldCommand::HideUndoCode => {
                mutate(self.state(), |st| st.shield.undo_code = None);
            }
            ShieldCommand::AddWard {
                name,
                who,
                private_address,
            } => {
                network = true;
                match recipient_shield::add_ward(&path, &seed, &name, &who, &private_address, ep) {
                    Ok(_) => self.ok(format!(
                        "You now look after {}. Their app tells yours when the shield holds a payment.",
                        name.trim()
                    )),
                    Err(e) => self.fail(io_err(e)),
                }
            }
            ShieldCommand::RemoveWard(address) => {
                // Core has no call for this; the book's format is public.
                let res = recipient_shield::load_book(&path, &seed).and_then(|mut book| {
                    book.wards.retain(|w| w.address != address);
                    book.notes.retain(|n| n.ward != Some(address));
                    book.save(&path, &seed)
                });
                match res {
                    Ok(()) => self.ok("You no longer look after them."),
                    Err(e) => self.fail(io_err(e)),
                }
            }
            ShieldCommand::AskToCancel(send_id) => {
                network = true;
                if !self.spendable_check(fee().saturating_add(fee())) {
                    return;
                }
                match recipient_shield::request_undo(&path, &seed, &send_id, ep) {
                    Ok(_) => self.ok(
                        "Asked. Their app shows your request, and they cancel with one click. Call them too.",
                    ),
                    Err(why) => self.fail(why),
                }
            }
            ShieldCommand::CancelWatched(send_id) => {
                network = true;
                let Some(sender) = cosigner_cancel::watched_sender(&path, &seed, &send_id) else {
                    return self.fail(
                        "The network doesn't confirm that someone you look after made that payment. Nothing was cancelled.",
                    );
                };
                match cosigner_cancel::copilot_cancel(&seed, &send_id, &sender, ep) {
                    Ok(_) => self.ok("Cancelled. The money is back in their wallet."),
                    Err(why) => self.fail(format!(
                        "Couldn't cancel: {why}. This works only if they registered your code before making the payment. You can still ask them to cancel."
                    )),
                }
            }
            ShieldCommand::UseUndoCode(code) => {
                network = true;
                match UndoCode::parse(code.trim()) {
                    None => self.fail(
                        "That isn't a cancel code. The person you look after copies it from their Scam shield card.",
                    ),
                    Some(c) if !c.verify(&self.chain()) => self.fail(
                        "That cancel code wasn't signed by the wallet it names. It can't cancel anything.",
                    ),
                    Some(_) => match recipient_shield::undo_with_code(code.trim(), ep) {
                        Ok(_) => self.ok("Cancelled. The money is back in their wallet."),
                        Err(why) => self.fail(format!("Couldn't cancel: {why}")),
                    },
                }
            }
        }
        refresh(self.state(), &self.data(), &seed, network.then_some(ep));
    }
}

#[cfg(test)]
mod tests;
