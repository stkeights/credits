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

//! Cancellable sends in Credits Mobile: sending with a cancel window, cancelling, the pending
//! payments both ways, and the new-recipient threshold.
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! The wallet-side logic and the view are shared with Credits Desktop and `xcr-cli` in
//! `xcr_wallet::cancellable`.

use std::net::SocketAddr;
use std::path::PathBuf;

use xcr_primitives::{Address, Amount, Hash32};
use xcr_wallet::cancellable::{
    CancellableBook, cancel_send_with_seed, cancellable_book_path, cancellable_recipient,
    receipt_message, recipient_key, send_cancellable_with_seed, window_label,
};

use super::{Paths, Shared, Worker, fee, mutate, network_error, read, toast};

/// What the send review and the pending list ask for. Amounts are parsed by the UI.
#[derive(Debug)]
pub enum CancellableCommand {
    Refresh,
    /// Sends with a cancel window (only from the review sheet).
    Send {
        to: String,
        amount: Amount,
        window_secs: u64,
    },
    /// Cancels this wallet's own pending send.
    Cancel(Hash32),
    /// First payments to someone new above this start with the cancel window on.
    SetThreshold(Amount),
}

impl CancellableCommand {
    /// What the snackbar says while it runs.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh | Self::SetThreshold(_) => None,
            Self::Send { .. } => Some("Sending…"),
            Self::Cancel(_) => Some("Cancelling…"),
        }
    }
}

/// The wallet's cancellable-send book for the wallet and network in `state`.
///
/// It takes [`Paths`] rather than a folder so that it always lands where the open wallet's
/// data goes ([`Paths::data`]): a decoy session's book stays in its throwaway folder, and the
/// app's folder never gains a file that only a decoy session would write.
pub(super) fn book_path(paths: &Paths, state: &Shared) -> PathBuf {
    let st = read(state);
    cancellable_book_path(&paths.data(), &st.address, st.network.tag())
}

/// Re-reads pending sends for `me`, and tells the user when one became final or was
/// cancelled. Used by the poller and after each command.
pub(super) fn refresh(
    state: &Shared,
    paths: &Paths,
    me: Address,
    seed: Option<&[u8; 32]>,
    node: SocketAddr,
) {
    let book = book_path(paths, state);
    let before = read(state).cancellable.clone();
    let (view, mut news) = before.refreshed(&me, seed, &book, node);
    mutate(state, |st| {
        st.cancellable = view;
        if let Some(n) = news.pop() {
            toast(st, n, true);
        }
    });
}

impl Worker {
    /// Remembers that this wallet has paid `to`, after any successful payment.
    pub(super) fn remember_paid(&self, seed: &[u8; 32], to: &str) {
        CancellableBook::remember_paid(&book_path(&self.paths, &self.state), seed, to);
        let key = recipient_key(to);
        mutate(&self.state, |st| {
            if !st.cancellable.known_recipients.contains(&key) {
                st.cancellable.known_recipients.push(key);
            }
        });
    }

    pub(super) fn handle_cancellable(&self, cmd: CancellableCommand) {
        let Some(seed) = self.seed() else { return };
        let ep = self.endpoint();
        let me = read(&self.state).address;
        let book = book_path(&self.paths, &self.state);
        match cmd {
            CancellableCommand::Refresh => {}
            CancellableCommand::Send {
                to,
                amount,
                window_secs,
            } => {
                if !self.spendable_check(amount.saturating_add(fee())) {
                    return;
                }
                // With the scam shield on, a payment it wants cancellable goes through it: the
                // window is never shorter than the shield's, and the co-pilot is told.
                match xcr_wallet::recipient_shield::shield_route_with_window(
                    &seed,
                    &to,
                    amount,
                    window_secs,
                    ep,
                ) {
                    Ok(Some(o)) => {
                        self.shield_sent(&seed, &to, &o);
                        return refresh(&self.state, &self.paths, me, Some(&seed), ep);
                    }
                    Ok(None) => {}
                    Err(e) => return self.fail(network_error(&e)),
                }
                let recipient = match cancellable_recipient(&to, ep) {
                    Ok(r) => r,
                    Err(e) => return self.fail(e.to_string()),
                };
                match send_cancellable_with_seed(&seed, recipient, amount, window_secs, ep) {
                    Ok((signed, resp)) => match receipt_message(Ok(resp)) {
                        Ok(_) => {
                            CancellableBook::remember_made(&book, &seed, &signed);
                            self.remember_paid(&seed, &to);
                            // The scam shield knows them from now on, as after any payment.
                            let shield_note = match xcr_wallet::recipient_shield::remember_paid(
                                &seed,
                                &xcr_wallet::recipient_shield::ShieldTo::both(&to, recipient),
                            ) {
                                Ok(()) => String::new(),
                                Err(e) => format!(" Couldn't update your scam-shield book ({e})."),
                            };
                            self.books.current(&self.paths.data(), &self.state, |b| {
                                b.record(
                                    &seed,
                                    xcr_sdk::KIND_SENT,
                                    amount,
                                    to.trim(),
                                    format!("cancellable for {}", window_label(window_secs)),
                                );
                            });
                            let shown = read(&self.state).show(amount);
                            self.ok_with_undo(
                                format!(
                                    "Sent {shown}. You can cancel it for {}: Undo here, or under Pending payments on Pay.{shield_note}",
                                    window_label(window_secs)
                                ),
                                crate::core::Undo::CancelSend(signed.send_id),
                            );
                        }
                        Err(why) => return self.fail(why),
                    },
                    Err(e) => return self.fail(network_error(&e)),
                }
            }
            CancellableCommand::Cancel(send_id) => {
                match receipt_message(cancel_send_with_seed(&seed, &send_id, ep)) {
                    Ok(_) => self.ok("Cancelled. The money is back in your wallet."),
                    Err(why) => return self.fail(format!("Couldn't cancel: {why}")),
                }
            }
            CancellableCommand::SetThreshold(t) => {
                CancellableBook::set_threshold(&book, &seed, t);
                mutate(&self.state, |st| st.cancellable.threshold = t);
                let shown = read(&self.state).show(t);
                self.ok(format!(
                    "First payments to someone new above {shown} will offer a cancel window."
                ));
            }
        }
        refresh(&self.state, &self.paths, me, Some(&seed), ep);
    }
}
