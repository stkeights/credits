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

//! Tills (`crate::tills`): this computer's name and number, the payments that came in, and
//! refunds from a till.
//!
//! A child of `backend`, so it runs on the command thread with the [`Worker`]'s helpers. Core
//! sends a lane payment only from a wallet file (`cli_parallel_lane_pay`), which reads the
//! file's password from the environment, so a refund on this computer's lane is signed here
//! with the unlocked seed and the rules in `xcr_sdk`, as `presigned_later.rs` does. The same
//! steps and words as Credits Mobile's `controller/tills.rs`.

use std::path::PathBuf;

use xcr_wallet::co_pilot::{self, GuardedSend, ShieldTo, send_with_shield};
use xcr_wallet::community::receipt_result;
use xcr_wallet::{SafeSendError, SafeSendOutcome, cli_resolve_account_address};
use xcr_net_link::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_sdk::sign_parallel_lane_pay;

use super::mutate_state as mutate;
use super::worker::{Worker, fee, network_error, now_secs};
use crate::tills::{
    RefundPlan, RefundRoute, TillSetup, TillsView, load_setup, paid_in, save_refund, save_setup,
    till_book_file,
};

/// How long a call waits for the node, as core's own calls do.
const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// What the Tills card asks for. A refund arrives here only from the review dialog.
#[derive(Debug)]
pub enum TillsCommand {
    /// Reads this computer's setup and the payments that came in.
    Refresh,
    /// Saves this computer's name and, when several devices refund from this wallet, its
    /// number.
    Save(TillSetup),
    /// Pays back a payment (or any amount, with `paid_in` empty) the way the plan says.
    Refund(RefundPlan),
}

/// A short form of an address for a message.
fn short(s: &str) -> String {
    let t = s.trim();
    if t.chars().count() <= 20 {
        return t.to_owned();
    }
    let head: String = t.chars().take(14).collect();
    let tail: String = t
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

impl Worker<'_> {
    /// The till book of the wallet and network open now, where its data goes.
    fn till_book(&self) -> PathBuf {
        till_book_file(&self.data(), &self.address(), self.net_tag())
    }

    pub(super) fn handle_tills(&self, cmd: TillsCommand) {
        match cmd {
            TillsCommand::Refresh => self.refresh_tills(),
            TillsCommand::Save(setup) => {
                let Some(seed) = self.seed() else { return };
                if !save_setup(&self.till_book(), &seed, &setup) {
                    return self.fail("Couldn't save to this computer. Try again.");
                }
                self.refresh_tills();
                self.ok(match setup.lane() {
                    Some(n) => format!(
                        "Saved. This computer is till {n}: its refunds use its own payment lane."
                    ),
                    None => String::from("Saved."),
                });
            }
            TillsCommand::Refund(plan) => {
                let Some(seed) = self.seed() else { return };
                let sent = match plan.route {
                    RefundRoute::Lane(lane) => self.refund_on_lane(&seed, &plan, lane),
                    RefundRoute::Ordinary => self.refund_ordinary(&seed, &plan),
                };
                if sent
                    && let Some(key) = &plan.paid_in
                    && !save_refund(&self.till_book(), &seed, key, plan.amount)
                {
                    self.fail(
                        "Refunded, but this computer couldn't note it against the payment. \
                         Check before refunding it again.",
                    );
                }
                self.refresh_tills();
            }
        }
    }

    /// Re-reads the till view for the wallet and network open now.
    fn refresh_tills(&self) {
        let Some(seed) = self.seed_quiet() else {
            return;
        };
        let here = (self.address(), self.mode());
        let book = self.till_book();
        let history = super::history::with_book(&self.data(), here.0, here.1, |b| b.entries(&seed));
        let view = TillsView {
            loaded_for: Some(here),
            setup: load_setup(&book, &seed),
            paid_in: paid_in(&history, &book, &seed),
        };
        mutate(self.state(), |s| {
            if (s.account_address, s.active_mode) == here {
                s.tills = view;
            }
        });
    }

    /// Writes down a refund that left, as every send does.
    fn after_refund(&self, seed: &[u8; 32], to: &str, plan: &RefundPlan) {
        self.record(seed, xcr_sdk::KIND_SENT, plan.amount, to, &plan.note);
        crate::safety_tab::after_send(&self.data(), self.state(), seed, to, plan.amount);
        super::cancellable::remember_paid(&self.data(), self.state(), seed, to);
    }

    /// Pays `plan.to` the ordinary way, behind the scam shield like any send. `true` once it
    /// has left (with or without a cancel window).
    fn refund_ordinary(&self, seed: &[u8; 32], plan: &RefundPlan) -> bool {
        if !self.spendable_check(plan.amount.saturating_add(fee())) {
            return false;
        }
        let to = plan.to.as_str();
        let shown = self.show(plan.amount);
        match send_with_shield(
            seed,
            &plan.to,
            plan.amount,
            fee(),
            &plan.note,
            now_secs(),
            self.endpoint(),
        ) {
            Ok(GuardedSend::Shielded(o)) => {
                self.shield_sent(seed, to, &o);
                true
            }
            Ok(GuardedSend::Sent(out)) => {
                self.after_refund(seed, to, plan);
                self.ok(match out {
                    SafeSendOutcome::Private { .. } => {
                        format!(
                            "Refunded {shown} privately to {}. Refunds can't be undone.",
                            short(to)
                        )
                    }
                    _ => format!(
                        "Refunded {shown} to {}. Refunds can't be undone.",
                        short(to)
                    ),
                });
                true
            }
            Err(SafeSendError::Network(e)) => {
                self.fail(network_error(&e));
                false
            }
            Err(SafeSendError::Rejected(m)) => {
                self.fail(m);
                false
            }
        }
    }

    /// Pays `plan.to` on this computer's payment lane. `true` once the network took it.
    fn refund_on_lane(&self, seed: &[u8; 32], plan: &RefundPlan, lane: u32) -> bool {
        if !self.spendable_check(plan.amount.saturating_add(fee())) {
            return false;
        }
        let ep = self.endpoint();
        let text = plan.to.as_str();
        let Ok(recipient) = cli_resolve_account_address(text, ep) else {
            self.fail(format!(
                "Couldn't find {} on the network. A refund on this till's lane goes to a public \
                 address or @handle that is registered.",
                short(text)
            ));
            return false;
        };
        // The same gate every send passes: the scam shield and a co-pilot's rules.
        let shield_to = ShieldTo::both(text, recipient);
        if let Err(e) = co_pilot::gate(seed, &shield_to, plan.amount) {
            self.fail(e.to_string());
            return false;
        }
        let me = xcr_sdk::account_keypair(seed).address();
        let lane_seq = match rpc_call(
            ep,
            &NodeRpcRequest::GetDeedsAndEndorsements {
                owner_or_subject: Some(me),
                lane_id: lane,
            },
            RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. }) => next_lane_seq,
            Ok(_) => {
                self.fail("The network gave an unexpected answer. Try again.");
                return false;
            }
            Err(e) => {
                self.fail(network_error(&e));
                return false;
            }
        };
        let (sender, sender_pubkey, tx_id, signature_bytes) = match sign_parallel_lane_pay(
            &self.chain(),
            seed,
            &recipient,
            lane,
            lane_seq,
            plan.amount,
            fee(),
        ) {
                Ok(x) => x,
                Err(e) => {
                    self.fail(e);
                    return false;
                }
            };
        let res = rpc_call(
            ep,
            &NodeRpcRequest::ParallelLanePay {
                tx_id,
                sender,
                sender_pubkey,
                recipient,
                lane_id: lane,
                lane_seq,
                amount: plan.amount,
                fee: fee(),
                signature_bytes,
            },
            RPC_TIMEOUT,
        );
        match receipt_result(res.map_err(|e| std::io::Error::other(network_error(&e)))) {
            Ok(_) => {
                co_pilot::remember_paid(seed, &shield_to);
                self.after_refund(seed, text, plan);
                let shown = self.show(plan.amount);
                self.ok(format!(
                    "Refunded {shown} to {} on till {lane}'s lane. Refunds can't be undone.",
                    short(text)
                ));
                true
            }
            Err(e) if e.contains("lane sequence") => {
                self.fail(
                    "Another device used this till's lane at the same moment, so nothing was \
                     sent. Give each device its own till number, then try again.",
                );
                false
            }
            Err(e) => {
                self.fail(e);
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_app::{App, PASSWORD, PIN, in_decoy};
    use super::super::{UserCommand, guards_test_lock};
    use super::*;

    fn files(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// Through the command thread: the setup is kept per wallet, and the duress PIN's decoy
    /// keeps its own that never reaches the real wallet's folder.
    #[test]
    fn a_decoys_till_is_its_own_and_leaves_no_trace() {
        let _guards = guards_test_lock();
        let decoy = xcr_sdk::new_master_seed();
        let app = App::with_duress_pin("tills-decoy", &decoy);
        let front = TillSetup {
            name: "Front counter".into(),
            number: Some(2),
        };
        app.run(UserCommand::UnlockWallet {
            password: PASSWORD.into(),
        });
        assert!(!in_decoy(&app));
        app.run(UserCommand::Tills(TillsCommand::Save(front.clone())));
        let s = app.snap();
        assert_eq!(s.tills.setup, front);
        assert_eq!(s.tills.loaded_for, Some((s.account_address, s.active_mode)));
        app.run(UserCommand::LockWallet);
        let before = files(&app.dir);
        assert!(before.iter().any(|f| f.starts_with("tills-")));

        app.run(UserCommand::UnlockWallet {
            password: PIN.into(),
        });
        assert!(in_decoy(&app));
        app.run(UserCommand::Tills(TillsCommand::Refresh));
        // The decoy sees no till, and its own setup stays out of the app's folder.
        assert_eq!(app.snap().tills.setup, TillSetup::default());
        app.run(UserCommand::Tills(TillsCommand::Save(TillSetup {
            name: "Market stall".into(),
            number: None,
        })));
        assert_eq!(app.snap().tills.setup.name, "Market stall");
        assert_eq!(
            files(&app.dir),
            before,
            "the decoy wrote to the app's folder"
        );
        app.run(UserCommand::LockWallet);

        app.run(UserCommand::UnlockWallet {
            password: PASSWORD.into(),
        });
        app.run(UserCommand::Tills(TillsCommand::Refresh));
        assert_eq!(app.snap().tills.setup, front);
        app.run(UserCommand::LockWallet);
    }
}
