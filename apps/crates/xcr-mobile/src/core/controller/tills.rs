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

//! Tills (`crate::core::tills`): this device's name and number, the payments that came in, and
//! refunds from a till.
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! Core sends a lane payment only from a wallet file (`cli_parallel_lane_pay`), which a phone
//! does not have, so a refund on this device's lane is signed here with the unlocked seed and
//! the rules in `xcr_sdk`, as `presigned_later.rs` does.

use std::path::PathBuf;

use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::Address;
use xcr_sdk::sign_parallel_lane_pay;
use xcr_wallet::cli_resolve_account_address;
use xcr_wallet::community::receipt_result;
use xcr_wallet::recipient_shield::{self, ShieldTo};

use super::{Worker, fee, mutate, network_error, read};
use crate::core::tills::{
    RefundPlan, RefundRoute, TillSetup, TillsView, load_setup, paid_in, save_refund, save_setup,
    till_book_file,
};

/// How long a call waits for the node, as core's own calls do.
const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// What the Tills screen asks for. A refund comes here only from the review sheet.
#[derive(Debug)]
pub enum TillsCommand {
    /// Reads this device's setup and the payments that came in.
    Refresh,
    /// Saves this device's name and, when several devices refund from this wallet, its number.
    Save(TillSetup),
    /// Pays back a payment (or any amount, with `paid_in` empty) the way the plan says.
    Refund(RefundPlan),
}

impl TillsCommand {
    /// What the snackbar says while it runs.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh | Self::Save(_) => None,
            Self::Refund(_) => Some("Refunding…"),
        }
    }
}

impl Worker {
    /// The till book of the wallet and network open now, where its data goes.
    fn till_book(&self) -> PathBuf {
        let st = read(&self.state);
        till_book_file(&self.paths.data(), &st.address, st.network.tag())
    }

    pub(super) fn handle_tills(&self, cmd: TillsCommand) {
        match cmd {
            TillsCommand::Refresh => self.refresh_tills(),
            TillsCommand::Save(setup) => {
                let Some(seed) = self.seed() else { return };
                if !save_setup(&self.till_book(), &seed, &setup) {
                    return self.fail("Couldn't save to this phone. Try again.");
                }
                self.refresh_tills();
                self.ok(match setup.lane() {
                    Some(n) => format!(
                        "Saved. This phone is till {n}: its refunds use its own payment lane."
                    ),
                    None => String::from("Saved."),
                });
            }
            TillsCommand::Refund(plan) => {
                let Some(seed) = self.seed() else { return };
                let sent = match plan.route {
                    RefundRoute::Lane(lane) => self.refund_on_lane(&seed, &plan, lane),
                    RefundRoute::Ordinary => self.send_xcr(&plan.to, plan.amount, &plan.note),
                };
                if sent
                    && let Some(key) = &plan.paid_in
                    && !save_refund(&self.till_book(), &seed, key, plan.amount)
                {
                    self.fail(
                        "Refunded, but this phone couldn't note it against the payment. Check \
                         before refunding it again.",
                    );
                }
                self.refresh_tills();
            }
        }
    }

    /// Re-reads the till view for the wallet and network open now.
    pub(super) fn refresh_tills(&self) {
        let Some(seed) = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes()) else {
            return;
        };
        let here = self.here();
        let book = self.till_book();
        let history = self
            .books
            .current(&self.paths.data(), &self.state, |b| b.entries(&seed));
        let view = TillsView {
            loaded_for: Some(here),
            setup: load_setup(&book, &seed),
            paid_in: paid_in(&history, &book, &seed),
        };
        mutate(&self.state, |s| {
            if (s.address, s.network) == here {
                s.tills = view;
            }
        });
    }

    /// Pays `plan.to` on this device's payment lane. `true` once the network took it.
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
                super::shared::short(text)
            ));
            return false;
        };
        // The same gate every send passes: the scam shield and a co-pilot's rules.
        let shield_to = ShieldTo::both(text, recipient);
        if let Err(e) = recipient_shield::gate(seed, &shield_to, plan.amount) {
            self.fail(e.to_string());
            return false;
        }
        let me: Address = xcr_sdk::account_keypair(seed).address();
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
                recipient_shield::remember_paid(seed, &shield_to);
                self.remember_paid(seed, text);
                self.books.current(&self.paths.data(), &self.state, |b| {
                    b.record(seed, xcr_sdk::KIND_SENT, plan.amount, text, &plan.note);
                });
                self.safety_after_send(seed, text, plan.amount);
                let shown = read(&self.state).show(plan.amount);
                self.ok(format!(
                    "Refunded {shown} to {} on till {lane}'s lane. Refunds can't be undone.",
                    super::shared::short(text)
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
