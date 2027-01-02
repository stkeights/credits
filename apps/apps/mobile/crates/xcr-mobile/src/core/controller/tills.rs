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

//! Tills (`crate::core::tills`): this device's name and number, the payments that came in, and
//! refunds from a till.
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! Core sends a lane payment only from a wallet file (`cli_parallel_lane_pay`), which a phone
//! does not have, so a refund on this device's lane is signed here with the unlocked seed and
//! the rules in `xcr_sdk`, as `presigned_later.rs` does.

use std::path::PathBuf;

use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Address, Amount, ChainDomain, MIN_BASE_FEE_BITS};
use xcr_sdk::{MAX_LANE_ID, parallel_lane_pay_digest, sign_self_contained};
use xcr_wallet::cli_resolve_account_address_for_wallet;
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

/// Builds and signs a [`NodeRpcRequest::ParallelLanePay`] using the active (possibly rotated,
/// including post-lattice `SLH-DSA-256s` `0x07`) account keypair and canonical weight-scaled fee.
#[allow(clippy::too_many_arguments)]
fn build_parallel_lane_pay_request(
    chain: &ChainDomain,
    sender: Address,
    kp: &mut xcr_crypto::Keypair,
    recipient: Address,
    lane_id: u32,
    lane_seq: u64,
    amount: Amount,
    min_fee: Amount,
) -> Result<(NodeRpcRequest, Amount), &'static str> {
    if lane_id == 0 || lane_id > MAX_LANE_ID || amount.is_zero() {
        return Err("lane_id must be 1..=10000 and amount > 0");
    }
    let sender_pubkey = kp.public_key();
    let mut tx_fee = min_fee.max(Amount::from_bits(MIN_BASE_FEE_BITS));
    for _ in 0..3 {
        let tx_id = parallel_lane_pay_digest(
            chain, &sender, &recipient, lane_id, lane_seq, amount, tx_fee,
        );
        let signature_bytes = sign_self_contained(kp, tx_id.as_bytes());
        let req = NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq,
            amount,
            fee: tx_fee,
            signature_bytes,
        };
        let needed =
            xcr_state_transition::consensus_dispatch::weight_scaled_fee(&req, MIN_BASE_FEE_BITS);
        if tx_fee >= needed {
            return Ok((req, tx_fee));
        }
        tx_fee = needed;
    }
    let tx_id = parallel_lane_pay_digest(
        chain, &sender, &recipient, lane_id, lane_seq, amount, tx_fee,
    );
    let signature_bytes = sign_self_contained(kp, tx_id.as_bytes());
    let req = NodeRpcRequest::ParallelLanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq,
        amount,
        fee: tx_fee,
        signature_bytes,
    };
    Ok((req, tx_fee))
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
        let pin_wallet = self.handle_pin_wallet_path();
        let Ok(recipient) = cli_resolve_account_address_for_wallet(Some(&pin_wallet), text, ep)
        else {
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
        let (sender, mut kp, _) =
            xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), seed);
        let lane_seq = match rpc_call(
            ep,
            &NodeRpcRequest::GetDeedsAndEndorsements {
                owner_or_subject: Some(sender),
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
        let (req, tx_fee) = match build_parallel_lane_pay_request(
            &self.chain(),
            sender,
            &mut kp,
            recipient,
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
        if !self.spendable_check(plan.amount.saturating_add(tx_fee)) {
            return false;
        }
        let res = rpc_call(ep, &req, RPC_TIMEOUT);
        match receipt_result(res.map_err(|e| std::io::Error::other(network_error(&e)))) {
            Ok(_) => {
                let shield_note = match recipient_shield::remember_paid(seed, &shield_to) {
                    Ok(()) => String::new(),
                    Err(e) => format!(" Couldn't update your scam-shield book ({e})."),
                };
                self.remember_paid(seed, text);
                self.books.current(&self.paths.data(), &self.state, |b| {
                    b.record(seed, xcr_sdk::KIND_SENT, plan.amount, text, &plan.note);
                });
                self.safety_after_send(seed, text, plan.amount);
                let shown = read(&self.state).show(plan.amount);
                self.ok(format!(
                    "Refunded {shown} to {} on till {lane}'s lane. Refunds can't be undone.{shield_note}",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_lane_refund_signs_with_rotated_account_and_weight_scaled_fee() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_mob_s6_till_rot_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("wallet.dat");
        let seed = [0x47u8; 32];
        let network = xcr_consensus::NetworkProfile::TestnetBeta;
        let preserved = Address::from_bytes([0x89u8; 32]);
        let genesis = xcr_sdk::account_keypair(&seed).address();
        assert_ne!(preserved, genesis);

        let rec = xcr_crypto::custody_codecs::sidecars::AccountBindingRecord {
            account_address: preserved,
            active_scheme: xcr_crypto::SignatureScheme::SlhDsa256s,
            generation: 2,
        };
        let encoded = xcr_crypto::custody_codecs::sidecars::encode_account_binding(&rec).unwrap();
        let bp = xcr_wallet::sidecar_path_for_network(&wallet_path, network, "accountbinding");
        xcr_secrets::write_owner_only_file(&bp, &encoded).unwrap();

        let (active_addr, mut active_kp, _) =
            xcr_wallet::key_change::active_account_for_wallet_on_network(
                Some(&wallet_path),
                &seed,
                network,
            );
        assert_eq!(active_addr, preserved);
        assert_eq!(
            active_kp.public_key().scheme,
            xcr_crypto::SignatureScheme::SlhDsa256s
        );

        let chain = network.chain_domain();
        let recipient = Address::from_bytes([0x29u8; 32]);
        let amount = Amount::from_credits(5).unwrap();
        let (req, tx_fee) = build_parallel_lane_pay_request(
            &chain,
            active_addr,
            &mut active_kp,
            recipient,
            4,
            11,
            amount,
            fee(),
        )
        .expect("rotated SLH-DSA-256s parallel lane refund signs cleanly");

        let min_required =
            xcr_state_transition::consensus_dispatch::weight_scaled_fee(&req, MIN_BASE_FEE_BITS);
        assert!(tx_fee >= min_required);
        assert!(tx_fee.bits() > MIN_BASE_FEE_BITS);

        let NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            fee: wire_fee,
            signature_bytes,
            ..
        } = req
        else {
            panic!("expected ParallelLanePay");
        };
        assert_eq!(sender, preserved);
        assert_ne!(sender, genesis);
        assert_eq!(sender_pubkey, active_kp.public_key());
        assert_eq!(wire_fee, tx_fee);
        assert_eq!(
            tx_id,
            parallel_lane_pay_digest(&chain, &preserved, &recipient, 4, 11, amount, wire_fee)
        );
        assert!(
            xcr_crypto::verify_agile_signature_bytes(
                &sender_pubkey,
                tx_id.as_bytes(),
                &signature_bytes,
                None,
                None,
            )
            .is_ok()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
