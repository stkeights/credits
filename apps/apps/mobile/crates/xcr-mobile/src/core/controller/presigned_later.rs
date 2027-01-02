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

//! Pre-signed sends with a date ("not before", `xcrpresigned2_`), and cancelling every unsent
//! pre-signed payment on a lane up to one of them (moving the lane forward).
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! The pre-signed sends without a date go through core's `xcr_wallet::payments` like before. Core
//! prepares and sends dated ones and moves lanes only from a wallet file
//! (`cli_presigned_prepare_not_before`, `cli_presigned_sign_offline`, `cli_presigned_broadcast`,
//! `cli_lane_advance`), which a phone does not have, so this does the same with the unlocked
//! seed and the rules in `xcr_sdk`.

use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Address, Amount};
use xcr_sdk::{
    MAX_LANE_ID, PresignedTransferV2, SignedPresignedTransferV2, format_utc_minute,
    sign_lane_advance,
};
use xcr_wallet::community::receipt_result;
use xcr_wallet::{cli_resolve_account_address_for_wallet, payments::read_presigned_any};

use super::{Worker, fee, mutate, network_error, now_secs, read};

/// How long a call waits for the node, as core's own calls do.
const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// What the dated pre-signed sends ask for.
#[derive(Debug)]
pub enum LaterCommand {
    /// Prepares a transfer from `from` to `to` that no node accepts before `not_before_unix`,
    /// on a fresh lane.
    Prepare {
        from: String,
        to: String,
        amount: Amount,
        not_before_unix: u64,
    },
    /// Signs a prepared dated transfer with this wallet. Needs no network.
    Sign { unsigned: String },
    /// Sends a signed dated transfer whose time has come. Anyone can.
    Send { signed: String },
    /// Moves the lane of a pre-signed transfer from this wallet (either kind) past it: it and
    /// every unsent one signed before it on that lane can never be sent.
    CancelUpTo { code: String },
    /// Forgets the prepared and signed texts.
    Dismiss,
}

impl LaterCommand {
    /// What the snackbar says while it runs.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Dismiss => None,
            Self::Prepare { .. } => Some("Preparing…"),
            Self::Sign { .. } => Some("Signing…"),
            Self::Send { .. } => Some("Sending…"),
            Self::CancelUpTo { .. } => Some("Cancelling…"),
        }
    }
}

/// The dated transfer being passed between steps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaterView {
    /// A prepared transfer waiting to be signed (`xcrpresigned2_…`).
    pub unsigned: String,
    /// A signed transfer waiting to be sent (`xcrpresigned2_…:<key>:<signature>`).
    pub signed: String,
}

/// The lane and slot of a pre-signed transfer of either kind, and who it is from.
pub fn lane_of(code: &str) -> Option<(Address, u32, u64)> {
    let t = code.trim();
    let uri = t.split(':').next().unwrap_or(t);
    if let Some(v2) = PresignedTransferV2::from_uri(uri) {
        return Some((v2.sender, v2.lane_id, v2.lane_seq));
    }
    read_presigned_any(t)
        .ok()
        .map(|v1| (v1.sender, v1.lane_id, v1.lane_seq))
}

/// The node's reasons, in this app's words. Anything else is passed on as a sentence.
fn plain(why: &str, t: Option<&PresignedTransferV2>) -> String {
    if why.contains("can't be made yet") {
        return match t {
            Some(t) => format!(
                "Not yet: this transfer can be sent from {}.",
                format_utc_minute(t.not_before_unix)
            ),
            None => String::from("Not yet: this transfer's time hasn't come."),
        };
    }
    if why.contains("lane sequence") || why.contains("already settled") {
        return String::from(
            "The network refused it: it was already sent or cancelled, or another transfer \
             used its place on the lane.",
        );
    }
    let mut c = why.trim().chars();
    let mut s: String = match c.next() {
        Some(first) => first.to_uppercase().chain(c).collect(),
        None => return String::new(),
    };
    if !s.ends_with(['.', '!', '?']) {
        s.push('.');
    }
    s
}

impl Worker {
    pub(super) fn handle_presigned_later(&self, cmd: LaterCommand) {
        let ep = self.endpoint();
        let chain = self.chain();
        match cmd {
            LaterCommand::Dismiss => {
                mutate(&self.state, |s| s.presigned_later = LaterView::default())
            }

            LaterCommand::Prepare {
                from,
                to,
                amount,
                not_before_unix,
            } => {
                if amount.is_zero() {
                    return self.fail("Enter an amount.");
                }
                if not_before_unix <= now_secs() {
                    return self.fail("Pick a date that is still to come.");
                }
                let pin_wallet = self.handle_pin_wallet_path();
                let Ok(sender) =
                    cli_resolve_account_address_for_wallet(Some(&pin_wallet), &from, ep)
                else {
                    return self.fail(format!("Couldn't find `{}` on the network.", from.trim()));
                };
                let Ok(recipient) =
                    cli_resolve_account_address_for_wallet(Some(&pin_wallet), &to, ep)
                else {
                    return self.fail(format!(
                        "Couldn't find `{}` on the network. A pre-signed transfer goes to a \
                         public address (address:…) or an @handle.",
                        to.trim()
                    ));
                };
                // A fresh lane, so the transfer stays valid however the wallet pays meanwhile.
                let r = xcr_crypto::os_random_32();
                let lane_id = 1 + u32::from_le_bytes([r[0], r[1], r[2], r[3]]) % MAX_LANE_ID;
                let lane_seq = match rpc_call(
                    ep,
                    &NodeRpcRequest::GetDeedsAndEndorsements {
                        owner_or_subject: Some(sender),
                        lane_id,
                    },
                    RPC_TIMEOUT,
                ) {
                    Ok(NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. }) => next_lane_seq,
                    Ok(_) => return self.fail("The network gave an unexpected answer. Try again."),
                    Err(e) => return self.fail(network_error(&e)),
                };
                let t = PresignedTransferV2 {
                    sender,
                    recipient,
                    lane_id,
                    lane_seq,
                    amount,
                    fee: fee(),
                    not_before_unix,
                };
                mutate(&self.state, |s| {
                    s.presigned_later = LaterView {
                        unsigned: t.to_uri(),
                        signed: String::new(),
                    };
                });
                self.ok("Prepared. Sign it on the wallet it's from.");
            }

            LaterCommand::Sign { unsigned } => {
                let Some(seed) = self.seed() else { return };
                let Some(t) = PresignedTransferV2::from_uri(&unsigned) else {
                    return self.fail("That isn't a prepared transfer with a date.");
                };
                // Signing is what authorises the payment; anyone can send it afterwards.
                let shield = xcr_wallet::recipient_shield::ShieldTo::address(t.recipient);
                if let Err(e) = xcr_wallet::recipient_shield::gate(&seed, &shield, t.amount) {
                    return self.fail(plain(&e.to_string(), None));
                }
                match t.sign_offline(&chain, &seed) {
                    Ok((pk, sig)) => {
                        let code = t.signed_code(&pk, &sig);
                        mutate(&self.state, |s| {
                            s.presigned_later = LaterView {
                                unsigned: String::new(),
                                signed: code,
                            };
                        });
                        self.ok(format!(
                            "Signed. It can be sent from {}.",
                            format_utc_minute(t.not_before_unix)
                        ));
                    }
                    Err(e) => self.fail(plain(e, None)),
                }
            }

            LaterCommand::Send { signed } => {
                let Some(s) = SignedPresignedTransferV2::parse(&chain, &signed) else {
                    return self
                        .fail("That isn't a signed transfer, or its signature doesn't match.");
                };
                let t = &s.transfer;
                let res = rpc_call(
                    ep,
                    &NodeRpcRequest::ParallelLanePayV2 {
                        tx_id: t.signing_digest(&chain),
                        sender: t.sender,
                        sender_pubkey: s.pubkey,
                        recipient: t.recipient,
                        lane_id: t.lane_id,
                        lane_seq: t.lane_seq,
                        amount: t.amount,
                        fee: t.fee,
                        not_before_unix: t.not_before_unix,
                        signature_bytes: s.sig.clone(),
                    },
                    RPC_TIMEOUT,
                );
                match receipt_result(res.map_err(|e| std::io::Error::other(network_error(&e)))) {
                    Ok(_) => {
                        let shown = read(&self.state).show(t.amount);
                        self.ok(format!("Sent {shown} to {}.", t.recipient.short_hex()));
                    }
                    Err(e) => self.fail(plain(&e, Some(t))),
                }
            }

            LaterCommand::CancelUpTo { code } => {
                let Some(seed) = self.seed() else { return };
                let Some((sender, lane_id, lane_seq)) = lane_of(&code) else {
                    return self.fail("That isn't a pre-signed transfer.");
                };
                if sender != read(&self.state).address {
                    return self.fail("Only the wallet a transfer is from can cancel it.");
                }
                let Some(new_seq) = lane_seq.checked_add(1) else {
                    return self.fail("This transfer's lane can't be moved any further.");
                };
                if !self.spendable_check(fee()) {
                    return;
                }
                let (me, pk, tx_id, signature_bytes) =
                    match sign_lane_advance(&chain, &seed, lane_id, new_seq, fee()) {
                        Ok(x) => x,
                        Err(e) => return self.fail(plain(e, None)),
                    };
                let res = rpc_call(
                    ep,
                    &NodeRpcRequest::LaneAdvance {
                        tx_id,
                        sender: me,
                        sender_pubkey: pk,
                        lane_id,
                        new_seq,
                        fee: fee(),
                        signature_bytes,
                    },
                    RPC_TIMEOUT,
                );
                match receipt_result(res.map_err(|e| std::io::Error::other(network_error(&e)))) {
                    Ok(_) => self.ok(
                        "Cancelled. That transfer, and any unsent one signed before it on its \
                         lane, can never be sent.",
                    ),
                    Err(e) if e.contains("already") || e.contains("forward") => {
                        self.fail("Nothing to cancel: that transfer was already sent or cancelled.")
                    }
                    Err(e) => self.fail(plain(&e, None)),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lane_of_either_kind_of_code_is_found() {
        let t = PresignedTransferV2 {
            sender: Address::from_bytes([1; 32]),
            recipient: Address::from_bytes([2; 32]),
            lane_id: 42,
            lane_seq: 7,
            amount: Amount::from_credits(3).unwrap(),
            fee: fee(),
            not_before_unix: 1_900_000_000,
        };
        let want = Some((t.sender, 42, 7));
        assert_eq!(lane_of(&t.to_uri()), want);
        let seed = [0x61; 32];
        let mine = PresignedTransferV2 {
            sender: xcr_sdk::account_keypair(&seed).address(),
            ..t.clone()
        };
        let chain = crate::core::net::Network::Testnet.profile().chain_domain();
        let (pk, sig) = mine.sign_offline(&chain, &seed).unwrap();
        assert_eq!(
            lane_of(&mine.signed_code(&pk, &sig)),
            Some((mine.sender, 42, 7))
        );
        let v1 = xcr_sdk::PresignedTransfer {
            sender: t.sender,
            recipient: t.recipient,
            lane_id: 9,
            lane_seq: 3,
            amount: t.amount,
            fee: t.fee,
        };
        assert_eq!(lane_of(&v1.to_uri()), Some((t.sender, 9, 3)));
        assert_eq!(lane_of("xcrpresigned2_zz"), None);
    }

    #[test]
    fn a_too_early_refusal_names_the_date() {
        let t = PresignedTransferV2 {
            sender: Address::from_bytes([1; 32]),
            recipient: Address::from_bytes([2; 32]),
            lane_id: 1,
            lane_seq: 0,
            amount: Amount::from_credits(1).unwrap(),
            fee: fee(),
            not_before_unix: 1_900_000_000,
        };
        let why = xcr_sdk::check_lane_pay_not_before(t.not_before_unix, 1_800_000_000)
            .unwrap_err()
            .to_string();
        let said = plain(&why, Some(&t));
        assert!(said.contains(&format_utc_minute(1_900_000_000)), "{said}");
        assert_eq!(plain("no such pocket", None), "No such pocket.");
    }
}
