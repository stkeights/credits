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

//! The person with Lightning, on the command thread: checking a payer's lock on the network
//! before paying, and claiming the XCR with the invoice's payment proof.

use xcr_primitives::Hash32;
use xcr_wallet::atomic_swaps;

use super::receipt;
use crate::backend::worker::{Worker, now_secs};
use crate::lightning::{
    self, LnItem, MakerCheck, Role, check_lock, date_words, decode_invoice, parse_code, proof_fits,
};

impl Worker<'_> {
    pub(super) fn check_code(&self, seed: &[u8; 32], text: &str) {
        let me = self.address();
        let code = match parse_code(text) {
            Ok(c) => c,
            Err(e) => return self.fail(e.words()),
        };
        let inv = match decode_invoice(&code.invoice, self.mode()) {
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

    pub(super) fn claim_with_proof(&self, seed: &[u8; 32], escrow_id: Hash32, preimage: [u8; 32]) {
        let me = self.address();
        let htlcs = match self.fresh_htlcs() {
            Ok(h) => h,
            Err(e) => return self.fail(e),
        };
        let Some(h) = htlcs.iter().find(|h| h.escrow_id == escrow_id) else {
            return self.fail("That lock isn't on the network this computer uses.");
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
                self.record(
                    seed,
                    "voucher_in",
                    amount,
                    &escrow_id.to_hex(),
                    "Paid a Lightning invoice for someone",
                );
                let _ = self.fresh_htlcs();
                self.ok(format!(
                    "Claimed {}. It's in your wallet, and the payer's app now shows the invoice as paid.",
                    self.show(amount)
                ));
            }
            Err(e) => self.fail(format!("Couldn't claim it: {e}")),
        }
    }
}
