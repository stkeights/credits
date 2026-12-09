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

//! Cross-chain swaps and P2P fiat. The logic is in `xcr_wallet::atomic_swaps` and
//! `xcr_wallet::fiat_escrow`, shared with the desktop; this only checks balances, keeps the
//! snapshot current and saves to disk.

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Amount, Hash32};
use xcr_wallet::atomic_swaps::{self, post_cross_chain_offer};
use xcr_wallet::fiat_escrow::{
    self, LocalFiatEscrow, buyer_sign_fiat_sent, decode_fiat_escrow_ticket, decode_pubkey_hex66,
    fiat_lock_total, save_fiat_escrows, seller_bond, seller_release_fiat_escrow,
};

use super::Worker;
use super::shared::{fee, mutate, network_error, read, receipt, toast};

impl Worker {
    /// Offers `xcr` for `counter_amount` of another chain's coin. Makes and saves the secret.
    pub(super) fn post_swap_offer(
        &self,
        counter_asset: &str,
        counter_amount: &str,
        xcr: Amount,
        timelock_secs: u64,
    ) {
        let dir = &self.paths.data();
        let Some(seed) = self.seed() else { return };
        let (secret, res) = post_cross_chain_offer(
            dir,
            &seed,
            xcr,
            counter_asset,
            counter_amount,
            timelock_secs,
            self.endpoint(),
        );
        // Saved to disk before posting; keep it whatever the outcome.
        mutate(&self.state, |st| st.swaps.local_secrets.push(secret));
        match receipt(res) {
            Ok(_) => self.ok(format!(
                "Offer posted: {} for {counter_amount} {counter_asset}",
                read(&self.state).show(xcr)
            )),
            Err(e) => self.fail(format!("Couldn't post the offer: {e}")),
        }
    }

    /// Takes an offer: locks `xcr` to its maker under the offer's hashlock.
    pub(super) fn lock_htlc(
        &self,
        recipient: &str,
        xcr: Amount,
        hashlock: Hash32,
        timelock_secs: u64,
    ) {
        let Some(seed) = self.seed() else { return };
        if !self.spendable_check(xcr.saturating_add(fee())) {
            return;
        }
        let res = atomic_swaps::lock_htlc(
            &seed,
            recipient,
            xcr,
            hashlock,
            timelock_secs,
            self.endpoint(),
        );
        match receipt(res) {
            Ok(_) => self.ok(format!(
                "Locked {}. Send your side now; you can take it back if they don't.",
                read(&self.state).show(xcr)
            )),
            Err(e) => self.fail(format!("Couldn't lock the swap: {e}")),
        }
    }

    pub(super) fn refund_htlc(&self, id: Hash32) {
        match receipt(atomic_swaps::refund_htlc(id, self.endpoint())) {
            Ok(_) => self.ok("Refunded. The XCR is back in your wallet."),
            Err(e) => self.fail(format!("Couldn't refund: {e}")),
        }
    }

    pub(super) fn post_fiat_offer(&self, rail: &str, fiat_amount: &str, xcr: Amount) {
        let Some(seed) = self.seed() else { return };
        let cap = read(&self.state).fiat.max_trade_limit_xcr();
        if xcr > Amount::from_credits(cap).unwrap_or(Amount::ZERO) {
            return self.fail(format!(
                "New traders can sell up to {} XCR at a time. Finish a smaller trade first.",
                xcr_primitives::group_thousands(cap)
            ));
        }
        match receipt(fiat_escrow::post_fiat_offer(
            &seed,
            xcr,
            rail,
            fiat_amount,
            self.endpoint(),
        )) {
            Ok(_) => self.ok(format!(
                "Offer posted: {} for {fiat_amount}",
                read(&self.state).show(xcr)
            )),
            Err(e) => self.fail(format!("Couldn't post the offer: {e}")),
        }
    }

    /// Seller: locks the trade and bond with the buyer whose key is `buyer_key_hex`.
    pub(super) fn lock_fiat_escrow(
        &self,
        buyer_key_hex: &str,
        trade: Amount,
        bond_pct: u64,
        label: &str,
    ) {
        let Some(seed) = self.seed() else { return };
        let Some(buyer) = decode_pubkey_hex66(buyer_key_hex) else {
            return self.fail("That buyer key isn't valid. Ask them to copy it again.");
        };
        let bond = seller_bond(trade, bond_pct);
        if !self.spendable_check(fiat_lock_total(trade, bond)) {
            return;
        }
        match fiat_escrow::lock_fiat_escrow(&seed, buyer, trade, bond, label, self.endpoint()) {
            Ok((esc, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
                self.update_escrows(|v| v.push(esc));
                self.ok("Locked. Send the buyer the trade ticket.");
            }
            Ok((_, other)) => self.fail(format!(
                "Couldn't lock the trade: {}",
                receipt(Ok(other)).err().unwrap_or_default()
            )),
            Err(e) => self.fail(network_error(&e)),
        }
    }

    /// Buyer: adds the ticket the seller sent.
    pub(super) fn import_fiat_ticket(&self, ticket: &str) {
        let Some(esc) = decode_fiat_escrow_ticket(ticket) else {
            return self.fail("That isn't a valid trade ticket.");
        };
        let me = read(&self.state).address;
        if esc.buyer_address != me && esc.seller_address != me {
            return self.fail("That ticket is for a different wallet.");
        }
        let mut added = false;
        self.update_escrows(|v| {
            if !v.iter().any(|e| e.vault_id == esc.vault_id) {
                v.push(esc);
                added = true;
            }
        });
        if added {
            self.ok("Trade added. Pay the seller, then tap I've paid.");
        } else {
            self.fail("You already have this trade.");
        }
    }

    /// Buyer: "I've paid". Signs the release for the seller.
    pub(super) fn fiat_paid(&self, vault_id: Hash32) {
        let Some(seed) = self.seed() else { return };
        let Some(esc) = self.escrow(vault_id) else {
            return;
        };
        match buyer_sign_fiat_sent(&seed, &esc) {
            Ok(sig) => {
                self.update_escrows(|v| {
                    if let Some(e) = v.iter_mut().find(|e| e.vault_id == vault_id) {
                        e.buyer_cosig_hex = sig;
                    }
                });
                mutate(&self.state, |st| {
                    toast(
                        st,
                        "Confirmed. Copy your release code and send it to the seller.",
                        true,
                    );
                });
            }
            Err(e) => self.fail(e),
        }
    }

    /// Seller: the money arrived. Adds our signature and releases the XCR.
    pub(super) fn fiat_release(&self, vault_id: Hash32, buyer_cosig_hex: &str) {
        let Some(seed) = self.seed() else { return };
        let Some(esc) = self.escrow(vault_id) else {
            return;
        };
        match receipt(seller_release_fiat_escrow(
            &seed,
            &esc,
            buyer_cosig_hex,
            self.endpoint(),
        )) {
            Ok(_) => {
                self.update_escrows(|v| {
                    if let Some(e) = v.iter_mut().find(|e| e.vault_id == vault_id) {
                        e.buyer_cosig_hex = buyer_cosig_hex.trim().to_owned();
                        e.settled = true;
                    }
                });
                self.ok(format!(
                    "Released {} to the buyer and your bond to you.",
                    read(&self.state).show(esc.trade_xcr)
                ));
            }
            Err(e) => self.fail(format!("Couldn't release: {e}")),
        }
    }

    pub(super) fn escrow(&self, vault_id: Hash32) -> Option<LocalFiatEscrow> {
        let found = read(&self.state)
            .fiat
            .escrows
            .iter()
            .find(|e| e.vault_id == vault_id)
            .cloned();
        if found.is_none() {
            self.fail("That trade isn't on this device any more.");
        }
        found
    }

    /// Changes the escrow list and saves it.
    fn update_escrows(&self, f: impl FnOnce(&mut Vec<LocalFiatEscrow>)) {
        let all = mutate(&self.state, |st| {
            f(&mut st.fiat.escrows);
            st.fiat.escrows.clone()
        });
        save_fiat_escrows(&self.paths.data(), &all);
    }
}
