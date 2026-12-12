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

//! UpsertHtlc.

use xcr_primitives::{Address, Amount};

use crate::ledger_state::LedgerState;
use crate::records::StoredHtlc;
use crate::state_leaves::{htlc_leaf_hash, htlc_opened_marker};

impl LedgerState {
    pub(super) fn apply_upsert_htlc(
        &mut self,
        htlc: StoredHtlc,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        let eid = htlc.escrow_id;
        let is_open = htlc.status == 0;
        let marker = htlc_opened_marker(eid.as_bytes());
        if is_open && !self.htlcs.contains_key(&eid) && self.spent_nullifiers.contains(&marker) {
            return;
        }
        let new_locked = if is_open {
            htlc.amount.bits() as u128
        } else {
            0
        };
        let new_h = (update_acc && is_open).then(|| htlc_leaf_hash(&htlc));
        let old = self.htlcs.insert(eid, htlc);
        if is_open && old.is_none() {
            self.insert_nullifier_mem(marker, update_acc);
        }
        let old_locked = old
            .as_ref()
            .filter(|o| o.status == 0)
            .map_or(0, |o| o.amount.bits() as u128);
        self.locked_contracts_total_bits =
            self.locked_contracts_total_bits - old_locked + new_locked;
        if update_acc {
            let old_h = old.as_ref().filter(|o| o.status == 0).map(htlc_leaf_hash);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
        self.finalized_txs.insert(eid);
    }
}
