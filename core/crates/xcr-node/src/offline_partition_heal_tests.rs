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

//! CLAIM-SAFE-26: a divergent offline-allowance replica is merged when the ledger applies it.

use xcr_crypto::{Keypair, PublicKey, SignatureScheme};
use xcr_primitives::{Address, Amount, Hash32};
use xcr_state::LedgerState;
use xcr_state::offline_allowances::{CLAIM_PAID, StoredOfflineAllowance, StoredOfflineClaim};

fn claim(nonce: u32, slice_start: u128, amount_bits: u128, payment: u8) -> StoredOfflineClaim {
    StoredOfflineClaim {
        payment_id: Hash32::from_bytes([payment; 32]),
        recipient: Address::from_bytes([payment; 32]),
        counter: nonce,
        slice_start: Amount::from_bits(slice_start),
        amount: Amount::from_bits(amount_bits),
        status: CLAIM_PAID,
        paid: Amount::from_bits(amount_bits),
    }
}

fn allowance(pubkey: PublicKey, claims: Vec<StoredOfflineClaim>) -> StoredOfflineAllowance {
    let paid = claims.iter().fold(0u128, |acc, c| acc + c.paid.bits());
    StoredOfflineAllowance {
        allowance_id: Hash32::from_bytes([0x77; 32]),
        owner: Address::from_bytes([0x01; 32]),
        owner_pubkey: pubkey,
        amount: Amount::from_bits(1_000),
        pay_until_unix: 2_000_000_000,
        claims_until_unix: 2_000_086_400,
        paid_out: Amount::from_bits(paid),
        double_spent: false,
        closed: false,
        claims,
    }
}

fn apply(ledger: &mut LedgerState, tag: u8, allowance: StoredOfflineAllowance) {
    let _ = ledger.apply_offline_allowance(
        Hash32::from_bytes([tag; 32]),
        allowance,
        None,
        Vec::new(),
        Amount::ZERO,
        false,
    );
}

/// CLAIM-SAFE-26
#[test]
fn divergent_offline_allowances_merge_when_the_ledger_applies_them() {
    let pubkey = Keypair::from_seed(SignatureScheme::Ed25519, [0x61; 32]).public_key();
    let mut ledger = LedgerState::new();
    apply(
        &mut ledger,
        1,
        allowance(pubkey, vec![claim(1, 0, 300, 0x10)]),
    );
    apply(
        &mut ledger,
        2,
        allowance(pubkey, vec![claim(2, 300, 450, 0x20)]),
    );
    let stored = &ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])];
    assert_eq!(stored.claims.len(), 2);
    assert_eq!(stored.paid_out, Amount::from_bits(750));
    assert!(!stored.double_spent);

    let mut other = LedgerState::new();
    apply(
        &mut other,
        2,
        allowance(pubkey, vec![claim(2, 300, 450, 0x20)]),
    );
    apply(
        &mut other,
        1,
        allowance(pubkey, vec![claim(1, 0, 300, 0x10)]),
    );
    assert_eq!(
        other.offline_allowances[&Hash32::from_bytes([0x77; 32])].claims,
        stored.claims
    );
}
