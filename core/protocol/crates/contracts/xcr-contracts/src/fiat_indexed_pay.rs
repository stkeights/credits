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

//! Fiat-indexed invoice settlement digests and signatures (`local_currency_pay_digest`,
//! `sign_local_currency_payment`).

use alloc::vec::Vec;
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

use crate::oracle_feeds::is_valid_feed_id;

#[allow(clippy::too_many_arguments)]
pub fn local_currency_pay_digest(
    chain: &ChainDomain,
    payer: &Address,
    recipient: &Address,
    feed_id: &str,
    fiat_cents: u64,
    max_xcr_spend: Amount,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.PRICE.LOCAL_CURRENCY_PAY.V2",
        chain,
        &[
            payer.as_bytes(),
            recipient.as_bytes(),
            feed_id.as_bytes(),
            &fiat_cents.to_le_bytes(),
            &max_xcr_spend.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// V3 local-currency payment digest binding `deadline_unix` and `max_fee`.
#[allow(clippy::too_many_arguments)]
pub fn local_currency_pay_digest_v2(
    chain: &ChainDomain,
    payer: &Address,
    recipient: &Address,
    feed_id: &str,
    fiat_cents: u64,
    max_xcr_spend: Amount,
    max_fee: Amount,
    deadline_unix: u64,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.PRICE.LOCAL_CURRENCY_PAY.V3",
        chain,
        &[
            payer.as_bytes(),
            recipient.as_bytes(),
            feed_id.as_bytes(),
            &fiat_cents.to_le_bytes(),
            &max_xcr_spend.bits().to_le_bytes(),
            &max_fee.bits().to_le_bytes(),
            &deadline_unix.to_le_bytes(),
            salt,
        ],
    )
}

/// Returns `true` when `now_unix` is on or before `deadline_unix`.
#[inline]
pub const fn local_currency_pay_deadline_ok(deadline_unix: u64, now_unix: u64) -> bool {
    now_unix <= deadline_unix
}

#[allow(clippy::too_many_arguments)]
pub fn sign_local_currency_payment(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    feed_id: &str,
    fiat_cents: u64,
    max_xcr_spend: Amount,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if !is_valid_feed_id(feed_id) || fiat_cents == 0 || max_xcr_spend.is_zero() {
        return Err("invalid local-currency payment parameters");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let payer = kp.address();
    let tx_id = local_currency_pay_digest(
        chain,
        &payer,
        recipient,
        feed_id,
        fiat_cents,
        max_xcr_spend,
        fee,
        &salt,
    );
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((payer, kp.public_key(), tx_id, signature_bytes))
}
