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

//! Reference-price oracle feed reports and local-currency payments.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::fiat_indexed_pay::local_currency_pay_digest;
use xcr_sdk::oracle_feeds::price_report_digest;

use crate::handles::handle_pins_anchor_for_role;
use crate::helpers::{
    HYBRID_CONTRACT_OP_FEE_BITS, active_account_for_role, build_weight_fee_request,
};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address_for_wallet;
use crate::wallet_file::load_wallet_seed_with_role_zeroizing;

/// Publishes a signed price report (`price_micros`) for a reference price.
pub fn cli_submit_price_report(
    wallet_path: &WalletFile,
    feed_id: &str,
    price_micros: u64,
    timestamp_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let f = feed_id.trim();
    if f.is_empty() || f.len() > 24 || price_micros == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "feed_id must be 1..=24 bytes and price_micros > 0",
        ));
    }
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (reporter, mut kp) = active_account_for_role(wallet_path.path(), seed.as_bytes(), role);
    let reporter_pubkey = kp.public_key();
    let tx_id = price_report_digest(
        &crate::cli_chain(),
        &reporter,
        f,
        price_micros,
        timestamp_unix,
    );
    let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
    rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitPriceReport {
            tx_id,
            reporter,
            reporter_pubkey,
            feed_id: f.to_owned(),
            price_micros,
            timestamp_unix,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Pays a fiat-denominated invoice (`fiat_cents`, e.g. `1500` = `\$15.00`) in `XCR` at the live
/// reference price (trimmed median), bounded by `max_xcr_spend`.
pub fn cli_local_currency_pay(
    wallet_path: &WalletFile,
    recipient_str: &str,
    feed_id: &str,
    fiat_cents: u64,
    max_xcr_spend: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let f = feed_id.trim();
    if f.is_empty() || f.len() > 24 || fiat_cents == 0 || max_xcr_spend.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "feed_id must be 1..=24 bytes, fiat_cents > 0, and max_xcr_spend > 0",
        ));
    }
    let (seed_z, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let recipient = cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        recipient_str,
        node_addr,
    )?;
    // The most this payment can cost is what the shield judges.
    crate::recipient_shield::gate(
        seed_z.as_bytes(),
        &crate::recipient_shield::ShieldTo::both(recipient_str, recipient),
        max_xcr_spend,
    )?;
    let (payer, mut kp) = active_account_for_role(wallet_path.path(), seed_z.as_bytes(), role);
    let payer_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let tx_id = local_currency_pay_digest(
                &chain,
                &payer,
                &recipient,
                f,
                fiat_cents,
                max_xcr_spend,
                fee,
                &salt,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::LocalCurrencyPayment {
                tx_id,
                payer,
                payer_pubkey,
                recipient,
                feed_id: f.to_owned(),
                fiat_cents,
                max_xcr_spend,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}
