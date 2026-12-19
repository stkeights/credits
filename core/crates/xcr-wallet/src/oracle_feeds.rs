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

//! Reference-price oracle feed reports and local-currency payments.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::Amount;
use xcr_sdk::{sign_local_currency_payment, sign_price_report};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address;
use crate::wallet_file::load_wallet_seed;

/// Publishes a signed price report (`price_micros`) for a reference price.
pub fn cli_submit_price_report(
    wallet_path: &WalletFile,
    feed_id: &str,
    price_micros: u64,
    timestamp_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let (reporter, reporter_pubkey, tx_id, signature_bytes) = sign_price_report(
        &crate::cli_chain(),
        &seed,
        feed_id,
        price_micros,
        timestamp_unix,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitPriceReport {
            tx_id,
            reporter,
            reporter_pubkey,
            feed_id: feed_id.to_owned(),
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
    let seed = load_wallet_seed(wallet_path)?;
    let recipient = cli_resolve_account_address(recipient_str, node_addr)?;
    // The most this payment can cost is what the shield judges.
    crate::recipient_shield::gate(
        &seed,
        &crate::recipient_shield::ShieldTo::both(recipient_str, recipient),
        max_xcr_spend,
    )?;
    let fee = Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS);
    let (payer, payer_pubkey, tx_id, signature_bytes) = sign_local_currency_payment(
        &crate::cli_chain(),
        &seed,
        &recipient,
        feed_id,
        fiat_cents,
        max_xcr_spend,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::LocalCurrencyPayment {
            tx_id,
            payer,
            payer_pubkey,
            recipient,
            feed_id: feed_id.to_owned(),
            fiat_cents,
            max_xcr_spend,
            fee,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
