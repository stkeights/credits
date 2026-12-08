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

//! Digital cheques (`xcrcheck1_...`): issuing, cashing, cancelling and checking status.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::{DigitalCheque, sign_check_cancel, sign_check_cash};

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address;
use crate::wallet_file::load_wallet_seed;

pub fn cli_check_issue(
    wallet_path: &WalletFile,
    payee_str: &str,
    max_amount: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(wallet_path)?;
    let payee = cli_resolve_account_address(payee_str, node_addr)?;
    crate::recipient_shield::gate(
        &seed,
        &crate::recipient_shield::ShieldTo::both(payee_str, payee),
        max_amount,
    )?;
    let chk = DigitalCheque::issue(
        &crate::cli_chain(),
        &seed,
        payee,
        max_amount,
        expiry_unix,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok((chk.check_id, chk.to_uri()))
}

pub fn cli_check_cash(
    payee_wallet: &WalletFile,
    check_uri: &str,
    actual_amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(payee_wallet)?;
    let chk = DigitalCheque::from_uri(&crate::cli_chain(), check_uri).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrcheck1_ check URI")
    })?;
    let (actor_pubkey, actor_signature_bytes) =
        sign_check_cash(&crate::cli_chain(), &seed, &chk, actual_amount)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::CashOrCancelCheck {
            is_cancel: false,
            check_bytes: chk.to_bytes().to_vec(),
            check_id: chk.check_id,
            actor_pubkey,
            actual_amount,
            actor_signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_check_cancel(
    drawer_wallet: &WalletFile,
    check_uri: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(drawer_wallet)?;
    let chk = DigitalCheque::from_uri(&crate::cli_chain(), check_uri).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrcheck1_ check URI")
    })?;
    let (_, actor_pubkey, actor_signature_bytes) =
        sign_check_cancel(&crate::cli_chain(), &seed, &chk.check_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::CashOrCancelCheck {
            is_cancel: true,
            check_bytes: chk.to_bytes().to_vec(),
            check_id: chk.check_id,
            actor_pubkey,
            actual_amount: Amount::ZERO,
            actor_signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// What happened to a plain or metered cheque on chain: [`xcr_sdk::checks::CHECK_STATUS_OPEN`],
/// `CHECK_STATUS_CASHED` or `CHECK_STATUS_CANCELLED`. `check_id_hex` is the cheque's 64-hex id.
pub fn cli_check_status(check_id_hex: &str, node_addr: SocketAddr) -> io::Result<u8> {
    let check_id = Hash32::from_bytes(decode_hex32_cli(check_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "check id must be 64 hex chars")
    })?);
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetCheckStatus { check_id },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::CheckStatus { status, .. } => Ok(status),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}
