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

//! Digital cheques (`xcrcheck1_...`): issuing, cashing, cancelling and checking status.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::cheques::{DigitalCheque, check_cancel_digest, check_cash_digest};

use crate::handles::handle_pins_anchor_for_role;
use crate::helpers::{active_account_for_role, decode_hex32_cli};
use crate::key_change::{peek_account_and_pubkey, rpc_account_keys_for};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address_for_wallet;
use crate::wallet_file::load_wallet_seed_with_role_zeroizing;

fn parse_digital_cheque_uri_for_node(
    uri: &str,
    node_addr: SocketAddr,
) -> io::Result<DigitalCheque> {
    let chain = crate::cli_chain();
    if let Some(chk) = DigitalCheque::from_uri(&chain, uri) {
        return Ok(chk);
    }
    let hex_part = uri
        .trim()
        .strip_prefix(DigitalCheque::PREFIX)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrcheck1_ check URI")
        })?;
    let raw = xcr_sdk::hex_decode(hex_part).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrcheck1_ check URI")
    })?;
    if let Some((drawer, drawer_pk)) = peek_account_and_pubkey(&raw)
        && drawer_pk.to_address() != drawer
    {
        let keys = rpc_account_keys_for(node_addr, drawer)?;
        if let Some(chk) = DigitalCheque::from_bytes_in(&keys, &chain, &raw) {
            return Ok(chk);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid xcrcheck1_ check URI",
    ))
}

pub fn cli_check_issue(
    wallet_path: &WalletFile,
    payee_str: &str,
    max_amount: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let payee =
        cli_resolve_account_address_for_wallet(Some(pin_anchor.as_path()), payee_str, node_addr)?;
    crate::recipient_shield::gate(
        seed.as_bytes(),
        &crate::recipient_shield::ShieldTo::both(payee_str, payee),
        max_amount,
    )?;
    let (drawer, mut kp) = active_account_for_role(wallet_path.path(), seed.as_bytes(), role);
    let chk = DigitalCheque::issue_with_keypair(
        &crate::cli_chain(),
        drawer,
        &mut kp,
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
    let (seed, role) = load_wallet_seed_with_role_zeroizing(payee_wallet)?;
    let chk = parse_digital_cheque_uri_for_node(check_uri, node_addr)?;
    if actual_amount.is_zero() || actual_amount > chk.max_amount {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "actual_amount must be in 1..=max_amount",
        ));
    }
    let (_, mut kp) = active_account_for_role(payee_wallet.path(), seed.as_bytes(), role);
    let actor_pubkey = kp.public_key();
    let digest = check_cash_digest(&crate::cli_chain(), &chk.check_id, actual_amount);
    let actor_signature_bytes = xcr_sdk::sign_self_contained(&mut kp, digest.as_bytes());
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
    let (seed, role) = load_wallet_seed_with_role_zeroizing(drawer_wallet)?;
    let chk = parse_digital_cheque_uri_for_node(check_uri, node_addr)?;
    let (_, mut kp) = active_account_for_role(drawer_wallet.path(), seed.as_bytes(), role);
    let actor_pubkey = kp.public_key();
    let digest = check_cancel_digest(&crate::cli_chain(), &chk.check_id);
    let actor_signature_bytes = xcr_sdk::sign_self_contained(&mut kp, digest.as_bytes());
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

/// What happened to a plain or metered cheque on chain: [`xcr_sdk::cheques::CHECK_STATUS_OPEN`],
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
