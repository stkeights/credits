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

//! Zero-fee daily transfers (`FreeDailyTransfer`).

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::Amount;
use xcr_sdk::{FREE_TRANSFERS_PER_DAY, sign_free_transfer};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address;
use crate::wallet_file::load_wallet_seed;

/// Sends one of the Account's free daily transfers (`∀ 0.000000 XCR` fee).
pub fn cli_free_transfer(
    wallet_path: &WalletFile,
    recipient_str: &str,
    amount: Amount,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_free_transfer_with_seed(&seed, recipient_str, amount, now_unix, node_addr)
}

pub fn cli_free_transfer_with_seed(
    seed: &[u8; 32],
    recipient_str: &str,
    amount: Amount,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = cli_resolve_account_address(recipient_str, node_addr)?;
    let shield_to = crate::recipient_shield::ShieldTo::both(recipient_str, recipient);
    crate::recipient_shield::gate(seed, &shield_to, amount)?;
    let utc_day = now_unix / 86_400;
    let mut last_resp = None;
    for slot_index in 0..FREE_TRANSFERS_PER_DAY {
        let (sender, sender_pubkey, tx_id, signature_bytes) = sign_free_transfer(
            &crate::cli_chain(),
            seed,
            &recipient,
            utc_day,
            slot_index,
            amount,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let resp = rpc_call(
            node_addr,
            &NodeRpcRequest::FreeDailyTransfer {
                tx_id,
                sender,
                sender_pubkey,
                recipient,
                utc_day,
                slot_index,
                amount,
                signature_bytes,
            },
            DEFAULT_RPC_TIMEOUT,
        )?;
        match &resp {
            NodeRpcResponse::ContractReceipt { accepted: true, .. } => {
                crate::recipient_shield::remember_paid(seed, &shield_to);
                return Ok(resp);
            }
            // The recipient's own filter refused it; another slot won't change that, and
            // trying one would report "all free transfers used" instead of the real reason.
            NodeRpcResponse::ContractReceipt { message, .. }
                if message.contains(xcr_primitives::DEPOSIT_FILTER_REFUSAL) =>
            {
                return Ok(resp);
            }
            _ => {}
        }
        last_resp = Some(resp);
    }
    Ok(last_resp.unwrap())
}
