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

//! Exporting signed raw parallel-lane packets (`xcr_sendRawTransaction` hex).

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_crypto::Keypair;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::{hex_encode, sign_parallel_lane_pay};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address;
use crate::wallet_file::load_wallet_seed;

/// Signs a parallel-lane payment packet and returns its hex encoding for stateless broadcast via
/// `POST /rpc` `xcr_sendRawTransaction`.
pub fn cli_export_signed_raw_lane_hex(
    wallet_path: &WalletFile,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(wallet_path)?;
    let sk = xcr_sdk::account_secret(&seed);
    let owner = Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, sk).address();
    let recipient = cli_resolve_account_address(recipient_str, node_addr)?;
    crate::recipient_shield::gate(
        &seed,
        &crate::recipient_shield::ShieldTo::both(recipient_str, recipient),
        amount,
    )?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(owner),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let fee = Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS);
    let (sender, sender_pubkey, tx_id, signature_bytes) = sign_parallel_lane_pay(
        &crate::cli_chain(),
        &seed,
        &recipient,
        lane_id,
        next_lane_seq,
        amount,
        fee,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let raw = NodeRpcRequest::ParallelLanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq: next_lane_seq,
        amount,
        fee,
        signature_bytes,
    }
    .encode();
    Ok((tx_id, hex_encode(&raw)))
}
