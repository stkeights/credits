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

//! Exporting signed raw parallel-lane packets (`xcr_sendRawTransaction` hex).

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::hex_encode;
use xcr_sdk::lanes::parallel_lane_pay_digest;

use crate::handles::handle_pins_anchor_for_role;
use crate::helpers::{
    HYBRID_CONTRACT_OP_FEE_BITS, active_account_for_role, build_weight_fee_request,
};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address_for_wallet;
use crate::wallet_file::load_wallet_seed_with_role_zeroizing;

/// Signs a parallel-lane payment packet and returns its hex encoding for stateless broadcast via
/// `POST /rpc` `xcr_sendRawTransaction`.
pub fn cli_export_signed_raw_lane_hex(
    wallet_path: &WalletFile,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    if amount.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "parallel lane payment amount must be > 0",
        ));
    }
    let (seed_z, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (sender, mut kp) = active_account_for_role(wallet_path.path(), seed_z.as_bytes(), role);
    let sender_pubkey = kp.public_key();
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let recipient = cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        recipient_str,
        node_addr,
    )?;
    crate::recipient_shield::gate(
        seed_z.as_bytes(),
        &crate::recipient_shield::ShieldTo::both(recipient_str, recipient),
        amount,
    )?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let chain = crate::cli_chain();
    let mut tx_id = Hash32::ZERO;
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let tid = parallel_lane_pay_digest(
                &chain,
                &sender,
                &recipient,
                lane_id,
                next_lane_seq,
                amount,
                fee,
            );
            tx_id = tid;
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tid.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::ParallelLanePay {
                tx_id: tid,
                sender,
                sender_pubkey,
                recipient,
                lane_id,
                lane_seq: next_lane_seq,
                amount,
                fee,
                signature_bytes,
            })
        },
    )?;
    Ok((tx_id, hex_encode(&req.encode())))
}
