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
//! Moving this wallet's payment lane forward.

use std::io;
use std::net::SocketAddr;

use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::lanes::lane_advance_digest;

use crate::helpers::{
    HYBRID_CONTRACT_OP_FEE_BITS, active_account_for_role, build_weight_fee_request,
};
use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::wallet_file::{WalletFile, load_wallet_seed_with_role_zeroizing};

/// Moves this wallet's payment lane `lane_id` forward to `new_seq` without paying anyone, for
/// the network's minimum fee. Every payment already signed on that lane with a lower sequence
/// number can then never be made: this is how a schedule of pre-signed payments is cancelled.
pub fn cli_lane_advance(
    wallet_path: &WalletFile,
    lane_id: u32,
    new_seq: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if lane_id == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "lane_id must be >= 1",
        ));
    }
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (sender, mut kp) = active_account_for_role(wallet_path.path(), seed.as_bytes(), role);
    let sender_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let tx_id = lane_advance_digest(&chain, &sender, lane_id, new_seq, fee);
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::LaneAdvance {
                tx_id,
                sender,
                sender_pubkey,
                lane_id,
                new_seq,
                fee,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}
