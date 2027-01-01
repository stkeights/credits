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

//! All-or-nothing group pledges: creating, backing and finalizing.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::group_pledges::{group_pledge_create_digest, group_pledge_join_digest};

use crate::handles::handle_pins_anchor_for_role;
use crate::helpers::{
    HYBRID_CONTRACT_OP_FEE_BITS, active_account_for_role, build_weight_fee_request,
    decode_hex32_cli,
};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address_for_wallet;
use crate::wallet_file::load_wallet_seed_with_role_zeroizing;

pub fn cli_create_group_pledge(
    wallet_path: &WalletFile,
    beneficiary_str: &str,
    title: &str,
    goal_amount: Amount,
    deadline_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let t = title.trim();
    if t.is_empty() || t.len() > 64 || goal_amount.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "group pledge title must be 1..=64 bytes and goal_amount > 0",
        ));
    }
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let beneficiary = cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        beneficiary_str,
        node_addr,
    )?;
    let (creator, mut kp) = active_account_for_role(wallet_path.path(), seed.as_bytes(), role);
    let creator_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let group_pledge_id = group_pledge_create_digest(
                &chain,
                &creator,
                &beneficiary,
                t,
                goal_amount,
                deadline_unix,
                fee,
                &salt,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, group_pledge_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::CreateGroupPledge {
                group_pledge_id,
                creator,
                creator_pubkey,
                beneficiary,
                title: t.to_owned(),
                goal_amount,
                deadline_unix,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

pub fn cli_join_group_pledge(
    wallet_path: &WalletFile,
    group_pledge_hex: &str,
    amount: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let group_pledge_id =
        Hash32::from_bytes(decode_hex32_cli(group_pledge_hex).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "group_pledge-id must be 64 hex chars",
            )
        })?);
    crate::recipient_shield::gate(
        seed.as_bytes(),
        &crate::recipient_shield::ShieldTo::nobody(),
        amount,
    )?;
    let (backer, mut kp) = active_account_for_role(wallet_path.path(), seed.as_bytes(), role);
    let backer_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let pledge_id =
                group_pledge_join_digest(&chain, &group_pledge_id, &backer, amount, fee, &salt);
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, pledge_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::JoinGroupPledge {
                pledge_id,
                group_pledge_id,
                backer,
                backer_pubkey,
                amount,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

pub fn cli_finalize_group_pledge(
    group_pledge_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let group_pledge_id =
        Hash32::from_bytes(decode_hex32_cli(group_pledge_hex).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "group_pledge-id must be 64 hex chars",
            )
        })?);
    rpc_call(
        node_addr,
        &NodeRpcRequest::FinalizeGroupPledge { group_pledge_id },
        DEFAULT_RPC_TIMEOUT,
    )
}
