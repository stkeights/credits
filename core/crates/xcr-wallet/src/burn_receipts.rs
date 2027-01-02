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

//! Verifiable deflationary burn receipts (`XCR` or native tokens).

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{burn_receipt_digest, burn_receipt_signing_digest};

use crate::helpers::{
    HYBRID_CONTRACT_OP_FEE_BITS, active_account_for_role, build_weight_fee_request,
    decode_hex32_cli,
};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::wallet_file::load_wallet_seed_with_role_zeroizing;

/// Executes a verifiable deflationary `BurnReceipt` (`XCR` or `Token`).
pub fn cli_burn_with_receipt(
    wallet_path: &WalletFile,
    asset_id_hex: Option<&str>,
    amount_bits_or_units: u128,
    memo: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if amount_bits_or_units == 0 || memo.len() > 48 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "burn amount must be > 0 and memo <= 48 bytes",
        ));
    }
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (burner, mut kp) = active_account_for_role(wallet_path.path(), seed.as_bytes(), role);
    let burner_pubkey = kp.public_key();
    let asset_id = match asset_id_hex {
        Some(h) if !h.is_empty() => Some(Hash32::from_bytes(decode_hex32_cli(h).ok_or_else(
            || io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars"),
        )?)),
        _ => None,
    };
    let burn_id = burn_receipt_digest(
        &burner,
        asset_id.as_ref(),
        amount_bits_or_units,
        memo,
        &salt,
    );
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let sign_msg = burn_receipt_signing_digest(&chain, &burn_id, fee);
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, sign_msg.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::BurnWithReceipt {
                burn_id,
                burner,
                burner_pubkey,
                asset_id,
                amount_bits_or_units,
                memo: memo.to_owned(),
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}
