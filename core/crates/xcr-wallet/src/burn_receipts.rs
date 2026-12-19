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

//! Verifiable deflationary burn receipts (`XCR` or native tokens).

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::sign_burn_receipt_with_fee;

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::wallet_file::load_wallet_seed;

/// Executes a verifiable deflationary `BurnReceipt` (`XCR` or `Token`).
pub fn cli_burn_with_receipt(
    wallet_path: &WalletFile,
    asset_id_hex: Option<&str>,
    amount_bits_or_units: u64,
    memo: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let asset_id = match asset_id_hex {
        Some(h) if !h.is_empty() => Some(Hash32::from_bytes(decode_hex32_cli(h).ok_or_else(
            || io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars"),
        )?)),
        _ => None,
    };
    let (req, _) = crate::helpers::build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let (burner, burner_pubkey, burn_id, signature_bytes) = sign_burn_receipt_with_fee(
                &crate::cli_chain(),
                &seed,
                asset_id.as_ref(),
                u128::from(amount_bits_or_units),
                memo,
                fee,
                salt,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            Ok::<_, io::Error>(NodeRpcRequest::BurnWithReceipt {
                burn_id,
                burner,
                burner_pubkey,
                asset_id,
                amount_bits_or_units: u128::from(amount_bits_or_units),
                memo: memo.to_owned(),
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}
