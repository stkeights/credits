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

//! Native multi-asset tokens: issuing, sending and listing balances.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{AssetWireRecord, NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::{TokenIssue, sign_token_send};

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address;
use crate::wallet_file::load_wallet_seed;

pub fn cli_issue_token(
    wallet_path: &WalletFile,
    ticker: &str,
    total_supply: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_issue_token_with_seed(&seed, ticker, total_supply, salt, node_addr)
}

pub fn cli_issue_token_with_seed(
    seed: &[u8; 32],
    ticker: &str,
    total_supply: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let fee = Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS);
    let mint = TokenIssue::sign_new(
        &crate::cli_chain(),
        seed,
        ticker,
        u128::from(total_supply),
        0,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::IssueToken {
            asset_id: mint.asset_id,
            issuer: mint.issuer,
            issuer_pubkey: mint.issuer_pubkey,
            ticker: mint.ticker,
            total_supply: u64::try_from(mint.total_supply).unwrap_or(u64::MAX),
            decimals: mint.decimals,
            fee: mint.fee,
            salt: mint.salt,
            signature_bytes: mint.signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_send_token(
    wallet_path: &WalletFile,
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_send_token_with_seed(&seed, asset_hex, recipient_str, units, salt, node_addr)
}

pub fn cli_send_token_with_seed(
    seed: &[u8; 32],
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let recipient = cli_resolve_account_address(recipient_str, node_addr)?;
    let fee = Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS);
    let (sender, sender_pubkey, xfer_id, signature_bytes) = sign_token_send(
        &crate::cli_chain(),
        seed,
        &asset_id,
        &recipient,
        u128::from(units),
        fee,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::SendToken {
            xfer_id,
            asset_id,
            sender,
            sender_pubkey,
            recipient,
            units,
            fee,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_list_tokens(
    wallet_opt: Option<&WalletFile>,
    node_addr: SocketAddr,
) -> io::Result<Vec<AssetWireRecord>> {
    let owner = wallet_opt.and_then(|p| {
        load_wallet_seed(p)
            .ok()
            .map(|s| xcr_sdk::account_keypair(&s).address())
    });
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetTokenBalances { owner },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::AssetPortfolio { assets } => Ok(assets),
        other => Err(io::Error::other(format!(
            "unexpected Asset reply: {other:?}"
        ))),
    }
}
