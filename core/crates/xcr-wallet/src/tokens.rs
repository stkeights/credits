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
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::tokens::{TokenIssue, token_send_digest};

use crate::handles::handle_pins_anchor_for_role;
use crate::helpers::{
    HYBRID_CONTRACT_OP_FEE_BITS, active_account_for_seed, build_weight_fee_request,
    decode_hex32_cli,
};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::{
    cli_resolve_account_address_for_seed, cli_resolve_account_address_for_wallet,
};
use crate::wallet_file::{load_wallet_seed_with_role_zeroizing, load_wallet_seed_zeroizing};

pub fn cli_issue_token(
    wallet_path: &WalletFile,
    ticker: &str,
    total_supply: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_issue_token_with_seed(seed.as_bytes(), ticker, total_supply, salt, node_addr)
}

pub fn cli_issue_token_with_seed(
    seed: &[u8; 32],
    ticker: &str,
    total_supply: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let t = ticker.trim().to_ascii_uppercase();
    if !TokenIssue::is_valid_ticker(&t) || total_supply == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid asset ticker (1..=12 A-Z/0-9) or zero supply",
        ));
    }
    let (issuer, mut kp) = active_account_for_seed(seed);
    let issuer_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let asset_id = TokenIssue::compute_asset_id(
                &chain,
                &issuer,
                &t,
                u128::from(total_supply),
                0,
                fee,
                &salt,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, asset_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::IssueToken {
                asset_id,
                issuer,
                issuer_pubkey,
                ticker: t.clone(),
                total_supply,
                decimals: 0,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

pub fn cli_send_token(
    wallet_path: &WalletFile,
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let recipient = cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        recipient_str,
        node_addr,
    )?;
    send_token_resolved(
        seed.as_bytes(),
        asset_hex,
        recipient,
        units,
        salt,
        node_addr,
    )
}

pub fn cli_send_token_with_seed(
    seed: &[u8; 32],
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = cli_resolve_account_address_for_seed(seed, None, recipient_str, node_addr)?;
    send_token_resolved(seed, asset_hex, recipient, units, salt, node_addr)
}

fn send_token_resolved(
    seed: &[u8; 32],
    asset_hex: &str,
    recipient: xcr_primitives::Address,
    units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let (sender, mut kp) = active_account_for_seed(seed);
    let sender_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let xfer_id = token_send_digest(
                &chain,
                &asset_id,
                &sender,
                &recipient,
                u128::from(units),
                fee,
                &salt,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, xfer_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::SendToken {
                xfer_id,
                asset_id,
                sender,
                sender_pubkey,
                recipient,
                units,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

pub fn cli_list_tokens(
    wallet_opt: Option<&WalletFile>,
    node_addr: SocketAddr,
) -> io::Result<Vec<AssetWireRecord>> {
    let owner = wallet_opt.and_then(|p| {
        load_wallet_seed_with_role_zeroizing(p)
            .ok()
            .map(|(s, role)| {
                crate::key_change::active_account_for_wallet(
                    (!role.is_decoy()).then_some(p.path()),
                    s.as_bytes(),
                )
                .0
            })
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
