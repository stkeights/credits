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

//! Drops (`xcrdrop1_...`): creating, claiming and reclaiming multi-share bearer links.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::drops::{
    decode_drop_uri, drop_claim_digest, drop_claim_key_root_of_secret, drop_claim_keypair,
    drop_create_digest, drop_reclaim_digest, encode_drop_uri,
};

use crate::helpers::{
    HYBRID_CONTRACT_OP_FEE_BITS, active_account_for_seed, build_weight_fee_request,
    decode_hex32_cli,
};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::wallet_file::load_wallet_seed_zeroizing;

/// Creates a drop (`xcrdrop1_...`): an amount split into equal shares, one claim per wallet.
pub fn cli_drop_create(
    wallet_path: &WalletFile,
    each_amount: Amount,
    max_claims: u16,
    drop_secret: [u8; 32],
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_drop_create_with_seed(
        seed.as_bytes(),
        each_amount,
        max_claims,
        drop_secret,
        expiry_unix,
        node_addr,
    )
}

pub fn cli_drop_create_with_seed(
    seed: &[u8; 32],
    each_amount: Amount,
    max_claims: u16,
    drop_secret: [u8; 32],
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    if each_amount.is_zero() || !(1..=100).contains(&max_claims) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "each_amount must be > 0 and max_claims in 1..=100",
        ));
    }
    // A drop pays whoever holds its link, up to `max_claims` times.
    crate::recipient_shield::gate(
        seed,
        &crate::recipient_shield::ShieldTo::nobody(),
        Amount::from_bits(each_amount.bits().saturating_mul(u128::from(max_claims))),
    )?;
    let (creator, mut kp) = active_account_for_seed(seed);
    let creator_pubkey = kp.public_key();
    let claim_key_root = drop_claim_key_root_of_secret(&drop_secret);
    let chain = crate::cli_chain();
    let mut uri = String::new();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let drop_id = drop_create_digest(
                &chain,
                &creator,
                each_amount,
                max_claims,
                &claim_key_root,
                expiry_unix,
                fee,
            );
            uri = encode_drop_uri(&drop_id, &drop_secret);
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, drop_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::CreateDrop {
                drop_id,
                creator,
                creator_pubkey,
                each_amount,
                max_claims,
                claim_key_root,
                expiry_unix,
                fee,
                signature_bytes,
            })
        },
    )?;
    let resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
    Ok((uri, resp))
}

/// Claims one share of a drop (`xcrdrop1_...`).
pub fn cli_drop_claim(
    wallet_path: &WalletFile,
    drop_uri: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_drop_claim_with_seed(seed.as_bytes(), drop_uri, node_addr)
}

pub fn cli_drop_claim_with_seed(
    seed: &[u8; 32],
    drop_uri: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (drop_id, drop_secret) = decode_drop_uri(drop_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid `xcrdrop1_...` URI"))?;
    // The secret stays here: the node gets only the claim key's signature for this Account.
    let (claimant, mut owner) = active_account_for_seed(seed);
    let digest = drop_claim_digest(&crate::cli_chain(), &drop_id, &claimant);
    let mut claim_kp = drop_claim_keypair(&drop_secret);
    rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimDrop {
            drop_id,
            claimant,
            claimant_pubkey: owner.public_key(),
            claimant_sig: xcr_sdk::sign_self_contained(&mut owner, digest.as_bytes()),
            claim_pubkey: claim_kp.public_key(),
            claim_sig: xcr_sdk::sign_self_contained(&mut claim_kp, digest.as_bytes()),
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Takes back the unclaimed shares of an expired drop this wallet created. `drop` is the
/// `xcrdrop1_...` link or the 64-hex drop id.
pub fn cli_drop_reclaim(
    wallet_path: &WalletFile,
    drop: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_drop_reclaim_with_seed(seed.as_bytes(), drop, node_addr)
}

pub fn cli_drop_reclaim_with_seed(
    seed: &[u8; 32],
    drop: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let drop_id = match decode_drop_uri(drop) {
        Some((id, _)) => id,
        None => Hash32::from_bytes(decode_hex32_cli(drop.trim()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "give the `xcrdrop1_...` link or the 64-hex drop id",
            )
        })?),
    };
    let (creator, mut kp) = active_account_for_seed(seed);
    let creator_pubkey = kp.public_key();
    let digest = drop_reclaim_digest(&crate::cli_chain(), &drop_id, &creator);
    let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, digest.as_bytes());
    rpc_call(
        node_addr,
        &NodeRpcRequest::ReclaimDrop {
            drop_id,
            creator,
            creator_pubkey,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
