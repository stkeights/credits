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

//! Hash-time-locked contracts (HTLCs) and atomic swap offer board helpers.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{HtlcWireRecord, NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::htlc::htlc_lock_signing_digest;
use xcr_sdk::{AtomicSwapOffer, generate_htlc_secret};

use crate::helpers::{
    HYBRID_CONTRACT_OP_FEE_BITS, active_account_for_seed, build_weight_fee_request,
    decode_hex32_cli,
};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address_for_seed;
use crate::wallet_file::load_wallet_seed_zeroizing;

pub fn cli_generate_htlc_secret(entropy: [u8; 32]) -> (String, String) {
    let (pre, hl) = generate_htlc_secret(&entropy);
    (Hash32(pre).to_hex(), hl.to_hex())
}

pub fn cli_htlc_lock(
    wallet_path: &WalletFile,
    recipient_str: &str,
    amount: Amount,
    hashlock_hex: &str,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_htlc_lock_with_seed(
        seed.as_bytes(),
        recipient_str,
        amount,
        hashlock_hex,
        expiry_unix,
        salt,
        node_addr,
    )
}

pub fn cli_htlc_lock_with_seed(
    seed: &[u8; 32],
    recipient_str: &str,
    amount: Amount,
    hashlock_hex: &str,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = cli_resolve_account_address_for_seed(seed, None, recipient_str, node_addr)?;
    let hl_bytes = decode_hex32_cli(hashlock_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "hashlock must be 64 hex chars")
    })?;
    let hashlock = Hash32::from_bytes(hl_bytes);
    crate::recipient_shield::gate(
        seed,
        &crate::recipient_shield::ShieldTo::both(recipient_str, recipient),
        amount,
    )?;
    let (sender, mut kp) = active_account_for_seed(seed);
    let sender_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let escrow_id = htlc_lock_signing_digest(
                &chain,
                &sender,
                &recipient,
                amount,
                fee,
                &hashlock,
                expiry_unix,
                &salt,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, escrow_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::LockHtlc {
                escrow_id,
                sender,
                sender_pubkey,
                recipient,
                amount,
                fee,
                hashlock,
                expiry_unix,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

pub fn cli_htlc_claim(
    escrow_hex: &str,
    preimage_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let escrow_id = Hash32::from_bytes(decode_hex32_cli(escrow_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "escrow-id must be 64 hex chars",
        )
    })?);
    let preimage = decode_hex32_cli(preimage_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "preimage must be 64 hex chars")
    })?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimHtlc {
            escrow_id,
            preimage,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_htlc_refund(escrow_hex: &str, node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    let escrow_id = Hash32::from_bytes(decode_hex32_cli(escrow_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "escrow-id must be 64 hex chars",
        )
    })?);
    rpc_call(
        node_addr,
        &NodeRpcRequest::RefundHtlc { escrow_id },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_htlc_list(node_addr: SocketAddr) -> io::Result<Vec<HtlcWireRecord>> {
    match rpc_call(node_addr, &NodeRpcRequest::GetHtlcs, DEFAULT_RPC_TIMEOUT)? {
        NodeRpcResponse::HtlcList { escrows } => Ok(escrows),
        other => Err(io::Error::other(format!(
            "unexpected HTLC reply: {other:?}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn cli_post_swap_offer(
    wallet_path: &WalletFile,
    xcr_amount: Amount,
    counter_asset: &str,
    counter_amount: &str,
    hashlock_hex: &str,
    timelock_secs: u64,
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_post_swap_offer_with_seed(
        seed.as_bytes(),
        xcr_amount,
        counter_asset,
        counter_amount,
        hashlock_hex,
        timelock_secs,
        expiry_unix,
        node_addr,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn cli_post_swap_offer_with_seed(
    seed: &[u8; 32],
    xcr_amount: Amount,
    counter_asset: &str,
    counter_amount: &str,
    hashlock_hex: &str,
    timelock_secs: u64,
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let hl = Hash32::from_bytes(decode_hex32_cli(hashlock_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "hashlock must be 64 hex chars")
    })?);
    if crate::cli_network() == xcr_consensus::NetworkProfile::Mainnet
        && !xcr_sdk::swap_offer_open_on_mainnet(counter_asset)
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            xcr_sdk::EVM_SWAPS_CLOSED_ON_MAINNET,
        ));
    }
    let asset = counter_asset.trim();
    let c_amt = counter_amount.trim();
    if xcr_amount.is_zero()
        || asset.is_empty()
        || asset.len() > 24
        || c_amt.is_empty()
        || c_amt.len() > 32
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid swap offer asset or amount",
        ));
    }
    let chain = crate::cli_chain();
    let (maker_address, mut kp) = active_account_for_seed(seed);
    let maker_pubkey = kp.public_key();
    let offer_id = AtomicSwapOffer::compute_id(
        &chain,
        &maker_address,
        &maker_pubkey,
        xcr_amount,
        asset,
        c_amt,
        &hl,
        timelock_secs,
        expiry_unix,
    );
    let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, offer_id.as_bytes());
    let offer = AtomicSwapOffer {
        offer_id,
        maker_address,
        maker_pubkey,
        xcr_amount,
        counter_asset: asset.to_owned(),
        counter_amount: c_amt.to_owned(),
        hashlock: hl,
        timelock_secs,
        expiry_unix,
        signature_bytes,
    };
    let uri = offer.to_uri();
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::PostSwapOffer {
            offer_bytes: offer.to_bytes(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((uri, resp))
}

pub fn cli_list_swap_offers(node_addr: SocketAddr) -> io::Result<Vec<AtomicSwapOffer>> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetSwapOffers,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::SwapOfferList { offers } => {
            let mut rpc = |req: &NodeRpcRequest| rpc_call(node_addr, req, DEFAULT_RPC_TIMEOUT);
            let (mut crypto, fiat) =
                crate::atomic_swaps::partition_raw_swap_offers_via_rpc(offers, &mut rpc);
            crypto.extend(fiat);
            Ok(crypto)
        }
        other => Err(io::Error::other(format!(
            "unexpected SwapOffer reply: {other:?}"
        ))),
    }
}
