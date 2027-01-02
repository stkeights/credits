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

//! The order book, converting payments and fees paid in tokens.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, OrderWireRecord};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::order_book::{LimitOrder, order_cancel_digest};
use xcr_sdk::token_payments::{converting_payment_digest, token_fee_transfer_digest};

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

#[allow(clippy::too_many_arguments)]
pub fn cli_place_order(
    wallet_path: &WalletFile,
    asset_hex: &str,
    is_sell_asset: bool,
    asset_units: u64,
    price_bits_per_unit: u128,
    immediate_or_cancel: bool,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_place_order_with_seed(
        seed.as_bytes(),
        asset_hex,
        is_sell_asset,
        asset_units,
        price_bits_per_unit,
        immediate_or_cancel,
        salt,
        node_addr,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn cli_place_order_with_seed(
    seed: &[u8; 32],
    asset_hex: &str,
    is_sell_asset: bool,
    asset_units: u64,
    price_bits_per_unit: u128,
    immediate_or_cancel: bool,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if asset_units == 0 || price_bits_per_unit == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "asset_units and price_bits_per_unit must be > 0",
        ));
    }
    if LimitOrder::checked_quote_bits(asset_units, price_bits_per_unit).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "order quote overflows u128 XCR bits",
        ));
    }
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let (maker, mut kp) = active_account_for_seed(seed);
    let maker_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let order_id = LimitOrder::compute_id(
                &chain,
                &maker,
                &asset_id,
                is_sell_asset,
                asset_units,
                price_bits_per_unit,
                immediate_or_cancel,
                fee,
                &salt,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, order_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::PlaceOrder {
                order_id,
                maker,
                maker_pubkey,
                asset_id,
                is_sell_asset,
                asset_units,
                price_bits_per_unit,
                immediate_or_cancel,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

pub fn cli_cancel_order(
    wallet_path: &WalletFile,
    order_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_cancel_order_with_seed(seed.as_bytes(), order_hex, node_addr)
}

pub fn cli_cancel_order_with_seed(
    seed: &[u8; 32],
    order_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let order_id = Hash32::from_bytes(decode_hex32_cli(order_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "order-id must be 64 hex chars")
    })?);
    let (maker, mut kp) = active_account_for_seed(seed);
    let maker_pubkey = kp.public_key();
    let digest = order_cancel_digest(&crate::cli_chain(), &maker, &order_id);
    let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, digest.as_bytes());
    rpc_call(
        node_addr,
        &NodeRpcRequest::CancelOrder {
            order_id,
            maker,
            maker_pubkey,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_order_book(
    asset_hex_opt: Option<&str>,
    node_addr: SocketAddr,
) -> io::Result<Vec<OrderWireRecord>> {
    let asset_id = match asset_hex_opt.filter(|s| !s.trim().is_empty()) {
        Some(h) => Some(Hash32::from_bytes(decode_hex32_cli(h).ok_or_else(
            || io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars"),
        )?)),
        None => None,
    };
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetOrderBook { asset_id },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::OrderBookSnapshot { orders } => Ok(orders),
        other => Err(io::Error::other(format!(
            "unexpected order book reply: {other:?}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn cli_converting_payment(
    wallet_path: &WalletFile,
    recipient_str: &str,
    in_asset_hex: &str,
    max_in_units: u64,
    out_asset_hex_opt: Option<&str>,
    min_out_amount_or_units: u128,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let in_asset_id = Hash32::from_bytes(decode_hex32_cli(in_asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let out_asset_id = match out_asset_hex_opt.filter(|s| !s.trim().is_empty()) {
        Some(h) => Some(Hash32::from_bytes(decode_hex32_cli(h).ok_or_else(
            || {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "out-asset must be 64 hex chars",
                )
            },
        )?)),
        None => None,
    };
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let recipient = cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        recipient_str,
        node_addr,
    )?;
    converting_payment_resolved(
        seed.as_bytes(),
        recipient,
        in_asset_id,
        max_in_units,
        out_asset_id,
        min_out_amount_or_units,
        salt,
        node_addr,
    )
}

/// Pays `recipient_str` (`@handle` or `address:…`) with up to `max_in_units` of `in_asset_id`,
/// converted through the order book so they get exactly `min_out_amount_or_units` XCR bits
/// (`out_asset_id` = `None`) or at least that many units of `out_asset_id`. The apps quote
/// both figures with `xcr_sdk::quote_converting_payment` before calling this.
#[allow(clippy::too_many_arguments)]
pub fn cli_converting_payment_with_seed(
    seed: &[u8; 32],
    recipient_str: &str,
    in_asset_id: Hash32,
    max_in_units: u64,
    out_asset_id: Option<Hash32>,
    min_out_amount_or_units: u128,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = cli_resolve_account_address_for_seed(seed, None, recipient_str, node_addr)?;
    converting_payment_resolved(
        seed,
        recipient,
        in_asset_id,
        max_in_units,
        out_asset_id,
        min_out_amount_or_units,
        salt,
        node_addr,
    )
}

#[allow(clippy::too_many_arguments)]
fn converting_payment_resolved(
    seed: &[u8; 32],
    recipient: xcr_primitives::Address,
    in_asset_id: Hash32,
    max_in_units: u64,
    out_asset_id: Option<Hash32>,
    min_out_amount_or_units: u128,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if out_asset_id == Some(in_asset_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "paying and receiving in the same token is a plain send, not a conversion",
        ));
    }
    if max_in_units == 0 || min_out_amount_or_units == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "converting payment requires non-zero input and output amounts",
        ));
    }
    let (payer, mut kp) = active_account_for_seed(seed);
    let payer_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let tx_id = converting_payment_digest(
                &chain,
                &payer,
                &recipient,
                &in_asset_id,
                max_in_units,
                out_asset_id.as_ref(),
                min_out_amount_or_units,
                fee,
                &salt,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::ConvertingPayment {
                tx_id,
                payer,
                payer_pubkey,
                recipient,
                in_asset_id,
                max_in_units,
                out_asset_id,
                min_out_amount_or_units,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

pub fn cli_token_fee_transfer(
    wallet_path: &WalletFile,
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    fee_token_units: u64,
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
    token_fee_transfer_resolved(
        seed.as_bytes(),
        asset_hex,
        recipient,
        units,
        fee_token_units,
        salt,
        node_addr,
    )
}

pub fn cli_token_fee_transfer_with_seed(
    seed: &[u8; 32],
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    fee_token_units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = cli_resolve_account_address_for_seed(seed, None, recipient_str, node_addr)?;
    token_fee_transfer_resolved(
        seed,
        asset_hex,
        recipient,
        units,
        fee_token_units,
        salt,
        node_addr,
    )
}

fn token_fee_transfer_resolved(
    seed: &[u8; 32],
    asset_hex: &str,
    recipient: xcr_primitives::Address,
    units: u64,
    fee_token_units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if units == 0 || fee_token_units == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "token fee transfer requires positive units and fee_token_units",
        ));
    }
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let (sender, mut kp) = active_account_for_seed(seed);
    let sender_pubkey = kp.public_key();
    let xfer_id = token_fee_transfer_digest(
        &crate::cli_chain(),
        &asset_id,
        &sender,
        &recipient,
        units,
        fee_token_units,
        &salt,
    );
    let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, xfer_id.as_bytes());
    rpc_call(
        node_addr,
        &NodeRpcRequest::TokenFeeTransfer {
            xfer_id,
            asset_id,
            sender,
            sender_pubkey,
            recipient,
            units,
            fee_token_units,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
