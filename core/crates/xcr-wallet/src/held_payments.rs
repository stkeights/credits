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

//! Held payments: an amount kept for a recipient until they claim it or it expires.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::held_payments::{held_payment_claim_digest, held_payment_create_digest};

use crate::handles::handle_pins_anchor_for_role;
use crate::helpers::{
    HYBRID_CONTRACT_OP_FEE_BITS, active_account_for_role, active_account_for_seed,
    build_weight_fee_request, decode_hex32_cli,
};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address_for_wallet;
use crate::wallet_file::{load_wallet_seed_with_role_zeroizing, load_wallet_seed_zeroizing};

/// Holds a payment for `recipient_address`, which may not be registered yet; refunded after expiry.
pub fn cli_held_payment_create(
    wallet_path: &WalletFile,
    recipient_str: &str,
    amount: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if amount.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "held payment amount must be > 0",
        ));
    }
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let recipient = if let Some(addr) = xcr_crypto::parse_payable_address(recipient_str.trim()) {
        addr
    } else {
        cli_resolve_account_address_for_wallet(
            Some(pin_anchor.as_path()),
            recipient_str,
            node_addr,
        )?
    };
    crate::recipient_shield::gate(
        seed.as_bytes(),
        &crate::recipient_shield::ShieldTo::both(recipient_str, recipient),
        amount,
    )?;
    let (sender, mut kp) = active_account_for_role(wallet_path.path(), seed.as_bytes(), role);
    let sender_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let claim_id = held_payment_create_digest(
                &chain,
                &sender,
                &recipient,
                amount,
                expiry_unix,
                fee,
                &salt,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, claim_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::CreateHeldPayment {
                claim_id,
                sender,
                sender_pubkey,
                recipient,
                amount,
                expiry_unix,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Claims a held payment, creating and funding the recipient's Account in one round trip.
pub fn cli_held_payment_claim(
    wallet_path: &WalletFile,
    claim_id_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_held_payment_claim_with_seed(seed.as_bytes(), claim_id_hex, node_addr)
}

pub fn cli_held_payment_claim_with_seed(
    seed: &[u8; 32],
    claim_id_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let claim_id = Hash32::from_bytes(decode_hex32_cli(claim_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "claim-id must be 64 hex chars")
    })?);
    let (actor, mut kp) = active_account_for_seed(seed);
    let actor_pubkey = kp.public_key();
    let digest = held_payment_claim_digest(&crate::cli_chain(), &claim_id, &actor);
    let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, digest.as_bytes());
    rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
            claim_id,
            actor,
            actor_pubkey,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
