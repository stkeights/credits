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

//! Presigned transfers prepared, signed offline and broadcast later.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::{PresignedTransfer, PresignedTransferV2, hex_decode, hex_encode};

use crate::handles::handle_pins_anchor_for_role;
use crate::helpers::decode_hex33_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address_for_wallet;
use crate::wallet_file::load_wallet_seed_with_role_zeroizing;

/// Prepares a pre-signed transfer (`xcrpresigned1_...`) on its own payment lane.
pub fn cli_presigned_prepare(
    wallet_path: &WalletFile,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<String> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (sender, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let recipient = cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        recipient_str,
        node_addr,
    )?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let req = PresignedTransfer {
        sender,
        recipient,
        lane_id,
        lane_seq: next_lane_seq,
        amount,
        fee: Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
    };
    Ok(req.to_uri())
}

/// Prepares a pre-signed transfer that no node accepts before `not_before_unix`
/// (`xcrpresigned2_...`), on its own payment lane. The time is compared with the time of the
/// seal that would run the payment, never with a device's clock.
pub fn cli_presigned_prepare_not_before(
    wallet_path: &WalletFile,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    not_before_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<String> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (sender, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let recipient = cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        recipient_str,
        node_addr,
    )?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let req = PresignedTransferV2 {
        sender,
        recipient,
        lane_id,
        lane_seq: next_lane_seq,
        amount,
        fee: Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
        not_before_unix,
    };
    Ok(req.to_uri())
}

/// Signs an `xcrpresigned1_...` or `xcrpresigned2_...` transfer offline on an air-gapped
/// machine (`0` network I/O).
pub fn cli_presigned_sign_offline(
    wallet_path: &WalletFile,
    presigned_uri: &str,
) -> io::Result<String> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (active_sender, mut active_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    if let Some(req) = PresignedTransferV2::from_uri(presigned_uri) {
        // Signing is what authorises the payment; anyone can broadcast it afterwards.
        crate::recipient_shield::gate(
            seed.as_bytes(),
            &crate::recipient_shield::ShieldTo::address(req.recipient),
            req.amount,
        )?;
        let (pk, signature_bytes) = if active_sender == req.sender {
            let sig = xcr_sdk::sign_self_contained(
                &mut active_kp,
                req.signing_digest(&crate::cli_chain()).as_bytes(),
            );
            (active_kp.public_key(), sig)
        } else {
            req.sign_offline(&crate::cli_chain(), seed.as_bytes())
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?
        };
        return Ok(format!(
            "{:02x}{}:{}",
            pk.scheme as u8,
            pk.merkle_root,
            hex_encode(&signature_bytes)
        ));
    }
    let req = PresignedTransfer::from_uri(presigned_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid `xcrpresigned1_...` or `xcrpresigned2_...` URI",
        )
    })?;
    // Signing is what authorises the payment; anyone can broadcast it afterwards.
    crate::recipient_shield::gate(
        seed.as_bytes(),
        &crate::recipient_shield::ShieldTo::address(req.recipient),
        req.amount,
    )?;
    let (pk, signature_bytes) = if active_sender == req.sender {
        let sig = xcr_sdk::sign_self_contained(
            &mut active_kp,
            req.signing_digest(&crate::cli_chain()).as_bytes(),
        );
        (active_kp.public_key(), sig)
    } else {
        req.sign_offline(&crate::cli_chain(), seed.as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?
    };
    let sig_hex = hex_encode(&signature_bytes);
    Ok(format!(
        "{:02x}{}:{}",
        pk.scheme as u8, pk.merkle_root, sig_hex
    ))
}

/// Broadcasts an offline-signed transfer: an `xcrpresigned1_...` one over `ParallelLanePay`,
/// an `xcrpresigned2_...` one over `ParallelLanePayV2`. A node refuses the second kind until
/// its time has come; it can then be broadcast again.
pub fn cli_presigned_broadcast(
    presigned_uri: &str,
    signed_bundle: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let v2 = PresignedTransferV2::from_uri(presigned_uri);
    let v1 = if v2.is_some() {
        None
    } else {
        Some(PresignedTransfer::from_uri(presigned_uri).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid `xcrpresigned1_...` or `xcrpresigned2_...` URI",
            )
        })?)
    };
    let (pk_hex, sig_hex) = signed_bundle.trim().split_once(':').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected `<pubkey66>:<sig130>`",
        )
    })?;
    let pk_raw = decode_hex33_cli(pk_hex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid 66-hex public key"))?;
    let scheme = SignatureScheme::from_u8(pk_raw[0])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid key scheme"))?;
    let sender_pubkey = PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(pk_raw[1..33].try_into().unwrap()),
    };
    let signature_bytes = hex_decode(sig_hex)
        .filter(|b| !b.is_empty() && b.len() <= xcr_crypto::MAX_AGILE_SIG_BYTES)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "sig must be valid hex"))?;
    let request = match (v1, v2) {
        (_, Some(req)) => NodeRpcRequest::ParallelLanePayV2 {
            tx_id: req.signing_digest(&crate::cli_chain()),
            sender: req.sender,
            sender_pubkey,
            recipient: req.recipient,
            lane_id: req.lane_id,
            lane_seq: req.lane_seq,
            amount: req.amount,
            fee: req.fee,
            not_before_unix: req.not_before_unix,
            signature_bytes,
        },
        (Some(req), None) => NodeRpcRequest::ParallelLanePay {
            tx_id: req.signing_digest(&crate::cli_chain()),
            sender: req.sender,
            sender_pubkey,
            recipient: req.recipient,
            lane_id: req.lane_id,
            lane_seq: req.lane_seq,
            amount: req.amount,
            fee: req.fee,
            signature_bytes,
        },
        (None, None) => unreachable!("one of the two forms was read above"),
    };
    rpc_call(node_addr, &request, DEFAULT_RPC_TIMEOUT)
}
