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

//! Bounded session / limited keys (`xcrlimitkey1_...`): issuing, spending and revoking.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::fee_sponsorship::covered_fee_digest;
use xcr_sdk::session_keys::{LimitedKeyGrant, limited_key_revoke_digest};

use crate::handles::{handle_pins_anchor_for_role, session_handle_pins_anchor};
use crate::helpers::{active_account_for_role, build_weight_fee_request};
use crate::key_change::{peek_account_and_pubkey, rpc_account_keys_for};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address_for_wallet;
use crate::wallet_file::load_wallet_seed_with_role_zeroizing;

/// Decodes and cryptographically verifies a [`LimitedKeyGrant`] from raw bytes, transparently
/// fetching the owner's on-chain `KeyRecord` via `GetKeyRecord` whenever the owner account has
/// rotated (`owner_pubkey.to_address() != owner`; `DA-C4-05`).
pub fn parse_limited_key_bytes_for_node(
    raw: &[u8],
    node_addr: SocketAddr,
) -> io::Result<LimitedKeyGrant> {
    let chain = crate::cli_chain();
    if let Some(g) = LimitedKeyGrant::from_bytes(&chain, raw) {
        return Ok(g);
    }
    if let Some((owner, owner_pk)) = peek_account_and_pubkey(raw)
        && owner_pk.to_address() != owner
    {
        let keys = rpc_account_keys_for(node_addr, owner)?;
        if let Some(g) = LimitedKeyGrant::from_bytes_in(&keys, &chain, raw) {
            return Ok(g);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid xcrlimitkey1_ limited key grant",
    ))
}

/// Decodes and cryptographically verifies a `xcrlimitkey1_…` URI against `node_addr` (supporting
/// both unrotated and rotated PQ owner accounts; `DA-C4-05`).
pub fn parse_limited_key_uri_for_node(
    uri: &str,
    node_addr: SocketAddr,
) -> io::Result<LimitedKeyGrant> {
    let chain = crate::cli_chain();
    if let Some(g) = LimitedKeyGrant::from_uri(&chain, uri) {
        return Ok(g);
    }
    let hex_part = uri
        .trim()
        .strip_prefix(LimitedKeyGrant::PREFIX)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid xcrlimitkey1_ limited key URI",
            )
        })?;
    if hex_part.len() > LimitedKeyGrant::MAX_RAW_LEN * 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid xcrlimitkey1_ limited key URI",
        ));
    }
    let raw = xcr_sdk::hex_decode(hex_part).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid xcrlimitkey1_ limited key URI",
        )
    })?;
    parse_limited_key_bytes_for_node(&raw, node_addr)
}

/// Builds and signs a weight-scaled `ExecuteLimitedKey { is_revoke: true, .. }` revocation request
/// sized via canonical `xcr_state_transition::consensus_dispatch::weight_scaled_fee` so both
/// hybrid and rotated `SLH-DSA-256s` unused limited-key / Family-Pocket revocations satisfy
/// consensus weight fees (`DA-C4-02`).
pub fn build_limited_key_revoke_request(
    chain: &xcr_primitives::ChainDomain,
    grant: &LimitedKeyGrant,
    actor_kp: &mut xcr_crypto::Keypair,
) -> NodeRpcRequest {
    let grant_bytes = grant.public_grant().to_bytes();
    let actor_pubkey = actor_kp.public_key();
    let digest = limited_key_revoke_digest(chain, &grant.session_id);
    let actor_signature_bytes = xcr_sdk::sign_self_contained(actor_kp, digest.as_bytes());
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            Ok::<_, std::convert::Infallible>(NodeRpcRequest::ExecuteLimitedKey {
                is_revoke: true,
                grant_bytes: grant_bytes.clone(),
                session_id: grant.session_id,
                spend_id: Hash32::ZERO,
                recipient: Address::default(),
                amount: Amount::ZERO,
                fee,
                spend_salt: [0u8; 16],
                actor_pubkey,
                actor_signature_bytes: actor_signature_bytes.clone(),
                sponsor: None,
            })
        },
    )
    .expect("infallible revocation builder");
    req
}

pub fn cli_issue_limited_key(
    wallet_path: &WalletFile,
    max_spend: Amount,
    allowed_recipient_opt: Option<&str>,
    expiry_unix: u64,
    entropy: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    let (seed_z, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let allowed = match allowed_recipient_opt {
        Some(s) if !s.trim().is_empty() && s != "merchant-default" => Some(
            cli_resolve_account_address_for_wallet(Some(pin_anchor.as_path()), s, node_addr)?,
        ),
        _ => None,
    };
    // A limited key lets its holder spend up to the cap: the shield judges it as a payment
    // of the cap to the one recipient it allows, or to nobody in particular.
    let shield_to = allowed.map_or_else(
        crate::recipient_shield::ShieldTo::nobody,
        crate::recipient_shield::ShieldTo::address,
    );
    crate::recipient_shield::gate(seed_z.as_bytes(), &shield_to, max_spend)?;
    let chain = crate::cli_chain();
    let (active_owner, mut active_kp) =
        active_account_for_role(wallet_path.path(), seed_z.as_bytes(), role);
    let grant = LimitedKeyGrant::issue_for_account(
        &chain,
        active_owner,
        &mut active_kp,
        max_spend,
        allowed,
        expiry_unix,
        entropy,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok((grant.session_id, grant.to_uri()))
}

pub fn cli_session_spend(
    session_uri: &str,
    recipient_str: &str,
    amount: Amount,
    sponsor_wallet: Option<&WalletFile>,
    spend_salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let grant = parse_limited_key_uri_for_node(session_uri, node_addr)?;
    let (mut sponsor_account, sponsor_anchor) = match sponsor_wallet {
        Some(sp_path) => {
            let (s, role) = load_wallet_seed_with_role_zeroizing(sp_path)?;
            let pair = active_account_for_role(sp_path.path(), s.as_bytes(), role);
            (
                Some(pair),
                Some(handle_pins_anchor_for_role(sp_path.path(), role)),
            )
        }
        None => (None, None),
    };
    let pin_anchor =
        sponsor_anchor.unwrap_or_else(|| session_handle_pins_anchor(&grant.session_id));
    let recipient = cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        recipient_str,
        node_addr,
    )?;
    let grant_bytes = grant.public_grant().to_bytes();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let (spend_id, actor_signature_bytes) = grant
                .sign_session_spend(&chain, recipient, amount, fee, spend_salt)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let sponsor = sponsor_account.as_mut().map(|(sp_addr, sp_kp)| {
                let digest = covered_fee_digest(&chain, &spend_id, fee);
                let sig = xcr_sdk::sign_self_contained(sp_kp, digest.as_bytes());
                (*sp_addr, sp_kp.public_key(), sig)
            });
            Ok::<_, io::Error>(NodeRpcRequest::ExecuteLimitedKey {
                is_revoke: false,
                grant_bytes: grant_bytes.clone(),
                session_id: grant.session_id,
                spend_id,
                recipient,
                amount,
                fee,
                spend_salt,
                actor_pubkey: grant.session_pubkey,
                actor_signature_bytes,
                sponsor,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

pub fn cli_session_revoke(
    owner_wallet: &WalletFile,
    session_uri: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(owner_wallet)?;
    let grant = parse_limited_key_uri_for_node(session_uri, node_addr)?;
    let (_, mut kp) = active_account_for_role(owner_wallet.path(), seed.as_bytes(), role);
    let req = build_limited_key_revoke_request(&crate::cli_chain(), &grant, &mut kp);
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}
