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

//! Bounded session / limited keys (`xcrlimitkey1_...`): issuing, spending and revoking.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{LimitedKeyGrant, sign_covered_fee, sign_limited_key_revoke};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address;
use crate::wallet_file::load_wallet_seed;

pub fn cli_issue_limited_key(
    wallet_path: &WalletFile,
    max_spend: Amount,
    allowed_recipient_opt: Option<&str>,
    expiry_unix: u64,
    entropy: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(wallet_path)?;
    let allowed = match allowed_recipient_opt {
        Some(s) if !s.trim().is_empty() && s != "merchant-default" => {
            Some(cli_resolve_account_address(s, node_addr)?)
        }
        _ => None,
    };
    // A limited key lets its holder spend up to the cap: the shield judges it as a payment
    // of the cap to the one recipient it allows, or to nobody in particular.
    let shield_to = allowed.map_or_else(
        crate::recipient_shield::ShieldTo::nobody,
        crate::recipient_shield::ShieldTo::address,
    );
    crate::recipient_shield::gate(&seed, &shield_to, max_spend)?;
    let grant = LimitedKeyGrant::issue(
        &crate::cli_chain(),
        &seed,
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
    let grant = LimitedKeyGrant::from_uri(&crate::cli_chain(), session_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid xcrlimitkey1_ limited key URI",
        )
    })?;
    let recipient = cli_resolve_account_address(recipient_str, node_addr)?;
    let sponsor_seed = match sponsor_wallet {
        Some(sp_path) => Some(load_wallet_seed(sp_path)?),
        None => None,
    };
    let grant_bytes = grant.public_grant().to_bytes();
    let (req, _) = crate::helpers::build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let (spend_id, actor_signature_bytes) = grant
                .sign_session_spend(&crate::cli_chain(), recipient, amount, fee, spend_salt)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let sponsor = sponsor_seed
                .as_ref()
                .map(|sp_seed| sign_covered_fee(&crate::cli_chain(), sp_seed, &spend_id, fee));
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
    let seed = load_wallet_seed(owner_wallet)?;
    let grant = LimitedKeyGrant::from_uri(&crate::cli_chain(), session_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid xcrlimitkey1_ limited key URI",
        )
    })?;
    let (_, actor_pubkey, actor_signature_bytes) =
        sign_limited_key_revoke(&crate::cli_chain(), &seed, &grant.session_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: true,
            grant_bytes: grant.public_grant().to_bytes(),
            session_id: grant.session_id,
            spend_id: Hash32::ZERO,
            recipient: Address::default(),
            amount: Amount::ZERO,
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            spend_salt: [0u8; 16],
            actor_pubkey,
            actor_signature_bytes,
            sponsor: None,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
