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

//! The scoped `TradeOnly` key the Spread Bot signs with.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use xcr_crypto::{Keypair, PublicKey, domain_hash};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_sdk::{
    KEY_ROLE_REVOKE, KEY_ROLE_TRADE_ONLY, sign_restricted_key_bind, sign_restricted_key_use,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use super::random_salt16;

pub fn derive_trade_key_seed(master_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.DESKTOP.TRADE_KEY_BOT.V1", &[master_seed]).0
}

pub fn trade_key_pubkey(proxy_seed: &[u8; 32]) -> PublicKey {
    let sk = xcr_sdk::pocket_secret(proxy_seed);
    Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, sk).public_key()
}

/// Binds (`enable = true`) or revokes (`enable = false`) the local `TradeOnly` RestrictedKey on Layer-1.
pub fn bind_or_revoke_trade_key(
    master_seed: &[u8; 32],
    enable: bool,
    node_addr: SocketAddr,
) -> io::Result<(PublicKey, NodeRpcResponse)> {
    let proxy_seed = derive_trade_key_seed(master_seed);
    let proxy_pubkey = trade_key_pubkey(&proxy_seed);
    let role = if enable {
        KEY_ROLE_TRADE_ONLY
    } else {
        KEY_ROLE_REVOKE
    };
    let salt = random_salt16("XCR.DESKTOP.ROLE_BIND_SALT.V1");
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (owner, actor_pubkey, tx_id, sig65) =
        sign_restricted_key_bind(master_seed, &proxy_pubkey, role, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: false,
            tx_id,
            owner,
            actor_pubkey,
            proxy_pubkey,
            role,
            target_id: Hash32::ZERO,
            vote_choice_or_side: 0,
            units: 0,
            price_bits: 0,
            fee,
            salt,
            sig65,
        },
        Duration::from_secs(3),
    )?;
    Ok((proxy_pubkey, resp))
}

/// Places a limit order strictly via the non-withdrawal `KEY_ROLE_TRADE_ONLY` delegate key.
#[allow(clippy::too_many_arguments)]
pub fn submit_proxy_dex_quote(
    proxy_seed: &[u8; 32],
    owner: Address,
    asset_id: Hash32,
    is_sell: bool,
    units: u64,
    price_bits: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let salt = random_salt16("XCR.DESKTOP.TRADE_KEY_QUOTE_SALT.V1");
    let side_u8 = u8::from(is_sell);
    let (actor_pubkey, tx_id, sig65) = sign_restricted_key_use(
        proxy_seed,
        &owner,
        KEY_ROLE_TRADE_ONLY,
        &asset_id,
        side_u8,
        units,
        price_bits,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: true,
            tx_id,
            owner,
            actor_pubkey,
            proxy_pubkey: actor_pubkey,
            role: KEY_ROLE_TRADE_ONLY,
            target_id: asset_id,
            vote_choice_or_side: side_u8,
            units,
            price_bits,
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            salt,
            sig65,
        },
        Duration::from_secs(3),
    )
}
