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

//! The scoped `TradeOnly` key the Spread Bot signs with. It is bound and revoked like any
//! trading key (`backend::trade_keys`), with the limits the person confirms when the bot starts.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use xcr_crypto::{Keypair, PublicKey, domain_hash};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{KEY_ROLE_TRADE_ONLY, sign_restricted_key_use_with_fee};

use super::random_salt16;

pub fn derive_trade_key_seed(master_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.DESKTOP.TRADE_KEY_BOT.V1", &[master_seed]).0
}

pub fn trade_key_pubkey(proxy_seed: &[u8; 32]) -> PublicKey {
    let sk = xcr_sdk::account_secret(proxy_seed);
    Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, sk).public_key()
}

/// Places a limit order strictly via the non-withdrawal `KEY_ROLE_TRADE_ONLY` delegate key.
#[allow(clippy::too_many_arguments)]
pub fn submit_proxy_dex_quote(
    chain: &xcr_primitives::ChainDomain,
    proxy_seed: &[u8; 32],
    owner: Address,
    asset_id: Hash32,
    is_sell: bool,
    units: u64,
    price_bits: u128,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let salt = random_salt16("XCR.DESKTOP.TRADE_KEY_QUOTE_SALT.V1");
    let side_u8 = u8::from(is_sell);
    let fee = Amount::from_bits(super::bot_limits::BOT_FEE_BITS);
    let delegate = trade_key_pubkey(proxy_seed).to_address();
    let bind_id = match xcr_wallet::restricted::restricted_key_info(&owner, &delegate, node_addr)? {
        Some(info) if info.role == KEY_ROLE_TRADE_ONLY => info.bind_id,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "trade key is not bound to owner",
            ));
        }
    };
    let (actor_pubkey, tx_id, signature_bytes) = sign_restricted_key_use_with_fee(
        chain,
        proxy_seed,
        &owner,
        &bind_id,
        KEY_ROLE_TRADE_ONLY,
        &asset_id,
        side_u8,
        units,
        price_bits,
        fee,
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
            fee,
            salt,
            signature_bytes,
        },
        Duration::from_secs(3),
    )
}
