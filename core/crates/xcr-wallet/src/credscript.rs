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

//! Programmable CredScript P2SH vaults: building scripts, locking vaults and witness spending.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::{
    CredScript, CredWitnessItem, encode_witness_stack, script_vault_spend_digest,
    sign_script_vault_lock,
};

use crate::cold_signing::parse_watch_pubkey_hex;
use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address;
use crate::wallet_file::load_wallet_seed;

pub fn cli_build_inheritance_script(
    owner_wallet: &WalletFile,
    heir_pubkey_hex66: &str,
    unlock_unix: u64,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(owner_wallet)?;
    let owner_pk = xcr_sdk::account_keypair(&seed).public_key();
    let heir_pk = parse_watch_pubkey_hex(heir_pubkey_hex66)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid 66-hex heir pubkey"))?;
    let script = CredScript::inheritance_vault(owner_pk, heir_pk, unlock_unix);
    Ok((script.script_hash(), script.to_uri()))
}

pub fn cli_lock_script_vault(
    wallet_path: &WalletFile,
    script_uri: &str,
    amount: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let script = CredScript::from_uri(script_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrscript1_ URI"))?;
    // Whoever satisfies the script collects: the shield can't know who that is.
    crate::recipient_shield::gate(&seed, &crate::recipient_shield::ShieldTo::nobody(), amount)?;
    let fee = Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS);
    let (depositor, depositor_pubkey, vault_id, signature_bytes) = sign_script_vault_lock(
        &crate::cli_chain(),
        &seed,
        &script.script_hash(),
        amount,
        fee,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::LockScriptVault {
            vault_id,
            depositor,
            depositor_pubkey,
            script_hash: script.script_hash(),
            amount,
            fee,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_spend_inheritance_vault(
    signer_wallet: &WalletFile,
    vault_hex: &str,
    script_uri: &str,
    recipient_str: &str,
    amount: Amount,
    is_heir: bool,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(signer_wallet)?;
    let vault_id = Hash32::from_bytes(decode_hex32_cli(vault_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "vault-id must be 64 hex chars")
    })?);
    let script = CredScript::from_uri(script_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrscript1_ URI"))?;
    let dest = cli_resolve_account_address(recipient_str, node_addr)?;
    let payouts = vec![(dest, amount)];
    let digest = script_vault_spend_digest(&crate::cli_chain(), &vault_id, &payouts);
    let mut kp = xcr_sdk::account_keypair(&seed);
    let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, digest.as_bytes());
    let witness = if is_heir {
        vec![
            CredWitnessItem::SignatureBytes(vec![0u8; 65]),
            CredWitnessItem::SignatureBytes(signature_bytes),
        ]
    } else {
        vec![
            CredWitnessItem::SignatureBytes(signature_bytes),
            CredWitnessItem::SignatureBytes(vec![0u8; 65]),
        ]
    };
    rpc_call(
        node_addr,
        &NodeRpcRequest::SpendScriptVault {
            vault_id,
            script_bytes: script.to_bytes(),
            witness_bytes: encode_witness_stack(&witness),
            payouts,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
