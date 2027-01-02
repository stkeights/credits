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

//! Programmable CredScript P2SH vaults: building scripts, locking vaults and witness spending.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::{
    CredScript, CredWitnessItem, script_vault_lock_digest, script_vault_spend_digest,
    try_encode_witness_stack,
};

use crate::cold_signing::parse_watch_pubkey_hex;
use crate::handles::handle_pins_anchor_for_role;
use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address_for_wallet;
use crate::wallet_file::load_wallet_seed_with_role_zeroizing;

pub fn cli_build_inheritance_script(
    owner_wallet: &WalletFile,
    heir_pubkey_hex66: &str,
    unlock_unix: u64,
) -> io::Result<(Hash32, String)> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(owner_wallet)?;
    let (_, owner_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(owner_wallet.path()),
        seed.as_bytes(),
    );
    let owner_pk = owner_kp.public_key();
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
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let script = CredScript::from_uri(script_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrscript1_ URI"))?;
    // Whoever satisfies the script collects: the shield can't know who that is.
    crate::recipient_shield::gate(
        seed.as_bytes(),
        &crate::recipient_shield::ShieldTo::nobody(),
        amount,
    )?;
    let (depositor, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let depositor_pubkey = kp.public_key();
    let script_hash = script.script_hash();
    let chain = crate::cli_chain();
    let (req, _) = crate::helpers::build_weight_fee_request(
        xcr_primitives::MIN_BASE_FEE_BITS,
        Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let vault_id =
                script_vault_lock_digest(&chain, &depositor, &script_hash, amount, fee, &salt);
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, vault_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::LockScriptVault {
                vault_id,
                depositor,
                depositor_pubkey,
                script_hash,
                amount,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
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
    let (seed, role) = load_wallet_seed_with_role_zeroizing(signer_wallet)?;
    let vault_id = Hash32::from_bytes(decode_hex32_cli(vault_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "vault-id must be 64 hex chars")
    })?);
    let script = CredScript::from_uri(script_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrscript1_ URI"))?;
    let pin_anchor = handle_pins_anchor_for_role(signer_wallet.path(), role);
    let dest = cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        recipient_str,
        node_addr,
    )?;
    let payouts = vec![(dest, amount)];
    let digest = script_vault_spend_digest(&crate::cli_chain(), &vault_id, &payouts);
    let (_, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(signer_wallet.path()),
        seed.as_bytes(),
    );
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
    let script_bytes = script.try_to_bytes().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "CredScript exceeds encoding limit",
        )
    })?;
    let witness_bytes = try_encode_witness_stack(&witness).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "witness stack exceeds encoding limit",
        )
    })?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::SpendScriptVault {
            vault_id,
            script_bytes,
            witness_bytes,
            payouts,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
