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

//! Programmable CredScript vault commands (`script-inheritance`, `script-lock`, `script-spend`).

use xcr_cli::{cli_build_inheritance_script, cli_lock_script_vault, cli_spend_inheritance_vault};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli script-inheritance`.
pub(crate) fn cmd_script_inheritance(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        pubkey_hex,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    {
        let unlock_at = now_unix.saturating_add(timelock_secs);
        match cli_build_inheritance_script(&wallet_path, &pubkey_hex, unlock_at) {
            Ok((sh, uri)) => {
                println!("CredScript Hash (P2SH): {sh}");
                println!("Unlock Timestamp      : {unlock_at}");
                println!("CredScript Bytecode   : {uri}");
            }
            Err(e) => fail(&format!("script-inheritance failed: {e}")),
        }
    }
}

/// `xcr-cli script-lock`.
pub(crate) fn cmd_script_lock(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        script_uri,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.SCRIPT_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_lock_script_vault(
            &wallet_path,
            &script_uri,
            resolved_amount(),
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Vault Locked   : {accepted} ({})", clean_term(&message));
                println!("Vault ID       : {contract_id}");
                println!("Locked Balance : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("script-lock failed: {e}")),
        }
    }
}

/// `xcr-cli script-spend`.
pub(crate) fn cmd_script_spend(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        contract_id_hex,
        script_uri,
        is_heir_role,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_spend_inheritance_vault(
            &wallet_path,
            &contract_id_hex,
            &script_uri,
            &recipient,
            resolved_amount(),
            is_heir_role,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Vault Spent    : {accepted} ({})", clean_term(&message));
                println!("Vault ID       : {contract_id}");
                println!("Released       : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("script-spend failed: {e}")),
        }
    }
}
