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

//! Digital cheque commands (`check-issue`, `check-cash`, `check-cancel`, `check-status`).

use xcr_cli::{cli_check_cancel, cli_check_cash, cli_check_issue, cli_check_status};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli check-issue`.
pub(crate) fn cmd_check_issue(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.CHK_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_check_issue(
            &wallet_path,
            &recipient,
            resolved_amount(),
            exp,
            salt,
            node_addr,
        ) {
            Ok((id, uri)) => {
                println!("Check ID       : {id}");
                println!("Authorized Max : {}", resolved_amount().format_symbolic());
                println!("Signed Check   : {uri}");
            }
            Err(e) => fail(&format!("check-issue failed: {e}")),
        }
    }
}

/// `xcr-cli check-cash`.
pub(crate) fn cmd_check_cash(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        check_uri,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_check_cash(&wallet_path, &check_uri, resolved_amount(), node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Check Cashed   : {accepted} ({})", clean_term(&message));
                println!("Check ID       : {contract_id}");
                println!("Cashed Amount  : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("check-cash failed: {e}")),
        }
    }
}

/// `xcr-cli check-status`: whether a plain or metered cheque was cashed or cancelled.
pub(crate) fn cmd_check_status(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_check_status(&contract_id_hex, node_addr) {
        Ok(status) => println!(
            "Check Status   : {}",
            match status {
                xcr_sdk::cheques::CHECK_STATUS_CASHED => "cashed",
                xcr_sdk::cheques::CHECK_STATUS_CANCELLED => "cancelled by the drawer",
                _ => "neither cashed nor cancelled",
            }
        ),
        Err(e) => fail(&format!("check-status failed: {e}")),
    }
}

/// `xcr-cli check-cancel`.
pub(crate) fn cmd_check_cancel(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        check_uri,
        ..
    } = opts.clone();
    match cli_check_cancel(&wallet_path, &check_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Check Revoked  : {accepted} ({})", clean_term(&message));
            println!("Check ID       : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("check-cancel failed: {e}")),
    };
}
