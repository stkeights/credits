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

//! Group-pledge commands (`group-pledge-create`, `group-pledge-join`, `group-pledge-finalize`).

use xcr_cli::{cli_create_group_pledge, cli_finalize_group_pledge, cli_join_group_pledge};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli group-pledge-create`.
pub(crate) fn cmd_group_pledge_create(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        sub_label,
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
        let h = domain_hash("XCR.CLI.CAMP_NEW.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let dl = now_unix.saturating_add(timelock_secs);
        match cli_create_group_pledge(
            &wallet_path,
            &recipient,
            &sub_label,
            resolved_amount(),
            dl,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("GroupPledge Open  : {accepted} ({})", clean_term(&message));
                println!("GroupPledge ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("group-pledge-create failed: {e}")),
        }
    }
}

/// `xcr-cli group-pledge-join`.
pub(crate) fn cmd_group_pledge_join(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        contract_id_hex,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.CAMP_PLEDGE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_join_group_pledge(
            &wallet_path,
            &contract_id_hex,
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
                println!("Pledge Accepted: {accepted} ({})", clean_term(&message));
                println!("GroupPledge ID    : {contract_id}");
                println!("Total Pledged  : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("group-pledge-join failed: {e}")),
        }
    }
}

/// `xcr-cli group-pledge-finalize`.
pub(crate) fn cmd_group_pledge_finalize(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_finalize_group_pledge(&contract_id_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("GroupPledge Closed: {accepted} ({})", clean_term(&message));
            println!("GroupPledge ID    : {contract_id}");
            println!("Settled Amount : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("group-pledge-finalize failed: {e}")),
    };
}
