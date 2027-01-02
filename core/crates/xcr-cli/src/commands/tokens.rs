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

//! Native multi-asset token commands (`token-issue`, `token-send`, `token-list`).

use xcr_cli::{cli_issue_token, cli_list_tokens, cli_send_token};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli token-issue`.
pub(crate) fn cmd_token_issue(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        asset_ticker,
        asset_supply,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.TOKEN_ISSUE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_issue_token(&wallet_path, &asset_ticker, asset_supply, salt, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Asset Minted   : {accepted} ({})", clean_term(&message));
                println!("Asset ID       : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("token-issue failed: {e}")),
        }
    }
}

/// `xcr-cli token-send`.
pub(crate) fn cmd_token_send(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        contract_id_hex,
        asset_supply,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.TOKEN_SEND.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_send_token(
            &wallet_path,
            &contract_id_hex,
            &recipient,
            asset_supply,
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
                println!("Asset Sent     : {accepted} ({})", clean_term(&message));
                println!("Transfer ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("token-send failed: {e}")),
        }
    }
}

/// `xcr-cli token-list`.
pub(crate) fn cmd_token_list(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    {
        let w_opt = wallet_path.exists().then_some(&wallet_path);
        match cli_list_tokens(w_opt, node_addr) {
            Ok(list) => {
                println!("Native Bearer Multi-Assets ({} assets):", list.len());
                for (aid, ticker, sup, dec, bal) in list {
                    let ticker = clean_term(&ticker);
                    println!(
                        "  {ticker:<12} | balance={bal:<8} / supply={sup:<8} (dec={dec}) | id={aid}"
                    );
                }
            }
            Err(e) => fail(&format!("token-list failed: {e}")),
        }
    }
}
