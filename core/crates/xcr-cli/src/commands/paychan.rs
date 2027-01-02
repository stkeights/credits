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

//! Streaming payment channel commands.

use xcr_cli::{cli_paychan_close, cli_paychan_list, cli_paychan_open, cli_paychan_reclaim};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli channel-open`.
pub(crate) fn cmd_channel_open(opts: &CliOpts) {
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
        let h = domain_hash("XCR.CLI.CHAN_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_paychan_open(
            &wallet_path,
            &recipient,
            resolved_amount(),
            exp,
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
                println!("PayChan Opened : {accepted} ({})", clean_term(&message));
                println!("Channel ID     : {contract_id}");
                println!("Deposit Cap    : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("channel-open failed: {e}")),
        }
    }
}

/// `xcr-cli channel-close`.
pub(crate) fn cmd_channel_close(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        voucher_uri,
        ..
    } = opts.clone();
    match cli_paychan_close(&voucher_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("PayChan Closed : {accepted} ({})", clean_term(&message));
            println!("Channel ID     : {contract_id}");
            println!("Settled Total  : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("channel-close failed: {e}")),
    };
}

/// `xcr-cli channel-reclaim`: the payer takes back what an expired channel still holds.
pub(crate) fn cmd_channel_reclaim(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_paychan_reclaim(&wallet_path, &contract_id_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            message,
            ..
        }) => {
            println!("PayChan Reclaim: {accepted} ({})", clean_term(&message));
            println!("Channel ID     : {contract_id}");
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("channel-reclaim failed: {e}")),
    };
}

/// `xcr-cli channel-list`.
pub(crate) fn cmd_channel_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_paychan_list(node_addr) {
        Ok(list) => {
            println!("Streaming Payment Channels ({} entries):", list.len());
            for (cid, payer, _, payee, dep, exp, closed, settled) in list {
                let st = if closed { "CLOSED" } else { "OPEN" };
                println!(
                    "  [{st:<6}] id={cid} | deposit={} | settled={} | {payer} -> {payee} | exp={exp}",
                    dep.format_symbolic(),
                    settled.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("channel-list failed: {e}")),
    };
}
