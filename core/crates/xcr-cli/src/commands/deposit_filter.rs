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

//! Deposit-filter commands.

use std::net::SocketAddr;

use xcr_cli::cli_set_deposit_filter;
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli deposit-filter`.
pub(crate) fn cmd_deposit_filter(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        strict_shield,
        allowlist_csv,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.SHIELD.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_set_deposit_filter(
            &wallet_path,
            resolved_amount(),
            strict_shield,
            &allowlist_csv,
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
                println!("Deposit filter : {accepted} ({})", clean_term(&message));
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("deposit-filter failed: {e}")),
        }
    }
}

/// `xcr-cli deposit-filter-show [--to <@handle or address>]`: your deposit filter, or someone
/// else's.
pub(crate) fn cmd_deposit_filter_show(opts: &CliOpts) {
    let owner = if opts.recipient.trim().is_empty() {
        let unlocked = opts
            .unlock_wallet()
            .unwrap_or_else(|e| fail(&format!("deposit-filter-show failed: {e}")));
        unlocked.account_address(opts.wallet_path.path())
    } else {
        opts.call_with_failover(|peer| {
            xcr_cli::cli_resolve_account_address_for_wallet(
                Some(opts.wallet_path.path()),
                &opts.recipient,
                peer,
            )
        })
        .map(|(_, addr)| addr)
        .unwrap_or_else(|e| fail(&format!("deposit-filter-show failed: {e}")))
    };
    match opts.call_with_failover(|peer| xcr_cli::deposit_filter::get_deposit_filter(owner, peer)) {
        Ok((_peer, f)) => {
            println!("Deposit filter : {}", clean_term(&f.summary()));
            if f.active && !f.only_approved {
                println!("Minimum        : {}", f.min_deposit.format_display());
            }
            for a in &f.allowlist {
                println!(
                    "Approved       : {}",
                    xcr_primitives::hex_encode(a.as_bytes())
                );
            }
        }
        Err(e) => fail(&format!("deposit-filter-show failed: {e}")),
    }
}

/// `xcr-cli deposit-filter-clear`: turns your deposit filter off.
pub(crate) fn cmd_deposit_filter_clear(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("deposit-filter-clear failed: {e}")));
    let salt = xcr_sdk::random_salt16("XCR.CLI.DEPOSIT_FILTER_CLEAR.V1");
    match opts.call_with_failover(|peer| {
        xcr_cli::deposit_filter::clear_deposit_filter_with_seed(unlocked.network_seed(), salt, peer)
    }) {
        Ok((_peer, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
            println!("Deposit filter : off. You accept payments of any size from anyone.")
        }
        Ok((_peer, NodeRpcResponse::ContractReceipt { message, .. })) => {
            fail(&format!("deposit-filter-clear refused: {message}"))
        }
        Ok((_peer, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("deposit-filter-clear failed: {e}")),
    }
}

/// After a refused payment, says plainly if the recipient's deposit filter refused it.
pub(crate) fn explain_deposit_filter_refusal(
    accepted: bool,
    message: &str,
    recipient: &str,
    node_addr: SocketAddr,
) {
    if accepted {
        return;
    }
    let filter = xcr_cli::cli_resolve_account_address(recipient, node_addr)
        .ok()
        .and_then(|a| xcr_cli::deposit_filter::get_deposit_filter(a, node_addr).ok());
    if let Some(why) = xcr_cli::deposit_filter::explain_refusal(message, recipient, filter.as_ref())
    {
        println!("{}", clean_term(&why));
    }
}
