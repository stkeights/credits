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

//! Hash-time-locked payment and atomic swap offer commands.

use xcr_cli::{
    cli_accept_swap_offer, cli_cancel_swap_offer, cli_generate_htlc_secret, cli_htlc_claim,
    cli_htlc_list, cli_htlc_lock, cli_htlc_refund, cli_list_swap_offers, cli_post_swap_offer,
};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli htlc-secret`.
pub(crate) fn cmd_htlc_secret(_opts: &CliOpts) {
    {
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.HTLC_ENT.V1", &[&os_ent]).0;
        let (pre, hl) = cli_generate_htlc_secret(ent);
        println!("HTLC Secret Preimage (32B): {pre}");
        println!("SHA-256 Hashlock     (32B): {hl}");
    }
}

/// `xcr-cli htlc-lock`.
pub(crate) fn cmd_htlc_lock(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        hashlock_hex,
        timelock_secs,
        now_unix,
        counter_lock,
        their_expiry_unix,
        their_confirmations,
        counter_asset,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.HTLC_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        if counter_lock {
            let chain = xcr_wallet::SwapChain::from_asset(&counter_asset);
            if let Err(why) = xcr_wallet::refuse_unsafe_counter_lock(
                chain,
                xcr_wallet::CounterLock {
                    our_expiry_unix: exp,
                    their_expiry_unix,
                    their_confirmations,
                },
            ) {
                fail(&format!("htlc-lock refused: {why}"));
            }
        }
        match cli_htlc_lock(
            &wallet_path,
            &recipient,
            opts.require_amount(),
            &hashlock_hex,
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
                println!("HTLC Accepted  : {accepted} ({})", clean_term(&message));
                println!("Escrow ID      : {contract_id}");
                println!("Locked Amount  : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("htlc-lock failed: {e}")),
        }
    }
}

/// `xcr-cli htlc-claim`.
pub(crate) fn cmd_htlc_claim(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        preimage_hex,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_htlc_claim(&contract_id_hex, &preimage_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("HTLC Claimed   : {accepted} ({})", clean_term(&message));
            println!("Escrow ID      : {contract_id}");
            println!("Credited       : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("htlc-claim failed: {e}")),
    };
}

/// `xcr-cli htlc-refund`.
pub(crate) fn cmd_htlc_refund(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_htlc_refund(&contract_id_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("HTLC Refunded  : {accepted} ({})", clean_term(&message));
            println!("Escrow ID      : {contract_id}");
            println!("Refunded       : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("htlc-refund failed: {e}")),
    };
}

/// `xcr-cli htlc-list`.
pub(crate) fn cmd_htlc_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_htlc_list(node_addr) {
        Ok(list) => {
            println!("On-Chain HTLC Escrows ({} entries):", list.len());
            for (id, snd, rcv, amt, hl, exp, st, pre) in list {
                let st_lbl = match st {
                    0 => "OPEN",
                    1 => "CLAIMED",
                    _ => "REFUNDED",
                };
                let pre_str = pre
                    .map(|p| format!(" | preimage={}", xcr_primitives::Hash32(p)))
                    .unwrap_or_default();
                println!(
                    "  [{st_lbl:<8}] id={id} | {} | {snd} -> {rcv} | hashlock={hl} | exp={exp}{pre_str}",
                    amt.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("htlc-list failed: {e}")),
    };
}

/// `xcr-cli offer-post`.
pub(crate) fn cmd_offer_post(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        hashlock_hex,
        timelock_secs,
        counter_asset,
        counter_amount,
        now_unix,
        ..
    } = opts.clone();
    {
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_post_swap_offer(
            &wallet_path,
            opts.require_amount(),
            &counter_asset,
            &counter_amount,
            &hashlock_hex,
            timelock_secs,
            exp,
            node_addr,
        ) {
            Ok((
                uri,
                NodeRpcResponse::ContractReceipt {
                    accepted, message, ..
                },
            )) => {
                println!("Swap Offer Posted: {accepted} ({})", clean_term(&message));
                println!("Offer URI        : {uri}");
            }
            Ok((_, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("offer-post failed: {e}")),
        }
    }
}

/// `xcr-cli offer-list`.
pub(crate) fn cmd_offer_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_list_swap_offers(node_addr) {
        Ok(offers) => {
            println!(
                "Active P2P Atomic Swap Offers ({} signed intents):",
                offers.len()
            );
            for o in offers {
                println!(
                    "  offer={} | {} <-> {} {} | maker={} | hashlock={}",
                    o.offer_id,
                    o.xcr_amount.format_symbolic(),
                    clean_term(&o.counter_amount),
                    clean_term(&o.counter_asset),
                    o.maker_address,
                    o.hashlock
                );
            }
        }
        Err(e) => fail(&format!("offer-list failed: {e}")),
    };
}

/// `xcr-cli accept-swap-offer --contract-id <64-hex>` (`C-18`).
pub(crate) fn cmd_accept_swap_offer(opts: &CliOpts) {
    let offer_id = opts.contract_id_hex.trim();
    if offer_id.is_empty() {
        fail("accept-swap-offer requires `--contract-id <64-hex offer id>`");
    }
    match opts.call_rpc(|peer| cli_accept_swap_offer(&opts.wallet_path, offer_id, peer)) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!(
                "Swap Offer Accepted : {accepted} ({})",
                clean_term(&message)
            );
            println!("Offer ID            : {contract_id}");
            println!("Escrow Amount       : {}", amount.format_symbolic());
            println!("WAL State Root      : {new_state_root}");
            if !accepted {
                std::process::exit(1);
            }
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("accept-swap-offer failed: {e}")),
    }
}

/// `xcr-cli cancel-swap-offer --contract-id <64-hex>` (`C-18`).
pub(crate) fn cmd_cancel_swap_offer(opts: &CliOpts) {
    let offer_id = opts.contract_id_hex.trim();
    if offer_id.is_empty() {
        fail("cancel-swap-offer requires `--contract-id <64-hex offer id>`");
    }
    match opts.call_rpc(|peer| cli_cancel_swap_offer(&opts.wallet_path, offer_id, peer)) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!(
                "Swap Offer Cancelled : {accepted} ({})",
                clean_term(&message)
            );
            println!("Offer ID             : {contract_id}");
            println!("Refunded Amount      : {}", amount.format_symbolic());
            println!("WAL State Root       : {new_state_root}");
            if !accepted {
                std::process::exit(1);
            }
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("cancel-swap-offer failed: {e}")),
    }
}
