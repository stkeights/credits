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

//! `xcr-cli send-cancellable`, `cancel-send` and `pending-sends`.

use xcr_cli::cancellable::{
    CancellableBook, cancel_send_with_seed, cancellable_recipient, list_pending, receipt_message,
    send_cancellable_with_seed, send_outcome, window_label,
};
use xcr_cli::community::parse_id;
use xcr_primitives::Amount;

use super::{CliOpts, clean_term, fail};

/// `xcr-cli send-cancellable --to <address|@handle> --amount <XCR> [--window 10m|1h|24h]`.
pub(crate) fn cmd_send_cancellable(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("could not open the wallet: {e}")));
    let seed = unlocked.network_seed();
    let amount = opts.amount_override.unwrap_or_else(|| {
        Amount::from_chips(opts.chips).unwrap_or_else(|| fail("amount overflow"))
    });
    let (_peer, recipient) = opts
        .call_with_failover(|peer| cancellable_recipient(&opts.recipient, peer))
        .unwrap_or_else(|e| fail(&e.to_string()));
    // With the new-recipient shield on, a payment it wants cancellable goes through it: the
    // shield's window applies and the co-pilot is told.
    if crate::copilot_cmds::rerouted_by_shield_with_seed(
        opts,
        seed,
        &opts.recipient,
        amount,
        opts.timelock_secs,
    ) {
        return;
    }
    let window = opts.timelock_secs;
    match opts.call_with_failover(|peer| {
        send_cancellable_with_seed(seed, recipient, amount, window, peer)
    }) {
        Ok((_peer, (signed, resp))) => match receipt_message(Ok(resp)) {
            Ok(message) => {
                let book = xcr_cli::cli_sidecar_path(&opts.wallet_path, "cancellable");
                CancellableBook::remember_made(&book, seed, &signed);
                CancellableBook::remember_paid(&book, seed, &opts.recipient);
                println!("Sent           : {}", amount.format_display());
                println!("To             : {}", recipient.short_hex());
                println!("Cancel window  : {}", window_label(window));
                println!("Send ID        : {}", signed.send_id);
                println!("Node           : {}", clean_term(&message));
                println!(
                    "To cancel      : xcr-cli cancel-send --send-id {}",
                    signed.send_id
                );
            }
            Err(why) => fail(&format!("send-cancellable refused: {why}")),
        },
        Err(e) => fail(&format!("send-cancellable failed: {e}")),
    }
}

/// `xcr-cli cancel-send --send-id <64 hex>`.
pub(crate) fn cmd_cancel_send(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("could not open the wallet: {e}")));
    let send_id =
        parse_id(&opts.contract_id_hex, "--send-id").unwrap_or_else(|e| fail(&e.to_string()));
    let resp = opts
        .call_with_failover(|peer| cancel_send_with_seed(unlocked.network_seed(), &send_id, peer))
        .map(|(_, r)| r);
    match receipt_message(resp) {
        Ok(message) => println!("Cancelled      : {}", clean_term(&message)),
        Err(why) => fail(&format!("cancel-send refused: {why}")),
    }
}

/// `xcr-cli pending-sends`: what this wallet sent or is receiving that isn't final yet, and how
/// its own earlier cancellable sends ended.
pub(crate) fn cmd_pending_sends(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("could not open the wallet: {e}")));
    let seed = unlocked.network_seed();
    let me = unlocked.account_address(opts.wallet_path.path());
    let (_peer, pending) = opts
        .call_with_failover(|peer| list_pending(&me, peer))
        .unwrap_or_else(|e| fail(&format!("pending-sends: {e}")));
    if pending.is_empty() {
        println!("Nothing pending.");
    }
    for p in &pending {
        println!("{}  {}", p.send_id, clean_term(&p.describe()));
    }
    let book = CancellableBook::load(
        &xcr_cli::cli_sidecar_path(&opts.wallet_path, "cancellable"),
        seed,
    );
    for m in book
        .made
        .iter()
        .filter(|m| !pending.iter().any(|p| p.send_id == m.send_id))
    {
        let how = match opts
            .call_with_failover(|peer| Ok(send_outcome(&m.send_id, &me, peer)))
            .ok()
            .and_then(|(_, s)| s)
        {
            Some(s) => s.sender_label(),
            None => "Checking…",
        };
        println!(
            "{}  {} to {}: {how}",
            m.send_id,
            m.amount.format_display(),
            m.recipient.short_hex()
        );
    }
}
