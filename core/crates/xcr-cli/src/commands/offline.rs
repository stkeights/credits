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

//! Offline allowance and relayed-payment CLI commands (`docs/OFFLINE.md`):
//! - `offline-set-aside`: set money aside for offline payments (online)
//! - `offline-pay`: sign an offline payment against a local allowance (no internet required)
//! - `offline-accept`: check and accept an incoming `xcroffline1_...` payment
//! - `offline-list`: display local offline allowances, received payments, and relay outbox
//! - `offline-refresh`: sync allowances, claim received offline payments, and flush relay outbox
//! - `offline-relay-sign`: sign a complete relayed payment (`xcrrelay1_...`) offline
//! - `offline-relay-submit`: pass on someone else's `xcrrelay1_...` or `xcroffline1_...` code

use std::path::Path;

use xcr_cli::offline::{self, OfflineAction, OfflineCtx, OfflineView};

use crate::session::canonical_network_tag;
use crate::{CliOpts, clean_term, clean_term_multiline, fail};

fn offline_dir(opts: &CliOpts) -> &Path {
    opts.node_data_dir.as_deref().unwrap_or_else(|| {
        opts.wallet_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    })
}

fn run_offline_action(opts: &CliOpts, action: OfflineAction) -> (String, OfflineView) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("{} failed opening wallet: {e}", opts.cmd)));
    let dir = offline_dir(opts);
    let net_tag = canonical_network_tag(xcr_cli::cli_network());
    let mut ctx = OfflineCtx {
        seed: Some(*unlocked.network_seed()),
        node: opts.node_addr,
        dir,
        network: net_tag,
        now_unix: opts.now_unix,
    };
    let mut view = OfflineView::default();
    let res = offline::run(action, &ctx, &mut view);
    if let Some(ref mut s) = ctx.seed {
        xcr_crypto::zeroize_bytes(s);
    }
    match res {
        Ok(msg) => (msg, view),
        Err(e) => fail(&format!(
            "{} failed: {}",
            opts.cmd,
            clean_term_multiline(&e)
        )),
    }
}

/// `xcr-cli offline-set-aside --amount <XCR> [--days <1|3|7|30>]`.
pub(crate) fn cmd_offline_set_aside(opts: &CliOpts) {
    let amount = opts.require_amount();
    let days = opts.days_arg.unwrap_or(7);
    let (msg, view) = run_offline_action(opts, OfflineAction::SetAside { amount, days });
    println!("{}", clean_term_multiline(&msg));
    println!("Active Allowances : {}", view.allowances.len());
}

/// `xcr-cli offline-pay --to <full-address|uri> --amount <XCR>` (works with zero internet).
pub(crate) fn cmd_offline_pay(opts: &CliOpts) {
    let to = opts.require_recipient().to_owned();
    let amount = opts.require_amount();
    let (msg, view) = run_offline_action(opts, OfflineAction::MakePayment { to, amount });
    println!("{}", clean_term_multiline(&msg));
    if let Some(code) = view.outgoing {
        println!("Offline Payment ID : {}", code.id);
        println!("Amount             : {}", code.amount.format_symbolic());
        println!("Offline Code       :\n{}", code.text);
    }
}

/// `xcr-cli offline-accept --code <xcroffline1_...|@file|->`.
pub(crate) fn cmd_offline_accept(opts: &CliOpts) {
    let text = opts.code_arg.as_str().trim().to_owned();
    if text.is_empty() {
        fail("offline-accept requires `--code <xcroffline1_...>`");
    }
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("offline-accept failed opening wallet: {e}")));
    let dir = offline_dir(opts);
    let net_tag = canonical_network_tag(xcr_cli::cli_network());
    let mut ctx = OfflineCtx {
        seed: Some(*unlocked.network_seed()),
        node: opts.node_addr,
        dir,
        network: net_tag,
        now_unix: opts.now_unix,
    };
    let mut view = OfflineView::default();
    let check_res = offline::run(OfflineAction::ReadIncoming { text }, &ctx, &mut view);
    if let Err(e) = check_res {
        if let Some(ref mut s) = ctx.seed {
            xcr_crypto::zeroize_bytes(s);
        }
        fail(&format!(
            "offline-accept rejected payment: {}",
            clean_term_multiline(&e)
        ));
    }
    let accept_res = offline::run(OfflineAction::AcceptIncoming, &ctx, &mut view);
    if let Some(ref mut s) = ctx.seed {
        xcr_crypto::zeroize_bytes(s);
    }
    match accept_res {
        Ok(msg) => println!("{}", clean_term_multiline(&msg)),
        Err(e) => fail(&format!(
            "offline-accept failed: {}",
            clean_term_multiline(&e)
        )),
    }
}

/// `xcr-cli offline-list`: displays local offline allowances, received payments, and relay outbox.
pub(crate) fn cmd_offline_list(opts: &CliOpts) {
    let (_msg, view) = run_offline_action(opts, OfflineAction::Load);
    println!("Offline Allowances ({}):", view.allowances.len());
    for a in &view.allowances {
        println!(
            "  {} | total={} | spent={} | left={} | payments={} | pay_until={}",
            a.id,
            a.amount.format_symbolic(),
            a.spent.format_symbolic(),
            a.left().format_symbolic(),
            a.payments,
            a.pay_until_unix
        );
    }
    println!("Received Offline Payments ({}):", view.received.len());
    for r in &view.received {
        println!(
            "  {} | {} | from={} | status={}",
            r.payment_id,
            r.amount.format_symbolic(),
            r.from.short_hex(),
            clean_term(&r.status.label())
        );
    }
    println!("Relay Outbox ({}):", view.outbox.len());
    for rel in &view.outbox {
        println!(
            "  {} | {} | to={} | status={}",
            rel.tx_id,
            rel.amount.format_symbolic(),
            rel.to.short_hex(),
            clean_term(&rel.status.label())
        );
    }
}

/// `xcr-cli offline-refresh`: syncs allowances, claims received offline payments, and sends due relays.
pub(crate) fn cmd_offline_refresh(opts: &CliOpts) {
    let (msg, view) = run_offline_action(opts, OfflineAction::Refresh);
    println!("{}", clean_term_multiline(&msg));
    println!(
        "Allowances: {} | Received: {} | Relay Outbox: {}",
        view.allowances.len(),
        view.received.len(),
        view.outbox.len()
    );
}

/// `xcr-cli offline-relay-sign --to <address> --amount <XCR>` (offline signed `xcrrelay1_...`).
pub(crate) fn cmd_offline_relay_sign(opts: &CliOpts) {
    let to = opts.require_recipient().to_owned();
    let amount = opts.require_amount();
    let (msg, view) = run_offline_action(opts, OfflineAction::SignForRelay { to, amount });
    println!("{}", clean_term_multiline(&msg));
    if let Some(code) = view.relay_code {
        println!("Relay Tx ID : {}", code.id);
        println!("Amount      : {}", code.amount.format_symbolic());
        println!("Relay Code  :\n{}", code.text);
    }
}

/// `xcr-cli offline-relay-submit --code <xcrrelay1_...|xcroffline1_...>`:
/// verifies and forwards a complete signed relay/offline code to the network.
pub(crate) fn cmd_offline_relay_submit(opts: &CliOpts) {
    let code = opts.code_arg.as_str().trim();
    if code.is_empty() {
        fail("offline-relay-submit requires `--code <xcrrelay1_... | xcroffline1_...>`");
    }
    let parsed = offline::read_relay_code(code).unwrap_or_else(|e| {
        fail(&format!(
            "offline-relay-submit invalid code: {}",
            clean_term(&e)
        ))
    });
    match opts.call_rpc(|peer| {
        xcr_p2p::rpc_call(peer, &parsed.request, std::time::Duration::from_secs(8))
    }) {
        Ok(resp) => {
            println!("Relayed Payment : {}", clean_term(&parsed.summary));
            println!("Tx ID           : {}", parsed.tx_id);
            println!("Node Reply      : {}", clean_term(&format!("{resp:?}")));
        }
        Err(e) => fail(&format!("offline-relay-submit failed: {e}")),
    }
}
