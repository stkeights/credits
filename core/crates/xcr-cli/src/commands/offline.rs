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

use std::path::{Path, PathBuf};

use xcr_cli::offline::{self, OfflineAction, OfflineCtx, OfflineView};

use crate::session::canonical_network_tag;
use crate::{CliOpts, clean_term, clean_term_multiline, fail};

/// Role-scoped offline storage directory (`HI-30`): routes `SlotRole::Decoy` into an isolated
/// owner-only scratch directory via [`xcr_cli::SidecarScope::for_role`] so duress sessions NEVER
/// place `offline-<decoy>-<net>.dat` beside primary `offline-<real>-<net>.dat`.
pub(crate) fn offline_dir_for_role(
    opts_data_dir: Option<&Path>,
    wallet_path: &Path,
    net_seed: &[u8; 32],
    role: xcr_sdk::SlotRole,
    network: xcr_consensus::NetworkProfile,
) -> PathBuf {
    if role.is_decoy() {
        let scoped = xcr_cli::SidecarScope::for_role(wallet_path, net_seed, role).resolve_path(
            wallet_path,
            network,
            xcr_cli::SidecarKind::OfflineBook,
        );
        let dir = scoped
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let _ = xcr_secrets::create_owner_only_dir(&dir);
        dir
    } else {
        opts_data_dir
            .unwrap_or_else(|| {
                wallet_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
            })
            .to_path_buf()
    }
}

fn run_offline_action(opts: &CliOpts, action: OfflineAction) -> (String, OfflineView) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("{} failed opening wallet: {e}", opts.cmd)));
    let network = xcr_cli::cli_network();
    let dir = offline_dir_for_role(
        opts.node_data_dir.as_deref(),
        opts.wallet_path.path(),
        unlocked.network_seed(),
        unlocked.role(),
        network,
    );
    let net_tag = canonical_network_tag(network);
    let mut ctx = OfflineCtx {
        seed: Some(*unlocked.network_seed()),
        node: opts.node_addr,
        dir: &dir,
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
    let network = xcr_cli::cli_network();
    let dir = offline_dir_for_role(
        opts.node_data_dir.as_deref(),
        opts.wallet_path.path(),
        unlocked.network_seed(),
        unlocked.role(),
        network,
    );
    let net_tag = canonical_network_tag(network);
    let mut ctx = OfflineCtx {
        seed: Some(*unlocked.network_seed()),
        node: opts.node_addr,
        dir: &dir,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hi30_offline_dir_for_role_isolates_decoy_from_primary_wallet_dir() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_hi30_offline_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet = dir.join("owner.wallet");

        let primary = offline_dir_for_role(
            None,
            &wallet,
            &[0x11u8; 32],
            xcr_sdk::SlotRole::Guarded,
            xcr_consensus::NetworkProfile::Mainnet,
        );
        let decoy = offline_dir_for_role(
            Some(&dir),
            &wallet,
            &[0x22u8; 32],
            xcr_sdk::SlotRole::Decoy,
            xcr_consensus::NetworkProfile::Mainnet,
        );
        assert_eq!(primary, dir);
        assert_ne!(decoy, primary);
        assert!(
            !decoy.starts_with(&dir),
            "HI-30: decoy offline dir MUST NOT sit inside primary wallet dir"
        );
        let _ = std::fs::remove_dir_all(&decoy);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
