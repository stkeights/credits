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

/// Verifies a relay or offline payment code against `peer` (fetching `GetKeyRecord` when the
/// sender or recipient has rotated their account key, `DA-C4-05`, `RC-CORE-3-03`) and submits the
/// verified request to `peer`.
pub(crate) fn verify_and_submit_relay_code(
    code: &str,
    peer: std::net::SocketAddr,
) -> std::io::Result<(offline::RelayRequest, xcr_p2p::NodeRpcResponse)> {
    let parsed = offline::read_relay_code_for_node(code, peer).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid code: {}", clean_term(&e)),
        )
    })?;
    let resp = xcr_p2p::rpc_call(peer, &parsed.request, std::time::Duration::from_secs(8))?;
    Ok((parsed, resp))
}

/// `xcr-cli offline-relay-submit --code <xcrrelay1_...|xcroffline1_...>`:
/// verifies and forwards a complete signed relay/offline code to the network.
pub(crate) fn cmd_offline_relay_submit(opts: &CliOpts) {
    let code = opts.code_arg.as_str().trim();
    if code.is_empty() {
        fail("offline-relay-submit requires `--code <xcrrelay1_... | xcroffline1_...>`");
    }
    match opts.call_rpc(|peer| verify_and_submit_relay_code(code, peer)) {
        Ok((parsed, resp)) => {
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

    #[test]
    fn rc_core_3_03_offline_relay_submit_accepts_rotated_slh_dsa_256s_code_via_node_key_record() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;
        use xcr_crypto::SignatureScheme;
        use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse};
        use xcr_primitives::{Address, Amount, Hash32};

        let sender_seed = [0x58u8; 32];
        let canonical_sender = Address::from_bytes([0xCA; 32]);
        let recipient = Address::from_bytes([0xCB; 32]);
        let mut slh_kp =
            xcr_sdk::account_keypair_for_scheme(&sender_seed, SignatureScheme::SlhDsa256s).unwrap();
        let slh_pk = slh_kp.public_key();
        assert_ne!(slh_pk.to_address(), canonical_sender);

        let amount = Amount::from_credits(4).unwrap();
        let fee = Amount::from_credits(1).unwrap();
        let tx_id = xcr_sdk::parallel_lane_pay_digest(
            &xcr_cli::cli_chain(),
            &canonical_sender,
            &recipient,
            9,
            0,
            amount,
            fee,
        );
        let sig = xcr_sdk::sign_self_contained(&mut slh_kp, tx_id.as_bytes());
        let req = NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender: canonical_sender,
            sender_pubkey: slh_pk,
            recipient,
            lane_id: 9,
            lane_seq: 0,
            amount,
            fee,
            signature_bytes: sig,
        };
        let code = offline::relay_code(&req);

        // Stateless `read_relay_code` (`NotRotated`) rejects the rotated SLH-DSA-256s code:
        assert!(offline::read_relay_code(&code).is_err());

        let key_rec = xcr_contracts::key_rotation::KeyRecord {
            generation: 2,
            active_pubkey: slh_pk,
            escape_root: None,
            escape_signed_only: false,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let submitted = Arc::new(AtomicUsize::new(0));
        let submitted_bg = Arc::clone(&submitted);
        let mut ep = DatagramEndpoint::bind_loopback(0xc852, Duration::from_millis(50)).unwrap();
        let peer = ep.local_addr();
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(rpc) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match rpc {
                    NodeRpcRequest::GetKeyRecord { account } => NodeRpcResponse::KeyRecordInfo {
                        account,
                        record: (account == canonical_sender).then_some(key_rec),
                    },
                    NodeRpcRequest::ParallelLanePay {
                        tx_id: got_tx,
                        sender,
                        sender_pubkey,
                        ..
                    } => {
                        assert_eq!(got_tx, tx_id);
                        assert_eq!(sender, canonical_sender);
                        assert_eq!(sender_pubkey, slh_pk);
                        submitted_bg.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: got_tx,
                            amount,
                            new_state_root: Hash32::ZERO,
                            message: "settled rotated relay".into(),
                        }
                    }
                    other => panic!("unexpected RPC in rc_core_3_03 relay submit test: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let (parsed, resp) = verify_and_submit_relay_code(&code, peer).expect(
            "RC-CORE-3-03: offline-relay-submit must verify & submit rotated SLH-DSA-256s code",
        );
        assert_eq!(parsed.tx_id, tx_id);
        assert_eq!(parsed.from, canonical_sender);
        assert!(matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        assert_eq!(submitted.load(Ordering::Relaxed), 1);

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }
}
