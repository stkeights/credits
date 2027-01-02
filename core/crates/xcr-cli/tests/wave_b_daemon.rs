// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! End-to-end live-daemon verification for Wave B pre-Genesis protocol features (`IFR-10`..`IFR-14`):
//! - `IFR-11`: Compact zero-range-proof (`0`-byte `bulletproof_672`) `FastTransfer` over UDP;
//! - `IFR-12` & `IFR-13`: Expiring multi-recipient `BatchFastTransfer` (`4` outputs under one
//!   hybrid signature);
//! - `IFR-10`: 1-RTT direct `StealthUtxo -> StealthUtxo` spend (`cli_send_direct_stealth_transfer`)
//!   with stealth change and zero registered public `Account` for sender or recipient;
//! - `IFR-14`: 1-RTT `0`-output priority nonce self-cancel (`cli_cancel_pending_nonce`) and
//!   watch-only pre-signed `HeartbeatPing` schedule export & submission.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use xcr_cli::WalletFile;
use xcr_cli::{cli_get_balance, cli_init_wallet, cli_shutdown_daemon};
use xcr_node::run_node_daemon;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;
use xcr_wallet::inheritance::{
    LegacyRecipientSpec, build_legacy_policy_from_specs, set_legacy_policy_with_seed,
};
use xcr_wallet::{
    BatchPaymentItem, cli_cancel_pending_nonce, cli_export_presigned_heartbeats,
    cli_scan_and_claim_stealth_v2, cli_send_batch_fast_transfer,
    cli_send_compact_fast_payment_with_memo, cli_send_direct_stealth_transfer, cli_stealth_address,
    cli_submit_due_presigned_heartbeat, load_wallet_seed, save_wallet_seed,
};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_WAVE_B_DAEMON_DATADIR";

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(addr) = self.child.as_ref().map(|_| self.addr) {
            let _ = cli_shutdown_daemon(addr);
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn child_daemon() -> bool {
    match env::var(CHILD_DAEMON_ENV) {
        Ok(dir) => {
            run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
            true
        }
        Err(_) => false,
    }
}

fn spawn_daemon(test_name: &str, data_dir: &Path) -> DaemonGuard {
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    let mut child = Command::new(env::current_exe().unwrap())
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(CHILD_DAEMON_ENV, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut guard = DaemonGuard {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "daemon exited early"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            guard.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            guard._stdout = Some(reader);
            return guard;
        }
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("xcr_wave_b_daemon_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn wave_b_compact_batch_direct_stealth_nonce_cancel_and_presigned_heartbeats_e2e() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("e2e");
    let daemon = spawn_daemon(
        "wave_b_compact_batch_direct_stealth_nonce_cancel_and_presigned_heartbeats_e2e",
        &dir.join("node"),
    );
    let node = daemon.addr;

    // Alice is registered on-chain (`20 XCR` devnet starting grant).
    let alice_wf = WalletFile::new(dir.join("alice.wallet"));
    cli_init_wallet(&alice_wf, [0xA1; 32], node).expect("init alice");

    // Bob, Carol, Dave, Erin, and Frank have local wallets ONLY (zero on-chain public Accounts!).
    let bob_wf = WalletFile::new(dir.join("bob.wallet"));
    let carol_wf = WalletFile::new(dir.join("carol.wallet"));
    let dave_wf = WalletFile::new(dir.join("dave.wallet"));
    let erin_wf = WalletFile::new(dir.join("erin.wallet"));
    let frank_wf = WalletFile::new(dir.join("frank.wallet"));
    save_wallet_seed(&bob_wf, &[0xB2; 32]).unwrap();
    save_wallet_seed(&carol_wf, &[0xC3; 32]).unwrap();
    save_wallet_seed(&dave_wf, &[0xD4; 32]).unwrap();
    save_wallet_seed(&erin_wf, &[0xE5; 32]).unwrap();
    save_wallet_seed(&frank_wf, &[0xF6; 32]).unwrap();

    let (_, bob_stealth) = cli_stealth_address(&bob_wf).unwrap();
    let (_, carol_stealth) = cli_stealth_address(&carol_wf).unwrap();
    let (_, dave_stealth) = cli_stealth_address(&dave_wf).unwrap();
    let (_, erin_stealth) = cli_stealth_address(&erin_wf).unwrap();
    let (_, frank_stealth) = cli_stealth_address(&frank_wf).unwrap();

    // 1. `IFR-11`: Compact zero-range-proof `FastTransfer` (`0`-byte proof) from Alice -> Carol:
    let compact_amt = Amount::from_credits(1).unwrap();
    let compact_resp = cli_send_compact_fast_payment_with_memo(
        &alice_wf,
        carol_stealth.as_bytes(),
        compact_amt,
        Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS),
        "compact-v1",
        node,
    )
    .expect("compact fast pay");
    assert!(
        matches!(
            compact_resp,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "expected accepted FastPayReceipt, got: {compact_resp:?}"
    );

    // 2. `IFR-12` & `IFR-13`: 4-recipient `BatchFastTransfer` under ONE hybrid signature:
    let batch_items = vec![
        BatchPaymentItem {
            recipient: bob_stealth.clone(),
            amount: Amount::from_credits(5).unwrap(),
            memo: "bob-batch".to_owned(),
        },
        BatchPaymentItem {
            recipient: carol_stealth.clone(),
            amount: Amount::from_credits(2).unwrap(),
            memo: "carol-batch".to_owned(),
        },
        BatchPaymentItem {
            recipient: dave_stealth.clone(),
            amount: Amount::from_credits(1).unwrap(),
            memo: "dave-batch".to_owned(),
        },
        BatchPaymentItem {
            recipient: erin_stealth.clone(),
            amount: Amount::from_chips(50).unwrap(),
            memo: "erin-batch".to_owned(),
        },
    ];
    let batch_resp = cli_send_batch_fast_transfer(&alice_wf, &batch_items, Some(15), None, node)
        .expect("batch fast transfer");
    assert!(
        matches!(
            batch_resp,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "expected accepted batch FastPayReceipt, got: {batch_resp:?}"
    );

    // Verify all 4 recipients scan their exact stealth outputs and decrypted memos:
    let (_, bob_utxos) = cli_scan_and_claim_stealth_v2(&bob_wf, node, false).expect("scan bob");
    assert_eq!(bob_utxos.len(), 1);
    assert_eq!(bob_utxos[0].1, Amount::from_credits(5).unwrap());
    assert_eq!(bob_utxos[0].4.as_deref(), Some("bob-batch"));

    let (_, carol_utxos) =
        cli_scan_and_claim_stealth_v2(&carol_wf, node, false).expect("scan carol");
    assert_eq!(carol_utxos.len(), 2); // 1 XCR compact + 2 XCR batch

    let (_, dave_utxos) = cli_scan_and_claim_stealth_v2(&dave_wf, node, false).expect("scan dave");
    assert_eq!(dave_utxos.len(), 1);
    assert_eq!(dave_utxos[0].4.as_deref(), Some("dave-batch"));

    let (_, erin_utxos) = cli_scan_and_claim_stealth_v2(&erin_wf, node, false).expect("scan erin");
    assert_eq!(erin_utxos.len(), 1);
    assert_eq!(erin_utxos[0].4.as_deref(), Some("erin-batch"));

    // 3. `IFR-10`: Bob spends his 5 XCR `StealthUtxo` DIRECTLY to Frank (`3 XCR` to Frank + stealth
    //    change back to Bob) in 1 RTT without Bob or Frank ever registering a public `Account`!
    let (_, bob_pub_info) = cli_get_balance(&bob_wf, node).unwrap();
    assert!(matches!(
        bob_pub_info,
        NodeRpcResponse::AccountInfo { found: false, .. }
    ));

    let direct_resp = cli_send_direct_stealth_transfer(
        &bob_wf,
        &frank_stealth,
        Amount::from_credits(3).unwrap(),
        "stealth-to-stealth",
        Some(15),
        node,
    )
    .expect("direct stealth transfer");
    assert!(
        matches!(
            direct_resp,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "expected accepted direct stealth FastPayReceipt, got: {direct_resp:?}"
    );

    // Frank received 3 XCR privately, Bob holds his ~1.999985 XCR stealth change, and neither
    // Bob nor Frank has a public `Account` on-chain!
    let (_, frank_utxos) =
        cli_scan_and_claim_stealth_v2(&frank_wf, node, false).expect("scan frank");
    assert_eq!(frank_utxos.len(), 1);
    assert_eq!(frank_utxos[0].1, Amount::from_credits(3).unwrap());
    assert_eq!(frank_utxos[0].4.as_deref(), Some("stealth-to-stealth"));

    let (_, bob_after) =
        cli_scan_and_claim_stealth_v2(&bob_wf, node, false).expect("scan bob change");
    assert_eq!(bob_after.len(), 1);
    assert!(bob_after[0].1 > Amount::from_credits(1).unwrap());
    let (_, bob_pub_after) = cli_get_balance(&bob_wf, node).unwrap();
    assert!(matches!(
        bob_pub_after,
        NodeRpcResponse::AccountInfo { found: false, .. }
    ));

    // 4. `IFR-14` (Part A): 1-RTT `0`-output priority self-cancel (`cli_cancel_pending_nonce`)
    //    advances Alice's nonce cleanly by `+1`:
    let (
        _,
        NodeRpcResponse::AccountInfo {
            nonce: nonce_before,
            ..
        },
    ) = cli_get_balance(&alice_wf, node).unwrap()
    else {
        panic!("alice account missing");
    };
    let cancel_resp =
        cli_cancel_pending_nonce(&alice_wf, None, node).expect("cancel pending nonce");
    assert!(
        matches!(
            cancel_resp,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "expected accepted nonce-cancel receipt, got: {cancel_resp:?}"
    );
    let (
        _,
        NodeRpcResponse::AccountInfo {
            nonce: nonce_after, ..
        },
    ) = cli_get_balance(&alice_wf, node).unwrap()
    else {
        panic!("alice account missing");
    };
    assert_eq!(nonce_after, nonce_before + 1);

    // 5. `IFR-14` (Part B): Configure an inheritance plan for Alice, export a watch-only
    //    pre-signed `HeartbeatPing` schedule (`0` secret keys), and submit the due check-in:
    let alice_seed = load_wallet_seed(&alice_wf).unwrap();
    let policy = build_legacy_policy_from_specs(
        &alice_seed,
        Some(alice_wf.path()),
        &[LegacyRecipientSpec {
            recipient: frank_stealth,
            share_bps: 10_000,
            personal_note: "For Frank".to_owned(),
        }],
        60,
        60,
        0,
        node,
    )
    .expect("build legacy policy");
    let set_plan = set_legacy_policy_with_seed(
        &alice_seed,
        Some(policy),
        Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS),
        node,
    )
    .expect("set inheritance plan");
    assert!(
        matches!(
            set_plan,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "expected accepted inheritance plan, got: {set_plan:?}"
    );

    let hb_epoch = xcr_wallet::cli_node_epoch(node).unwrap();
    let schedule_file = dir.join("watch_only_heartbeats.xcrhb");
    let exported =
        cli_export_presigned_heartbeats(&alice_wf, hb_epoch, 60, 6, &schedule_file).unwrap();
    assert_eq!(exported, 6);

    let submitted = cli_submit_due_presigned_heartbeat(&schedule_file, node)
        .expect("submit due presigned heartbeat")
        .expect("at least one heartbeat due");
    assert!(
        matches!(
            submitted.1,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "expected accepted ProofOfLife receipt, got: {:?}",
        submitted.1
    );

    let _ = fs::remove_dir_all(&dir);
}
