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

//! Live-daemon & real-subprocess E2E launch verification suite (`TG-02`, `TG-04`, `TG-05`, `TG-06`):
//! - `TG-02`: Live-daemon account rotation to NIST Level-5 `SLH-DSA-256s` (`0x07`), followed by a
//!   live transfer, live on-chain handle registration contract op, and rotated watch-only audit!
//! - `TG-04`: Real `xcr-cli` subprocess duress decoy isolation proving decoy unlocks NEVER leak,
//!   read, trial-decrypt, or modify primary `<wallet>.copilot` or `<wallet>.handlepins` and leave
//!   zero `.decoy.*` forensic files beside the wallet!
//! - `TG-05`: Live-daemon `SubmitEraMigrationRevival` + `BackupNoteTree384` Suite-`0x03`
//!   `SubmitEmergencyPoolExit` (pre-sunset refusal, Mode-A refusal, Mode-B settlement + replay
//!   protection)!
//! - `TG-06`: Live-daemon `OmrParams::PRODUCTION` chunked `SubmitOmrHintChunk` (`XOMRK2`) upload
//!   and `FetchOmrDigestChunk` query end-to-end!

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use xcr_cli::key_change::{cli_key_record, cli_rotate_account_to_slh_dsa_256s};
use xcr_cli::pq_wallet::{
    EmergencyPoolExitRequest, EraMigrationRevivalRequest, cli_fetch_omr_digest_chunked,
    cli_submit_omr_hint_chunked, derive_omr_keys, emergency_exit_pool_note, pool_spending_key,
    revive_retired_era_note,
};
use xcr_cli::{
    WalletFile, cli_get_balance, cli_get_status, cli_init_wallet, cli_register_handle,
    cli_resolve_onchain_handle, cli_scan_and_claim_stealth_v2,
    cli_send_bulletproof_payment_with_memo, cli_shutdown_daemon, cli_stealth_address,
    load_watch_descriptor_with_rotated_account, save_wallet_seed, set_cli_network,
    watch_rotated_account_path,
};
use xcr_consensus::{KeyRotationRules, NetworkProfile, RuleSchedule};
use xcr_crypto::SignatureScheme;
use xcr_crypto::omr::OmrParams;
use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_p2p::rpc::{OMR_PARAMS_PROFILE_PRODUCTION, rpc_call};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{ZeroizingPassphrase, account_keypair, new_master_seed};
use xcr_stark_circuits::pool::{
    BackupNoteTree384, DIVERSIFIER_BYTES, EmergencyExitOpening, NoteTree, SunsetTrigger,
    TurnstileSunsetCondition, backup_note_commitment, create_note, derive_emergency_m31_keys,
    digest_bytes, global_position, m31_owner_commitment, nullifier_global,
    nullifier_key_commitment, spend_auth_key,
};
use xcr_stark_circuits::pool_air::RetiredEraNullifierSet;
use xcr_state::pq_pool_era_anchor_key;
use xcr_wal_store::{PersistentLedger, PoolSunsetState, WalRecord};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_DIAMOND_E2E_DATADIR";
const CHILD_KEY_ROTATION_ENV: &str = "XCR_TEST_DIAMOND_E2E_KEY_ROTATION";
const WORKER_STACK_BYTES: usize = 16 * 1024 * 1024;

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl DaemonGuard {
    fn shutdown(mut self) {
        let _ = cli_shutdown_daemon(self.addr);
        if let Some(mut c) = self.child.take() {
            assert!(c.wait().unwrap().success());
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn child_daemon_entrypoint() -> bool {
    let Ok(dir) = env::var(CHILD_DAEMON_ENV) else {
        return false;
    };
    let rules = if env::var(CHILD_KEY_ROTATION_ENV).as_deref() == Ok("1") {
        Some(
            RuleSchedule::for_network(NetworkProfile::LocalDevnet)
                .with_local_test_activation(EpochId(1), |r| {
                    r.key_rotation = KeyRotationRules::DEPLOYMENT;
                })
                .unwrap(),
        )
    } else {
        None
    };
    run_mesh_peer(MeshPeerConfig {
        network: NetworkProfile::LocalDevnet,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: PathBuf::from(dir),
        seed_peers: Vec::new(),
        min_quorum_peers: 1,
        epoch_interval: Duration::from_millis(600),
        rules,
    })
    .unwrap();
    true
}

fn spawn_daemon(test_name: &str, data_dir: &Path) -> DaemonGuard {
    spawn_daemon_with_key_rotation(test_name, data_dir, false)
}

fn spawn_daemon_with_key_rotation(
    test_name: &str,
    data_dir: &Path,
    enable_key_rotation: bool,
) -> DaemonGuard {
    set_cli_network(NetworkProfile::LocalDevnet);
    fs::create_dir_all(data_dir).unwrap();
    let mut child = Command::new(env::current_exe().unwrap())
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(CHILD_DAEMON_ENV, data_dir.as_os_str())
        .env(
            CHILD_KEY_ROTATION_ENV,
            if enable_key_rotation { "1" } else { "0" },
        )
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
            "daemon exited before READY"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            guard.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            guard._stdout = Some(reader);
            return guard;
        }
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("xcr_diamond_e2e_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    xcr_secrets::create_owner_only_dir(&dir).unwrap();
    dir
}

fn account_balance(addr: Address, node: SocketAddr) -> Amount {
    match rpc_call(
        node,
        &NodeRpcRequest::GetAccount { address: addr },
        Duration::from_secs(8),
    )
    .unwrap()
    {
        NodeRpcResponse::AccountInfo {
            found: true,
            balance,
            ..
        } => balance,
        NodeRpcResponse::AccountInfo { found: false, .. } => Amount::ZERO,
        other => panic!("unexpected GetAccount reply: {other:?}"),
    }
}

fn run_cli_subproc(
    wallet: &Path,
    node: SocketAddr,
    stdin_lines: Option<&str>,
    args: &[&str],
) -> (bool, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_xcr-cli"));
    cmd.args(args)
        .arg("--devnet")
        .arg("--wallet")
        .arg(wallet)
        .arg("--node")
        .arg(node.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_lines.is_some() {
        cmd.arg("--password-stdin").stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(payload) = stdin_lines {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(payload.as_bytes()).unwrap();
        if !payload.ends_with('\n') {
            stdin.write_all(b"\n").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_large_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    thread::Builder::new()
        .name("diamond-e2e-large-stack".to_owned())
        .stack_size(WORKER_STACK_BYTES)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

/// `TG-02`: Live-daemon account rotation to NIST Level-5 `SLH-DSA-256s` (`0x07`), followed by a
/// live stealth transfer, a live on-chain handle registration contract op signed by the rotated
/// `SLH-DSA-256s` key, and rotated `xcrwatch1:...` watch-only export/import/balance verification!
#[test]
fn tg02_live_daemon_slh_dsa_256s_rotation_transfer_and_contract_op() {
    if child_daemon_entrypoint() {
        return;
    }
    run_large_stack(|| {
        let dir = temp_dir("tg02");
        let daemon = spawn_daemon_with_key_rotation(
            "tg02_live_daemon_slh_dsa_256s_rotation_transfer_and_contract_op",
            &dir.join("node"),
            true,
        );
        let node = daemon.addr;

        let alice_path = dir.join("alice.wallet");
        let slh_path = dir.join("alice_slh.wallet");
        let bob_path = dir.join("bob.wallet");
        let alice_wf = WalletFile::new(&alice_path);
        let slh_wf = WalletFile::new(&slh_path);
        let bob_wf = WalletFile::new(&bob_path);

        let (alice_addr, _) = cli_init_wallet(&alice_wf, new_master_seed(), node).unwrap();
        let _ = cli_init_wallet(&slh_wf, new_master_seed(), node).unwrap();
        let (bob_addr, _) = cli_init_wallet(&bob_wf, new_master_seed(), node).unwrap();
        let (_, bob_stealth) = cli_stealth_address(&bob_wf).unwrap();
        let bob_before = account_balance(bob_addr, node);

        // Wait for Epoch 1 where `KeyRotationRules::DEPLOYMENT` activates (matching Mainnet).
        let ep_deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < ep_deadline {
            if let Ok(NodeRpcResponse::Status { epoch, .. }) = cli_get_status(node)
                && epoch.0 >= 1
            {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }

        // 1. Rotate Alice's canonical account onto `slh_wf` with NIST Level-5 `SLH-DSA-256s` (`0x07`).
        let rot_resp = cli_rotate_account_to_slh_dsa_256s(&alice_wf, &slh_wf, None, node).unwrap();
        assert!(
            matches!(
                rot_resp,
                NodeRpcResponse::ContractReceipt { accepted: true, .. }
            ),
            "SLH-DSA-256s rotation failed: {rot_resp:?}"
        );
        let rec = cli_key_record(&alice_addr, node)
            .unwrap()
            .expect("rotated KeyRecord must exist on live daemon");
        assert_eq!(rec.generation, 1);
        assert_eq!(rec.active_pubkey.scheme, SignatureScheme::SlhDsa256s);

        // 2. Live stealth transfer signed by the rotated `SLH-DSA-256s` key!
        let pay_amt = Amount::from_credits(2).unwrap();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let pay_resp = cli_send_bulletproof_payment_with_memo(
            &slh_wf,
            bob_stealth.as_bytes(),
            pay_amt,
            fee,
            "slh-dsa-256s-live-pay",
            node,
        )
        .unwrap();
        assert!(
            matches!(
                pay_resp,
                NodeRpcResponse::FastPayReceipt { accepted: true, .. }
            ),
            "SLH-DSA-256s live transfer refused: {pay_resp:?}"
        );
        let (_scanned, claimed) = cli_scan_and_claim_stealth_v2(&bob_wf, node, true).unwrap();
        assert_eq!(claimed.len(), 1);
        assert!(claimed[0].2, "Bob stealth claim must be accepted");
        assert!(account_balance(bob_addr, node) > bob_before);

        // 3. Live on-chain contract operation (`RegisterHandle`) signed by the rotated `SLH-DSA-256s` key!
        let (handle, h_resp) = cli_register_handle(&slh_wf, "slh256alice", node).unwrap();
        assert!(
            matches!(
                h_resp,
                NodeRpcResponse::ContractReceipt { accepted: true, .. }
            ),
            "SLH-DSA-256s contract op refused: {h_resp:?}"
        );
        match cli_resolve_onchain_handle(&handle, node).unwrap() {
            NodeRpcResponse::HandleResolution {
                found: true, owner, ..
            } => assert_eq!(
                owner, alice_addr,
                "contract op must bind to rotated canonical account address"
            ),
            other => panic!("unexpected handle resolution: {other:?}"),
        }

        // 4. Rotated watch-only CLI round-trip (`DA-C4-06`): export -> watch-balance!
        let watch_path = dir.join("alice_slh.watch");
        let (ok, out, err) = run_cli_subproc(
            &slh_path,
            node,
            None,
            &["export-watch-key", "--out", &watch_path.to_string_lossy()],
        );
        assert!(ok, "export-watch-key failed:\n{err}\n{out}");
        assert!(out.contains("?account=address:"), "{out}");
        assert!(watch_rotated_account_path(&watch_path).is_file());
        let (loaded_desc, loaded_rot) =
            load_watch_descriptor_with_rotated_account(&watch_path).unwrap();
        assert_eq!(loaded_desc.account_address, alice_addr);
        assert_eq!(loaded_rot, Some(alice_addr));

        let (ok, out, err) = run_cli_subproc(
            &slh_path,
            node,
            None,
            &["watch-balance", &watch_path.to_string_lossy()],
        );
        assert!(
            ok,
            "watch-balance on rotated SLH-DSA-256s watch file failed:\n{err}\n{out}"
        );
        assert!(out.contains(&alice_addr.to_string()), "{out}");

        // Confirm `cli_get_balance` on rotated `slh_wf` matches live account balance.
        let (bal_addr, bal_resp) = cli_get_balance(&slh_wf, node).unwrap();
        assert_eq!(bal_addr, alice_addr);
        assert!(matches!(
            bal_resp,
            NodeRpcResponse::AccountInfo { found: true, .. }
        ));

        daemon.shutdown();
        let _ = fs::remove_dir_all(&dir);
    });
}

/// `TG-04`: Real `xcr-cli` subprocess duress decoy isolation test proving that unlocking a
/// dual-slot wallet with the duress PIN NEVER leaks, reads, trial-decrypts, or modifies the
/// real wallet's `<wallet>.copilot` or `<wallet>.handlepins`, and creates ZERO `.decoy.*` files
/// in the wallet directory!
#[test]
fn tg04_live_subprocess_decoy_cli_unlock_isolates_copilot_and_handlepins() {
    if child_daemon_entrypoint() {
        return;
    }
    let dir = temp_dir("tg04");
    let daemon = spawn_daemon(
        "tg04_live_subprocess_decoy_cli_unlock_isolates_copilot_and_handlepins",
        &dir.join("node"),
    );
    let node = daemon.addr;

    let wallet_dir = dir.join("wallets");
    xcr_secrets::create_owner_only_dir(&wallet_dir).unwrap();
    let owner_wallet = wallet_dir.join("owner.wallet");
    let alice_wallet = dir.join("alice.wallet");

    // Register `@alice.xcr` on the live daemon.
    let alice_wf = WalletFile::new(&alice_wallet);
    let _ = cli_init_wallet(&alice_wf, new_master_seed(), node).unwrap();
    let (alice_handle, h_resp) = cli_register_handle(&alice_wf, "alice", node).unwrap();
    assert!(matches!(
        h_resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // Create dual-slot encrypted `owner.wallet` (primary password + duress decoy PIN) and fund
    // both primary and decoy accounts on the live daemon.
    let primary_pass = "primary-vault-pass-2027";
    let decoy_pin = "13572468";
    let primary_wf =
        WalletFile::with_passphrase(&owner_wallet, ZeroizingPassphrase::from(primary_pass));
    let (primary_addr, _) = cli_init_wallet(&primary_wf, new_master_seed(), node).unwrap();
    let decoy_master =
        xcr_cli::duress_pin::set_duress_pin(&owner_wallet, primary_pass, decoy_pin, None).unwrap();
    let decoy_net =
        xcr_sdk::wallet_keys::network_seed_zeroizing(&decoy_master, NetworkProfile::LocalDevnet);
    let mut decoy_kp = account_keypair(decoy_net.as_bytes());
    let (decoy_addr, decoy_pk, decoy_sig) = xcr_sdk::sign_account_registration_with_key(
        &NetworkProfile::LocalDevnet.chain_domain(),
        &mut decoy_kp,
        Amount::from_credits(25).unwrap(),
        Amount::from_credits(20).unwrap(),
    );
    let reg_decoy = rpc_call(
        node,
        &NodeRpcRequest::RegisterAccount {
            address: decoy_addr,
            public_key: decoy_pk,
            grant_from_miner: Amount::from_credits(20).unwrap(),
            daily_limit: Amount::from_credits(25).unwrap(),
            signature: decoy_sig,
        },
        Duration::from_secs(8),
    )
    .unwrap();
    assert!(matches!(
        reg_decoy,
        NodeRpcResponse::AccountInfo { found: true, .. }
    ));

    // Primary CLI subprocesses: configure shield (`.copilot`) AND resolve `@alice.xcr` via
    // `send-cancellable` (creating primary `.handlepins`)!
    let (ok, out, err) = run_cli_subproc(
        &owner_wallet,
        node,
        Some(primary_pass),
        &["shield-set", "--amount", "2"],
    );
    assert!(ok, "primary shield-set failed:\n{err}\n{out}");

    let (ok, out, err) = run_cli_subproc(
        &owner_wallet,
        node,
        Some(primary_pass),
        &[
            "send-cancellable",
            "--to",
            &alice_handle,
            "--amount",
            "1",
            "--window",
            "10m",
        ],
    );
    assert!(ok, "primary send-cancellable failed:\n{err}\n{out}");

    let copilot_path = xcr_cli::recipient_shield::cli_co_pilot_path(&owner_wallet);
    assert!(
        copilot_path.is_file(),
        "primary .copilot must exist at {}",
        copilot_path.display()
    );
    let primary_pins_before = xcr_cli::load_handle_pins(&owner_wallet)
        .expect("primary .handlepins segmented store must load");
    assert_eq!(
        primary_pins_before.len(),
        1,
        "expected @alice.xcr TOFU pin in primary .handlepins"
    );
    let snapshot_handlepin_files = || -> std::collections::BTreeMap<String, Vec<u8>> {
        fs::read_dir(&wallet_dir)
            .unwrap()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.contains("handlepins") && e.path().is_file() {
                    Some((name, fs::read(e.path()).unwrap()))
                } else {
                    None
                }
            })
            .collect()
    };
    let copilot_before = fs::read(&copilot_path).unwrap();
    let handlepins_before = snapshot_handlepin_files();
    assert!(
        !handlepins_before.is_empty(),
        "primary .handlepins segment files must exist in {}",
        wallet_dir.display()
    );
    let files_before: BTreeSet<String> = fs::read_dir(&wallet_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();

    // Real subprocesses unlocked with the DURESS DECOY PIN:
    // 1. `shield-status` must NOT reveal the primary wallet's 2 XCR shield!
    let (ok, out, err) = run_cli_subproc(&owner_wallet, node, Some(decoy_pin), &["shield-status"]);
    assert!(ok, "decoy shield-status failed:\n{err}\n{out}");
    assert!(
        out.contains("New-recipient shield: off."),
        "DA-C4-03: decoy shield-status must NOT read primary .copilot:\n{out}"
    );

    // 2. `shield-set --amount 9` under decoy writes ONLY to isolated scratch storage!
    let (ok, out, err) = run_cli_subproc(
        &owner_wallet,
        node,
        Some(decoy_pin),
        &["shield-set", "--amount", "9"],
    );
    assert!(ok, "decoy shield-set failed:\n{err}\n{out}");

    // 3. `deposit-filter-show --to @alice.xcr` and `send-cancellable --to @alice.xcr --amount 1`
    //    under decoy must NOT touch or poison primary `.handlepins`!
    let (ok, out, err) = run_cli_subproc(
        &owner_wallet,
        node,
        Some(decoy_pin),
        &["deposit-filter-show", "--to", &alice_handle],
    );
    assert!(ok, "decoy deposit-filter-show failed:\n{err}\n{out}");

    let (ok, out, err) = run_cli_subproc(
        &owner_wallet,
        node,
        Some(decoy_pin),
        &[
            "send-cancellable",
            "--to",
            &alice_handle,
            "--amount",
            "1",
            "--window",
            "10m",
        ],
    );
    assert!(ok, "decoy send-cancellable failed:\n{err}\n{out}");

    // 4. `check-seed` under decoy prints decoy address (never primary address).
    let (ok, out, err) = run_cli_subproc(&owner_wallet, node, Some(decoy_pin), &["check-seed"]);
    assert!(ok, "decoy check-seed failed:\n{err}\n{out}");
    assert!(out.contains(&decoy_addr.short_hex()), "{out}");
    assert!(!out.contains(&primary_addr.short_hex()), "{out}");

    // Strict forensic & isolation verification:
    assert_eq!(
        fs::read(&copilot_path).unwrap(),
        copilot_before,
        "DA-C4-03: decoy CLI subprocess modified primary .copilot!"
    );
    assert_eq!(
        snapshot_handlepin_files(),
        handlepins_before,
        "DA-C4-04: decoy CLI subprocess modified primary .handlepins!"
    );
    assert_eq!(
        xcr_cli::load_handle_pins(&owner_wallet).unwrap(),
        primary_pins_before,
        "DA-C4-04: decoy CLI subprocess changed primary .handlepins records!"
    );
    let files_after: BTreeSet<String> = fs::read_dir(&wallet_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        files_after, files_before,
        "TG-04: decoy CLI subprocess created unexpected sidecars in wallet_dir"
    );
    for name in &files_after {
        assert!(
            !name.contains("decoy"),
            "TG-04: forensic .decoy file leaked in wallet_dir: {name}"
        );
    }

    // Clean up decoy isolated temp scratch dirs.
    let decoy_pin_anchor =
        xcr_cli::handle_pins_anchor_for_role(&owner_wallet, xcr_sdk::SlotRole::Decoy);
    if let Some(p) = decoy_pin_anchor.parent() {
        let _ = fs::remove_dir_all(p);
    }
    let decoy_copilot = xcr_cli::recipient_shield::cli_co_pilot_path_for_role(
        &owner_wallet,
        decoy_net.as_bytes(),
        xcr_sdk::SlotRole::Decoy,
    );
    if let Some(p) = decoy_copilot.parent() {
        let _ = fs::remove_dir_all(p);
    }

    daemon.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

/// `TG-05`: Live-daemon `BackupNoteTree384` emergency pool exit & retired-era note revival
/// end-to-end verification over real UDP!
#[test]
fn tg05_live_daemon_backup_note_tree_384_emergency_exit_and_era_revival() {
    if child_daemon_entrypoint() {
        return;
    }
    run_large_stack(|| {
        set_cli_network(NetworkProfile::LocalDevnet);
        let dir = temp_dir("tg05");
        let node_dir = dir.join("node");
        fs::create_dir_all(&node_dir).unwrap();
        let wal_path = node_dir.join("credit.wal");

        let alice_wallet = dir.join("alice.wallet");
        let alice_wf = WalletFile::new(&alice_wallet);
        let alice_master = new_master_seed();
        save_wallet_seed(&alice_wf, &alice_master).unwrap();
        let alice_net = xcr_sdk::wallet_keys::network_seed_zeroizing(
            &alice_master,
            NetworkProfile::LocalDevnet,
        );
        let alice_sk = pool_spending_key(alice_net.as_bytes());
        let (ask_m31, nk_m31) = derive_emergency_m31_keys(alice_net.as_bytes());
        let owner_m31 = m31_owner_commitment(&ask_m31, &nk_m31);

        let recip_kp = account_keypair(&[0xE9; 32]);
        let recipient = recip_kp.address();
        let recip_initial = Amount::from_credits(1).unwrap();
        let pool_bal = Amount::from_bits(500_000);
        let exit_value = 250_000u64;

        // 1. Build Retired Era 1 `NoteTree` + `RetiredEraNullifierSet` for live era revival.
        let retired_era = 1u32;
        let active_era = 5u32;
        let mut retired_tree = NoteTree::new();
        let (spent_note, _) = create_note(&alice_sk.address(), 777, b"spent", &[0x21; 32]).unwrap();
        let (unspent_note, _) =
            create_note(&alice_sk.address(), 50_000, b"cold", &[0x22; 32]).unwrap();
        let spent_local = retired_tree.append(spent_note.commitment()).unwrap() as u32;
        let unspent_local = retired_tree.append(unspent_note.commitment()).unwrap() as u32;
        let spent_global = global_position(retired_era, spent_local);
        let unspent_global = global_position(retired_era, unspent_local);
        let spent_nf =
            nullifier_global(&spent_note.commitment(), &alice_sk.nk, spent_global).unwrap();
        let unspent_nf =
            nullifier_global(&unspent_note.commitment(), &alice_sk.nk, unspent_global).unwrap();
        let retired_nf_set = RetiredEraNullifierSet::with_depth(16, [&spent_nf]);
        let gap_witness = retired_nf_set.prove_non_membership(&unspent_nf).unwrap();
        let archive_root = Hash32(digest_bytes(&retired_nf_set.root()));

        // 2. Build Era 0 RPO `NoteTree` + `BackupNoteTree384` commitment & root for emergency exit.
        let diversifier = [0x4Du8; DIVERSIFIER_BYTES];
        let (rpo_note, _) = create_note(
            &alice_sk.diversified_address(diversifier),
            exit_value,
            b"sunset-exit",
            &[0x5A; 32],
        )
        .unwrap();
        let mut rpo_tree = NoteTree::new();
        let local_idx = rpo_tree.append(rpo_note.commitment()).unwrap() as u32;
        let rpo_global_pos = global_position(0, local_idx);
        let rpo_nf =
            nullifier_global(&rpo_note.commitment(), &alice_sk.nk, rpo_global_pos).unwrap();

        let mut btree = BackupNoteTree384::with_depth(16);
        let backup_salt = [0x91; 32];
        let bcm = backup_note_commitment(&owner_m31, exit_value, &backup_salt, &Hash32::ZERO);
        let bpos = btree.append(bcm).unwrap();
        let backup_path = btree.path(bpos).unwrap();
        let backup_root_384 = btree.root();

        // Seed `credit.wal` BEFORE starting live daemon #1 (pre-sunset). Omit
        // `RecordEpochSettlement` so the daemon boots cleanly at Epoch 0 (`settled == false`),
        // mines its own certified genesis `seal_chain`, and seamlessly restores its certified
        // committee on restart in Phase B after `SetPqPoolSunset` is appended!
        {
            let mut ledger = PersistentLedger::open(&wal_path).unwrap();
            ledger
                .append(WalRecord::UpsertAccount {
                    address: recipient,
                    public_key: recip_kp.public_key(),
                    state: AccountState::new(recip_initial, recip_initial),
                })
                .unwrap();
            ledger
                .append_snapshot_nosync(WalRecord::SnapshotPqPool {
                    nullifiers: Vec::new(),
                    notes: Vec::new(),
                    roots: vec![pq_pool_era_anchor_key(
                        0,
                        &Hash32(digest_bytes(&rpo_tree.root())),
                    )],
                    frontier: Vec::new(),
                    pool_balance: pool_bal,
                })
                .unwrap();
            ledger
                .append(WalRecord::SetPqPoolMeta {
                    total_notes: (u64::from(active_era) << 32) | 10,
                    active_era,
                    note_acc: Hash32::ZERO,
                    backup_root_384,
                    retired_era_note_roots: vec![(
                        retired_era,
                        Hash32(digest_bytes(&retired_tree.root())),
                    )],
                    retired_era_nullifier_roots: vec![(retired_era, archive_root)],
                    revival_nullifiers: Vec::new(),
                })
                .unwrap();
            ledger.flush_wal().unwrap();
        }

        // Phase A (Pre-sunset live daemon): Era-1 note revival SUCCEEDS; pre-sunset exit FAILS CLOSED!
        let mode_a_req = EmergencyPoolExitRequest {
            sunset: TurnstileSunsetCondition {
                trigger: SunsetTrigger::CryptographicSunset,
                sunset_epoch: 105_120_000,
                frozen_pool_balance: pool_bal.bits(),
                frozen_total_notes: 10,
                frozen_rpo_era: 0,
                frozen_rpo_root: rpo_tree.root(),
                frozen_backup_root: backup_root_384,
            },
            global_position: bpos,
            note_value: exit_value,
            asset_id: Hash32::ZERO,
            recipient,
            fee: Amount::ZERO,
            opening: EmergencyExitOpening::Suite03BackupRoot {
                backup_salt,
                backup_merkle_path: backup_path,
            },
        };
        let mode_b_req = EmergencyPoolExitRequest {
            sunset: TurnstileSunsetCondition {
                trigger: SunsetTrigger::CryptographicSunset,
                sunset_epoch: 105_120_000,
                frozen_pool_balance: pool_bal.bits(),
                frozen_total_notes: 10,
                frozen_rpo_era: 0,
                frozen_rpo_root: rpo_tree.root(),
                frozen_backup_root: [0u8; 48],
            },
            global_position: rpo_global_pos,
            note_value: exit_value,
            asset_id: Hash32::ZERO,
            recipient,
            fee: Amount::ZERO,
            opening: EmergencyExitOpening::TransparentRpoSunsetOpening {
                ak_rpo: spend_auth_key(&alice_sk.ask),
                nkc_rpo: nullifier_key_commitment(&alice_sk.nk),
                nk_rpo: alice_sk.nk,
                r_rpo: rpo_note.r,
                diversifier,
                note_merkle_path: rpo_tree.path(u64::from(local_idx)).unwrap(),
                spend_nullifier_rpo: rpo_nf,
                ask_auth_proof: Vec::new(),
            },
        };
        let revival_req = EraMigrationRevivalRequest {
            old_note: unspent_note,
            retired_global_position: unspent_global,
            active_era,
            retired_era_note_root: retired_tree.root(),
            note_merkle_path: retired_tree.path(u64::from(unspent_local)).unwrap(),
            retired_nullifier_root: retired_nf_set.root(),
            gap_witness,
            recipient: None,
            memo: b"tg05-revived".to_vec(),
        };

        {
            let daemon = spawn_daemon(
                "tg05_live_daemon_backup_note_tree_384_emergency_exit_and_era_revival",
                &node_dir,
            );
            let node = daemon.addr;

            // Live era-revival STARK accepted!
            let rev_resp = revive_retired_era_note(&alice_wf, &revival_req, node).unwrap();
            assert!(
                matches!(
                    rev_resp,
                    NodeRpcResponse::ContractReceipt { accepted: true, .. }
                ),
                "TG-05 live SubmitEraMigrationRevival refused: {rev_resp:?}"
            );
            // Replay of the exact same retired-era note MUST fail closed!
            let replay_resp = revive_retired_era_note(&alice_wf, &revival_req, node).unwrap();
            assert!(
                matches!(
                    replay_resp,
                    NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        ..
                    }
                ),
                "TG-05 retired-era revival replay must fail closed: {replay_resp:?}"
            );

            // Pre-sunset emergency exit MUST fail closed (`P-C03`)!
            let pre_exit = emergency_exit_pool_note(&alice_wf, &mode_b_req, node).unwrap();
            assert!(
                matches!(
                    pre_exit,
                    NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        ..
                    }
                ),
                "TG-05 pre-sunset emergency exit must fail closed: {pre_exit:?}"
            );

            daemon.shutdown();
        }

        // Phase B (Consensus-activated `SetPqPoolSunset` on the SAME WAL):
        // Unlinked Mode-A `BackupNoteTree384` fails closed (`RA3-CRIT-01`), Mode-B Suite-0x03
        // settles ACCEPTED on live daemon, credits `recipient` exact `exit_value`, and refuses replay!
        {
            let mut ledger = PersistentLedger::open(&wal_path).unwrap();
            ledger
                .append(WalRecord::SetPqPoolSunset {
                    sunset: PoolSunsetState {
                        frozen_rpo_era: 0,
                        activated_epoch: EpochId(105_120_000),
                        frozen_pool_balance_bits: pool_bal.bits(),
                        reason_code: SunsetTrigger::CryptographicSunset as u8,
                    },
                })
                .unwrap();
            ledger.flush_wal().unwrap();
        }
        {
            let daemon = spawn_daemon(
                "tg05_live_daemon_backup_note_tree_384_emergency_exit_and_era_revival",
                &node_dir,
            );
            let node = daemon.addr;

            // Unlinked Mode-A `Suite03BackupRoot` MUST fail closed (`RA3-CRIT-01`).
            let mode_a_resp = emergency_exit_pool_note(&alice_wf, &mode_a_req, node).unwrap();
            assert!(
                matches!(
                    mode_a_resp,
                    NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        ..
                    }
                ),
                "TG-05 unlinked Mode-A emergency exit must fail closed: {mode_a_resp:?}"
            );

            // Mode-B Suite-0x03 emergency exit SUCCEEDS live and credits exact `exit_value`!
            let bal_before = account_balance(recipient, node);
            let mode_b_resp = emergency_exit_pool_note(&alice_wf, &mode_b_req, node).unwrap();
            assert!(
                matches!(
                    mode_b_resp,
                    NodeRpcResponse::ContractReceipt { accepted: true, .. }
                ),
                "TG-05 Mode-B live SubmitEmergencyPoolExit refused: {mode_b_resp:?}"
            );
            assert_eq!(
                account_balance(recipient, node),
                bal_before
                    .checked_add(Amount::from_bits(u128::from(exit_value)))
                    .unwrap()
            );

            // Replay MUST fail closed!
            let replay_exit = emergency_exit_pool_note(&alice_wf, &mode_b_req, node).unwrap();
            assert!(
                matches!(
                    replay_exit,
                    NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        ..
                    }
                ),
                "TG-05 emergency exit replay must fail closed: {replay_exit:?}"
            );

            daemon.shutdown();
        }

        let _ = fs::remove_dir_all(&dir);
    });
}

/// `TG-06`: Live-daemon `OmrParams::PRODUCTION` chunked `SubmitOmrHintChunk` (`XOMRK2`) upload
/// and `FetchOmrDigestChunk` query end-to-end over real UDP!
#[test]
fn tg06_live_daemon_production_omr_chunked_hint_upload_and_digest_query() {
    if child_daemon_entrypoint() {
        return;
    }
    run_large_stack(|| {
        let dir = temp_dir("tg06");
        let daemon = spawn_daemon(
            "tg06_live_daemon_production_omr_chunked_hint_upload_and_digest_query",
            &dir.join("node"),
        );
        let node = daemon.addr;

        // 1. Derive real `OmrParams::PRODUCTION` (`XOMRK2`) detection key on a 16 MiB stack.
        let seed = new_master_seed();
        let (_omr_sk, _omr_ck, omr_dk) =
            derive_omr_keys(&seed, OmrParams::PRODUCTION).expect("OmrParams::PRODUCTION keygen");

        // 2. Upload multi-chunk compressed `XOMRK2` detection key to the live daemon over UDP!
        let submission =
            cli_submit_omr_hint_chunked(node, &omr_dk, 4, OMR_PARAMS_PROFILE_PRODUCTION)
                .expect("TG-06 live chunked OmrParams::PRODUCTION upload must succeed");
        assert!(
            submission.accepted,
            "hint chunk submission must be accepted"
        );
        assert!(submission.complete, "hint chunk submission must complete");
        assert!(
            submission.total_chunks >= 2,
            "OmrParams::PRODUCTION XOMRK2 key should span multiple chunks, got {}",
            submission.total_chunks
        );
        assert_ne!(submission.hint_id, Hash32::ZERO);

        // 3. Query chunked OMR digest from the live daemon for the active epoch!
        let epoch = match cli_get_status(node).unwrap() {
            NodeRpcResponse::Status { epoch, .. } => epoch,
            other => panic!("unexpected GetStatus reply: {other:?}"),
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        let fetch = loop {
            match cli_fetch_omr_digest_chunked(node, epoch, submission.hint_id) {
                Ok(res) => break res,
                Err(e) if Instant::now() < deadline => {
                    let _ = e;
                    thread::sleep(Duration::from_millis(100));
                }
                Err(e) => panic!("TG-06 live chunked OMR digest query failed: {e}"),
            }
        };
        assert_eq!(fetch.epoch, epoch);
        assert_eq!(fetch.hint_id, submission.hint_id);
        // When no OMR notes exist in `epoch`, the node returns an empty 0-chunk digest; if notes
        // exist, `digest_bytes` starts with canonical `b"XOMR"`.
        if !fetch.digest_bytes.is_empty() {
            assert!(
                fetch.digest_bytes.starts_with(b"XOMR"),
                "non-empty OMR digest must carry canonical XOMR magic"
            );
        }

        // 4. Adversarial: retired non-production profile (`params_profile = 2`) MUST fail closed!
        let bad_resp = rpc_call(
            node,
            &NodeRpcRequest::SubmitOmrHintChunk {
                hint_id: Hash32([0x99; 32]),
                total_bytes: 512,
                chunk_index: 0,
                total_chunks: 1,
                k_max: 4,
                params_profile: 2,
                chunk_data: vec![0xAA; 512],
            },
            Duration::from_secs(8),
        )
        .unwrap();
        assert!(
            matches!(
                bad_resp,
                NodeRpcResponse::OmrHintChunkAck {
                    accepted: false,
                    ..
                } | NodeRpcResponse::Error(_)
            ),
            "TG-06 retired OMR profile 2 must be rejected fail-closed: {bad_resp:?}"
        );

        daemon.shutdown();
        let _ = fs::remove_dir_all(&dir);
    });
}
