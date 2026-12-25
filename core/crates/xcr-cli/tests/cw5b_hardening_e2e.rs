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

//! End-to-end integration tests for `xcr-cli` hardening:
//! - Read-only `balance` never auto-shields/spends and renders multi-billion `u128` XCR (`[S5-C7]`, `[S5-M1]`).
//! - Multi-peer RPC failover across unreachable -> healthy peers (`[S5-C7]`).
//! - Single-unlock encrypted session on Mainnet (`seed_check` + `balance` consumes one stdin line, `[S5-H5]`).
//! - `SLH-DSA-256s` rotation, `--use-escape` rotation, FORS-SHAKE256 escape registration (`[S5-E5]`).
//! - Stateless `SLH-DSA-256s` guardian registration & status (`[S5-C4]`).
//! - Suite-`0x04` `light-sync`, `set-birthday-epoch`, `stealth-address --v4`, `reannounce-stealth`,
//!   `consolidate-pool`, and `"practice"` -> `"testnet"` normalization (`[S5-E2/E3/E6/H6/M5]`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::fs;
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use xcr_cli::key_change::load_any_rotated_account_binding;
use xcr_cli::private_default::save_pool_target;
use xcr_cli::{
    WalletFile, cli_encrypt_wallet_file, cli_keys_seed, save_wallet_seed, set_cli_network,
};
use xcr_consensus::NetworkProfile;
use xcr_crypto::SignatureScheme;
use xcr_p2p::{ChannelTag, DatagramEndpoint, GuardianKeyWire, NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, DEFAULT_ACCOUNT_DAILY_LIMIT, EpochId, Hash32};
use xcr_sdk::key_rotation::{KeyRecord, escape_keypair_shake256};

const CLI_BIN: &str = env!("CARGO_BIN_EXE_xcr-cli");

fn temp_dir(label: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    xcr_crypto::os_random_fill(&mut rnd);
    let n = u64::from_le_bytes(rnd);
    let dir = std::env::temp_dir().join(format!(
        "xcr_cli_cw5b_{label}_{}_{n:016x}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cli(args: &[&str], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(CLI_BIN);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(input) = stdin_data {
        cmd.stdin(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn xcr-cli");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    } else {
        cmd.stdin(Stdio::null()).output().expect("run xcr-cli")
    }
}

struct MockRpcServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockRpcServer {
    fn spawn<F>(session_id: u64, mut handler: F) -> Self
    where
        F: FnMut(NodeRpcRequest) -> NodeRpcResponse + Send + 'static,
    {
        let mut ep = DatagramEndpoint::bind_loopback(session_id, Duration::from_millis(80))
            .expect("bind loopback UDP mock RPC server");
        let addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = handler(req);
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockRpcServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn balance_is_read_only_fails_over_displays_multi_billion_u128_and_single_unlocks_on_mainnet() {
    let dir = temp_dir("balance_ro");
    let wallet_path = dir.join("whale.wallet");
    let wf = WalletFile::new(wallet_path.clone());
    let master = xcr_sdk::new_master_seed();
    save_wallet_seed(&wf, &master).unwrap();

    // Configure an aggressive auto-shield target so any accidental auto-shield during `balance`
    // would immediately try to scan the pool and submit a shield transaction!
    set_cli_network(NetworkProfile::LocalDevnet);
    save_pool_target(&wf, Amount::from_credits(10).unwrap()).unwrap();

    // Encrypt the wallet to verify Mainnet single-unlock (`seed_check` + `balance` consumes ONLY
    // ONE stdin passphrase line, `[S5-H5]`).
    cli_encrypt_wallet_file(&wf, "correct-horse-battery-staple").unwrap();

    // Pick a closed/dead loopback UDP port to prove `--nodes <dead>,<live>` fails over cleanly.
    let dead_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_sock.local_addr().unwrap();
    drop(dead_sock);

    let saw_non_balance_rpc = Arc::new(AtomicBool::new(false));
    let saw_non_balance_bg = Arc::clone(&saw_non_balance_rpc);
    let get_account_calls = Arc::new(Mutex::new(Vec::<Address>::new()));
    let get_account_bg = Arc::clone(&get_account_calls);

    // 100 billion XCR (`100_000_000_000 * 10^12` bits >> `u64::MAX`!).
    let whale_balance = Amount::from_credits(100_000_000_000).unwrap();
    let srv = MockRpcServer::spawn(0x5b01, move |req| match req {
        NodeRpcRequest::GetAccount { address } => {
            get_account_bg.lock().unwrap().push(address);
            NodeRpcResponse::AccountInfo {
                found: true,
                balance: whale_balance,
                nonce: 42,
                daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
            }
        }
        other => {
            saw_non_balance_bg.store(true, Ordering::SeqCst);
            NodeRpcResponse::Error(format!(
                "FORBIDDEN non-read-only RPC during balance: {other:?}"
            ))
        }
    });

    let nodes_arg = format!("{dead_addr},{}", srv.addr);
    let out = run_cli(
        &[
            "balance",
            "--mainnet",
            "--password-stdin",
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--nodes",
            &nodes_arg,
        ],
        // Strictly ONE passphrase line: if `xcr-cli` unlocked twice, the second unlock would fail
        // or stall on EOF.
        Some("correct-horse-battery-staple\n"),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "balance failed!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !saw_non_balance_rpc.load(Ordering::SeqCst),
        "read-only `balance` must NEVER trigger pool scan or auto-shield RPCs!"
    );
    assert_eq!(get_account_calls.lock().unwrap().len(), 1);
    assert!(
        stdout.contains("100000000000") || stdout.contains("100,000,000,000"),
        "expected multi-billion u128 XCR display in stdout, got:\n{stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_routes_slh_dsa_256s_rotation_escape_rotation_and_shake256_escape_registration() {
    let dir = temp_dir("key_rot");
    let old_path = dir.join("old.wallet");
    let new_path = dir.join("new.wallet");
    let esc_path = dir.join("esc.wallet");

    let old_wf = WalletFile::new(old_path.clone());
    let new_wf = WalletFile::new(new_path.clone());
    let esc_wf = WalletFile::new(esc_path.clone());

    let old_master = xcr_sdk::new_master_seed();
    let new_master = xcr_sdk::new_master_seed();
    let esc_master = xcr_sdk::new_master_seed();
    save_wallet_seed(&old_wf, &old_master).unwrap();
    save_wallet_seed(&new_wf, &new_master).unwrap();
    save_wallet_seed(&esc_wf, &esc_master).unwrap();

    set_cli_network(NetworkProfile::LocalDevnet);
    let esc_keys = cli_keys_seed(&esc_master);
    let esc_addr = xcr_sdk::account_keypair(&esc_keys).address();
    let esc_shake_root = escape_keypair_shake256(&esc_keys).public_key().root;
    let esc_record = KeyRecord {
        active_pubkey: xcr_sdk::account_keypair(&esc_keys).public_key(),
        generation: 0,
        escape_root: Some(esc_shake_root),
        escape_signed_only: true,
    };

    let saw_slh_rot = Arc::new(AtomicBool::new(false));
    let saw_shake_reg = Arc::new(AtomicBool::new(false));
    let saw_esc_rot = Arc::new(AtomicBool::new(false));
    let saw_slh_bg = Arc::clone(&saw_slh_rot);
    let saw_shake_bg = Arc::clone(&saw_shake_reg);
    let saw_esc_bg = Arc::clone(&saw_esc_rot);

    let esc_registered = Arc::new(AtomicBool::new(false));
    let esc_registered_bg = Arc::clone(&esc_registered);

    let srv = MockRpcServer::spawn(0x5b02, move |req| match req {
        NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
            epoch: EpochId(500),
            circulating_supply: Amount::from_credits(1_000).unwrap(),
            total_burned: Amount::ZERO,
            finalized_tx_count: 10,
            state_root: Hash32::from_bytes([0x11; 32]),
            validator_address: Address::ZERO,
        },
        NodeRpcRequest::GetKeyRecord { account } => NodeRpcResponse::KeyRecordInfo {
            account,
            record: (account == esc_addr && esc_registered_bg.load(Ordering::SeqCst))
                .then_some(esc_record),
        },
        NodeRpcRequest::RegisterEscapeKey(wire) => {
            if wire.escape_root == esc_shake_root && wire.escape_signed_only {
                saw_shake_bg.store(true, Ordering::SeqCst);
                esc_registered_bg.store(true, Ordering::SeqCst);
            }
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: wire.tx_id,
                amount: Amount::ZERO,
                new_state_root: Hash32::from_bytes([0x22; 32]),
                message: "escape key registered".into(),
            }
        }
        NodeRpcRequest::RotateAccountKey(wire) => {
            assert_eq!(wire.new_pubkey.scheme, SignatureScheme::SlhDsa256s);
            if wire.account == esc_addr {
                saw_esc_bg.store(true, Ordering::SeqCst);
            } else {
                saw_slh_bg.store(true, Ordering::SeqCst);
            }
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: Hash32::from_bytes([0x33; 32]),
                amount: Amount::ZERO,
                new_state_root: Hash32::from_bytes([0x44; 32]),
                message: "rotated to SLH-DSA-256s".into(),
            }
        }
        other => NodeRpcResponse::Error(format!("unexpected RPC: {other:?}")),
    });

    let node_str = srv.addr.to_string();

    // 1. `rotate-key --scheme slh-dsa-256s`
    let rot_out = run_cli(
        &[
            "rotate-key",
            "--devnet",
            "--node",
            &node_str,
            "--wallet",
            old_path.to_str().unwrap(),
            "--new-wallet",
            new_path.to_str().unwrap(),
            "--scheme",
            "slh-dsa-256s",
        ],
        None,
    );
    assert!(
        rot_out.status.success(),
        "rotate-key --scheme slh-dsa-256s failed: {}",
        String::from_utf8_lossy(&rot_out.stderr)
    );
    assert!(saw_slh_rot.load(Ordering::SeqCst));
    let binding = load_any_rotated_account_binding(&new_path).expect("saved .accountbinding");
    assert_eq!(binding.active_scheme, SignatureScheme::SlhDsa256s);

    // 2. `register-escape-key --shake256 --escape-only`
    let reg_out = run_cli(
        &[
            "register-escape-key",
            "--devnet",
            "--node",
            &node_str,
            "--wallet",
            esc_path.to_str().unwrap(),
            "--shake256",
            "--escape-only",
        ],
        None,
    );
    assert!(
        reg_out.status.success(),
        "register-escape-key --shake256 failed: {}",
        String::from_utf8_lossy(&reg_out.stderr)
    );
    assert!(saw_shake_reg.load(Ordering::SeqCst));

    // 3. `rotate-key --use-escape` on the `--escape-only` account
    let esc_out = run_cli(
        &[
            "rotate-key",
            "--devnet",
            "--node",
            &node_str,
            "--wallet",
            esc_path.to_str().unwrap(),
            "--new-wallet",
            new_path.to_str().unwrap(),
            "--use-escape",
            "--scheme",
            "slh-dsa-256s",
        ],
        None,
    );
    assert!(
        esc_out.status.success(),
        "rotate-key --use-escape failed: {}",
        String::from_utf8_lossy(&esc_out.stderr)
    );
    assert!(saw_esc_rot.load(Ordering::SeqCst));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_routes_stateless_guardian_light_sync_birthday_stealth_v4_reannounce_consolidate_and_practice()
 {
    let dir = temp_dir("ux_routes");
    let wallet_path = dir.join("user.wallet");
    let wf = WalletFile::new(wallet_path.clone());
    let master = xcr_sdk::new_master_seed();
    save_wallet_seed(&wf, &master).unwrap();

    // 1. `"practice"` -> `"testnet"` normalization produces identical account address!
    let practice_out = run_cli(
        &[
            "check-seed",
            "--network",
            "practice",
            "--wallet",
            wallet_path.to_str().unwrap(),
        ],
        None,
    );
    let testnet_out = run_cli(
        &[
            "check-seed",
            "--testnet",
            "--wallet",
            wallet_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        practice_out.status.success() && testnet_out.status.success(),
        "practice/testnet check-seed failed:\n{}\n{}",
        String::from_utf8_lossy(&practice_out.stderr),
        String::from_utf8_lossy(&testnet_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&practice_out.stdout),
        String::from_utf8_lossy(&testnet_out.stdout),
        "`--network practice` and `--testnet` must resolve identically"
    );

    // 2. `set-birthday-epoch` write + read-back
    let set_bd = run_cli(
        &[
            "set-birthday-epoch",
            "--devnet",
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--birthday-epoch",
            "123456",
            "--start-index",
            "42",
        ],
        None,
    );
    assert!(
        set_bd.status.success(),
        "set-birthday-epoch failed: {}",
        String::from_utf8_lossy(&set_bd.stderr)
    );
    let get_bd = run_cli(
        &[
            "set-birthday-epoch",
            "--devnet",
            "--wallet",
            wallet_path.to_str().unwrap(),
        ],
        None,
    );
    let get_bd_out = String::from_utf8_lossy(&get_bd.stdout);
    assert!(get_bd.status.success());
    assert!(get_bd_out.contains("Birthday Epoch    : 123456"));
    assert!(get_bd_out.contains("Start Note Cursor : 42"));

    // 3. `stealth-address --v4`
    let v4_out = run_cli(
        &[
            "stealth-address",
            "--devnet",
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--v4",
        ],
        None,
    );
    let v4_stdout = String::from_utf8_lossy(&v4_out.stdout);
    assert!(
        v4_out.status.success(),
        "stealth-address --v4 failed: {}",
        String::from_utf8_lossy(&v4_out.stderr)
    );
    assert!(v4_stdout.contains("ML-KEM-1024 + SHAKE256 + SLH-DSA-256s"));
    assert!(v4_stdout.contains("address/private:"));

    // Live mock RPC node covering stateless guardian, light-sync, reannounce-stealth, consolidate-pool:
    let saw_guardian_reg = Arc::new(AtomicBool::new(false));
    let saw_light_sync_req = Arc::new(AtomicBool::new(false));
    let saw_reannounce = Arc::new(AtomicBool::new(false));
    let saw_guardian_bg = Arc::clone(&saw_guardian_reg);
    let saw_light_bg = Arc::clone(&saw_light_sync_req);
    let saw_reannounce_bg = Arc::clone(&saw_reannounce);

    let empty_pool_root =
        xcr_stark_circuits::pool::digest_bytes(&xcr_stark_circuits::pool::NoteTree::new().root());
    let srv = MockRpcServer::spawn(0x5b03, move |req| match req {
        NodeRpcRequest::GetGuardianKey { owner } => {
            NodeRpcResponse::GuardianKeyRecord(GuardianKeyWire {
                owner,
                registered: false,
                generation: 0,
                root: Hash32::ZERO,
                active_from_unix: 0,
                previous_root: Hash32::ZERO,
            })
        }
        NodeRpcRequest::RegisterGuardianKey(wire) => {
            saw_guardian_bg.store(true, Ordering::SeqCst);
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: wire.tx_id,
                amount: Amount::ZERO,
                new_state_root: Hash32::from_bytes([0x55; 32]),
                message: "stateless SLH-DSA-256s guardian registered".into(),
            }
        }
        NodeRpcRequest::GetRecursiveCheckpoint {
            from_epoch,
            to_epoch,
        } => {
            if from_epoch == 100 && to_epoch == Some(500) {
                saw_light_bg.store(true, Ordering::SeqCst);
            }
            NodeRpcResponse::RecursiveCheckpoint {
                found: false,
                proof_suite_id: 0x04,
                from_epoch,
                to_epoch: to_epoch.unwrap_or(from_epoch),
                state_root: Hash32::ZERO,
                committee_root: Hash32::ZERO,
                checkpoint_bytes: Vec::new(),
            }
        }
        NodeRpcRequest::AnnounceStealthOutputV3 { .. } => {
            saw_reannounce_bg.store(true, Ordering::SeqCst);
            NodeRpcResponse::AckStealthAnnounce
        }
        NodeRpcRequest::GetPqPoolCompactHeaders { start_index, .. } => {
            NodeRpcResponse::PqPoolCompactHeaders {
                total_notes: 0,
                start_index,
                headers: Vec::new(),
            }
        }
        NodeRpcRequest::GetPqPoolNotes { start_index } => NodeRpcResponse::PqPoolNotes {
            total_notes: 0,
            start_index,
            root: empty_pool_root,
            pool_balance: Amount::ZERO,
            notes: Vec::new(),
        },
        other => NodeRpcResponse::Error(format!("unexpected RPC: {other:?}")),
    });

    let node_str = srv.addr.to_string();

    // 4. `guardian register --stateless`
    let guard_out = run_cli(
        &[
            "guardian",
            "register",
            "--devnet",
            "--node",
            &node_str,
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--stateless",
        ],
        None,
    );
    assert!(
        guard_out.status.success(),
        "guardian register --stateless failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&guard_out.stdout),
        String::from_utf8_lossy(&guard_out.stderr)
    );
    assert!(saw_guardian_reg.load(Ordering::SeqCst));

    // 5. `light-sync` Suite-0x04 CLI arg parsing & RPC dispatch
    let comm_root = "aa".repeat(32);
    let ls_out = run_cli(
        &[
            "light-sync",
            "--devnet",
            "--node",
            &node_str,
            "--from-epoch",
            "100",
            "--to-epoch",
            "500",
            "--committee-root",
            &comm_root,
        ],
        None,
    );
    // Mock server returns `found: false`, so CLI cleanly exits 1 AFTER sending the exact
    // `GetRecursiveCheckpoint { from_epoch: 100, to_epoch: Some(500) }` RPC!
    assert!(
        saw_light_sync_req.load(Ordering::SeqCst),
        "light-sync did not send expected GetRecursiveCheckpoint; stderr:\n{}",
        String::from_utf8_lossy(&ls_out.stderr)
    );

    // 6. `reannounce-stealth`
    let recipient_kp = xcr_sdk::stealth_keypair(&[0x42; 32]);
    let (stealth_output, _) =
        xcr_crypto::derive_stealth_output(&recipient_kp.meta_address(), &[0x24; 32])
            .expect("derive V3 stealth output");
    let out_hex = xcr_sdk::hex_encode(&stealth_output.to_bytes());
    let reann_out = run_cli(
        &[
            "reannounce-stealth",
            "--devnet",
            "--node",
            &node_str,
            "--output-hex",
            &out_hex,
        ],
        None,
    );
    assert!(
        reann_out.status.success(),
        "reannounce-stealth failed: {}",
        String::from_utf8_lossy(&reann_out.stderr)
    );
    assert!(saw_reannounce.load(Ordering::SeqCst));

    // 7. `consolidate-pool`
    let cons_out = run_cli(
        &[
            "consolidate-pool",
            "--devnet",
            "--node",
            &node_str,
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--target-notes",
            "2",
            "--batch-size",
            "4",
        ],
        None,
    );
    assert!(
        cons_out.status.success(),
        "consolidate-pool failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&cons_out.stdout),
        String::from_utf8_lossy(&cons_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&cons_out.stdout)
            .contains("Batched Shielded Pool Consolidation Complete")
    );

    let _ = fs::remove_dir_all(&dir);
}
