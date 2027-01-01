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

//! Guardian key rotation end to end on a real daemon process.
//! The test drives the same `xcr_cli::guardian` code Credits Desktop and Credits Mobile call.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use xcr_cli::WalletFile;
use xcr_cli::guardian::{GuardianAction, GuardianStatus, GuardianView, authorize_vault_recovery};
use xcr_cli::payments::PaymentsCtx;
use xcr_cli::{cli_init_wallet, cli_shutdown_daemon};
use xcr_node::run_node_daemon;
use xcr_p2p::{GuardianRegistrationWire, NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_sdk::guardian_keys::{
    DeviceGuardianKey, GUARDIAN_ROTATION_DELAY_SECS, guardian_register_digest,
    verify_guardian_authorization,
};
const CHILD_DAEMON_ENV: &str = "XCR_TEST_GUARDIAN_DAEMON_DATADIR";

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = cli_shutdown_daemon(self.addr);
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Runs the daemon when this test binary was started as the child for a test.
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
    // The client side of this test signs for the devnet the daemon runs.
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
    let dir = env::temp_dir().join(format!("xcr_gd_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn ctx(seed: [u8; 32], node: SocketAddr, dir: &Path, now_unix: u64) -> PaymentsCtx<'_> {
    PaymentsCtx {
        seed: Some(seed),
        node,
        dir,
        network: "practice",
        now_unix,
    }
}

#[test]
fn restored_wallet_registers_a_fresh_guardian_key_and_signs_again() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("guardian");
    let d = spawn_daemon(
        "restored_wallet_registers_a_fresh_guardian_key_and_signs_again",
        &dir,
    );
    let node = d.addr;
    let seed = [0xC4; 32];
    let (owner, _) = cli_init_wallet(&WalletFile::new(dir.join("w.wallet")), seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let seed = xcr_cli::cli_keys_seed(&seed);
    let (laptop, restored) = (dir.join("laptop"), dir.join("restored-phone"));
    let t = now();

    // 1. Legacy 1,024-leaf WOTS+ path (`GuardianAction::RegisterLegacyWots`): in force at once
    //    with `signatures_left == 1_024`, refuses signing on a restored device without counter.
    let mut lv = GuardianView::default();
    xcr_cli::guardian::run(
        GuardianAction::Refresh,
        &ctx(seed, node, &laptop, t),
        &mut lv,
    )
    .unwrap();
    assert_eq!(lv.status, GuardianStatus::NoneRegistered);
    xcr_cli::guardian::run(
        GuardianAction::RegisterLegacyWots,
        &ctx(seed, node, &laptop, t),
        &mut lv,
    )
    .unwrap();
    assert!(matches!(
        lv.status,
        GuardianStatus::Ready {
            generation: 1,
            signatures_left: 1_024
        }
    ));
    let sig = authorize_vault_recovery(&ctx(seed, node, &laptop, t), b"recover vault #1").unwrap();
    let record = lv.record.unwrap();
    assert!(verify_guardian_authorization(
        &record,
        t,
        b"recover vault #1",
        &sig
    ));

    // The same 24 words restored on a phone: no counter, so it refuses to sign with the
    // laptop's key rather than risk reusing a one-time key.
    let mut rv = GuardianView::default();
    let phone = ctx(seed, node, &restored, t);
    xcr_cli::guardian::run(GuardianAction::Refresh, &phone, &mut rv).unwrap();
    assert_eq!(rv.status, GuardianStatus::NotOnThisDevice { generation: 1 });
    assert!(authorize_vault_recovery(&phone, b"recover vault #2").is_err());

    // Someone holding only the laptop's guardian key can't register a replacement.
    let thief = DeviceGuardianKey::create(&[0x66; 32], &owner, 2);
    let start = t + GUARDIAN_ROTATION_DELAY_SECS;
    let tx_id = guardian_register_digest(&xcr_cli::cli_chain(), &owner, 2, &thief.root, start);
    let forged_sig =
        authorize_vault_recovery(&ctx(seed, node, &laptop, t), tx_id.as_bytes()).unwrap();
    let forged = rpc_call(
        node,
        &NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
            tx_id,
            owner,
            owner_pubkey: thief.public_key(),
            generation: 2,
            new_root: thief.root,
            active_from_unix: start,
            sig: forged_sig.to_bytes(),
        }),
        std::time::Duration::from_secs(8),
    )
    .unwrap();
    assert!(
        matches!(
            forged,
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
        ),
        "{forged:?}"
    );

    // 2. The phone registers a fresh per-device WOTS+ guardian (`GuardianAction::RegisterLegacyWots`)
    //    signed by the account key. It waits a day; the laptop sees a key it didn't make waiting
    //    (`WaitingFromElsewhere`), and its own Gen-1 WOTS+ key still signs meanwhile.
    xcr_cli::guardian::run(GuardianAction::RegisterLegacyWots, &phone, &mut rv).unwrap();
    let GuardianStatus::WaitingForThisDevice {
        generation: 2,
        active_from_unix,
    } = rv.status
    else {
        panic!("{:?}", rv.status)
    };
    assert!(active_from_unix.abs_diff(start) < 60);
    xcr_cli::guardian::run(
        GuardianAction::Refresh,
        &ctx(seed, node, &laptop, t),
        &mut lv,
    )
    .unwrap();
    assert!(matches!(
        lv.status,
        GuardianStatus::WaitingFromElsewhere { generation: 2, .. }
    ));
    let record = rv.record.unwrap();
    let old = authorize_vault_recovery(&ctx(seed, node, &laptop, t), b"recover vault #3").unwrap();
    assert!(verify_guardian_authorization(
        &record,
        t,
        b"recover vault #3",
        &old
    ));

    // A day later the phone's Gen-2 WOTS+ key is in force and signs; the laptop's retired Gen-1
    // WOTS+ key no longer counts.
    let later = active_from_unix + 1;
    let phone_later = ctx(seed, node, &restored, later);
    xcr_cli::guardian::run(GuardianAction::Refresh, &phone_later, &mut rv).unwrap();
    assert!(matches!(
        rv.status,
        GuardianStatus::Ready {
            generation: 2,
            signatures_left: 1_024,
        }
    ));
    let gen2_sig = authorize_vault_recovery(&phone_later, b"recover vault #4").unwrap();
    assert!(verify_guardian_authorization(
        &record,
        later,
        b"recover vault #4",
        &gen2_sig
    ));
    assert!(!verify_guardian_authorization(
        &record,
        later,
        b"recover vault #3",
        &old
    ));

    // 3. Default stateless PQ `SLH-DSA-256s` guardian (`C-30a`, unlimited `signatures_left ==
    //    u32::MAX`) + proactive zero-gap rotation at live wall-clock `t`: because stateless PQ
    //    guardian keys are derived deterministically from the wallet seed, BOTH devices recognize
    //    Gen 1 (`Ready`) and Gen 2 (`WaitingForThisDevice` during the 24h overlap, then `Ready`)!
    let seed2_raw = [0xC5; 32];
    let _ = cli_init_wallet(&WalletFile::new(dir.join("w2.wallet")), seed2_raw, node).unwrap();
    let seed2 = xcr_cli::cli_keys_seed(&seed2_raw);
    let (laptop2, phone2) = (dir.join("laptop2"), dir.join("phone2"));
    let t2 = now();
    let mut pv2 = GuardianView::default();
    let mut lv2 = GuardianView::default();
    let phone2_ctx = ctx(seed2, node, &phone2, t2);
    xcr_cli::guardian::run(GuardianAction::RegisterFresh, &phone2_ctx, &mut pv2).unwrap();
    assert!(matches!(
        pv2.status,
        GuardianStatus::Ready {
            generation: 1,
            signatures_left: u32::MAX,
        }
    ));
    let slh_gen1_record = pv2.record.unwrap();
    let slh_gen1_sig = authorize_vault_recovery(&phone2_ctx, b"recover vault #5").unwrap();
    assert!(verify_guardian_authorization(
        &slh_gen1_record,
        t2,
        b"recover vault #5",
        &slh_gen1_sig
    ));

    // Proactive zero-gap rotation while `Ready`: Gen 2 waits 24h on BOTH devices while Gen 1
    // continues signing seamlessly during the overlap window!
    xcr_cli::guardian::run(GuardianAction::RotateProactive, &phone2_ctx, &mut pv2).unwrap();
    let GuardianStatus::WaitingForThisDevice {
        generation: 2,
        active_from_unix: slh_active_from,
    } = pv2.status
    else {
        panic!("{:?}", pv2.status)
    };
    xcr_cli::guardian::run(
        GuardianAction::Refresh,
        &ctx(seed2, node, &laptop2, t2),
        &mut lv2,
    )
    .unwrap();
    assert!(matches!(
        lv2.status,
        GuardianStatus::WaitingForThisDevice { generation: 2, .. }
    ));
    let slh_gen2_record = pv2.record.unwrap();
    let after_slh = slh_active_from + 1;
    let phone2_after = ctx(seed2, node, &phone2, after_slh);
    xcr_cli::guardian::run(GuardianAction::Refresh, &phone2_after, &mut pv2).unwrap();
    assert!(matches!(
        pv2.status,
        GuardianStatus::Ready {
            generation: 2,
            signatures_left: u32::MAX,
        }
    ));
    let slh_gen2_sig = authorize_vault_recovery(&phone2_after, b"recover vault #6").unwrap();
    assert!(verify_guardian_authorization(
        &slh_gen2_record,
        after_slh,
        b"recover vault #6",
        &slh_gen2_sig
    ));
    assert!(!verify_guardian_authorization(
        &slh_gen2_record,
        after_slh,
        b"recover vault #5",
        &slh_gen1_sig
    ));
}
