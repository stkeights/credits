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

//! Isolated integration test for `RC-CORE-3-02` (`DA-C4-08`): verifies that unlocking a
//! duress-PIN wallet through `WalletVault::unlock()` / `WalletContext` arms `silent_sos` using
//! explicit `self.network` (`SidecarKind::SosKit`) and fires an authenticated Silent SOS alert to
//! enrolled guardians on SOS-covered Stage-2 requests, while unlocking the primary passphrase
//! disarms `silent_sos`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use xcr_crypto::{StealthOutput, open_stealth_memo};
use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::ZeroizingPassphrase;
use xcr_sdk::silent_sos::{SosMessage, SosReason, sos_courier_seed, sos_vault_tag};
use xcr_wallet::duress_pin::set_duress_pin;
use xcr_wallet::silent_sos::{disarm, enrol_guardian, finish_background};
use xcr_wallet::stage2::cli_swap_stableswap;
use xcr_wallet::{
    SidecarKind, WalletFile, WalletVault, cli_encrypt_wallet_file, cli_network, save_wallet_seed,
};

fn fresh_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "xcr_wallet_sos_ctx_{label}_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn rc_core_3_02_wallet_vault_unlock_arms_silent_sos_and_fires_alert_on_stage2_request() {
    let dir = fresh_temp_dir("stage2_sos");
    let wallet_path = dir.join("duress_stage2.wallet");
    let primary_pw = "primary-stage2-pass-2027";
    let decoy_pin = "42429999";
    let net = cli_network();

    // 1. Create a paired wallet with a real passphrase and a duress PIN.
    save_wallet_seed(&WalletFile::new(&wallet_path), &[0x51u8; 32]).unwrap();
    cli_encrypt_wallet_file(&WalletFile::new(&wallet_path), primary_pw).unwrap();
    let decoy_master = set_duress_pin(&wallet_path, primary_pw, decoy_pin, None).unwrap();
    let decoy_net_seed = xcr_sdk::wallet_keys::network_seed_zeroizing(&decoy_master, net);
    let decoy_addr = xcr_sdk::account_keypair(decoy_net_seed.as_bytes()).address();
    let courier_addr =
        xcr_sdk::account_keypair(&sos_courier_seed(decoy_net_seed.as_bytes())).address();

    // 2. Enroll a guardian into the explicit-network `SidecarKind::SosKit` file beside the wallet.
    let guardian_kp = xcr_sdk::stealth_keypair(&[0x91u8; 32]);
    let kit_path = SidecarKind::SosKit.path_for(&wallet_path, net);
    let enrolment = enrol_guardian(
        &kit_path,
        decoy_net_seed.as_bytes(),
        &guardian_kp.meta_address(),
        "GuardianOne",
        "Owner",
        1,
        2,
        1_850_000_000,
    )
    .expect("enrol_guardian must succeed");

    // Start from a provably disarmed state so ONLY `WalletVault::unlock()` can arm `silent_sos`.
    disarm();

    // 3. Spin up a loopback mock node serving Stage-2 `SwapStableSwap` plus the SOS carrier
    //    `GetAccount` + `SubmitBulletproofFastPay` + `AnnounceStealthOutputV3`.
    let mut ep = DatagramEndpoint::bind_loopback(0xc853, Duration::from_millis(50)).unwrap();
    let node_addr = ep.local_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let swaps_seen = Arc::new(AtomicUsize::new(0));
    let swaps_bg = Arc::clone(&swaps_seen);
    let sos_fastpays = Arc::new(AtomicUsize::new(0));
    let sos_fastpays_bg = Arc::clone(&sos_fastpays);
    let announced = Arc::new(Mutex::new(Vec::<(StealthOutput, Vec<u8>)>::new()));
    let announced_bg = Arc::clone(&announced);

    let srv = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((src, pkt)) = ep.recv_packet() else {
                continue;
            };
            let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                continue;
            };
            let resp = match req {
                NodeRpcRequest::SwapStableSwap { tx_id, .. } => {
                    swaps_bg.fetch_add(1, Ordering::SeqCst);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: tx_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "swap ok".into(),
                    }
                }
                NodeRpcRequest::GetAccount { address } => {
                    let balance = if address == courier_addr || address == decoy_addr {
                        Amount::from_credits(10).unwrap()
                    } else {
                        Amount::ZERO
                    };
                    NodeRpcResponse::AccountInfo {
                        found: true,
                        balance,
                        nonce: 0,
                        daily_limit: Amount::from_credits(1_000).unwrap(),
                    }
                }
                NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                    epoch: xcr_primitives::EpochId(0),
                    circulating_supply: Amount::from_credits(1_000).unwrap(),
                    total_burned: Amount::ZERO,
                    finalized_tx_count: 0,
                    state_root: Hash32::ZERO,
                    validator_address: xcr_primitives::Address::ZERO,
                },
                NodeRpcRequest::SubmitBulletproofFastPay { tx, .. } => {
                    sos_fastpays_bg.fetch_add(1, Ordering::SeqCst);
                    NodeRpcResponse::FastPayReceipt {
                        accepted: true,
                        tx_id: tx.id,
                        finality_latency_ms: 10,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "sos carrier settled".into(),
                    }
                }
                NodeRpcRequest::AnnounceStealthOutputV3 {
                    output_bytes,
                    encrypted_memo,
                } => {
                    let out = StealthOutput::from_bytes(&output_bytes)
                        .expect("valid V3 stealth output bytes");
                    announced_bg.lock().unwrap().push((out, encrypted_memo));
                    NodeRpcResponse::AckStealthAnnounce
                }
                other => panic!("unexpected RPC in rc_core_3_02 test: {other:?}"),
            };
            let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
        }
    });

    // 4. Execute an SOS-covered Stage-2 request (`SwapStableSwap`) through `WalletContext` under
    //    the duress PIN (which unlocks via `WalletVault::unlock()` — NOT `load_wallet_seed*`).
    let decoy_wf = WalletFile::with_passphrase(&wallet_path, ZeroizingPassphrase::from(decoy_pin));
    let swap_resp = cli_swap_stableswap(
        &decoy_wf,
        Hash32::from_bytes([0xAA; 32]),
        true,
        50_000,
        1,
        Amount::from_bits(MIN_BASE_FEE_BITS),
        [0x19; 16],
        node_addr,
    )
    .expect("Stage-2 SwapStableSwap under duress PIN must succeed");
    assert!(matches!(
        swap_resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // Wait for the background Silent SOS carrier payment to finish and verify the guardian can
    // decrypt and authenticate the exact `SosMessage` from the announced stealth memo!
    finish_background();
    assert_eq!(swaps_seen.load(Ordering::SeqCst), 1);
    assert_eq!(
        sos_fastpays.load(Ordering::SeqCst),
        1,
        "RC-CORE-3-02: WalletVault::unlock() under duress PIN MUST arm silent_sos and fire SOS alert"
    );

    let captured = announced.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    let (out, sealed_memo) = &captured[0];
    let (_, memo_key) = guardian_kp
        .scan_and_open_with_memo_key(out)
        .expect("guardian must recognize SOS stealth output");
    let memo_text =
        open_stealth_memo(&memo_key, sealed_memo).expect("guardian must decrypt SOS stealth memo");
    let msg = SosMessage::from_memo(&memo_text, &enrolment.guardian.key)
        .expect("SOS memo must authenticate under guardian shared key");
    assert_eq!(msg.vault_tag, sos_vault_tag(&decoy_addr));
    assert_eq!(msg.reason, SosReason::Transfer);

    // 5. Unlocking the REAL primary passphrase via `WalletVault::unlock()` MUST disarm `silent_sos`
    //    so subsequent Stage-2 requests under the real wallet never fire false SOS alerts!
    let primary_wf =
        WalletFile::with_passphrase(&wallet_path, ZeroizingPassphrase::from(primary_pw));
    let _primary_sess = WalletVault::new(primary_wf.clone(), net).unlock().unwrap();
    let primary_resp = cli_swap_stableswap(
        &primary_wf,
        Hash32::from_bytes([0xBB; 32]),
        false,
        50_000,
        1,
        Amount::from_bits(MIN_BASE_FEE_BITS),
        [0x2A; 16],
        node_addr,
    )
    .expect("Stage-2 SwapStableSwap under primary passphrase must succeed");
    assert!(matches!(
        primary_resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));
    finish_background();
    assert_eq!(swaps_seen.load(Ordering::SeqCst), 2);
    assert_eq!(
        sos_fastpays.load(Ordering::SeqCst),
        1,
        "primary WalletVault::unlock() must disarm silent_sos"
    );

    disarm();
    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}
