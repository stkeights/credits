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

//! End-to-end integration tests proving:
//! 1. Rotated `SLH-DSA-256s` (`0x07`) account signing + consensus `weight_scaled_fee` across
//!    migrated `xcr-wallet` modules (`pools`, `trading`, `tokens`, `htlc`, `polls`, `credscript`,
//!    `bundles`, `lanes`, `burn_receipts`, `subscriptions`, `vault`).
//! 2. Type-enforced `SlotRole::Decoy` isolation across `bundles`, `guardian`, `key_change`, and
//!    `WalletVault` / `WalletSession` so duress PINs NEVER read or overwrite primary sidecars.
//! 3. `WalletVault::open_untrusted_bytes` DoS work-factor rejection and exhaustive
//!    `SidecarKind::ALL` cleanup via `wipe_all_sidecars`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use xcr_consensus::NetworkProfile;
use xcr_contracts::credscript::CredScript;
use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_p2p::{ChannelTag, DatagramEndpoint, GuardianKeyWire, NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{
    RotatedAccountBinding, ZeroizingPassphrase, account_keypair_for_scheme, seal_paired_wallet,
};
use xcr_state_transition::consensus_dispatch::weight_scaled_fee;
use xcr_wallet::duress_pin::set_duress_pin;
use xcr_wallet::guardian::cli_register_stateless_guardian;
use xcr_wallet::key_change::save_rotated_account_binding;
use xcr_wallet::vault::cli_vault_deposit;
use xcr_wallet::{
    SidecarKind, SidecarScope, WalletFile, WalletVault, cli_burn_with_receipt, cli_create_poll,
    cli_create_recurring_mandate, cli_encrypt_wallet_file, cli_execute_bundle, cli_htlc_lock,
    cli_issue_token, cli_keys_seed, cli_lane_advance, cli_lock_script_vault, cli_network,
    cli_place_order, cli_pool_liquidity, open_untrusted_wallet_bytes_checked, save_wallet_seed,
};

fn fresh_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "xcr_wallet_e2e_{label}_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn rotated_slh_dsa_256s_signs_across_wallet_modules_with_weight_scaled_fees() {
    let dir = fresh_temp_dir("rotated_slh");
    let wallet_path = dir.join("rotated.wallet");
    let wf = WalletFile::new(&wallet_path);

    let master_seed = [0x42u8; 32];
    save_wallet_seed(&wf, &master_seed).unwrap();
    let net_seed = cli_keys_seed(&master_seed);
    let genesis_addr = xcr_sdk::account_keypair(&net_seed).address();

    // Rotate primary account to stateless SLH-DSA-256s (`0x07`, generation 1).
    let rotated_kp = account_keypair_for_scheme(&net_seed, SignatureScheme::SlhDsa256s).unwrap();
    let expected_pk = rotated_kp.public_key();
    assert_eq!(expected_pk.scheme, SignatureScheme::SlhDsa256s);
    assert_ne!(expected_pk.to_address(), genesis_addr);

    let binding = RotatedAccountBinding {
        account_address: genesis_addr,
        active_scheme: SignatureScheme::SlhDsa256s,
        generation: 1,
    };
    save_rotated_account_binding(&wallet_path, &binding).unwrap();

    // Spin up a loopback mock node verifying EVERY incoming RPC uses:
    // - `address == genesis_addr`
    // - `pubkey == expected_pk` (`SlhDsa256s`)
    // - `signature_bytes.len() > 20_000`
    // - `fee >= weight_scaled_fee(&req, MIN_BASE_FEE_BITS)`
    let mut ep = DatagramEndpoint::bind_loopback(0xc811, Duration::from_millis(50)).unwrap();
    let node_addr = ep.local_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let checked_count = Arc::new(AtomicUsize::new(0));
    let checked_bg = Arc::clone(&checked_count);

    let srv = std::thread::spawn(move || {
        let assert_rotated = |label: &str,
                              addr: Address,
                              pk: PublicKey,
                              fee: Amount,
                              sig: &[u8],
                              req: &NodeRpcRequest| {
            assert_eq!(addr, genesis_addr, "{label}: must preserve genesis address");
            assert_eq!(
                pk, expected_pk,
                "{label}: must sign with rotated SLH-DSA-256s key"
            );
            assert!(
                sig.len() > 20_000,
                "{label}: expected >20KB SLH-DSA-256s sig, got {} bytes",
                sig.len()
            );
            let min_needed = weight_scaled_fee(req, MIN_BASE_FEE_BITS);
            assert!(
                fee >= min_needed,
                "{label}: fee {} < weight_scaled_fee {}",
                fee.bits(),
                min_needed.bits()
            );
        };

        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((src, pkt)) = ep.recv_packet() else {
                continue;
            };
            let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                continue;
            };
            let resp = match &req {
                NodeRpcRequest::PoolLiquidity {
                    tx_id,
                    provider,
                    provider_pubkey,
                    fee,
                    signature_bytes,
                    ..
                } => {
                    assert_rotated(
                        "PoolLiquidity",
                        *provider,
                        *provider_pubkey,
                        *fee,
                        signature_bytes,
                        &req,
                    );
                    checked_bg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *tx_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "ok".into(),
                    }
                }
                NodeRpcRequest::PlaceOrder {
                    order_id,
                    maker,
                    maker_pubkey,
                    fee,
                    signature_bytes,
                    ..
                } => {
                    assert_rotated(
                        "PlaceOrder",
                        *maker,
                        *maker_pubkey,
                        *fee,
                        signature_bytes,
                        &req,
                    );
                    checked_bg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *order_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "ok".into(),
                    }
                }
                NodeRpcRequest::IssueToken {
                    asset_id,
                    issuer,
                    issuer_pubkey,
                    fee,
                    signature_bytes,
                    ..
                } => {
                    assert_rotated(
                        "IssueToken",
                        *issuer,
                        *issuer_pubkey,
                        *fee,
                        signature_bytes,
                        &req,
                    );
                    checked_bg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *asset_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "ok".into(),
                    }
                }
                NodeRpcRequest::LockHtlc {
                    escrow_id,
                    sender,
                    sender_pubkey,
                    fee,
                    signature_bytes,
                    ..
                } => {
                    assert_rotated(
                        "LockHtlc",
                        *sender,
                        *sender_pubkey,
                        *fee,
                        signature_bytes,
                        &req,
                    );
                    checked_bg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *escrow_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "ok".into(),
                    }
                }
                NodeRpcRequest::PollAction {
                    tx_id,
                    actor,
                    actor_pubkey,
                    signature_bytes,
                    ..
                } => {
                    assert_eq!(
                        *actor, genesis_addr,
                        "PollAction: must preserve genesis address"
                    );
                    assert_eq!(
                        *actor_pubkey, expected_pk,
                        "PollAction: must sign with rotated SLH-DSA-256s key"
                    );
                    assert!(
                        signature_bytes.len() > 20_000,
                        "PollAction: expected >20KB SLH-DSA-256s sig, got {} bytes",
                        signature_bytes.len()
                    );
                    checked_bg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *tx_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "ok".into(),
                    }
                }
                NodeRpcRequest::LockScriptVault {
                    vault_id,
                    depositor,
                    depositor_pubkey,
                    fee,
                    signature_bytes,
                    ..
                } => {
                    assert_rotated(
                        "LockScriptVault",
                        *depositor,
                        *depositor_pubkey,
                        *fee,
                        signature_bytes,
                        &req,
                    );
                    checked_bg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *vault_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "ok".into(),
                    }
                }
                NodeRpcRequest::ExecuteBundle {
                    batch_id,
                    sender,
                    sender_pubkey,
                    fee,
                    signature_bytes,
                    ..
                } => {
                    assert_rotated(
                        "ExecuteBundle",
                        *sender,
                        *sender_pubkey,
                        *fee,
                        signature_bytes,
                        &req,
                    );
                    checked_bg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *batch_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "ok".into(),
                    }
                }
                NodeRpcRequest::LaneAdvance {
                    tx_id,
                    sender,
                    sender_pubkey,
                    fee,
                    signature_bytes,
                    ..
                } => {
                    assert_rotated(
                        "LaneAdvance",
                        *sender,
                        *sender_pubkey,
                        *fee,
                        signature_bytes,
                        &req,
                    );
                    checked_bg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *tx_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "ok".into(),
                    }
                }
                NodeRpcRequest::BurnWithReceipt {
                    burn_id,
                    burner,
                    burner_pubkey,
                    fee,
                    signature_bytes,
                    ..
                } => {
                    assert_rotated(
                        "BurnWithReceipt",
                        *burner,
                        *burner_pubkey,
                        *fee,
                        signature_bytes,
                        &req,
                    );
                    checked_bg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *burn_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "ok".into(),
                    }
                }
                NodeRpcRequest::CreateRecurringMandate {
                    mandate_id,
                    payer,
                    payer_pubkey,
                    fee,
                    signature_bytes,
                    ..
                } => {
                    assert_rotated(
                        "CreateRecurringMandate",
                        *payer,
                        *payer_pubkey,
                        *fee,
                        signature_bytes,
                        &req,
                    );
                    checked_bg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *mandate_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "ok".into(),
                    }
                }
                NodeRpcRequest::VaultDeposit(v) => {
                    assert_rotated("VaultDeposit", v.owner, v.owner_pubkey, v.fee, &v.sig, &req);
                    checked_bg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: v.tx_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "ok".into(),
                    }
                }
                other => panic!("unexpected RPC in rotated_slh test: {other:?}"),
            };
            let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
        }
    });

    let asset_hex = xcr_sdk::hex_encode(&[0x77u8; 32]);
    let hashlock_hex = xcr_sdk::hex_encode(&[0x99u8; 32]);
    let recipient_addr = xcr_crypto::format_payable_address(&Address::from_bytes([0x33u8; 32]));

    // 1. AMM Pool liquidity
    let r = cli_pool_liquidity(
        &wf,
        false,
        &asset_hex,
        Amount::from_credits(10).unwrap(),
        1_000,
        [1; 16],
        node_addr,
    )
    .unwrap();
    assert!(matches!(
        r,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // 2. Order book place order
    let r = cli_place_order(
        &wf, &asset_hex, false, 10, 50_000, false, [2; 16], node_addr,
    )
    .unwrap();
    assert!(matches!(
        r,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // 3. Token issuance
    let r = cli_issue_token(&wf, "SLHT", 1_000_000, [3; 16], node_addr).unwrap();
    assert!(matches!(
        r,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // 4. HTLC lock
    let r = cli_htlc_lock(
        &wf,
        &recipient_addr,
        Amount::from_credits(1).unwrap(),
        &hashlock_hex,
        1_900_000_000,
        [4; 16],
        node_addr,
    )
    .unwrap();
    assert!(matches!(
        r,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // 5. Governance poll creation
    let r = cli_create_poll(
        &wf,
        "Enable SLH",
        "min_relay_fee_bits",
        1_000,
        1_900_000_000,
        [5; 16],
        node_addr,
    )
    .unwrap();
    assert!(matches!(
        r,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // 6. CredScript vault lock
    let script = CredScript::inheritance_vault(expected_pk, expected_pk, 1_900_000_000);
    let r = cli_lock_script_vault(
        &wf,
        &script.to_uri(),
        Amount::from_credits(1).unwrap(),
        [6; 16],
        node_addr,
    )
    .unwrap();
    assert!(matches!(
        r,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // 7. Atomic bundle
    let r = cli_execute_bundle(
        &wf,
        &format!("buy:{asset_hex}:10:50000"),
        Amount::from_credits(2).unwrap(),
        [7; 16],
        node_addr,
    )
    .unwrap();
    assert!(matches!(
        r,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // 8. Lane advance
    let r = cli_lane_advance(&wf, 1, 5, node_addr).unwrap();
    assert!(matches!(
        r,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // 9. Burn with receipt
    let r = cli_burn_with_receipt(&wf, None, 10_000, "burn-test", [9; 16], node_addr).unwrap();
    assert!(matches!(
        r,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // 10. Recurring mandate
    let r = cli_create_recurring_mandate(
        &wf,
        &recipient_addr,
        Amount::from_credits(5).unwrap(),
        86_400,
        1_900_000_000,
        3_600,
        [10; 16],
        node_addr,
    )
    .unwrap();
    assert!(matches!(
        r,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // 11. Vault deposit
    let r =
        cli_vault_deposit(&wf, Amount::from_credits(3).unwrap(), 86_400_000, node_addr).unwrap();
    assert!(matches!(
        r,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
    assert_eq!(
        checked_count.load(Ordering::Relaxed),
        11,
        "all 11 wallet modules must sign with rotated SLH-DSA-256s and weight-scaled fees"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn duress_decoy_session_isolates_bundles_guardian_and_key_change_sidecars() {
    let dir = fresh_temp_dir("duress_isolation");
    let wallet_path = dir.join("duress.wallet");
    let primary_guardian_dir = dir.join("primary_guardians");
    fs::create_dir_all(&primary_guardian_dir).unwrap();
    let sentinel_path = primary_guardian_dir.join("sentinel.keep");
    fs::write(&sentinel_path, b"primary-guardian-state").unwrap();

    // 1. Create encrypted paired wallet + duress PIN.
    let primary_master = [0x11u8; 32];
    save_wallet_seed(&WalletFile::new(&wallet_path), &primary_master).unwrap();
    let primary_pw = "primary-strong-pass-123";
    let decoy_pin = "99998888";
    cli_encrypt_wallet_file(&WalletFile::new(&wallet_path), primary_pw).unwrap();
    let decoy_master = set_duress_pin(&wallet_path, primary_pw, decoy_pin, None).unwrap();

    let primary_net = cli_keys_seed(&primary_master);
    let decoy_net = cli_keys_seed(&decoy_master);
    let primary_addr = xcr_sdk::account_keypair(&primary_net).address();
    let decoy_addr = xcr_sdk::account_keypair(&decoy_net).address();
    assert_ne!(primary_addr, decoy_addr);

    // 2. Persist a primary rotated SLH-DSA-256s `.accountbinding` beside the wallet.
    let primary_binding = RotatedAccountBinding {
        account_address: primary_addr,
        active_scheme: SignatureScheme::SlhDsa256s,
        generation: 2,
    };
    save_rotated_account_binding(&wallet_path, &primary_binding).unwrap();
    let binding_path = xcr_wallet::key_change::account_binding_path(&wallet_path);
    let binding_bytes_before = fs::read(&binding_path).unwrap();

    // 3. Verify `WalletVault` / `WalletSession` under decoy PIN never sees primary binding.
    let decoy_wf = WalletFile::with_passphrase(&wallet_path, ZeroizingPassphrase::from(decoy_pin));
    let vault = WalletVault::new(decoy_wf.clone(), cli_network());
    let decoy_session = vault.unlock().unwrap();
    assert!(decoy_session.is_decoy());
    assert!(decoy_session.scope().is_decoy());
    assert_eq!(decoy_session.active_account().binding.generation, 0);
    assert_eq!(decoy_session.active_account().address, decoy_addr);
    assert_ne!(
        decoy_session.active_account().public_key().scheme,
        SignatureScheme::SlhDsa256s
    );

    // 4. Spin up loopback mock node for `bundles::cli_execute_bundle` and
    //    `guardian::cli_register_stateless_guardian` under decoy PIN.
    let mut ep = DatagramEndpoint::bind_loopback(0xc812, Duration::from_millis(50)).unwrap();
    let node_addr = ep.local_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let saw_bundle = Arc::new(AtomicUsize::new(0));
    let saw_guardian = Arc::new(AtomicUsize::new(0));
    let sb = Arc::clone(&saw_bundle);
    let sg = Arc::clone(&saw_guardian);

    let srv = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((src, pkt)) = ep.recv_packet() else {
                continue;
            };
            let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                continue;
            };
            let resp = match req {
                NodeRpcRequest::ExecuteBundle {
                    batch_id,
                    sender,
                    sender_pubkey,
                    ..
                } => {
                    assert_eq!(sender, decoy_addr, "decoy bundle must use decoy address");
                    assert_ne!(
                        sender_pubkey.scheme,
                        SignatureScheme::SlhDsa256s,
                        "decoy bundle must NOT load primary SLH-DSA-256s .accountbinding"
                    );
                    sb.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: batch_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "decoy bundle ok".into(),
                    }
                }
                NodeRpcRequest::GetGuardianKey { owner } => {
                    assert_eq!(owner, decoy_addr);
                    NodeRpcResponse::GuardianKeyRecord(GuardianKeyWire {
                        owner,
                        registered: false,
                        generation: 0,
                        root: Hash32::ZERO,
                        active_from_unix: 0,
                        previous_root: Hash32::ZERO,
                    })
                }
                NodeRpcRequest::RegisterGuardianKey(reg) => {
                    assert_eq!(
                        reg.owner, decoy_addr,
                        "decoy guardian must register for decoy address"
                    );
                    assert_ne!(
                        reg.owner_pubkey.scheme,
                        SignatureScheme::SlhDsa256s,
                        "decoy guardian must NOT use primary rotated key"
                    );
                    sg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: reg.tx_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "decoy guardian ok".into(),
                    }
                }
                other => panic!("unexpected RPC in duress test: {other:?}"),
            };
            let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
        }
    });

    let asset_hex = xcr_sdk::hex_encode(&[0x55u8; 32]);
    let bundle_resp = cli_execute_bundle(
        &decoy_wf,
        &format!("buy:{asset_hex}:5:10000"),
        Amount::from_credits(2).unwrap(),
        [0x22; 16],
        node_addr,
    )
    .unwrap();
    assert!(matches!(
        bundle_resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    let guard_msg = cli_register_stateless_guardian(
        &decoy_wf,
        &primary_guardian_dir,
        SignatureScheme::SlhDsa256s,
        1_800_000_000,
        node_addr,
    )
    .unwrap();
    assert!(guard_msg.contains("Stateless guardian key"));

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
    assert_eq!(saw_bundle.load(Ordering::Relaxed), 1);
    assert_eq!(saw_guardian.load(Ordering::Relaxed), 1);

    // 5. Primary `.accountbinding` and primary `guardian/` directory MUST be 100% untouched!
    assert_eq!(fs::read(&binding_path).unwrap(), binding_bytes_before);
    let primary_entries: Vec<_> = fs::read_dir(&primary_guardian_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        primary_entries,
        vec!["sentinel.keep".to_owned()],
        "decoy guardian registration MUST NOT create any files inside primary guardian dir"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wallet_vault_untrusted_bytes_rejects_dos_and_wipe_all_sidecars_is_exhaustive() {
    let dir = fresh_temp_dir("vault_untrusted_and_wipe");
    let wallet_path = dir.join("vault.wallet");

    // 1. Valid `XCRENC06` opens cleanly through `open_untrusted_wallet_bytes_checked` and
    //    `WalletVault::open_untrusted_bytes`.
    let seed = [0x6Au8; 32];
    let pw = "untrusted-test-pass";
    let sealed = seal_paired_wallet(&seed, pw).unwrap();
    let opened = open_untrusted_wallet_bytes_checked(&sealed, Some(pw)).unwrap();
    assert_eq!(opened.seed.as_bytes(), &seed);
    let opened2 =
        WalletVault::open_untrusted_bytes(&sealed, Some(pw), NetworkProfile::Mainnet).unwrap();
    assert_eq!(opened2.master_seed(), &seed);

    // 2. Crafted `XCRENC06` with absurd Argon2id `m_cost` (`u32::MAX` KiB) MUST fail closed
    //    without OOMing (KDF parameter ceiling enforced by `open_untrusted_wallet_bytes`).
    let mut dos_blob = sealed;
    dos_blob[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    dos_blob[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(
        WalletVault::open_untrusted_bytes(&dos_blob, Some(pw), NetworkProfile::Mainnet).is_err(),
        "crafted absurd-KDF untrusted wallet blob MUST fail closed"
    );

    // 3. Exhaustive `SidecarKind::ALL` wipe removes EVERY primary sidecar file and directory.
    let vault = WalletVault::from_path(&wallet_path, NetworkProfile::Mainnet);
    for kind in SidecarKind::ALL {
        let p = vault.sidecar_path(&SidecarScope::Primary, *kind);
        if kind.is_directory() {
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("entry.dat"), b"x").unwrap();
        } else {
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&p, b"sidecar-data").unwrap();
        }
        assert!(p.exists(), "expected sidecar {:?} at {}", kind, p.display());
    }

    let removed = vault.wipe_all_sidecars().unwrap();
    assert!(
        removed >= SidecarKind::ALL.len(),
        "expected >= {} sidecars wiped, got {removed}",
        SidecarKind::ALL.len()
    );
    for kind in SidecarKind::ALL {
        let p = vault.sidecar_path(&SidecarScope::Primary, *kind);
        assert!(
            !p.exists(),
            "sidecar {:?} at {} survived wipe_all_sidecars()",
            kind,
            p.display()
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn da_c4_02_tg03_weight_scaled_revocation_fees_hybrid_and_rotated_slh_dsa_256s() {
    use xcr_wallet::family::{FamilyAction, FamilyView};
    use xcr_wallet::payments::{PaymentsAction, PaymentsCtx, PaymentsView};

    let dir = fresh_temp_dir("da_c4_02_tg03");
    let now_unix = 1_850_000_000u64;

    // 1. Direct `build_limited_key_revoke_request` for BOTH Hybrid65 and rotated SLH-DSA-256s:
    let hybrid_seed = [0x21u8; 32];
    let mut hybrid_kp = xcr_sdk::account_keypair(&hybrid_seed);
    let hybrid_owner = hybrid_kp.address();
    let hybrid_grant = xcr_sdk::LimitedKeyGrant::issue_for_account(
        &xcr_wallet::cli_chain(),
        hybrid_owner,
        &mut hybrid_kp,
        Amount::from_credits(50).unwrap(),
        None,
        now_unix + 86_400,
        [0x11; 32],
    )
    .unwrap();
    let hybrid_req = xcr_wallet::build_limited_key_revoke_request(
        &xcr_wallet::cli_chain(),
        &hybrid_grant,
        &mut hybrid_kp,
    );
    let hybrid_min = weight_scaled_fee(&hybrid_req, MIN_BASE_FEE_BITS);
    if let NodeRpcRequest::ExecuteLimitedKey {
        is_revoke,
        fee,
        actor_pubkey,
        ..
    } = &hybrid_req
    {
        assert!(*is_revoke);
        assert_eq!(*actor_pubkey, hybrid_kp.public_key());
        assert!(
            *fee >= hybrid_min,
            "hybrid revoke fee {} < weight_scaled_fee {}",
            fee.bits(),
            hybrid_min.bits()
        );
    } else {
        panic!("expected ExecuteLimitedKey");
    }

    let slh_seed = [0x22u8; 32];
    let slh_owner = xcr_sdk::account_keypair(&slh_seed).address();
    let mut slh_kp = account_keypair_for_scheme(&slh_seed, SignatureScheme::SlhDsa256s).unwrap();
    let slh_grant = xcr_sdk::LimitedKeyGrant::issue_for_account(
        &xcr_wallet::cli_chain(),
        slh_owner,
        &mut slh_kp,
        Amount::from_credits(50).unwrap(),
        None,
        now_unix + 86_400,
        [0x12; 32],
    )
    .unwrap();
    let slh_req = xcr_wallet::build_limited_key_revoke_request(
        &xcr_wallet::cli_chain(),
        &slh_grant,
        &mut slh_kp,
    );
    let slh_min = weight_scaled_fee(&slh_req, MIN_BASE_FEE_BITS);
    assert!(
        slh_min > hybrid_min,
        "rotated SLH-DSA-256s revocation must require higher weight-scaled fee"
    );
    if let NodeRpcRequest::ExecuteLimitedKey {
        is_revoke,
        fee,
        actor_pubkey,
        actor_signature_bytes,
        ..
    } = &slh_req
    {
        assert!(*is_revoke);
        assert_eq!(*actor_pubkey, slh_kp.public_key());
        assert!(actor_signature_bytes.len() > 20_000);
        assert!(
            *fee >= slh_min,
            "SLH-DSA-256s revoke fee {} < weight_scaled_fee {}",
            fee.bits(),
            slh_min.bits()
        );
    } else {
        panic!("expected ExecuteLimitedKey");
    }

    // 2. End-to-end `payments::limited_keys` (`RevokeLimitedKey`) + `family::end` (`FamilyAction::End`)
    //    on a rotated SLH-DSA-256s wallet over loopback mock RPC asserting `fee >= weight_scaled_fee`:
    let wallet_path = dir.join("revoker.wallet");
    let wf = WalletFile::new(&wallet_path);
    save_wallet_seed(&wf, &[0x23u8; 32]).unwrap();
    let net_seed = xcr_wallet::load_wallet_seed(&wf).unwrap();
    let canonical_owner = xcr_sdk::account_keypair(&net_seed).address();
    let active_slh_kp = account_keypair_for_scheme(&net_seed, SignatureScheme::SlhDsa256s).unwrap();
    let active_slh_pk = active_slh_kp.public_key();
    let key_rec = xcr_contracts::key_rotation::KeyRecord {
        generation: 1,
        active_pubkey: active_slh_pk,
        escape_root: None,
        escape_signed_only: false,
    };
    save_rotated_account_binding(
        &wallet_path,
        &RotatedAccountBinding {
            account_address: canonical_owner,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 1,
        },
    )
    .unwrap();
    // Re-load wallet so `active_account_for_seed` picks up the newly saved binding.
    let net_seed = xcr_wallet::load_wallet_seed(&wf).unwrap();

    let mut ep = DatagramEndpoint::bind_loopback(0xc813, Duration::from_millis(50)).unwrap();
    let node_addr = ep.local_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let revokes_seen = Arc::new(AtomicUsize::new(0));
    let revokes_bg = Arc::clone(&revokes_seen);
    let srv = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((src, pkt)) = ep.recv_packet() else {
                continue;
            };
            let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                continue;
            };
            let resp = match &req {
                NodeRpcRequest::GetKeyRecord { account } => NodeRpcResponse::KeyRecordInfo {
                    account: *account,
                    record: (*account == canonical_owner).then_some(key_rec),
                },
                NodeRpcRequest::GetLimitedKeyStates { session_ids } => {
                    NodeRpcResponse::LimitedKeyStates {
                        states: session_ids
                            .iter()
                            .copied()
                            .map(|id| (id, Amount::ZERO, false))
                            .collect(),
                    }
                }
                NodeRpcRequest::GetFamilyAccount { session_id } => {
                    NodeRpcResponse::FamilyAccountRecord(xcr_p2p::FamilyAccountWire {
                        session_id: *session_id,
                        spent: Amount::ZERO,
                        revoked: false,
                        limits: None,
                        recent: Vec::new(),
                    })
                }
                NodeRpcRequest::ExecuteLimitedKey {
                    is_revoke: true,
                    session_id,
                    fee,
                    actor_pubkey,
                    actor_signature_bytes,
                    ..
                } => {
                    assert_eq!(*actor_pubkey, active_slh_pk);
                    assert!(actor_signature_bytes.len() > 20_000);
                    let min_needed = weight_scaled_fee(&req, MIN_BASE_FEE_BITS);
                    assert!(
                        *fee >= min_needed,
                        "revoke RPC fee {} < weight_scaled_fee {}",
                        fee.bits(),
                        min_needed.bits()
                    );
                    revokes_bg.fetch_add(1, Ordering::Relaxed);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *session_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "revoked".into(),
                    }
                }
                other => panic!("unexpected RPC in da_c4_02_tg03 test: {other:?}"),
            };
            let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
        }
    });

    let ctx = PaymentsCtx {
        seed: Some(net_seed),
        node: node_addr,
        dir: &dir,
        network: "practice",
        now_unix,
    };

    // 2a. `payments/limited_keys`: issue + revoke rotated SLH-DSA-256s limited key
    let mut pview = PaymentsView::default();
    xcr_wallet::payments::run(
        PaymentsAction::IssueLimitedKey {
            label: "Coffee".into(),
            max_spend: Amount::from_credits(10).unwrap(),
            recipient: String::new(),
            valid_for_secs: 86_400,
        },
        &ctx,
        &mut pview,
    )
    .expect("issue limited key must succeed");
    let sid = pview.limited_keys[0].session_id;
    xcr_wallet::payments::run(
        PaymentsAction::RevokeLimitedKey { session_id: sid },
        &ctx,
        &mut pview,
    )
    .expect("revoke limited key must succeed with weight-scaled fee");

    // 2b. `family`: set up + end rotated SLH-DSA-256s Family Pocket
    let child_seed = [0x24u8; 32];
    let child_ctx = PaymentsCtx {
        seed: Some(child_seed),
        ..ctx
    };
    let mut child_view = FamilyView::default();
    xcr_wallet::family::run(
        FamilyAction::MakeJoinCode { name: "Kid".into() },
        &child_ctx,
        &mut child_view,
    )
    .expect("make join code must succeed");
    let join_code = child_view.join_code.as_ref().unwrap().code.clone();

    let mut parent_view = FamilyView::default();
    xcr_wallet::family::run(
        FamilyAction::SetUp {
            code: join_code,
            name: "Kid".into(),
            cap: Amount::from_credits(25).unwrap(),
            valid_for_secs: 86_400 * 7,
        },
        &ctx,
        &mut parent_view,
    )
    .expect("family setup must succeed");
    let fam_sid = parent_view.children[0].session_id;
    xcr_wallet::family::run(
        FamilyAction::End {
            session_id: fam_sid,
        },
        &ctx,
        &mut parent_view,
    )
    .expect("family end must succeed with weight-scaled fee");

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
    assert_eq!(revokes_seen.load(Ordering::Relaxed), 2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn da_c4_03_and_04_duress_decoy_copilot_and_handle_pins_strict_isolation() {
    let dir = fresh_temp_dir("da_c4_03_04_isolation");
    let wallet_path = dir.join("paired.wallet");
    let primary_pw = "real-owner-passphrase-123";
    let decoy_pin = "11223344";

    save_wallet_seed(&WalletFile::new(&wallet_path), &[0x31u8; 32]).unwrap();
    cli_encrypt_wallet_file(&WalletFile::new(&wallet_path), primary_pw).unwrap();
    let _decoy_master = set_duress_pin(&wallet_path, primary_pw, decoy_pin, None).unwrap();

    let primary_wf =
        WalletFile::with_passphrase(&wallet_path, ZeroizingPassphrase::from(primary_pw));
    let decoy_wf = WalletFile::with_passphrase(&wallet_path, ZeroizingPassphrase::from(decoy_pin));
    let primary_copilot = xcr_wallet::recipient_shield::cli_co_pilot_path(&wallet_path);
    let primary_pins = xcr_wallet::handles::handle_pins_path(&wallet_path);

    // 1. Unlock as DECOY BEFORE primary has created `<wallet>.copilot` (`DA-C4-03`):
    let (decoy_seed, decoy_role) =
        xcr_wallet::load_wallet_seed_with_role_zeroizing(&decoy_wf).unwrap();
    assert!(decoy_role.is_decoy());
    let decoy_copilot_role = xcr_wallet::recipient_shield::cli_co_pilot_path_for_role(
        &wallet_path,
        decoy_seed.as_bytes(),
        decoy_role,
    );
    let decoy_copilot_compat =
        xcr_wallet::recipient_shield::cli_co_pilot_path_for(&wallet_path, decoy_seed.as_bytes());
    assert_ne!(decoy_copilot_role, primary_copilot);
    assert_eq!(decoy_copilot_compat, decoy_copilot_role);

    // Writing decoy co-pilot settings MUST NOT create or touch `<wallet>.copilot`!
    xcr_wallet::recipient_shield::set_shield(
        &decoy_copilot_compat,
        decoy_seed.as_bytes(),
        xcr_sdk::recipient_shield::ShieldPolicy {
            enabled: true,
            threshold: Amount::from_credits(5).unwrap(),
            window_secs: 3_600,
        },
    )
    .unwrap();
    assert!(
        !primary_copilot.exists(),
        "DA-C4-03: decoy session MUST NOT create primary <wallet>.copilot"
    );

    // 2. Now create real primary `<wallet>.copilot`, re-edit decoy book, verify primary untouched:
    let (primary_seed, primary_role) =
        xcr_wallet::load_wallet_seed_with_role_zeroizing(&primary_wf).unwrap();
    assert!(!primary_role.is_decoy());
    let primary_copilot_role = xcr_wallet::recipient_shield::cli_co_pilot_path_for_role(
        &wallet_path,
        primary_seed.as_bytes(),
        primary_role,
    );
    assert_eq!(primary_copilot_role, primary_copilot);
    xcr_wallet::recipient_shield::set_shield(
        &primary_copilot_role,
        primary_seed.as_bytes(),
        xcr_sdk::recipient_shield::ShieldPolicy {
            enabled: true,
            threshold: Amount::from_credits(100).unwrap(),
            window_secs: 14_400,
        },
    )
    .unwrap();
    let primary_copilot_bytes = fs::read(&primary_copilot).unwrap();

    xcr_wallet::recipient_shield::trust_recipient(
        &decoy_copilot_role,
        decoy_seed.as_bytes(),
        "DecoyFriend",
        &xcr_crypto::format_payable_address(&Address::from_bytes([0x99; 32])),
    )
    .unwrap();
    assert_eq!(
        fs::read(&primary_copilot).unwrap(),
        primary_copilot_bytes,
        "DA-C4-03: decoy co-pilot writes must never alter primary <wallet>.copilot"
    );

    // 3. Handle-pin TOFU isolation (`DA-C4-04`): decoy resolving `@bob.xcr` via scoped helpers
    //    must NEVER write or poison primary `<wallet>.handlepins`!
    let evil_bob = Address::from_bytes([0xEE; 32]);
    let real_bob = Address::from_bytes([0xBB; 32]);
    let serve_real = Arc::new(AtomicBool::new(false));
    let serve_real_bg = Arc::clone(&serve_real);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let mut ep = DatagramEndpoint::bind_loopback(0xc814, Duration::from_millis(50)).unwrap();
    let node_addr = ep.local_addr();
    let bob_stealth_uri = xcr_sdk::stealth_keypair(&[0xBB; 32])
        .meta_address()
        .to_uri();
    let srv = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((src, pkt)) = ep.recv_packet() else {
                continue;
            };
            let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                continue;
            };
            let resp = match req {
                NodeRpcRequest::ResolveHandle { name } => NodeRpcResponse::HandleResolution {
                    found: true,
                    normalized_name: xcr_sdk::normalize_xcr_handle(&name).unwrap_or(name),
                    owner: if serve_real_bg.load(Ordering::SeqCst) {
                        real_bob
                    } else {
                        evil_bob
                    },
                    stealth_uri: bob_stealth_uri.clone(),
                    owner_since_epoch: 1,
                },
                other => panic!("unexpected RPC in da_c4_04 test: {other:?}"),
            };
            let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
        }
    });

    let has_primary_handlepins_files = || {
        fs::read_dir(&dir).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .contains("handlepins")
        })
    };
    let resolved_decoy = xcr_wallet::cli_resolve_account_address_for_seed(
        decoy_seed.as_bytes(),
        None,
        "@bob.xcr",
        node_addr,
    )
    .unwrap();
    assert_eq!(resolved_decoy, evil_bob);
    assert!(
        !primary_pins.exists() && !has_primary_handlepins_files(),
        "DA-C4-04: decoy handle resolution must NEVER create primary <wallet>.handlepins"
    );

    // Primary session later resolves `@bob.xcr` cleanly to `real_bob` without TOFU poisoning,
    // persists its own handle-pin store, and subsequently blocks a key-substitution spoof!
    serve_real.store(true, Ordering::SeqCst);
    let resolved_primary = xcr_wallet::cli_resolve_account_address_for_seed(
        primary_seed.as_bytes(),
        None,
        "@bob.xcr",
        node_addr,
    )
    .unwrap();
    assert_eq!(resolved_primary, real_bob);
    assert!(
        primary_pins.exists() || has_primary_handlepins_files(),
        "primary handle resolution must persist primary handle-pin store"
    );
    serve_real.store(false, Ordering::SeqCst);
    assert!(
        xcr_wallet::cli_resolve_account_address_for_seed(
            primary_seed.as_bytes(),
            None,
            "@bob.xcr",
            node_addr,
        )
        .is_err(),
        "primary handle-pin store must block subsequent handle key substitution"
    );

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn da_c4_05_all_ten_rotated_slh_dsa_256s_wallet_flows_verify_end_to_end() {
    use xcr_wallet::payments::{PaymentsAction, PaymentsCtx, PaymentsView};

    let dir = fresh_temp_dir("da_c4_05_ten_flows");
    let now_unix = 1_860_000_000u64;
    let chain = xcr_wallet::cli_chain();

    // Rotated SLH-DSA-256s owner wallet (Alice) + unrotated counterparty (Bob):
    let alice_path = dir.join("alice.wallet");
    let alice_wf = WalletFile::new(&alice_path);
    save_wallet_seed(&alice_wf, &[0x41u8; 32]).unwrap();
    let alice_seed_initial = xcr_wallet::load_wallet_seed(&alice_wf).unwrap();
    let alice_addr = xcr_sdk::account_keypair(&alice_seed_initial).address();
    let mut alice_slh_kp =
        account_keypair_for_scheme(&alice_seed_initial, SignatureScheme::SlhDsa256s).unwrap();
    let alice_slh_pk = alice_slh_kp.public_key();
    let alice_key_rec = xcr_contracts::key_rotation::KeyRecord {
        generation: 2,
        active_pubkey: alice_slh_pk,
        escape_root: None,
        escape_signed_only: false,
    };
    save_rotated_account_binding(
        &alice_path,
        &RotatedAccountBinding {
            account_address: alice_addr,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 2,
        },
    )
    .unwrap();
    let alice_seed = xcr_wallet::load_wallet_seed(&alice_wf).unwrap();

    let bob_path = dir.join("bob.wallet");
    let bob_wf = WalletFile::new(&bob_path);
    save_wallet_seed(&bob_wf, &[0x42u8; 32]).unwrap();
    let bob_seed = xcr_wallet::load_wallet_seed(&bob_wf).unwrap();
    let bob_kp = xcr_sdk::account_keypair(&bob_seed);
    let bob_addr = bob_kp.address();
    let alice_payable = xcr_crypto::format_payable_address(&alice_addr);
    let bob_payable = xcr_crypto::format_payable_address(&bob_addr);

    let hl = Hash32::from_bytes([0x71; 32]);
    let offer_id = xcr_sdk::AtomicSwapOffer::compute_id(
        &chain,
        &alice_addr,
        &alice_slh_pk,
        Amount::from_credits(5).unwrap(),
        "BTC",
        "0.001",
        &hl,
        3_600,
        now_unix + 7_200,
    );
    let offer_sig = xcr_sdk::sign_self_contained(&mut alice_slh_kp, offer_id.as_bytes());
    let offer = xcr_sdk::AtomicSwapOffer {
        offer_id,
        maker_address: alice_addr,
        maker_pubkey: alice_slh_pk,
        xcr_amount: Amount::from_credits(5).unwrap(),
        counter_asset: "BTC".into(),
        counter_amount: "0.001".into(),
        hashlock: hl,
        timelock_secs: 3_600,
        expiry_unix: now_unix + 7_200,
        signature_bytes: offer_sig,
    };
    let offer_bytes_bg = offer.to_bytes();

    let mut ep = DatagramEndpoint::bind_loopback(0xc815, Duration::from_millis(50)).unwrap();
    let node_addr = ep.local_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((src, pkt)) = ep.recv_packet() else {
                continue;
            };
            let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                continue;
            };
            let resp = match req {
                NodeRpcRequest::GetKeyRecord { account } => NodeRpcResponse::KeyRecordInfo {
                    account,
                    record: (account == alice_addr).then_some(alice_key_rec),
                },
                NodeRpcRequest::GetDeedsAndEndorsements { .. } => {
                    NodeRpcResponse::LaneAndDeedSnapshot {
                        next_lane_seq: 0,
                        deeds: Vec::new(),
                        endorsements: Vec::new(),
                    }
                }
                NodeRpcRequest::GetSwapOffers => NodeRpcResponse::SwapOfferList {
                    offers: vec![offer_bytes_bg.clone()],
                },
                NodeRpcRequest::CashOrCancelCheck {
                    check_id,
                    actual_amount,
                    ..
                }
                | NodeRpcRequest::CashOrCancelMeteredCheck {
                    check_id,
                    actual_amount,
                    ..
                } => NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: check_id,
                    amount: actual_amount,
                    new_state_root: Hash32::ZERO,
                    message: "cashed".into(),
                },
                NodeRpcRequest::CancelCancellableSend { send_id, .. } => {
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: send_id,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "cancelled".into(),
                    }
                }
                other => panic!("unexpected RPC in da_c4_05 test: {other:?}"),
            };
            let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
        }
    });

    // Flow 1 (`session_keys`): issue + parse rotated SLH-DSA-256s limited key URI via `GetKeyRecord`
    let (_, sess_uri) = xcr_wallet::cli_issue_limited_key(
        &alice_wf,
        Amount::from_credits(20).unwrap(),
        None,
        now_unix + 86_400,
        [0x51; 32],
        node_addr,
    )
    .unwrap();
    let parsed_sess = xcr_wallet::parse_limited_key_uri_for_node(&sess_uri, node_addr).unwrap();
    assert_eq!(parsed_sess.owner, alice_addr);
    assert_eq!(parsed_sess.owner_pubkey, alice_slh_pk);

    // Flow 2 (`payments/limited_keys`) & Flow 3 (`family`) are additionally verified in `da_c4_02_tg03`
    // above; verify `read_issued_keys_in` accepts rotated SLH-DSA-256s grants from disk here too:
    let alice_ctx = PaymentsCtx {
        seed: Some(alice_seed),
        node: node_addr,
        dir: &dir,
        network: "practice",
        now_unix,
    };
    let alice_keys = xcr_wallet::rpc_account_keys_for(node_addr, alice_addr).unwrap();
    let issued_path = xcr_wallet::payments::issued_keys_path(&dir, &alice_addr, "practice");
    let issued_line = format!(
        "App\t{}\n",
        xcr_sdk::hex_encode(&parsed_sess.public_grant().to_bytes())
    );
    xcr_sdk::owner_only::write_owner_only_file(&issued_path, issued_line.as_bytes()).unwrap();
    let loaded_keys = xcr_wallet::payments::read_issued_keys_in(&issued_path, &alice_keys);
    assert_eq!(loaded_keys.len(), 1);
    assert_eq!(loaded_keys[0].1.owner, alice_addr);

    // Flow 4 (`merchant_checkout` / `covered_fees`): rotated FeeCoverRequest with weight-scaled fee_cap
    let mut pview = PaymentsView::default();
    xcr_wallet::payments::run(
        PaymentsAction::MakeFeeCoverRequest {
            to: bob_payable.clone(),
            amount: Amount::from_credits(3).unwrap(),
        },
        &alice_ctx,
        &mut pview,
    )
    .expect("rotated MakeFeeCoverRequest must succeed");
    let cover_code = pview.fee_cover_request.clone();
    let parsed_cover =
        xcr_wallet::payments::read_fee_cover_code_for_node(&cover_code, now_unix, node_addr)
            .expect("rotated SLH-DSA-256s FeeCoverRequest must verify via GetKeyRecord");
    assert_eq!(parsed_cover.grant.owner, alice_addr);
    assert!(
        parsed_cover.fee_cap.bits() > xcr_sdk::merchant_checkout::DEFAULT_FEE_COVER_CAP_BITS,
        "rotated SLH-DSA-256s FeeCoverRequest must carry weight-scaled fee_cap, got {}",
        parsed_cover.fee_cap.bits()
    );

    // Flow 5 (`payments/presigned`): prepare with weight-scaled fee + sign + verify rotated SLH-DSA-256s
    xcr_wallet::payments::run(
        PaymentsAction::PreparePresigned {
            from: alice_payable.clone(),
            to: bob_payable.clone(),
            amount: Amount::from_credits(4).unwrap(),
        },
        &alice_ctx,
        &mut pview,
    )
    .expect("rotated PreparePresigned must succeed");
    let unsigned_uri = pview.presigned_unsigned.clone();
    xcr_wallet::payments::run(
        PaymentsAction::SignPresigned {
            unsigned: unsigned_uri,
        },
        &alice_ctx,
        &mut pview,
    )
    .expect("rotated SignPresigned must succeed");
    let signed_uri = pview.presigned_signed.clone();
    let parsed_pre = xcr_wallet::payments::read_presigned_signed_for_node(&signed_uri, node_addr)
        .expect("rotated SLH-DSA-256s SignedPresignedTransfer must verify via GetKeyRecord");
    assert_eq!(parsed_pre.transfer.sender, alice_addr);
    assert_eq!(parsed_pre.pubkey, alice_slh_pk);
    assert!(parsed_pre.sig.len() > 20_000);

    // Flow 6 (`cheques`): rotated SLH-DSA-256s cheque issued by Alice and cashed by Bob
    let (_, check_uri) = xcr_wallet::cli_check_issue(
        &alice_wf,
        &bob_payable,
        Amount::from_credits(8).unwrap(),
        now_unix + 86_400,
        [0x61; 16],
        node_addr,
    )
    .unwrap();
    let cash_resp = xcr_wallet::cli_check_cash(
        &bob_wf,
        &check_uri,
        Amount::from_credits(5).unwrap(),
        node_addr,
    )
    .expect("rotated SLH-DSA-256s cheque must cash cleanly");
    assert!(matches!(
        cash_resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // Flow 7 (`metered_cheques`): rotated SLH-DSA-256s metered cheque + reading + cash + error wording
    let (_, meter_uri) = xcr_wallet::cli_metered_check_issue(
        &alice_wf,
        &bob_payable,
        Amount::from_credits(10).unwrap(),
        now_unix + 86_400,
        node_addr,
    )
    .unwrap();
    let (reading, _) = xcr_wallet::cli_metered_check_reading(
        &alice_wf,
        &meter_uri,
        Amount::from_credits(4).unwrap(),
    )
    .unwrap();
    // Over-reading cash error must clearly report "above the latest meter reading" (`metered_checks_daemon:300`)
    let over_err = xcr_wallet::cli_metered_check_cash(
        &bob_wf,
        &meter_uri,
        &reading.to_uri(),
        Some(Amount::from_credits(6).unwrap()),
        node_addr,
    )
    .unwrap_err();
    assert!(
        over_err
            .to_string()
            .contains("above the latest meter reading"),
        "over_err={over_err}"
    );
    let mcash_resp = xcr_wallet::cli_metered_check_cash(
        &bob_wf,
        &meter_uri,
        &reading.to_uri(),
        Some(Amount::from_credits(4).unwrap()),
        node_addr,
    )
    .expect("rotated SLH-DSA-256s metered cheque must cash cleanly");
    assert!(matches!(
        mcash_resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // Flow 8 (`atomic_swaps` / `htlc`): rotated SLH-DSA-256s maker swap offer lists cleanly via RPC
    let listed_offers = xcr_wallet::cli_list_swap_offers(node_addr)
        .expect("rotated SLH-DSA-256s swap offer must verify via GetKeyRecord");
    assert_eq!(listed_offers.len(), 1);
    assert_eq!(listed_offers[0].maker_address, alice_addr);

    // Flow 9 (`offline/relay`): rotated SLH-DSA-256s `ParallelLanePay` relay code verifies via node
    let lane_fee = Amount::from_credits(1).unwrap();
    let lane_digest = xcr_sdk::parallel_lane_pay_digest(
        &chain,
        &alice_addr,
        &bob_addr,
        1,
        0,
        Amount::from_credits(2).unwrap(),
        lane_fee,
    );
    let lane_sig = xcr_sdk::sign_self_contained(&mut alice_slh_kp, lane_digest.as_bytes());
    let lane_req = NodeRpcRequest::ParallelLanePay {
        tx_id: lane_digest,
        sender: alice_addr,
        sender_pubkey: alice_slh_pk,
        lane_id: 1,
        lane_seq: 0,
        recipient: bob_addr,
        amount: Amount::from_credits(2).unwrap(),
        fee: lane_fee,
        signature_bytes: lane_sig,
    };
    let rcode = xcr_wallet::offline::relay_code(&lane_req);
    let parsed_relay = xcr_wallet::offline::read_relay_code_for_node(&rcode, node_addr)
        .expect("rotated SLH-DSA-256s ParallelLanePay relay code must verify via GetKeyRecord");
    assert_eq!(parsed_relay.from, alice_addr);

    // Flow 10 (`recipient_shield::UndoCode`): rotated SLH-DSA-256s undo code verifies & cancels
    let send_id = Hash32::from_bytes([0x81; 32]);
    let undo_text = xcr_wallet::recipient_shield::undo_code_for(&alice_seed, &send_id);
    let undo_msg = xcr_wallet::recipient_shield::undo_with_code(&undo_text, node_addr)
        .expect("rotated SLH-DSA-256s UndoCode must verify via GetKeyRecord and cancel");
    assert!(!undo_msg.is_empty());

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rc_core_3_01_cross_wallet_rotated_primary_resolves_per_wallet_handlepins_and_enforces_tofu() {
    let dir = fresh_temp_dir("rc_core_3_01_rotated_handlepins");
    let new_wallet_path = dir.join("rotated_new.wallet");
    let new_wf = WalletFile::new(&new_wallet_path);

    // Create a fresh primary wallet whose Genesis address is `G`, then bind `.accountbinding` to
    // a cross-wallet canonical account address `C != G` rotated to `SLH-DSA-256s`.
    let new_master_seed = [0x7Bu8; 32];
    save_wallet_seed(&new_wf, &new_master_seed).unwrap();
    let expected_net_seed = cli_keys_seed(&new_master_seed);
    let genesis_g = xcr_sdk::account_keypair(&expected_net_seed).address();
    let canonical_c = Address::from_bytes([0xC9; 32]);
    assert_ne!(canonical_c, genesis_g);

    save_rotated_account_binding(
        &new_wallet_path,
        &RotatedAccountBinding {
            account_address: canonical_c,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 2,
        },
    )
    .unwrap();

    // Unlocking the rotated primary wallet via `load_wallet_seed_with_role_zeroizing` MUST
    // register `SEED_ACTIVE_ACCOUNT_WALLETS` BEFORE `SEED_HANDLE_PIN_WALLETS`, so
    // `registered_handle_pin_wallet_for_addr(&C)` returns `Some(<new_wf>)` (NOT `None`!).
    let (net_seed, role) = xcr_wallet::load_wallet_seed_with_role_zeroizing(&new_wf).unwrap();
    assert!(!role.is_decoy());
    assert_eq!(net_seed.as_bytes(), &expected_net_seed);
    assert_eq!(
        xcr_wallet::handles::registered_handle_pin_wallet_for_addr(&canonical_c),
        Some(new_wallet_path.clone()),
        "RC-CORE-3-01: rotated primary wallet must be registered in SEED_HANDLE_PIN_WALLETS under C"
    );

    let real_dave = Address::from_bytes([0xDA; 32]);
    let spoof_dave = Address::from_bytes([0xEF; 32]);
    let dave_stealth = xcr_sdk::stealth_keypair(&[0xDA; 32])
        .meta_address()
        .to_uri();
    let serve_spoof = Arc::new(AtomicBool::new(false));
    let serve_spoof_bg = Arc::clone(&serve_spoof);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let mut ep = DatagramEndpoint::bind_loopback(0xc816, Duration::from_millis(50)).unwrap();
    let node_addr = ep.local_addr();
    let srv = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((src, pkt)) = ep.recv_packet() else {
                continue;
            };
            let Some(NodeRpcRequest::ResolveHandle { name }) =
                NodeRpcRequest::decode(&pkt.frame.payload)
            else {
                continue;
            };
            let resp = NodeRpcResponse::HandleResolution {
                found: true,
                normalized_name: xcr_sdk::normalize_xcr_handle(&name).unwrap_or(name),
                owner: if serve_spoof_bg.load(Ordering::SeqCst) {
                    spoof_dave
                } else {
                    real_dave
                },
                stealth_uri: dave_stealth.clone(),
                owner_since_epoch: 1,
            };
            let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
        }
    });

    // Seed-only handle resolution (`check_or_record_seed_handle_tofu_pin`) MUST persist the TOFU
    // pin into `<new_wf>.handlepins` (NOT global store) and block subsequent key substitution!
    let resolved = xcr_wallet::cli_resolve_account_address_for_seed(
        net_seed.as_bytes(),
        None,
        "@dave.xcr",
        node_addr,
    )
    .unwrap();
    assert_eq!(resolved, real_dave);
    let persisted_pins = xcr_wallet::handles::load_handle_pins(&new_wallet_path).unwrap();
    assert!(
        persisted_pins
            .iter()
            .any(|p| p.normalized_name == "dave" && p.owner_hex == real_dave.to_hex()),
        "RC-CORE-3-01: expected @dave.xcr TOFU pin persisted in <new_wf>.handlepins, got {persisted_pins:?}"
    );

    serve_spoof.store(true, Ordering::SeqCst);
    assert!(
        xcr_wallet::cli_resolve_account_address_for_seed(
            net_seed.as_bytes(),
            None,
            "@dave.xcr",
            node_addr,
        )
        .is_err(),
        "RC-CORE-3-01: <new_wf>.handlepins must block subsequent handle key substitution"
    );

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rc_core_3_03_rotated_slh_dsa_256s_offline_sign_for_relay_reloads_via_offline_action_load() {
    use xcr_wallet::offline::{OfflineAction, OfflineCtx, OfflineView, RelayStatus};

    let dir = fresh_temp_dir("rc_core_3_03_offline_reload");
    let wallet_path = dir.join("rotated_offline.wallet");
    let wf = WalletFile::new(&wallet_path);

    let master_seed = [0x8Cu8; 32];
    save_wallet_seed(&wf, &master_seed).unwrap();
    let net_seed_init = cli_keys_seed(&master_seed);
    let canonical_addr = Address::from_bytes([0xCA; 32]);
    save_rotated_account_binding(
        &wallet_path,
        &RotatedAccountBinding {
            account_address: canonical_addr,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 2,
        },
    )
    .unwrap();
    let (net_seed, _) = xcr_wallet::load_wallet_seed_with_role_zeroizing(&wf).unwrap();
    assert_eq!(net_seed.as_bytes(), &net_seed_init);

    let recipient = Address::from_bytes([0xDD; 32]);
    let ctx = OfflineCtx {
        seed: Some(*net_seed.as_bytes()),
        node: "127.0.0.1:9".parse().unwrap(),
        dir: &dir,
        network: "practice",
        now_unix: 1_900_000_000,
    };

    let mut sign_view = OfflineView::default();
    xcr_wallet::offline::run(
        OfflineAction::SignForRelay {
            to: xcr_crypto::format_payable_address(&recipient),
            amount: Amount::from_credits(2).unwrap(),
        },
        &ctx,
        &mut sign_view,
    )
    .expect("rotated SLH-DSA-256s SignForRelay must succeed");
    assert!(!sign_view.book_unreadable);
    let signed_code = sign_view.relay_code.clone().unwrap();
    assert!(xcr_wallet::offline::read_relay_code(&signed_code.text).is_err());

    // Reloading the offline book via `OfflineAction::Load` MUST NOT return `book_unreadable = true`!
    let mut reload_view = OfflineView::default();
    xcr_wallet::offline::run(OfflineAction::Load, &ctx, &mut reload_view)
        .expect("OfflineAction::Load must succeed");
    assert!(
        !reload_view.book_unreadable,
        "RC-CORE-3-03: rotated SLH-DSA-256s outbox MUST NOT mark OfflineBook unreadable"
    );
    assert_eq!(reload_view.outbox.len(), 1);
    assert_eq!(reload_view.outbox[0].tx_id, signed_code.id);
    assert_eq!(reload_view.outbox[0].from, canonical_addr);
    assert_eq!(reload_view.outbox[0].status, RelayStatus::Waiting);

    let _ = fs::remove_dir_all(&dir);
}
