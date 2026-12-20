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
