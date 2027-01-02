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

//! Tests for the decoy session, network isolation and the Shamir / Legacy round trip.

use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_primitives::{Address, Amount, Hash32, PendingWithdrawal, VaultState};
use xcr_sdk::{DEFAULT_SAFETY_VAULT_TIMELOCK_MS, UnlockedSeed, ZeroizingSeed, split_secret_shamir};
use xcr_wallet::inheritance::parse_legacy_recipient_specs;

use super::SafetyCommand;
use super::view::{clear_wallet_view, reset_network_scoped_state, restore_real_view};
use crate::core::controller::{apply_identity, toast};
use crate::core::net::Network;
use crate::core::state::{LegacyView, ShamirView, Snapshot};
use crate::core::storage::{Paths, Settings, save_vault_for_network};
use crate::core::{Command, Controller, MemoryStore, SecureStore};

#[test]
fn a_decoy_session_hides_the_real_wallet_and_cleans_up() {
    let dir = std::env::temp_dir().join(format!("xcr-mobile-decoy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let paths = Paths::new(dir.clone());
    Settings {
        handle: "@me".into(),
        backup_confirmed: true,
        ..Settings::default()
    }
    .save(&paths);
    let mut st = Snapshot {
        handle: "@me".into(),
        ..Snapshot::default()
    };

    paths.begin_decoy();
    assert!(paths.decoy_open());
    let scratch = paths.data();
    assert_ne!(scratch, dir);
    clear_wallet_view(&mut st);
    assert!(
        st.handle.is_empty(),
        "the decoy must not show the real handle"
    );
    // Settings saved inside the decoy never reach the real folder.
    Settings {
        handle: "@decoy".into(),
        ..Settings::default()
    }
    .save(&paths);
    assert!(scratch.join("settings.txt").exists());

    assert!(paths.end_decoy());
    assert!(!scratch.exists(), "the throwaway folder is deleted on lock");
    restore_real_view(&paths, &mut st);
    assert_eq!(st.handle, "@me");
    assert!(st.backup_confirmed);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn switching_networks_isolates_account_vault_legacy_and_handle_state() {
    let dir = std::env::temp_dir().join(format!("xcr-mobile-netswitch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let paths = Paths::new(dir.clone());

    let master = xcr_sdk::new_master_seed();
    let testnet_seed = UnlockedSeed::new(ZeroizingSeed::new(master), Network::Testnet.profile());
    let mainnet_seed = UnlockedSeed::new(ZeroizingSeed::new(master), Network::Mainnet.profile());

    let mut st = Snapshot {
        initialized: true,
        network: Network::Testnet,
        handle: "@alice.xcr".into(),
        online: true,
        endpoint: "127.0.0.1:9501".into(),
        epoch: 999,
        ..Snapshot::default()
    };
    apply_identity(&mut st, &testnet_seed);
    let testnet_addr = st.address;
    st.vault = VaultState::new(
        Amount::from_credits(250).unwrap(),
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        1,
        Hash32([0x11; 32]),
    );
    st.vault.pending.push(PendingWithdrawal {
        id: 1,
        destination: testnet_addr,
        amount: Amount::from_credits(40).unwrap(),
        unlock_at_ms: 1_900_000_000_000,
    });
    save_vault_for_network(&paths, Network::Testnet, testnet_seed.as_bytes(), &st.vault).unwrap();
    st.balance = Amount::from_credits(500).unwrap();
    st.legacy = LegacyView {
        status: xcr_p2p::LegacyOwnerStatusWire {
            owner: testnet_addr,
            has_policy: true,
            recipient_count: 2,
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            last_active_epoch: 990,
            claim_started_epoch: Some(995),
            finalized_epoch: None,
            active_epoch: 999,
        },
        synced: true,
        executor_card: Some((testnet_addr, "xcrlegacy1_demo".into())),
        finalized_gifts: vec![xcr_wallet::inheritance::DiscoveredFinalizedLegacy {
            deceased_owner: Address::from_bytes([0x22; 32]),
            finalized_epoch: 900,
            one_time_address: Address::from_bytes([0x33; 32]),
            share_bps: 5_000,
            personal_note: "Testnet note".into(),
            claimed_amount: Amount::from_credits(10).unwrap(),
            claimed: true,
        }],
        scanned: true,
    };
    st.shamir.shares = split_secret_shamir(&master, 2, 3, &[7u8; 32]).unwrap();
    toast(&mut st, "Practice XCR requested", true);

    // Switch to Mainnet: zero Testnet state may bleed over!
    reset_network_scoped_state(&paths, &mut st, Network::Mainnet, Some(&mainnet_seed));
    assert_eq!(st.network, Network::Mainnet);
    assert_ne!(
        st.address, testnet_addr,
        "Mainnet derives a distinct network key"
    );
    assert!(st.handle.is_empty(), "Testnet handle bled into Mainnet");
    assert!(
        st.vault.balance.is_zero(),
        "Testnet vault balance bled into Mainnet"
    );
    assert!(
        st.vault.pending.is_empty(),
        "Testnet pending withdrawal bled into Mainnet"
    );
    assert!(st.balance.is_zero(), "Testnet balance bled into Mainnet");
    assert_eq!(
        st.legacy,
        LegacyView::default(),
        "Testnet Legacy state bled into Mainnet"
    );
    assert_eq!(
        st.shamir,
        ShamirView::default(),
        "Shamir shares were not cleared on switch"
    );
    assert!(st.activity.is_empty(), "Testnet activity bled into Mainnet");
    assert!(!st.online);
    assert_eq!(st.epoch, 0);

    // Switching back to Testnet restores Testnet's saved handle and cached vault cleanly:
    reset_network_scoped_state(&paths, &mut st, Network::Testnet, Some(&testnet_seed));
    assert_eq!(st.address, testnet_addr);
    assert_eq!(st.handle, "@alice.xcr");
    assert_eq!(st.vault.balance, Amount::from_credits(250).unwrap());
    assert_eq!(st.vault.pending.len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn foreground_lifecycle_and_shamir_legacy_roundtrip() {
    let dir = std::env::temp_dir().join(format!("xcr-mobile-fg-shamir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
    // Mainnet keeps the test strictly offline (no practice faucet call).
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl.send(Command::AddNode {
        address: "127.0.0.1:9".into(),
    });
    ctrl.send(Command::CreateWallet {
        passcode: "correct horse".into(),
        recovery_words: None,
    });

    let wait = |pred: &dyn Fn(&Snapshot) -> bool| -> Arc<Snapshot> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let s = ctrl.snapshot();
            if pred(&s) && s.busy.is_none() {
                return s;
            }
            assert!(Instant::now() < deadline, "timed out waiting on controller");
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    let unlocked_snap = wait(&|s| s.ready() && s.network == Network::Mainnet);
    let words = ctrl.recovery_words().unwrap();

    // Background and foreground transitions preserve the unlocked session within timeout:
    ctrl.set_foreground(false);
    ctrl.set_foreground(true);
    assert!(ctrl.snapshot().ready());

    // Shamir 2-of-3 split & combine roundtrip + Executor Card export:
    ctrl.send(Command::Safety(SafetyCommand::SplitShamirShares {
        threshold: 2,
        total_shares: 3,
    }));
    let sh_snap = wait(&|s| s.shamir.shares.len() == 3);
    let raw_two = format!(
        "{}\n{}",
        sh_snap.shamir.shares[0].to_uri(),
        sh_snap.shamir.shares[2].to_uri()
    );
    ctrl.send(Command::Safety(SafetyCommand::CombineShamirShares {
        raw_shares: raw_two,
    }));
    let comb_snap = wait(&|s| s.shamir.combined.is_some());
    let comb = comb_snap.shamir.combined.as_ref().unwrap();
    assert!(comb.matches_current_wallet);
    assert_eq!(comb.recovered_short_address, unlocked_snap.short_address);
    assert_eq!(comb.recovery_words, words);

    ctrl.send(Command::Safety(SafetyCommand::ExportExecutorCard));
    let card_snap = wait(&|s| s.legacy.executor_card.is_some());
    let (card_owner, card_uri) = card_snap.legacy.executor_card.as_ref().unwrap();
    assert_eq!(*card_owner, unlocked_snap.address);
    assert!(card_uri.starts_with("xcrlegacy1_"), "{card_uri}");

    // 5. Legacy recipient spec integration (summing to 100% + encrypted personal notes):
    let stealth_a = xcr_sdk::stealth_keypair(&[0x31; 32])
        .meta_address()
        .to_uri();
    let stealth_b = xcr_sdk::stealth_keypair(&[0x32; 32])
        .meta_address()
        .to_uri();
    let spec_str = format!("{stealth_a}:60:For family home\n{stealth_b}:40:For scholarship fund");
    let specs = parse_legacy_recipient_specs(&spec_str).unwrap();
    assert_eq!(specs.len(), 2);
    assert_eq!(specs[0].share_bps, 6_000);
    assert_eq!(specs[0].personal_note, "For family home");
    assert_eq!(specs[1].share_bps, 4_000);
    assert_eq!(specs[1].personal_note, "For scholarship fund");
    assert!(parse_legacy_recipient_specs(&format!("{stealth_a}:70;{stealth_b}:20")).is_err());

    // Locking wipes Shamir shares and exported Executor Card from memory:
    ctrl.send(Command::Lock);
    let locked_snap = wait(&|s| s.locked);
    assert!(locked_snap.shamir.shares.is_empty());
    assert!(locked_snap.shamir.combined.is_none());
    assert!(locked_snap.legacy.executor_card.is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_shields_refusal_is_said_in_the_apps_words() {
    use xcr_sdk::recipient_shield::ShieldPolicy;
    use xcr_wallet::recipient_shield::{ShieldTo, gate, register_shield_store, set_shield};
    let dir = std::env::temp_dir().join(format!("xcr-mobile-shield-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
    let seed = [0x7e; 32];
    let book = dir.join("shield.dat");
    register_shield_store(&seed, book.clone());
    let on = ShieldPolicy {
        enabled: true,
        threshold: Amount::from_credits(10).unwrap(),
        window_secs: 4 * 3_600,
    };
    set_shield(&book, &seed, on).unwrap();
    let why = gate(
        &seed,
        &ShieldTo::nobody(),
        Amount::from_credits(20).unwrap(),
    )
    .unwrap_err()
    .to_string();
    let plain = super::shield::plain_refusal(&why).expect("recognised");
    assert!(plain.starts_with("Your scam shield stopped this payment: it names no recipient"));
    assert!(!plain.contains("xcr-cli"), "{plain}");
    assert!(super::shield::plain_refusal("Couldn't reach the network.").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn biometric_unlock_and_network_switch_resolve_rotated_account_for_seed_helpers() {
    use crate::core::secure::Biometric;

    let dir = std::env::temp_dir().join(format!(
        "xcr-mobile-s6-bio-rot-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(Some(Biometric::FaceId)));
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));

    let wait = |pred: &dyn Fn(&Snapshot) -> bool| -> Arc<Snapshot> {
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            let s = ctrl.snapshot();
            if pred(&s) && s.busy.is_none() {
                return s;
            }
            assert!(Instant::now() < deadline, "timed out waiting on controller");
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl.send(Command::AddNode {
        address: "127.0.0.1:9".into(),
    });
    ctrl.send(Command::CreateWallet {
        passcode: "correct horse".into(),
        recovery_words: None,
    });
    let created = wait(&|s| s.ready() && s.network == Network::Mainnet);
    let words = ctrl.recovery_words().expect("recovery words");
    let master = xcr_sdk::decode_mnemonic_24(&words).expect("decode 24 words");
    let main_net_seed = xcr_sdk::network_seed(&master, Network::Mainnet.profile());
    let test_net_seed = xcr_sdk::network_seed(&master, Network::Testnet.profile());

    ctrl.send(Command::EnableBiometric {
        passcode: "correct horse".into(),
    });
    let bio_on = wait(&|s| s.biometric_unlock);
    assert!(bio_on.biometric_unlock);

    // Lock the wallet, then persist rotated account bindings on BOTH Mainnet and Testnet.
    ctrl.send(Command::Lock);
    let _ = wait(&|s| s.locked);

    let wallet_path = dir.join("wallet.dat");
    let main_preserved = Address::from_bytes([0x71u8; 32]);
    let test_preserved = Address::from_bytes([0x72u8; 32]);
    assert_ne!(created.address, main_preserved);
    assert_ne!(created.address, test_preserved);

    for (net, addr, scheme) in [
        (
            Network::Mainnet,
            main_preserved,
            xcr_crypto::SignatureScheme::SlhDsa256s,
        ),
        (
            Network::Testnet,
            test_preserved,
            xcr_crypto::SignatureScheme::HybridMlDsa87,
        ),
    ] {
        let rec = xcr_crypto::custody_codecs::sidecars::AccountBindingRecord {
            account_address: addr,
            active_scheme: scheme,
            generation: 1,
        };
        let encoded = xcr_crypto::custody_codecs::sidecars::encode_account_binding(&rec).unwrap();
        let bp =
            xcr_wallet::sidecar_path_for_network(&wallet_path, net.profile(), "accountbinding");
        xcr_secrets::write_owner_only_file(&bp, &encoded).unwrap();
    }

    // Biometric unlock MUST resolve the rotated Mainnet account and register net_seed.
    ctrl.send(Command::UnlockWithBiometric);
    let bio_unlocked = wait(&|s| s.ready() && s.address == main_preserved);
    assert_eq!(bio_unlocked.address, main_preserved);
    let (resolved_main, kp_main, _) =
        xcr_wallet::key_change::resolve_active_account_for_seed(&main_net_seed);
    assert_eq!(resolved_main, main_preserved);
    assert_eq!(
        kp_main.public_key().scheme,
        xcr_crypto::SignatureScheme::SlhDsa256s
    );

    // Switching networks MUST re-register the newly active network's net_seed so seed-only
    // xcr-wallet helpers resolve the rotated Testnet account seamlessly.
    ctrl.send(Command::SetNetwork(Network::Testnet));
    let switched_test = wait(&|s| s.network == Network::Testnet && s.address == test_preserved);
    assert_eq!(switched_test.address, test_preserved);
    let (resolved_test, kp_test, _) =
        xcr_wallet::key_change::resolve_active_account_for_seed(&test_net_seed);
    assert_eq!(resolved_test, test_preserved);
    assert_eq!(
        kp_test.public_key().scheme,
        xcr_crypto::SignatureScheme::HybridMlDsa87
    );

    ctrl.send(Command::Lock);
    let _ = wait(&|s| s.locked);
    let _ = std::fs::remove_dir_all(&dir);
}
