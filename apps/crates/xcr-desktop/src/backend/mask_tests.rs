// SPDX-License-Identifier: Apache-2.0

//! Tests for figure masking, the automatic mainnet rollover and network switching.

use std::sync::{Arc, Mutex};

use xcr_net::LegacyOwnerStatusWire;
use xcr_sdk::{UnlockedSeed, ZeroizingSeed};
use xcr_types::{Address, Amount, Hash32, VaultState};

use super::poller::evaluate_auto_mainnet_rollover;
use super::session::switch_network;
use super::{ActiveNetworkMode, UiSnapshot, mask_figures_in_line, read_state};
use crate::state::MAINNET_GENESIS_UNLOCK_UNIX;

#[test]
fn hides_every_amount_and_nothing_else() {
    assert_eq!(
        mask_figures_in_line("✔ Sent 1,284.52 XCR to @maya, fee 0.00001 XCR", true),
        "✔ Sent •••• XCR to @maya, fee •••• XCR"
    );
    assert_eq!(
        mask_figures_in_line("Earned +∀ 12.500000 XCR (Epoch #4)", true),
        "Earned +•••• XCR (Epoch #4)"
    );
    assert_eq!(
        mask_figures_in_line("Buy XCR with your XCR", true),
        "Buy XCR with your XCR"
    );
    assert_eq!(
        mask_figures_in_line("Sent 5.00 XCR", false),
        "Sent 5.00 XCR"
    );
}

#[test]
fn auto_mainnet_rollover_switches_across_midnight_and_disarms_for_manual_return() {
    let mut st = UiSnapshot {
        initialized: true,
        onboarding_done: true,
        auto_mainnet_armed: true,
        active_mode: ActiveNetworkMode::PracticeTestnet,
        ..UiSnapshot::default()
    };

    // 1 second before 2027-01-01T00:00:00Z: stays armed on PracticeTestnet.
    let (go, saved) = evaluate_auto_mainnet_rollover(&mut st, MAINNET_GENESIS_UNLOCK_UNIX - 1);
    assert!(!go);
    assert!(saved.is_none());
    assert!(st.auto_mainnet_armed);

    // At/after 2027-01-01T00:00:00Z (any tick, even when left running overnight):
    // triggers Mainnet switch AND immediately sets auto_mainnet_armed = false!
    let (go, saved) = evaluate_auto_mainnet_rollover(&mut st, MAINNET_GENESIS_UNLOCK_UNIX + 42);
    assert!(go);
    assert!(!st.auto_mainnet_armed);
    assert!(saved.unwrap().contains("arm_mainnet=0"));

    // User manually switches back to PracticeTestnet afterwards -> never forced back!
    st.active_mode = ActiveNetworkMode::PracticeTestnet;
    let (go_again, _) =
        evaluate_auto_mainnet_rollover(&mut st, MAINNET_GENESIS_UNLOCK_UNIX + 1_000);
    assert!(!go_again);
}

#[test]
fn switch_network_isolates_vault_legacy_handle_and_spread_bot() {
    let _guards = super::guards_test_lock();
    let tmp = std::env::temp_dir().join(format!("xcr-desk-netiso-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::create_dir_all(&tmp);

    let master = [0x5A; 32];
    let unlocked = Arc::new(Mutex::new(Some(UnlockedSeed::new(
        ZeroizingSeed::new(master),
        ActiveNetworkMode::PracticeTestnet.network(),
    ))));
    let bot_seed = Arc::new(Mutex::new(Some(ZeroizingSeed::new([0xAA; 32]))));

    let mut init = UiSnapshot {
        initialized: true,
        active_mode: ActiveNetworkMode::PracticeTestnet,
        claimed_handle: String::from("@testnet.xcr"),
        practice_claimed_handle: String::from("@testnet.xcr"),
        mainnet_claimed_handle: String::new(),
        balance: Amount::from_credits(500).unwrap(),
        vault: VaultState::new(
            Amount::from_credits(200).unwrap(),
            86_400_000,
            1,
            Hash32::ZERO,
        ),
        vault_onchain: true,
        ..UiSnapshot::default()
    };
    init.exchange.spread_bot.enabled = true;
    init.exchange.spread_bot.proxy_address_short = String::from("xcr1_testbot");
    init.legacy.owner_status = Some(LegacyOwnerStatusWire {
        owner: Address::from_bytes([1; 32]),
        has_policy: true,
        recipient_count: 3,
        inactivity_epochs: 525_600,
        grace_epochs: 43_200,
        last_active_epoch: 100,
        claim_started_epoch: Some(600_000),
        finalized_epoch: None,
        active_epoch: 600_010,
    });

    let state = Arc::new(Mutex::new(Arc::new(init)));
    switch_network(
        &tmp,
        &state,
        &unlocked,
        &bot_seed,
        ActiveNetworkMode::MainnetLiveOrStandby,
    );

    let after_main = read_state(&state);
    assert_eq!(
        after_main.active_mode,
        ActiveNetworkMode::MainnetLiveOrStandby
    );
    assert!(after_main.claimed_handle.is_empty());
    assert_eq!(after_main.vault.balance, Amount::ZERO);
    assert!(!after_main.vault_onchain);
    assert!(after_main.legacy.owner_status.is_none());
    assert!(!after_main.exchange.spread_bot.enabled);
    assert!(
        after_main
            .exchange
            .spread_bot
            .proxy_address_short
            .is_empty()
    );
    assert!(bot_seed.lock().unwrap().is_none());
    let mainnet_addr = after_main.pocket_address;

    // Switching back to PracticeTestnet restores Practice handle and derives distinct Testnet address:
    switch_network(
        &tmp,
        &state,
        &unlocked,
        &bot_seed,
        ActiveNetworkMode::PracticeTestnet,
    );
    let after_test = read_state(&state);
    assert_eq!(after_test.active_mode, ActiveNetworkMode::PracticeTestnet);
    assert_eq!(after_test.claimed_handle, "@testnet.xcr");
    assert_ne!(after_test.pocket_address, mainnet_addr);

    let _ = std::fs::remove_dir_all(&tmp);
}
