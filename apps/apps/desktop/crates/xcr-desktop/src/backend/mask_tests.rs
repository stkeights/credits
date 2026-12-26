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

//! Tests for figure masking, the automatic mainnet rollover and network switching.

use std::sync::{Arc, Mutex};

use xcr_p2p::LegacyOwnerStatusWire;
use xcr_primitives::{Address, Amount, Hash32, VaultState};
use xcr_sdk::{UnlockedSeed, ZeroizingSeed};

use super::display::{format_utc_moment, official_mainnet_date, seconds_to_official_mainnet};
use super::poller::{evaluate_auto_mainnet_rollover, mainnet_may_be_open, reply_says_mainnet_open};
use super::session::switch_network;
use super::{
    ActiveNetworkMode, UiSnapshot, mainnet_opens_in, mainnet_opens_text, mask_figures_in_line,
    read_state,
};
use xcr_consensus::{MAINNET_BTC_GENESIS_CHECKPOINT, MAINNET_GENESIS_UNIX};
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::EpochId;

#[test]
fn hides_every_amount_and_nothing_else() {
    assert_eq!(
        mask_figures_in_line("Sent 1,284.52 XCR to @maya, fee 0.00001 XCR", true),
        "Sent •••• XCR to @maya, fee •••• XCR"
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
fn auto_mainnet_rollover_waits_for_mainnet_to_open_and_disarms_for_manual_return() {
    let mut st = UiSnapshot {
        initialized: true,
        onboarding_done: true,
        auto_mainnet_armed: true,
        active_mode: ActiveNetworkMode::PracticeTestnet,
        ..UiSnapshot::default()
    };

    // Mainnet not open yet: stays armed on the practice network, whatever the time.
    let (go, saved) = evaluate_auto_mainnet_rollover(&mut st);
    assert!(!go);
    assert!(saved.is_none());
    assert!(st.auto_mainnet_armed);

    // A mainnet node said mainnet is open: the app moves over and disarms.
    st.mainnet_open = true;
    let (go, saved) = evaluate_auto_mainnet_rollover(&mut st);
    assert!(go);
    assert!(!st.auto_mainnet_armed);
    assert!(saved.unwrap().contains("arm_mainnet=0"));

    // The user switches back to the practice network afterwards: never forced back.
    st.active_mode = ActiveNetworkMode::PracticeTestnet;
    let (go_again, _) = evaluate_auto_mainnet_rollover(&mut st);
    assert!(!go_again);
}

#[test]
fn auto_mainnet_rollover_never_moves_a_wallet_with_an_outdated_key() {
    let mut st = UiSnapshot {
        auto_mainnet_armed: true,
        mainnet_open: true,
        seed_outdated: true,
        active_mode: ActiveNetworkMode::PracticeTestnet,
        ..UiSnapshot::default()
    };
    let (go, saved) = evaluate_auto_mainnet_rollover(&mut st);
    assert!(!go);
    assert!(saved.is_some());
}

#[test]
fn mainnet_open_follows_core_not_a_date_in_the_app() {
    // Before core's genesis time, mainnet can't be open and nothing asks the network.
    assert!(!mainnet_may_be_open(MAINNET_GENESIS_UNIX - 1));
    assert!(!mainnet_may_be_open(0));
    // After it, it depends on whether this build of core can accept mainnet's opening at all
    // (the pinned Bitcoin checkpoint, set in the launch release).
    assert_eq!(
        mainnet_may_be_open(MAINNET_GENESIS_UNIX + 60),
        MAINNET_BTC_GENESIS_CHECKPOINT.is_some()
    );
}

#[test]
fn the_official_date_and_countdown_come_from_core() {
    // The formatter itself.
    assert_eq!(format_utc_moment(0), "1 January 1970 at 00:00 UTC");
    assert_eq!(
        format_utc_moment(1_798_761_600),
        "1 January 2027 at 00:00 UTC"
    );
    assert_eq!(
        format_utc_moment(951_825_600),
        "29 February 2000 at 12:00 UTC"
    );
    assert_eq!(
        format_utc_moment(1_735_689_599),
        "31 December 2024 at 23:59 UTC"
    );
    // The date shown is core's genesis time, whatever core sets it to.
    assert_eq!(
        official_mainnet_date(),
        format_utc_moment(MAINNET_GENESIS_UNIX)
    );
    // The countdown runs to core's time and stops there, never below zero.
    assert_eq!(seconds_to_official_mainnet(MAINNET_GENESIS_UNIX - 90), 90);
    assert_eq!(seconds_to_official_mainnet(MAINNET_GENESIS_UNIX), 0);
    assert_eq!(seconds_to_official_mainnet(MAINNET_GENESIS_UNIX + 3_600), 0);
    // Shown coarsely, never as a ticking seconds counter.
    assert_eq!(mainnet_opens_in(27 * 86_400 - 5), "in 27 days");
    assert_eq!(mainnet_opens_in(86_400 + 3_600 + 61), "in 26 hours");
    assert_eq!(mainnet_opens_in(30), "in a minute");
}

#[test]
fn before_the_date_it_is_named_and_after_it_the_network_decides() {
    assert_eq!(
        mainnet_opens_text(42),
        format!(
            "Mainnet opens on {}, or earlier if the network is ready.",
            official_mainnet_date()
        )
    );
    assert_eq!(
        mainnet_opens_text(0),
        "Mainnet opens when the network is ready."
    );
}

#[test]
fn only_a_node_taking_shares_says_mainnet_is_open() {
    let telemetry = |open: bool| NodeRpcResponse::NetworkTelemetry {
        epoch: EpochId(u64::from(open)),
        circulating_supply: Amount::ZERO,
        total_burned: Amount::ZERO,
        finalized_tx_count: 0,
        state_root: Hash32::ZERO,
        validator_address: Address::ZERO,
        connected_peers: 0,
        active_miners: u32::from(open),
        peers_seen_24h: 0,
    };
    assert!(reply_says_mainnet_open(&telemetry(true)));
    // A node in genesis standby (epoch 0, zero supply, zero miners) isn't open yet.
    assert!(!reply_says_mainnet_open(&telemetry(false)));
    assert!(!reply_says_mainnet_open(&NodeRpcResponse::Error(
        "not offered".into()
    )));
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
    init.exchange.spread_bot.proxy_address_short = String::from("address:testbot");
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
    let mainnet_addr = after_main.account_address;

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
    assert_ne!(after_test.account_address, mainnet_addr);

    let _ = std::fs::remove_dir_all(&tmp);
}

/// A Safety Vault withdrawal's time left is told to the minute, never as ticking seconds.
#[test]
fn vault_time_left_is_told_to_the_minute() {
    use super::display::vault_remaining_words;
    assert_eq!(
        vault_remaining_words(8 * 3_600 + 59 * 60),
        "8 h 59 min left"
    );
    assert_eq!(vault_remaining_words(30), "Under a minute left");
    assert_eq!(vault_remaining_words(0), "Arriving now");
    assert!(!vault_remaining_words(3_725).contains('s'));
}
