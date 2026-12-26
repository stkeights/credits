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

//! The scam shield on the command thread: where its book goes, what the send form and review
//! are told, and core's refusals in the app's words.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use xcr_primitives::{Address, Amount};
use xcr_sdk::{UnlockedSeed, ZeroizingSeed};

use super::super::dispatch::handle_command;
use super::super::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, UserCommand, guards_test_lock, read_state,
};
use super::{ShieldCommand, plain_refusal, shield_book_path};

#[test]
fn core_refusals_read_in_the_apps_words() {
    let core = "Error: Your new-recipient shield stopped this payment: 120 XCR is above your \
                limit of 50 XCR to someone new. It must be sent with xcr-cli send-cancellable.";
    let said = plain_refusal(core).unwrap();
    assert!(said.starts_with(
        "Your scam shield stopped this payment: 120 XCR is above your limit of 50 XCR to someone new."
    ));
    assert!(!said.contains("xcr-cli"), "no command-line tools named");
    assert!(!said.contains('\u{2014}'), "no em-dash");
    assert_eq!(plain_refusal("Not enough XCR"), None);
}

#[test]
fn each_wallet_and_network_has_its_own_book() {
    let dir = PathBuf::from("/data");
    let a = Address::from_bytes([1; 32]);
    let b = Address::from_bytes([2; 32]);
    let test = shield_book_path(&dir, &a, ActiveNetworkMode::PracticeTestnet);
    assert!(test.starts_with(&dir));
    assert_ne!(
        test,
        shield_book_path(&dir, &a, ActiveNetworkMode::MainnetLiveOrStandby)
    );
    assert_ne!(
        test,
        shield_book_path(&dir, &b, ActiveNetworkMode::PracticeTestnet)
    );
}

#[test]
fn the_shield_holds_large_payments_to_new_recipients_and_the_form_knows_before_signing() {
    let _guards = guards_test_lock();
    let dir = std::env::temp_dir().join(format!("xcr-desk-shield-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
    let state: SharedUiState = Arc::new(Mutex::new(Arc::new(UiSnapshot::default())));
    let unlocked: Arc<Mutex<Option<UnlockedSeed>>> = Arc::new(Mutex::new(None));
    let bot: Arc<Mutex<Option<ZeroizingSeed>>> = Arc::new(Mutex::new(None));
    let port = Arc::new(Mutex::new(None));
    let run = |cmd| {
        handle_command(cmd, &dir, &state, &unlocked, &bot, &port, &port);
    };
    run(UserCommand::CreateOrSetupWallet {
        password: Some("a long password".into()),
        recovery_words: None,
    });
    let snap = read_state(&state);
    assert!(snap.shield.loaded, "the shield is read when a wallet opens");
    assert_eq!(snap.shield.owner, snap.account_address);
    assert!(!snap.shield.policy.enabled);

    let window = xcr_sdk::recipient_shield::DEFAULT_SHIELD_WINDOW_SECS;
    run(UserCommand::Shield(ShieldCommand::Set {
        on: true,
        threshold: Amount::from_credits(50).unwrap(),
        window_secs: window,
    }));
    let snap = read_state(&state);
    assert_eq!(
        snap.toast.as_ref().map(|t| t.0.as_str()),
        Some("Your scam shield is on.")
    );
    assert!(snap.shield.policy.enabled);
    assert!(shield_book_path(&dir, &snap.account_address, snap.active_mode).exists());

    let big = Amount::from_credits(120).unwrap();
    let small = Amount::from_credits(10).unwrap();
    let held = crate::safety_tab::shield_held(&snap, "@someone.xcr", big);
    assert!(held.as_ref().is_some_and(|(secs, _)| *secs >= window));
    assert_eq!(
        crate::safety_tab::shield_held(&snap, "@someone.xcr", small),
        None
    );
    // A @handle takes a cancel window; a private address can't, so the form stops there.
    assert_eq!(
        crate::safety_tab::shield_blocks(&snap, "@someone.xcr", big),
        None
    );
    let private = snap.stealth_uri.clone();
    let why = crate::safety_tab::shield_blocks(&snap, &private, big).unwrap();
    assert!(why.starts_with("Your scam shield holds this payment because"));
    assert_eq!(
        crate::safety_tab::shield_blocks(&snap, &private, small),
        None
    );

    // Trusting someone is kept in the book; locking clears the view.
    run(UserCommand::Shield(ShieldCommand::Trust {
        name: "Maya".into(),
        address: "@maya.xcr".into(),
    }));
    assert!(
        read_state(&state)
            .toast
            .as_ref()
            .is_some_and(|t| t.0.starts_with("Maya is trusted.")),
        "{:?}",
        read_state(&state).toast
    );
    run(UserCommand::LockWallet);
    assert!(!read_state(&state).shield.loaded);
    let _ = std::fs::remove_dir_all(&dir);
}
