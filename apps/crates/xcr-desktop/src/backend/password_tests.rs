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

//! Adding or changing the wallet's password after setup (`backend/password_ops.rs`), in the
//! real wallet and in the duress PIN's decoy. The decoy changes its own password (the PIN that
//! opens it) exactly as the real wallet changes its own: same checks, same words, and only its
//! own slot of the file is re-sealed.

use xcr_sdk::keystore_v6::{KEYSTORE_HEADER_LEN, KEYSTORE_SLOT_LEN};
use xcr_sdk::open_paired_wallet;

use super::test_app::{App, PASSWORD, PIN, in_decoy};
use super::{UserCommand, guards_test_lock};

const NEW: &str = "a much longer passphrase";

fn change(app: &App, current: Option<&str>, new: &str) -> String {
    app.run(UserCommand::ChangeWalletPassword {
        current: current.map(str::to_owned),
        new: new.to_owned(),
    });
    app.toast()
}

fn unlock(app: &App, password: &str) -> String {
    app.run(UserCommand::UnlockWallet {
        password: password.to_owned(),
    });
    app.toast()
}

/// The bytes of the slot `password` opens.
fn slot_bytes(app: &App, password: &str) -> Vec<u8> {
    let raw = std::fs::read(app.wallet()).unwrap();
    let slot = open_paired_wallet(&raw, password).unwrap().slot.unwrap();
    raw[KEYSTORE_HEADER_LEN + slot * KEYSTORE_SLOT_LEN
        ..KEYSTORE_HEADER_LEN + (slot + 1) * KEYSTORE_SLOT_LEN]
        .to_vec()
}

#[test]
fn a_wallet_without_a_password_can_add_one_later() {
    let _guards = guards_test_lock();
    let app = App::new("password-add");
    app.run(UserCommand::CreateOrSetupWallet {
        password: None,
        recovery_words: None,
    });
    let _ = app.toast();
    assert!(!app.snap().encrypted_on_disk);
    assert_eq!(change(&app, None, "short"), "Use at least 8 characters.");
    assert!(change(&app, None, NEW).starts_with("Password added."));
    assert!(app.snap().encrypted_on_disk, "the checkup step is done");
    app.run(UserCommand::LockWallet);
    assert!(unlock(&app, "wrong one").starts_with("Incorrect password"));
    assert_eq!(unlock(&app, NEW), "Wallet unlocked.");
    app.run(UserCommand::LockWallet);
}

#[test]
fn the_real_wallet_changes_its_password_and_keeps_its_duress_pin() {
    let _guards = guards_test_lock();
    let decoy = xcr_sdk::new_master_seed();
    let app = App::with_duress_pin("password-real", &decoy);
    assert_eq!(unlock(&app, PASSWORD), "Wallet unlocked.");
    assert!(!in_decoy(&app));
    let decoy_slot = slot_bytes(&app, PIN);

    // Every refusal says what to do, and changes nothing.
    assert_eq!(
        change(&app, Some("not it at all"), NEW),
        "That isn't the wallet's current password."
    );
    assert_eq!(
        change(&app, Some(PIN), NEW),
        "That isn't the wallet's current password.",
        "the duress PIN is not this wallet's password"
    );
    assert_eq!(
        change(&app, Some(PASSWORD), PASSWORD),
        "That's the password it has now."
    );
    assert_eq!(
        change(&app, Some(PASSWORD), "1234567"),
        "Use at least 8 characters."
    );

    assert!(change(&app, Some(PASSWORD), NEW).starts_with("Password changed."));
    assert_eq!(
        slot_bytes(&app, PIN),
        decoy_slot,
        "the decoy's slot is untouched"
    );
    app.run(UserCommand::LockWallet);

    assert!(unlock(&app, PASSWORD).starts_with("Incorrect password"));
    assert_eq!(unlock(&app, NEW), "Wallet unlocked.");
    assert!(!in_decoy(&app));
    assert!(app.snap().safety.duress_on, "the duress PIN is still on");
    app.run(UserCommand::LockWallet);
    assert_eq!(unlock(&app, PIN), "Wallet unlocked.");
    assert!(in_decoy(&app), "the duress PIN still opens the decoy");
    app.run(UserCommand::LockWallet);
}

#[test]
fn the_decoy_changes_its_own_password_exactly_as_the_real_wallet_does() {
    let _guards = guards_test_lock();
    let decoy = xcr_sdk::new_master_seed();
    let app = App::with_duress_pin("password-decoy", &decoy);

    // What the real wallet says to each kind of attempt.
    assert_eq!(unlock(&app, PASSWORD), "Wallet unlocked.");
    let real_says = [
        change(&app, Some(PIN), NEW),
        change(&app, Some(PASSWORD), "1234567"),
        change(&app, Some(PASSWORD), PASSWORD),
    ];
    app.run(UserCommand::LockWallet);

    // The decoy: its password is the PIN, and the real wallet's password is refused as a
    // wrong password, just as the real wallet refuses the PIN.
    assert_eq!(unlock(&app, PIN), "Wallet unlocked.");
    assert!(in_decoy(&app));
    assert!(
        app.snap().encrypted_on_disk,
        "the decoy has a password, as the real one"
    );
    let real_slot = slot_bytes(&app, PASSWORD);
    let decoy_says = [
        change(&app, Some(PASSWORD), NEW),
        change(&app, Some(PIN), "1234567"),
        change(&app, Some(PIN), PIN),
    ];
    assert_eq!(
        real_says[0], decoy_says[0],
        "a wrong current password reads the same"
    );
    assert_eq!(decoy_says[0], "That isn't the wallet's current password.");
    assert_eq!(real_says[1], decoy_says[1]);
    assert_eq!(decoy_says[1], "Use at least 8 characters.");
    assert_eq!(real_says[2], "That's the password it has now.");
    // The PIN is shorter than 8, so the length rule speaks first, as it does for a real
    // wallet whose password was set short at setup. The same order of checks on both sides.
    assert_eq!(decoy_says[2], "Use at least 8 characters.");

    // A new password that would open the other slot is refused with neutral words. From the
    // real wallet the PIN is too short to be a password at all, which is the same rule.
    assert_eq!(
        change(&app, Some(PIN), PASSWORD),
        "Choose a different password."
    );
    app.run(UserCommand::LockWallet);
    assert_eq!(unlock(&app, PASSWORD), "Wallet unlocked.");
    assert_eq!(
        change(&app, Some(PASSWORD), PIN),
        "Use at least 8 characters."
    );
    app.run(UserCommand::LockWallet);
    assert_eq!(unlock(&app, PIN), "Wallet unlocked.");

    // The change itself: the same words as the real wallet's, and only the decoy's slot.
    let said = change(&app, Some(PIN), NEW);
    assert!(said.starts_with("Password changed."), "{said}");
    assert_eq!(change(&app, Some(NEW), NEW), real_says[2]);
    assert_eq!(
        slot_bytes(&app, PASSWORD),
        real_slot,
        "the real wallet's slot is untouched"
    );
    app.run(UserCommand::LockWallet);

    assert!(unlock(&app, PIN).starts_with("Incorrect password"));
    assert_eq!(unlock(&app, NEW), "Wallet unlocked.");
    assert!(in_decoy(&app), "the new password opens the decoy");
    app.run(UserCommand::LockWallet);
    assert_eq!(unlock(&app, PASSWORD), "Wallet unlocked.");
    assert!(!in_decoy(&app), "the real wallet opens as before");
    assert!(app.snap().safety.duress_on);
    app.run(UserCommand::LockWallet);
}

/// Setup holds a password to the same minimum as the password card, whatever sends it.
#[test]
fn setup_refuses_a_short_password_and_makes_no_wallet() {
    let _guards = guards_test_lock();
    let app = App::new("password-setup-short");
    app.run(UserCommand::CreateOrSetupWallet {
        password: Some(String::from("1234567")),
        recovery_words: None,
    });
    assert_eq!(app.toast(), "Use at least 8 characters.");
    assert!(!app.snap().initialized, "no wallet was made");
    assert!(!app.wallet().exists());
}
