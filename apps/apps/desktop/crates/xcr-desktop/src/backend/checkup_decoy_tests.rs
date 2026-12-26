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

//! The security checkup never gives the duress PIN away (`screens/checkup.rs`). Setting one
//! changes nothing in the checkup, and the wallet the duress PIN opens shows the checkup of a
//! wallet that never set anything up: no step names the duress PIN or Silent SOS, and what the
//! real wallet did (its phrase checked, its scam shield on) is simply "not yet" there.

use xcr_primitives::Amount;

use super::shield::ShieldCommand;
use super::test_app::{App, PASSWORD, PIN, in_decoy};
use super::{UiSnapshot, UserCommand, guards_test_lock};
use crate::screens::checkup::checkup;

/// The checkup as a person sees it: every step's title, whether it's done, and its line.
fn seen(s: &UiSnapshot) -> Vec<(String, bool, String)> {
    checkup(s, crate::kit::now_unix())
        .into_iter()
        .map(|c| (c.title.to_owned(), c.done, c.detail))
        .collect()
}

#[test]
fn a_decoys_checkup_looks_like_a_wallet_with_nothing_set_up() {
    let _guards = guards_test_lock();

    // A wallet with a password and nothing else.
    let plain = App::new("checkup-plain");
    plain.run(UserCommand::CreateOrSetupWallet {
        password: Some(PASSWORD.into()),
        recovery_words: None,
    });
    let nothing_set_up = seen(&plain.snap());
    plain.run(UserCommand::LockWallet);
    drop(plain);

    // The same, with a duress PIN: the checkup is unchanged.
    let decoy = xcr_sdk::new_master_seed();
    let app = App::with_duress_pin("checkup-decoy", &decoy);
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    assert!(!in_decoy(&app));
    assert_eq!(
        seen(&app.snap()),
        nothing_set_up,
        "a duress PIN changed the real wallet's checkup"
    );

    // The real wallet checks its phrase and turns the scam shield on.
    app.run(UserCommand::ConfirmPhraseChecked);
    app.run(UserCommand::Shield(ShieldCommand::Set {
        on: true,
        threshold: Amount::from_credits(50).unwrap(),
        window_secs: xcr_sdk::recipient_shield::DEFAULT_SHIELD_WINDOW_SECS,
    }));
    let real = seen(&app.snap());
    assert!(real[0].1, "the phrase check counts: {real:?}");
    assert!(
        app.snap().shield.policy_at(crate::kit::now_unix()).enabled,
        "the shield is on"
    );
    app.run(UserCommand::LockWallet);

    // The decoy: a wallet that never set anything up.
    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    assert!(in_decoy(&app));
    let shown = seen(&app.snap());
    assert_eq!(
        shown, nothing_set_up,
        "the decoy's checkup differs from a wallet with nothing set up"
    );
    for (title, _, detail) in &shown {
        let text = format!("{title} {detail}").to_lowercase();
        for word in ["duress", "sos", "decoy", "pin", "guardian"] {
            assert!(!text.contains(word), "{text}");
        }
    }
    app.run(UserCommand::LockWallet);

    // The real wallet keeps what it did.
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    assert!(app.snap().phrase_checked, "the real wallet's check is kept");
    app.run(UserCommand::LockWallet);
}
