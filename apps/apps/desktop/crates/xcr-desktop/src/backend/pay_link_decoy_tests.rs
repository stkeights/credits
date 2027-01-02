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

//! A payment link that arrives while the wallet is locked opens after unlock exactly the same
//! whichever password opened it: the real wallet's, or the duress PIN's decoy. Nothing on
//! screen may tell the two apart (`screens/pay/link.rs`).

use std::sync::mpsc::Receiver;

use super::test_app::{App, PASSWORD, PIN, in_decoy};
use super::{UiSnapshot, UserCommand, guards_test_lock};
use crate::review;
use crate::screens::pay::link::FILLED;
use crate::screens::pay::link::tests::{REQUEST, WEB, form, harness, says};

fn sent_anything(rx: &Receiver<UserCommand>) -> bool {
    rx.try_iter().any(|c| {
        matches!(
            c,
            UserCommand::SendSimplePayment { .. } | UserCommand::Cancellable(_)
        )
    })
}

#[test]
fn a_link_opens_the_same_after_unlock_with_either_password() {
    let _guards = guards_test_lock();
    let decoy = xcr_sdk::new_master_seed();
    let app = App::with_duress_pin("pay-link-decoy", &decoy);
    // Set up as a person would have it: through the first-run steps, earning left off.
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    app.run(UserCommand::CompleteOnboarding {
        enable_earning: false,
        arm_mainnet: false,
    });
    app.run(UserCommand::LockWallet);
    let mut seen = Vec::new();
    for (password, is_decoy) in [(PASSWORD, false), (PIN, true)] {
        let locked: UiSnapshot = (*app.snap()).clone();
        assert!(locked.locked);
        let (mut h, rx) = harness(locked);
        h.state_mut().ui.open_link(WEB);
        h.run_steps(3);
        assert!(h.state().ui.held_link.is_some(), "the link was dropped");
        assert!(!says(&h, "maya"), "the unlock screen showed the link");

        app.run(UserCommand::UnlockWallet {
            password: password.into(),
        });
        assert_eq!(in_decoy(&app), is_decoy);
        h.state_mut().snap = (*app.snap()).clone();
        h.run_steps(4);
        assert!(h.state().ui.held_link.is_none(), "the link never opened");
        assert_eq!(form(&h).0, REQUEST);
        assert!(!review::is_open(&h.ctx));
        assert!(!sent_anything(&rx));
        seen.push((
            form(&h),
            h.state().ui.screen,
            h.state().ui.pay.segment,
            says(&h, FILLED),
        ));
        app.run(UserCommand::LockWallet);
    }
    assert_eq!(seen[0], seen[1], "the decoy showed the link differently");
}
