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

//! One poller tick works for one wallet: the view, the folder and the seed it reads belong
//! together, and nothing it finds shows on another wallet's screen.

use xcr_primitives::Amount;

use super::snapshot::{mutate_state, pass_for_view};
use super::test_app::{App, PASSWORD, PIN};
use super::tick_wallet::TickWallet;
use super::{UserCommand, guards_test_lock};

#[test]
fn a_tick_never_pairs_a_seed_with_another_wallets_view_or_folder() {
    let _guards = guards_test_lock();
    let app = App::with_duress_pin("tick", &xcr_sdk::new_master_seed());
    let read = || TickWallet::read(&app.dir, &app.state, &app.unlocked);

    // A tick that began in the decoy.
    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    let tick = read();
    let scratch = crate::safety_tab::data_dir(&app.dir);
    assert_eq!(tick.dir, scratch);
    assert_eq!(tick.addr, app.snap().account_address);
    assert!(tick.seed(&app.dir, &app.unlocked).is_some());

    // The decoy locks and the real wallet opens while it runs: it gets no seed.
    app.run(UserCommand::LockWallet);
    assert!(tick.seed(&app.dir, &app.unlocked).is_none());
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    assert!(tick.seed(&app.dir, &app.unlocked).is_none());
    let real = read();
    assert_eq!(real.dir, app.dir);
    assert!(real.seed(&app.dir, &app.unlocked).is_some());

    // A seed that isn't the view's (one wallet's seed set, another's view still shown) is not
    // taken, as while a wallet opens, locks or switches network.
    mutate_state(&app.state, |st| {
        st.account_address = xcr_sdk::account_keypair(&[7; 32]).address();
    });
    assert!(read().seed(&app.dir, &app.unlocked).is_none());
    app.run(UserCommand::LockWallet);
}

#[test]
fn what_a_tick_finds_never_shows_on_another_wallets_screen() {
    let _guards = guards_test_lock();
    let app = App::with_duress_pin("tick-view", &xcr_sdk::new_master_seed());
    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    let tick = TickWallet::read(&app.dir, &app.state, &app.unlocked);
    // The decoy locks; the real wallet's locked view is back.
    app.run(UserCommand::LockWallet);
    let real_view = app.snap();
    assert_ne!(real_view.account_address, tick.addr);

    // What the decoy's tick finds afterwards is not shown.
    std::thread::scope(|s| {
        s.spawn(|| {
            let _view = pass_for_view(tick.addr, tick.mode);
            mutate_state(&app.state, |st| {
                st.balance = Amount::from_credits(999).unwrap();
                st.recent_events.push_front("Earned +999".into());
            });
        });
    });
    let after = app.snap();
    assert_eq!(after.balance, real_view.balance);
    assert_eq!(after.recent_events, real_view.recent_events);

    // A tick for the view on screen is shown, and once it ends this thread writes as usual.
    {
        let _view = pass_for_view(after.account_address, after.active_mode);
        mutate_state(&app.state, |st| {
            st.balance = Amount::from_credits(5).unwrap()
        });
    }
    assert_eq!(app.snap().balance, Amount::from_credits(5).unwrap());
    let _view = pass_for_view(tick.addr, tick.mode);
    drop(_view);
    mutate_state(&app.state, |st| {
        st.balance = Amount::from_credits(6).unwrap()
    });
    assert_eq!(app.snap().balance, Amount::from_credits(6).unwrap());
}
