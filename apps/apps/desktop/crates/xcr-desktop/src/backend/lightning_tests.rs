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

//! The Lightning commands on the command thread (`backend::lightning`): when the poller asks
//! for a load or a take-back round, a lock refused before anything is signed when it can't
//! work, and each wallet's list in its own folder, so the duress PIN's decoy never sees the
//! real one and never writes to the app's folder.

use xcr_primitives::{Address, Amount, Hash32};
use xcr_wallet::atomic_swaps::HtlcView;

use super::lightning::{LightningCommand, Trigger};
use super::test_app::{App, PASSWORD, PIN, in_decoy};
use super::{ActiveNetworkMode, UiSnapshot, UserCommand, guards_test_lock};
use crate::lightning::{LightningView, LnItem, Role, book_path};

const NET: ActiveNetworkMode = ActiveNetworkMode::PracticeTestnet;

fn xcr(whole: u64) -> Amount {
    Amount::from_credits(u128::from(whole)).unwrap()
}

fn run(app: &App, c: LightningCommand) -> String {
    app.run(UserCommand::Lightning(c));
    app.toast()
}

/// Files whose name starts with `lightning-` directly in `dir`.
fn books(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with("lightning-"))
        .collect()
}

#[test]
fn the_poller_loads_each_wallet_and_takes_back_what_ran_out_once() {
    let me = Address::from_bytes([7; 32]);
    let item = LnItem {
        role: Role::Payer,
        escrow_id: Hash32([1; 32]),
        other: Address::from_bytes([9; 32]),
        xcr: xcr(5),
        expiry_unix: 1_000,
        kept_unix: 900,
        invoice: "lntb1".into(),
    };
    let lock = HtlcView {
        escrow_id: item.escrow_id,
        sender: me,
        recipient: item.other,
        amount: item.xcr,
        hashlock: Hash32([2; 32]),
        expiry_unix: 1_000,
        status: HtlcView::OPEN,
        revealed_preimage: None,
    };
    let snap = |online: bool, addr: Address| {
        let mut s = UiSnapshot {
            initialized: true,
            locked: false,
            node_online: online,
            account_address: addr,
            active_mode: NET,
            lightning: LightningView {
                scope: Some((me, NET)),
                items: vec![item.clone()],
                unreadable: false,
            },
            ..UiSnapshot::default()
        };
        s.atomic_swaps.htlcs = vec![lock.clone()];
        s
    };
    let mut t = Trigger::default();
    assert_eq!(t.tick(&snap(true, me), 500), Some(LightningCommand::Load));
    // Before its time limit nothing is due.
    assert_eq!(t.tick(&snap(true, me), 999), None);
    // Offline, nothing is asked for.
    assert_eq!(t.tick(&snap(false, me), 1_001), None);
    assert_eq!(
        t.tick(&snap(true, me), 1_001),
        Some(LightningCommand::TakeBackDue)
    );
    // Not asked again straight away while the answer is on its way.
    assert_eq!(t.tick(&snap(true, me), 1_002), None);
    // A locked wallet asks for nothing.
    let mut locked = snap(true, me);
    locked.locked = true;
    assert_eq!(t.tick(&locked, 1_003), None);
    // Unlocked again, it reads the list again (a lock clears it).
    assert_eq!(t.tick(&snap(true, me), 1_003), Some(LightningCommand::Load));
    // Another wallet (the decoy, say) loads its own list first, and sees none of these.
    let other = Address::from_bytes([8; 32]);
    assert_eq!(
        t.tick(&snap(true, other), 1_004),
        Some(LightningCommand::Load)
    );
    assert_eq!(t.tick(&snap(true, other), 1_005), None);
}

#[test]
fn a_lock_is_refused_before_anything_is_signed_when_it_cant_work() {
    let _guards = guards_test_lock();
    let app = App::new("ln-refusals");
    app.run(UserCommand::CreateOrSetupWallet {
        password: Some(PASSWORD.into()),
        recovery_words: None,
    });
    let _ = app.toast();
    let me = app.snap().account_address;
    let maker = Address::from_bytes([0x4c; 32]);
    // A real-Bitcoin invoice on the practice network.
    let (_, _, real) = xcr_wallet::cli_generate_bolt11_swap_invoice(
        "lnbc",
        500,
        "x",
        3_600,
        1_765_000_000,
        [3; 32],
    )
    .unwrap();
    let lock = |invoice: &str, maker: Address| LightningCommand::Lock {
        invoice: invoice.into(),
        maker,
        xcr: xcr(1),
    };
    assert!(run(&app, lock(&real, maker)).contains("another network"));
    // An invoice that ran out long ago (the one in `crate::lightning`'s tests, made in 2025).
    let old = "lntb210u1p5n8s6qpp5g6hhwkwr8wuu47pa0ntwhl8j0zyu6gsddpm5laqgfuvz064tf3vqdq2gdhkven9v5xqrrsstfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6q8x0k0";
    let said = run(&app, lock(old, maker));
    assert!(said.contains("has run out"), "{said}");
    // Its own address, and more than the wallet holds.
    let (now_inv, _, _) = crate::lightning_tab::sample::invoice(0x21, 1_000, "Lunch", 0, 7_200);
    assert!(run(&app, lock(&now_inv, me)).contains("own address"));
    assert!(run(&app, lock(&now_inv, maker)).contains("Not enough available XCR"));
    // Nothing was kept for any of them.
    assert!(books(&app.dir).is_empty());
    assert!(app.snap().lightning.items_for(me, NET).is_empty());
    // A damaged code is refused before the network is asked.
    let said = run(
        &app,
        LightningCommand::Check {
            code: "xcrlnpay1_zz".into(),
        },
    );
    assert!(said.contains("incomplete or damaged"), "{said}");
    app.run(UserCommand::LockWallet);
}

#[test]
fn each_wallets_list_lives_in_its_own_folder_and_the_decoy_never_sees_the_real_one() {
    let _guards = guards_test_lock();
    let decoy_seed = xcr_sdk::new_master_seed();
    let app = App::with_duress_pin("ln-decoy", &decoy_seed);
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    assert!(!in_decoy(&app));
    let _ = run(&app, LightningCommand::Load);
    let real = app.snap();
    assert_eq!(real.lightning.scope, Some((real.account_address, NET)));
    // Writing the list (here: taking off a payment it doesn't have) keeps it in the wallet's
    // folder, under its own address and network.
    assert!(
        run(&app, LightningCommand::Forget(Hash32([5; 32])))
            .starts_with("Removed from this computer's list")
    );
    let real_book = book_path(&app.dir, &real.account_address, NET);
    assert!(real_book.exists());
    let before = std::fs::read(&real_book).unwrap();
    app.run(UserCommand::LockWallet);
    assert_eq!(
        app.snap().lightning,
        LightningView::default(),
        "nothing kept on lock"
    );

    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    assert!(in_decoy(&app));
    let _ = run(&app, LightningCommand::Load);
    let decoy = app.snap();
    assert_ne!(decoy.account_address, real.account_address);
    assert_eq!(decoy.lightning.scope, Some((decoy.account_address, NET)));
    assert!(decoy.lightning.items.is_empty() && !decoy.lightning.unreadable);
    assert!(
        run(&app, LightningCommand::Forget(Hash32([6; 32])))
            .starts_with("Removed from this computer's list")
    );
    // The decoy's list is in its throwaway folder, never the app's; the real one is untouched.
    assert_eq!(
        books(&app.dir).len(),
        1,
        "the decoy wrote to the app's folder"
    );
    assert_eq!(std::fs::read(&real_book).unwrap(), before);
    app.run(UserCommand::LockWallet);
}
