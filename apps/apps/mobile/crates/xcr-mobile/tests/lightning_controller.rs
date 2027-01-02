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

//! The Lightning commands through the controller: a lock refused before anything is signed
//! when it can't work, and each wallet's list in its own folder, so the duress PIN's decoy
//! never sees the real one.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_mobile::core::controller::lightning::LightningCommand;
use xcr_mobile::core::controller::safety::SafetyCommand;
use xcr_mobile::core::lightning::*;
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore, Snapshot};
use xcr_primitives::{Address, Amount, Hash32};

/// A practice-network invoice for 21,000 sats, "Coffee", made at 1,765,000,000 for an hour.
const INVOICE: &str = "lntb210u1p5n8s6qpp5g6hhwkwr8wuu47pa0ntwhl8j0zyu6gsddpm5laqgfuvz064tf3vqdq2gdhkven9v5xqrrsstfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6q8x0k0";
const MADE: u64 = 1_765_000_000;

fn xcr(whole: u64) -> Amount {
    Amount::from_credits(u128::from(whole)).unwrap()
}

/// An invoice made now (so it can still be paid), with `description` and `expiry`.
fn fresh(sats: u64, description: &str, age: u64, expiry: u64) -> (String, [u8; 32], Hash32) {
    xcr_mobile::core::demo::lightning::invoice(0x21, sats, description, age, expiry)
}

const PASSCODE: &str = "correct horse";
const PIN: &str = "13579024";

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-ln-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn wait(ctrl: &Controller, what: &str, done: impl Fn(&Snapshot) -> bool) -> Arc<Snapshot> {
    let start = Instant::now();
    loop {
        let s = ctrl.snapshot();
        if done(&s) && s.busy.is_none() {
            return s;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "timed out waiting for {what}: {:?}",
            s.toast
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn toast_has(s: &Snapshot, words: &str) -> bool {
    s.toast.as_ref().is_some_and(|(t, ..)| t.contains(words))
}

fn start(tag: &str) -> (PathBuf, Controller) {
    let dir = temp_dir(tag);
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    wait(&ctrl, "wallet", |s| s.ready());
    (dir, ctrl)
}

fn lightning(ctrl: &Controller, c: LightningCommand) {
    ctrl.send(Command::Lightning(c));
}

#[test]
fn a_lock_is_refused_before_anything_is_signed_when_it_cant_work() {
    let (dir, ctrl) = start("refusals");
    let me = ctrl.snapshot().address;
    let maker = Address::from_bytes([0x4c; 32]);
    // A real-Bitcoin invoice on the practice network.
    let (_, _, real) =
        xcr_wallet::cli_generate_bolt11_swap_invoice("lnbc", 500, "x", 3_600, MADE, [3; 32])
            .unwrap();
    lightning(
        &ctrl,
        LightningCommand::Lock {
            invoice: real,
            maker,
            xcr: xcr(1),
        },
    );
    wait(&ctrl, "wrong network", |s| toast_has(s, "another network"));
    // An invoice that ran out long ago.
    lightning(
        &ctrl,
        LightningCommand::Lock {
            invoice: INVOICE.into(),
            maker,
            xcr: xcr(1),
        },
    );
    wait(&ctrl, "expired", |s| toast_has(s, "has run out"));
    // Its own address, and more than the wallet holds.
    let (now_inv, _, _) = fresh(1_000, "Lunch", 0, 7_200);
    lightning(
        &ctrl,
        LightningCommand::Lock {
            invoice: now_inv.clone(),
            maker: me,
            xcr: xcr(1),
        },
    );
    wait(&ctrl, "own address", |s| toast_has(s, "own address"));
    lightning(
        &ctrl,
        LightningCommand::Lock {
            invoice: now_inv,
            maker,
            xcr: xcr(1),
        },
    );
    wait(&ctrl, "balance", |s| {
        toast_has(s, "Not enough available XCR")
    });
    // Nothing was kept for any of them.
    assert!(!book_path(&dir, &me, Network::Testnet).exists());
    assert!(
        ctrl.snapshot()
            .lightning
            .items_for(me, Network::Testnet)
            .is_empty()
    );
    // A damaged code is refused before the network is asked.
    lightning(
        &ctrl,
        LightningCommand::Check {
            code: "xcrlnpay1_zz".into(),
        },
    );
    wait(&ctrl, "damaged code", |s| {
        toast_has(s, "incomplete or damaged")
    });

    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn each_wallets_list_lives_in_its_own_folder_and_the_decoy_never_sees_the_real_one() {
    let (dir, ctrl) = start("decoy");
    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PASSCODE.into(),
        pin: PIN.into(),
        decoy_words: String::new(),
    }));
    let real = wait(&ctrl, "duress on", |s| s.safety.duress_on);
    assert_eq!(real.lightning.scope, Some((real.address, Network::Testnet)));
    // Writing the list (here: taking off a payment it doesn't have) keeps it in the wallet's
    // folder, under its own address and network.
    lightning(&ctrl, LightningCommand::Forget(Hash32([5; 32])));
    wait(&ctrl, "real list", |s| {
        toast_has(s, "Removed from this phone's list")
    });
    let real_book = book_path(&dir, &real.address, Network::Testnet);
    assert!(real_book.exists());
    let before = std::fs::read(&real_book).unwrap();

    ctrl.send(Command::Lock);
    let locked = wait(&ctrl, "lock", |s| s.locked);
    assert_eq!(locked.lightning, Default::default(), "nothing kept on lock");
    ctrl.send(Command::Unlock {
        passcode: PIN.into(),
    });
    let decoy = wait(&ctrl, "decoy", |s| {
        s.ready() && s.address != real.address && s.lightning.scope == Some((s.address, s.network))
    });
    assert!(!decoy.lightning.unreadable);
    lightning(&ctrl, LightningCommand::Forget(Hash32([6; 32])));
    wait(&ctrl, "decoy list", |s| {
        toast_has(s, "Removed from this phone's list")
    });
    // The decoy's list is in its throwaway folder, never the app's; the real one is untouched.
    assert!(!book_path(&dir, &decoy.address, Network::Testnet).exists());
    assert_eq!(std::fs::read(&real_book).unwrap(), before);

    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    let _ = std::fs::remove_dir_all(&dir);
}
