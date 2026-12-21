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

//! Use this computer from your phone: the code reads back as written (and as Credits Mobile
//! reads it), the port is chosen once and kept, a phone's key is checked before it is used,
//! rewards go to a phone only by the wallet's own choice and come back with one command, and
//! the duress PIN's decoy neither sees nor changes the real wallet's choice or port.

use std::net::{SocketAddr, UdpSocket};

use xcr_crypto::PublicKey;

use super::super::test_app::{App, PASSWORD, PIN, in_decoy};
use super::super::{UserCommand, guards_test_lock};
use super::*;

fn temp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-desk-home-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    xcr_secrets::ensure_owner_only_dir(&d).unwrap();
    d
}

fn key(b: u8) -> PublicKey {
    xcr_sdk::account_keypair(&[b; 32]).public_key()
}

#[test]
fn a_code_reads_back_as_written_and_as_the_phone_reads_it() {
    let addrs: Vec<SocketAddr> = vec![
        "192.168.1.20:9500".parse().unwrap(),
        "10.0.0.5:9500".parse().unwrap(),
    ];
    let code = encode(true, &addrs);
    // Credits Mobile's `core::home_node` tests read exactly this string.
    assert_eq!(code, "xcrhome1_mainnet_192.168.1.20:9500,10.0.0.5:9500");
    assert_eq!(parse(&code), Some((true, addrs)));
    let v6: Vec<SocketAddr> = vec!["[fd12:3456::7]:9501".parse().unwrap()];
    assert_eq!(parse(&encode(false, &v6)), Some((false, v6)));
}

#[test]
fn bad_codes_are_refused() {
    for bad in [
        "",
        "192.168.1.20:9500",
        "xcrhome1_",
        "xcrhome1_mainnet_",
        "xcrhome1_devnet_192.168.1.20:9500",
        "xcrhome1_mainnet_192.168.1.20",
        "xcrhome1_mainnet_192.168.1.20:0",
        "xcrhome1_mainnet_8.8.8.8:9500",
        "xcrhome1_mainnet_127.0.0.1:9500",
        "xcrhome1_mainnet_[2001:db8::1]:9500",
        "xcrhome1_mainnet_192.168.1.20:9500,",
    ] {
        assert_eq!(parse(bad), None, "{bad:?}");
    }
}

#[test]
fn only_local_network_addresses_are_offered() {
    for ip in lan_addresses() {
        assert!(is_local_network(&ip), "{ip}");
    }
    assert!(is_local_network(&"192.168.0.2".parse().unwrap()));
    assert!(is_local_network(&"fd00::2".parse().unwrap()));
    assert!(!is_local_network(&"100.64.0.1".parse().unwrap()));
    assert!(!is_local_network(&"::1".parse().unwrap()));
}

#[test]
fn the_port_is_chosen_once_per_network_and_kept() {
    let _guards = guards_test_lock();
    let dir = temp("port");
    let practice = fixed_port(&dir, false);
    let mainnet = fixed_port(&dir, true);
    assert_ne!(practice, mainnet);
    assert!(practice >= 1024 && mainnet >= 1024);
    // Kept: asked again, and as a new start would ask.
    assert_eq!(fixed_port(&dir, false), practice);
    assert_eq!(
        fs::read_to_string(dir.join("node-port-practice.txt"))
            .unwrap()
            .trim(),
        practice.to_string()
    );

    // Changing it: a free port is kept; nonsense, a low port, the other network's and one
    // another program holds are refused with a reason.
    let free = UdpSocket::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    assert_eq!(set_port(&dir, false, &free.to_string()), Ok(free));
    assert_eq!(fixed_port(&dir, false), free);
    assert!(set_port(&dir, false, "port").is_err());
    assert!(set_port(&dir, false, "80").is_err());
    assert!(
        set_port(&dir, false, &mainnet.to_string())
            .unwrap_err()
            .contains("other network")
    );
    let held = UdpSocket::bind("0.0.0.0:0").unwrap();
    let taken = held.local_addr().unwrap().port();
    assert!(
        set_port(&dir, false, &taken.to_string())
            .unwrap_err()
            .contains("taken by another program")
    );

    // Taken when the node starts: this run uses another port, and says so.
    fs::write(dir.join("node-port-practice.txt"), format!("{taken}\n")).unwrap();
    let start = port_to_start(&dir, false);
    assert_ne!(start, taken);
    assert!(BUSY.lock().unwrap()[0] == Some(taken));
    drop(held);
    assert_eq!(port_to_start(&dir, false), taken);
    assert!(BUSY.lock().unwrap()[0].is_none());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_phone_key_is_checked_before_it_is_used() {
    let own = key(1);
    let phone = key(2);
    let hex = watch_key_hex(&phone);
    assert_eq!(hex.len(), 66);
    assert_eq!(parse_watch_key(&hex, Some(&own)), Ok(phone));
    assert_eq!(
        parse_watch_key(&format!("  {}\n", hex.to_uppercase()), Some(&own)),
        Ok(phone)
    );
    assert!(parse_watch_key(&hex[..64], Some(&own)).is_err());
    assert!(parse_watch_key(&format!("{hex}00"), Some(&own)).is_err());
    assert!(parse_watch_key(&hex.replace(&hex[..2], "zz"), Some(&own)).is_err());
    // A kind of key wallets no longer use (Schnorr only) can't be paid.
    let old = format!("01{}", &hex[2..]);
    assert!(parse_watch_key(&old, Some(&own)).is_err());
    // This computer's own wallet is not a phone.
    assert!(
        parse_watch_key(&watch_key_hex(&own), Some(&own))
            .unwrap_err()
            .contains("own wallet")
    );
}

#[test]
fn rewards_go_to_a_phone_only_by_the_wallets_choice() {
    let _guards = guards_test_lock();
    let dir = temp("earn");
    let (own, phone) = (key(3), key(4));
    // No choice: the practice node earns for this wallet; on mainnet only a checked wallet earns.
    assert_eq!(earn_for(&dir, false, own), Some(own));
    assert_eq!(earn_for(&dir, true, own), None);
    // The wallet chose a phone on mainnet: that choice, and only it, replaces the check.
    fs::write(
        reward_file(&dir, &own, true),
        format!("{}\n", watch_key_hex(&phone)),
    )
    .unwrap();
    assert_eq!(earn_for(&dir, true, own), Some(phone));
    assert_eq!(earn_for(&dir, false, own), Some(own));
    // Another wallet starting the node doesn't pick up this wallet's choice.
    assert_eq!(earn_for(&dir, false, key(5)), Some(key(5)));
    assert_eq!(earn_for(&dir, true, key(5)), None);
    let _ = fs::remove_dir_all(&dir);
}

fn practice_key(app: &App) -> PublicKey {
    app.snap().practice_pubkey.expect("an open wallet")
}

#[test]
fn choosing_a_phone_and_switching_back() {
    let _guards = guards_test_lock();
    let app = App::new("home-node-choice");
    app.run(UserCommand::CreateOrSetupWallet {
        password: Some(PASSWORD.into()),
        recovery_words: None,
    });
    let own = practice_key(&app);
    let phone = key(6);
    app.run(UserCommand::HomeNode(HomeNodeCommand::SendRewardsTo {
        key_hex: watch_key_hex(&own),
    }));
    assert!(app.toast().contains("own wallet"));
    assert_eq!(app.snap().home_node.phone, None);

    app.run(UserCommand::HomeNode(HomeNodeCommand::SendRewardsTo {
        key_hex: watch_key_hex(&phone),
    }));
    let said = app.toast();
    assert!(said.contains(&ending(&phone.to_address())), "{said}");
    assert!(said.contains("stays in this computer's wallet"), "{said}");
    assert_eq!(app.snap().home_node.phone, Some(phone));
    assert_eq!(earn_for(&app.dir, false, own), Some(phone));

    app.run(UserCommand::HomeNode(HomeNodeCommand::KeepRewardsHere));
    assert!(app.toast().contains("its own wallet again"));
    assert_eq!(app.snap().home_node.phone, None);
    assert_eq!(earn_for(&app.dir, false, own), Some(own));
}

#[test]
fn the_decoy_neither_sees_nor_changes_the_real_wallets_choice_or_port() {
    let _guards = guards_test_lock();
    let app = App::with_duress_pin("home-node-decoy", &xcr_sdk::new_master_seed());
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    let real = practice_key(&app);
    let real_phone = key(7);
    app.run(UserCommand::HomeNode(HomeNodeCommand::SendRewardsTo {
        key_hex: watch_key_hex(&real_phone),
    }));
    let real_port = fixed_port(&app.dir, false);
    app.run(UserCommand::LockWallet);

    // The decoy: nothing of the real wallet's choice shows.
    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    assert!(in_decoy(&app));
    let decoy = practice_key(&app);
    assert_ne!(decoy, real);
    app.run(UserCommand::HomeNode(HomeNodeCommand::Refresh));
    assert_eq!(app.snap().home_node.phone, None);

    // It chooses its own phone and port; they work while it is open.
    let decoy_phone = key(8);
    app.run(UserCommand::HomeNode(HomeNodeCommand::SendRewardsTo {
        key_hex: watch_key_hex(&decoy_phone),
    }));
    assert_eq!(app.snap().home_node.phone, Some(decoy_phone));
    assert_eq!(earn_for(&app.dir, false, decoy), Some(decoy_phone));
    let free = UdpSocket::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    app.run(UserCommand::HomeNode(HomeNodeCommand::SetPort(
        free.to_string(),
    )));
    assert_eq!(fixed_port(&app.dir, false), free);
    assert!(!reward_file(&app.dir, &decoy, false).exists());
    app.run(UserCommand::LockWallet);

    // The real wallet finds its own choice and port as it left them.
    assert_eq!(fixed_port(&app.dir, false), real_port);
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    assert!(!in_decoy(&app));
    app.run(UserCommand::HomeNode(HomeNodeCommand::Refresh));
    assert_eq!(app.snap().home_node.phone, Some(real_phone));
    assert_eq!(earn_for(&app.dir, false, real), Some(real_phone));
    assert_eq!(earn_for(&app.dir, false, decoy), Some(decoy));
}
