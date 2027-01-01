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

//! The outbox (`crate::outbox`, the Outbox card on Node): its file round trip, keeping a
//! payment once by its transaction id, sending each due item once and backing off, giving up
//! after a few tries, "Try again" and "Remove", when the poller asks for a round, the duress
//! PIN's decoy keeping an outbox of its own, and the card saying what each item is.

use std::sync::mpsc;

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_p2p::NodeRpcRequest;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_wallet::offline::{RelayStatus, RelayView, relay_code};

use super::outbox::{OutboxCommand, Trigger};
use super::test_app::{App, PASSWORD, PIN, in_decoy};
use super::{UiSnapshot, UserCommand, guards_test_lock};
use crate::outbox::{
    ItemState, Kept, MAX_TRIES, OutboxItem, Outcome, Unreadable, Whose, decode, encode, forward,
    keep, load, outbox_path, plain_reason, remove, save, track_own, try_again,
};

/// A real signed payment code (`xcrrelay1_…`) from `seed`, on payment lane `lane`.
fn signed_code(seed: [u8; 32], lane: u32, credits: u64) -> (String, Hash32) {
    let to = Address::from_bytes([0x5a; 32]);
    let amount = Amount::from_credits(u128::from(credits)).unwrap();
    let fee = Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS);
    let chain = xcr_consensus::NetworkProfile::TestnetBeta.chain_domain();
    let (sender, sender_pubkey, tx_id, signature_bytes) =
        xcr_sdk::sign_parallel_lane_pay(&chain, &seed, &to, lane, 0, amount, fee).unwrap();
    let req = NodeRpcRequest::ParallelLanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient: to,
        lane_id: lane,
        lane_seq: 0,
        amount,
        fee,
        signature_bytes,
    };
    (relay_code(&req), tx_id)
}

fn waiting(tx: u8) -> OutboxItem {
    OutboxItem {
        whose: Whose::Theirs,
        tx_id: Hash32([tx; 32]),
        from: Address::from_bytes([1; 32]),
        to: Address::from_bytes([2; 32]),
        amount: Amount::from_bits(1_000_000),
        offline_payment: false,
        kept_unix: 1_000,
        tries: 0,
        next_try_unix: 1_000,
        state: ItemState::Waiting,
        via: String::new(),
        code: format!("xcrrelay1_{tx}"),
    }
}

#[test]
fn the_outbox_file_round_trips_and_only_opens_for_its_wallet() {
    let dir = std::env::temp_dir().join(format!("xcr-desk-outbox-file-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let me = Address::from_bytes([9; 32]);
    let path = outbox_path(&dir, &me, "practice");
    assert!(path.starts_with(&dir));
    let seed = [3u8; 32];
    assert_eq!(load(&path, &seed), Ok(Vec::new()));
    let mut items = vec![waiting(1), waiting(2), waiting(3)];
    items[1].state = ItemState::Refused("Too late.".into());
    items[1].whose = Whose::Mine;
    items[1].code.clear();
    items[1].via = "text message".into();
    items[2].state = ItemState::Accepted { already: true };
    items[2].offline_payment = true;
    items[2].tries = 2;
    save(&path, &seed, &items).unwrap();
    assert_eq!(load(&path, &seed), Ok(items.clone()));
    let raw = std::fs::read(&path).unwrap();
    assert!(
        !raw.windows(10).any(|w| w == b"xcrrelay1_"),
        "not encrypted"
    );
    assert_eq!(load(&path, &[4u8; 32]), Err(Unreadable));
    let mut bad = raw.clone();
    bad[20] ^= 1;
    std::fs::write(&path, bad).unwrap();
    assert_eq!(load(&path, &seed), Err(Unreadable));
    let mut odd = waiting(4);
    odd.state = ItemState::Refused("a\tb\nc".into());
    assert_eq!(
        decode(&encode(&[odd])).unwrap()[0].state,
        ItemState::Refused("a b c".into())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_code_is_kept_once_by_its_transaction_id_and_says_whose_it_is() {
    let _guards = guards_test_lock();
    xcr_wallet::set_cli_network(xcr_consensus::NetworkProfile::TestnetBeta);
    let their_seed = [0x11; 32];
    let (code, tx) = signed_code(their_seed, 7, 3);
    let me = Address::from_bytes([0x77; 32]);
    let mut items = Vec::new();
    assert_eq!(keep(&mut items, &code, &me, 500), Ok(Kept::New(0)));
    assert_eq!((items[0].tx_id, items[0].whose), (tx, Whose::Theirs));
    assert_eq!(
        keep(&mut items, &format!("  {code}\n"), &me, 600),
        Ok(Kept::AlreadyHere(0))
    );
    let mid = code.len() / 2;
    let flip = if &code[mid..=mid] == "A" { "B" } else { "A" };
    let changed = format!("{}{flip}{}", &code[..mid], &code[mid + 1..]);
    assert!(keep(&mut items, &changed, &me, 700).is_err());
    assert_eq!(items.len(), 1);
    let mine = xcr_sdk::account_keypair(&their_seed).address();
    let mut own = Vec::new();
    keep(&mut own, &code, &mine, 500).unwrap();
    assert_eq!(own[0].whose, Whose::Mine);
}

#[test]
fn each_due_item_is_sent_once_and_failed_tries_back_off_then_stop() {
    // Dedupe: one the network already has is marked done, and nothing done is sent again.
    let mut items = vec![waiting(1), waiting(2)];
    forward(&mut items, 1_000, |i| {
        if i.tx_id == Hash32([1; 32]) {
            Outcome::AlreadyThere
        } else {
            Outcome::Accepted
        }
    });
    assert_eq!(items[0].state, ItemState::Accepted { already: true });
    let mut again = 0;
    forward(&mut items, 2_000, |_| {
        again += 1;
        Outcome::Accepted
    });
    assert_eq!(again, 0);

    // Back-off: longer waits, then it stops and asks.
    let mut items = vec![waiting(1), waiting(2)];
    let mut now = 1_000;
    let mut waits = Vec::new();
    for n in 1..=MAX_TRIES {
        let mut tried = 0;
        let round = forward(&mut items, now, |_| {
            tried += 1;
            Outcome::Unreachable
        });
        assert_eq!(tried, 1, "the network is down: only the first is tried");
        assert_eq!(items[1].tries, 0);
        if n < MAX_TRIES {
            waits.push(items[0].next_try_unix - now);
            now = items[0].next_try_unix;
        } else {
            assert_eq!(items[0].state, ItemState::GaveUp);
            assert_eq!(round.gave_up, vec![0]);
        }
    }
    assert!(waits.windows(2).all(|w| w[0] < w[1]), "{waits:?}");
    assert!(try_again(&mut items, &Hash32([1; 32]), now));
    assert!(items[0].is_due(now) && items[0].tries == 0);
}

#[test]
fn remove_forgets_their_code_and_hides_my_own_payment() {
    let me = Address::from_bytes([0x77; 32]);
    let mut items = vec![waiting(1)];
    let own = vec![RelayView {
        tx_id: Hash32([9; 32]),
        from: me,
        to: Address::from_bytes([3; 32]),
        amount: Amount::from_bits(5),
        mine: true,
        offline_payment: false,
        made_unix: 900,
        via: String::new(),
        status: RelayStatus::Waiting,
        tries: 0,
        next_try_unix: 900,
    }];
    assert!(track_own(&mut items, &own, &me));
    assert!(!track_own(&mut items, &own, &me));
    assert!(remove(&mut items, &Hash32([1; 32])));
    assert!(remove(&mut items, &Hash32([9; 32])));
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].state, ItemState::Removed);
    let mut settled = own;
    settled[0].status = RelayStatus::Settled;
    track_own(&mut items, &settled, &me);
    assert_eq!(items[0].state, ItemState::Removed);
    assert_eq!(plain_reason("rejected: \u{202e}bad\nthing"), "Bad thing.");
}

#[test]
fn the_poller_loads_each_wallet_and_sends_once_on_coming_back_online() {
    let snap = |online: bool, addr: u8| UiSnapshot {
        initialized: true,
        locked: false,
        node_online: online,
        account_address: Address::from_bytes([addr; 32]),
        ..UiSnapshot::default()
    };
    let mut t = Trigger::default();
    assert_eq!(t.tick(&snap(false, 7), 100), Some(OutboxCommand::Load));
    assert_eq!(t.tick(&snap(false, 7), 101), None);
    assert_eq!(t.tick(&snap(true, 7), 102), Some(OutboxCommand::Forward));
    assert_eq!(t.tick(&snap(true, 7), 103), None);
    // A locked wallet asks for nothing.
    let mut locked = snap(true, 7);
    locked.locked = true;
    assert_eq!(t.tick(&locked, 104), None);
    // Another wallet (the decoy, say) loads its own outbox first.
    assert_eq!(t.tick(&snap(true, 8), 105), Some(OutboxCommand::Load));
}

/// Files whose name starts with `outbox-` directly in `dir`.
fn outbox_files(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with("outbox-"))
        .collect()
}

#[test]
fn the_decoy_keeps_its_own_outbox_and_never_writes_to_the_apps_folder() {
    let _guards = guards_test_lock();
    let decoy_seed = xcr_sdk::new_master_seed();
    let app = App::with_duress_pin("outbox-decoy", &decoy_seed);
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    assert!(!in_decoy(&app));
    let (first, first_tx) = signed_code([0x21; 32], 11, 2);
    app.run(UserCommand::Outbox(OutboxCommand::Keep { code: first }));
    assert!(
        app.toast().starts_with("Kept"),
        "offline: kept to send later"
    );
    assert!(app.snap().outbox.items.iter().any(|i| i.tx_id == first_tx));
    assert_eq!(outbox_files(&app.dir).len(), 1);
    app.run(UserCommand::LockWallet);

    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    assert!(in_decoy(&app));
    assert!(
        app.snap().outbox.items.is_empty(),
        "the decoy shows the real outbox"
    );
    app.run(UserCommand::Outbox(OutboxCommand::Load));
    assert!(app.snap().outbox.items.is_empty());
    let (second, second_tx) = signed_code([0x22; 32], 12, 1);
    app.run(UserCommand::Outbox(OutboxCommand::Keep { code: second }));
    let decoy = app.snap();
    assert!(decoy.outbox.items.iter().any(|i| i.tx_id == second_tx));
    assert!(!decoy.outbox.items.iter().any(|i| i.tx_id == first_tx));
    assert_eq!(
        outbox_files(&app.dir).len(),
        1,
        "the decoy wrote to the app's folder"
    );
    app.run(UserCommand::LockWallet);

    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    app.run(UserCommand::Outbox(OutboxCommand::Load));
    let real = app.snap();
    assert!(real.outbox.items.iter().any(|i| i.tx_id == first_tx));
    assert!(!real.outbox.items.iter().any(|i| i.tx_id == second_tx));
    app.run(UserCommand::LockWallet);
}

fn card(snap: UiSnapshot) -> Harness<'static> {
    let (tx, _rx) = mpsc::channel();
    let pal = xcr_ui::Palette::light();
    let h = Harness::builder()
        .with_size(egui::vec2(900.0, 1400.0))
        .build(move |ctx| {
            if !crate::kit::fonts_ready(ctx) {
                return;
            }
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .show(ui, |ui| crate::outbox_tab::render(ui, &snap, &pal, &tx));
            });
        });
    crate::theme_qr::install_fonts(&h.ctx);
    crate::theme_qr::apply_credits_theme(&h.ctx, false);
    h
}

#[test]
fn the_card_says_what_each_item_is_and_what_happens_next() {
    let mut snap = UiSnapshot {
        initialized: true,
        node_online: true,
        ..UiSnapshot::default()
    };
    let mut stuck = waiting(1);
    stuck.state = ItemState::GaveUp;
    stuck.tries = MAX_TRIES;
    let mut later = waiting(2);
    later.tries = 1;
    later.next_try_unix = 4_000_000_000;
    let mut had = waiting(3);
    had.state = ItemState::Accepted { already: true };
    snap.outbox.items = vec![stuck, later, had];
    let mut h = card(snap);
    h.run();
    assert!(
        h.query_all_by_label_contains("It moves none of your money")
            .next()
            .is_some()
    );
    assert!(h.query_by_label("Try again").is_some());
    assert!(h.query_all_by_label("Remove").next().is_some());
    assert!(
        h.query_all_by_label_contains("so it stopped trying")
            .next()
            .is_some()
    );
    assert!(
        h.query_all_by_label_contains("Next try about")
            .next()
            .is_some()
    );
    assert!(
        h.query_all_by_label_contains("nothing was sent twice")
            .next()
            .is_some()
    );

    // Offline with nothing waiting: it says when they'll go, and offers no "Send now".
    let snap = UiSnapshot {
        initialized: true,
        ..UiSnapshot::default()
    };
    let mut h = card(snap);
    h.run();
    assert!(h.query_by_label("Send now").is_none());
    assert!(
        h.query_all_by_label_contains("go out by themselves when the app is back online")
            .next()
            .is_some()
    );
}
