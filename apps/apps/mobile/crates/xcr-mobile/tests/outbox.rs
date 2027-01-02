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

//! The outbox (`core::outbox`, Pay › Offline payments › Outbox): its file round trip, keeping
//! a payment once by its transaction id, sending each due item once and backing off, giving up
//! after a few tries, "Try again" and "Remove", and the duress PIN's decoy keeping an outbox of
//! its own that never lands in the app's folder.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_mobile::Insets;
use xcr_mobile::core::controller::outbox::OutboxCommand;
use xcr_mobile::core::controller::safety::SafetyCommand;
use xcr_mobile::core::demo::demo_snapshot;
use xcr_mobile::core::outbox::{
    ItemState, Kept, MAX_TRIES, OutboxItem, Outcome, Round, Unreadable, Whose, decode, encode,
    forward, keep, load, note_core_round, outbox_path, plain_reason, remove, save, track_own,
    try_again,
};
use xcr_mobile::core::{
    Appearance, Command, Controller, MemoryStore, Network, SecureStore, Snapshot,
};
use xcr_mobile::ui::MobileApp;
use xcr_p2p::NodeRpcRequest;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_wallet::offline::{RelayStatus, RelayView, relay_code};

/// Core checks a relay code's signature for the network the whole process is on
/// (`xcr_wallet::cli_network`, which a controller sets): tests that sign or read codes, or switch
/// networks, take turns.
fn one_network_at_a_time() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

/// A real signed payment code (`xcrrelay1_…`) from `seed`, on payment lane `lane`, for the
/// network the process is on now.
fn signed_code(seed: [u8; 32], lane: u32, credits: u64) -> (String, Hash32) {
    let to = Address::from_bytes([0x5a; 32]);
    let amount = Amount::from_credits(u128::from(credits)).unwrap();
    let fee = Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, tx_id, signature_bytes) =
        xcr_sdk::sign_parallel_lane_pay(&xcr_wallet::cli_chain(), &seed, &to, lane, 0, amount, fee)
            .unwrap();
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

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-outbox-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    xcr_secrets::ensure_owner_only_dir(&d).unwrap();
    d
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
    let dir = temp_dir("file");
    let me = Address::from_bytes([9; 32]);
    let path = outbox_path(&dir, &me, "practice");
    assert!(path.starts_with(&dir));
    let seed = [3u8; 32];
    // No file yet: an empty outbox.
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
    // Encrypted: the code isn't readable in the file, and another wallet's key can't open it.
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(10).any(|w| w == b"xcrrelay1_"));
    assert_eq!(load(&path, &[4u8; 32]), Err(Unreadable));
    // A damaged file is refused, not read as an empty outbox (which would overwrite it).
    let mut bad = raw.clone();
    bad[20] ^= 1;
    std::fs::write(&path, bad).unwrap();
    assert_eq!(load(&path, &seed), Err(Unreadable));
    // A reason with tabs or new lines can't break the format.
    let mut odd = waiting(4);
    odd.state = ItemState::Refused("a\tb\nc".into());
    let back = decode(&encode(&[odd])).unwrap();
    assert_eq!(back[0].state, ItemState::Refused("a b c".into()));
    assert!(decode("not an outbox").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_code_is_kept_once_by_its_transaction_id_and_says_whose_it_is() {
    let _turn = one_network_at_a_time();
    let their_seed = [0x11; 32];
    let (code, tx) = signed_code(their_seed, 7, 3);
    let me = Address::from_bytes([0x77; 32]);
    let mut items = Vec::new();
    assert_eq!(keep(&mut items, &code, &me, 500), Ok(Kept::New(0)));
    assert_eq!(items[0].tx_id, tx);
    assert_eq!(items[0].whose, Whose::Theirs);
    assert_eq!(items[0].amount, Amount::from_credits(3).unwrap());
    assert_eq!(items[0].state, ItemState::Waiting);
    // The same payment again, even with spaces around it, is not kept twice.
    assert_eq!(
        keep(&mut items, &format!("  {code}\n"), &me, 600),
        Ok(Kept::AlreadyHere(0))
    );
    assert_eq!(items.len(), 1);
    // A changed code fails core's signature check and is never kept.
    let mid = code.len() / 2;
    let flip = if &code[mid..=mid] == "A" { "B" } else { "A" };
    let changed = format!("{}{flip}{}", &code[..mid], &code[mid + 1..]);
    assert!(keep(&mut items, &changed, &me, 700).is_err());
    assert!(keep(&mut items, "hello", &me, 700).is_err());
    assert_eq!(items.len(), 1);
    // This wallet's own code is its own payment, not someone else's.
    let mine = xcr_sdk::account_keypair(&their_seed).address();
    let mut own = Vec::new();
    keep(&mut own, &code, &mine, 500).unwrap();
    assert_eq!(own[0].whose, Whose::Mine);
}

#[test]
fn each_due_item_is_sent_once_and_one_the_network_has_is_not_sent_again() {
    let mut items = vec![waiting(1), waiting(2), waiting(3)];
    items[2].next_try_unix = 5_000; // not due yet
    let mut sent = Vec::new();
    let round = forward(&mut items, 1_000, |i| {
        sent.push(i.tx_id);
        if i.tx_id == Hash32([1; 32]) {
            Outcome::AlreadyThere
        } else {
            Outcome::Accepted
        }
    });
    assert_eq!(sent, vec![Hash32([1; 32]), Hash32([2; 32])]);
    assert_eq!(round.accepted, vec![0, 1]);
    assert_eq!(items[0].state, ItemState::Accepted { already: true });
    assert_eq!(items[1].state, ItemState::Accepted { already: false });
    assert_eq!(items[2].state, ItemState::Waiting);
    // A second round sends nothing that is done.
    let mut again = 0;
    forward(&mut items, 1_000, |_| {
        again += 1;
        Outcome::Accepted
    });
    assert_eq!(again, 0);
}

#[test]
fn failed_tries_back_off_then_stop_and_ask() {
    let mut items = vec![waiting(1), waiting(2)];
    let mut now = 1_000;
    let mut waits = Vec::new();
    for n in 1..=MAX_TRIES {
        let mut tried = 0;
        let round = forward(&mut items, now, |_| {
            tried += 1;
            Outcome::Unreachable
        });
        // Only the first is tried: the network is down, so the second doesn't count a failure.
        assert_eq!(tried, 1, "try {n}");
        assert!(round.unreachable);
        assert_eq!(items[0].tries, n);
        assert_eq!(items[1].tries, 0);
        if n < MAX_TRIES {
            assert_eq!(items[0].state, ItemState::Waiting);
            assert!(round.gave_up.is_empty());
            waits.push(items[0].next_try_unix - now);
            // Not due again before its wait is over.
            assert!(!items[0].is_due(items[0].next_try_unix - 1));
            now = items[0].next_try_unix;
        } else {
            assert_eq!(items[0].state, ItemState::GaveUp);
            assert_eq!(round.gave_up, vec![0]);
        }
    }
    assert!(waits.windows(2).all(|w| w[0] < w[1]), "{waits:?}");
    // Stopped: never sent by itself again.
    let mut tried = 0;
    forward(&mut items[..1], now + 1_000_000, |_| {
        tried += 1;
        Outcome::Accepted
    });
    assert_eq!(tried, 0);
    // "Try again" starts over at once.
    assert!(try_again(&mut items, &Hash32([1; 32]), now));
    assert_eq!(items[0].state, ItemState::Waiting);
    assert_eq!(items[0].tries, 0);
    assert!(items[0].is_due(now));
    // A refusal is final, in the app's words, until "Try again".
    let round = forward(&mut items, now, |_| {
        Outcome::Refused("rejected: too late: this allowance's claim window has ended".into())
    });
    assert!(round.refused.contains(&0));
    assert!(matches!(&items[0].state, ItemState::Refused(m) if m.starts_with("Too late")));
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
    assert!(!track_own(&mut items, &own, &me), "listed twice");
    assert_eq!(items[0].whose, Whose::Mine);
    assert!(items[0].code.is_empty());
    assert!(remove(&mut items, &Hash32([1; 32])));
    assert_eq!(items.len(), 1);
    assert!(remove(&mut items, &Hash32([9; 32])));
    assert_eq!(items[0].state, ItemState::Removed);
    assert!(!items[0].is_shown());
    // Core's record still lists it; it stays removed, and settling later doesn't bring it back.
    let mut settled = own.clone();
    settled[0].status = RelayStatus::Settled;
    track_own(&mut items, &settled, &me);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].state, ItemState::Removed);
}

/// One of this wallet's relayed payments as core's offline record lists it.
fn in_core(tx: u8, me: Address, status: RelayStatus, tries: u32) -> RelayView {
    RelayView {
        tx_id: Hash32([tx; 32]),
        from: me,
        to: Address::from_bytes([3; 32]),
        amount: Amount::from_bits(5),
        mine: true,
        offline_payment: true,
        made_unix: 900,
        via: String::new(),
        status,
        tries,
        next_try_unix: 900 + u64::from(tries) * 120,
    }
}

#[test]
fn core_sends_its_own_record_and_the_outbox_shows_where_each_stands() {
    let me = Address::from_bytes([0x77; 32]);
    let mut items = vec![waiting(1)];
    let own = vec![
        in_core(9, me, RelayStatus::Waiting, 0),
        in_core(8, me, RelayStatus::Waiting, 0),
    ];
    assert!(track_own(&mut items, &own, &me));
    // Core lists newest first, and so does the outbox.
    let order: Vec<Hash32> = items.iter().map(|i| i.tx_id).collect();
    assert_eq!(
        order,
        vec![Hash32([9; 32]), Hash32([8; 32]), Hash32([1; 32])]
    );
    assert!(items[0].offline_payment && items[0].whose == Whose::Mine);

    // A round here sends only the code kept on this phone: core sends its own record.
    let mut sent = Vec::new();
    forward(&mut items, 1_000, |i| {
        sent.push(i.tx_id);
        Outcome::Accepted
    });
    assert_eq!(sent, vec![Hash32([1; 32])]);

    // Core's refresh: one held for a double spend, one that failed to reach the network.
    let before = items.clone();
    let after_refresh = vec![
        in_core(9, me, RelayStatus::Held, 0),
        in_core(8, me, RelayStatus::Waiting, 1),
    ];
    assert!(track_own(&mut items, &after_refresh, &me));
    assert_eq!(items[0].state, ItemState::Held);
    assert!(items[0].state.is_done());
    assert_eq!((items[1].tries, items[1].next_try_unix), (1, 1_020));
    let mut round = Round::default();
    note_core_round(&before, &items, &mut round);
    assert_eq!(round.held, vec![0]);
    assert!(round.unreachable);

    // Core stopped trying the other one; the outbox says so and counts it.
    let before = items.clone();
    let stopped = vec![
        in_core(9, me, RelayStatus::Held, 0),
        in_core(8, me, RelayStatus::GaveUp, MAX_TRIES),
    ];
    track_own(&mut items, &stopped, &me);
    assert_eq!(items[1].state, ItemState::GaveUp);
    let mut round = Round::default();
    note_core_round(&before, &items, &mut round);
    assert_eq!(round.gave_up, vec![1]);
    assert!(round.held.is_empty(), "the held one was told already");

    // A refusal from core is shown in the app's words, made safe to show.
    let refused = vec![in_core(
        8,
        me,
        RelayStatus::Refused("rejected: \u{202e}odd\nwords".into()),
        MAX_TRIES,
    )];
    track_own(&mut items, &refused, &me);
    assert_eq!(items[1].state, ItemState::Refused("Odd words.".into()));
}

#[test]
fn pending_waits_without_a_failed_try_and_no_answer_counts_one_but_goes_on() {
    let mut items = vec![waiting(1), waiting(2)];
    let round = forward(&mut items, 1_000, |i| {
        if i.tx_id == Hash32([1; 32]) {
            Outcome::NoAnswer
        } else {
            Outcome::Pending
        }
    });
    // The network was there, so the round went on to the second.
    assert!(round.no_answer && !round.unreachable);
    assert_eq!(items[0].tries, 1);
    assert_eq!(items[0].state, ItemState::Waiting);
    assert!(items[0].next_try_unix > 1_000);
    // Pending: not a failure, looked at again soon.
    assert_eq!(round.pending, vec![1]);
    assert_eq!(items[1].tries, 0);
    assert_eq!(items[1].state, ItemState::Waiting);
    assert!(!items[1].is_due(1_000) && items[1].next_try_unix > 1_000);

    // Held is final: the network has it.
    let then = items[1].next_try_unix;
    let round = forward(&mut items[1..], then, |_| Outcome::Held);
    assert_eq!(round.held, vec![0]);
    assert_eq!(items[1].state, ItemState::Held);
    // It survives a save as it is.
    assert_eq!(decode(&encode(&items)).unwrap(), items);
}

#[test]
fn network_reasons_are_shown_as_one_plain_sentence() {
    assert_eq!(
        plain_reason("rejected: \u{202e}bad\nthing\u{200b}"),
        "Bad thing."
    );
    assert_eq!(plain_reason(""), "No reason given.");
    assert!(plain_reason(&"x".repeat(5_000)).chars().count() <= 141);
}

fn wait(ctrl: &Controller, what: &str, done: impl Fn(&Snapshot) -> bool) -> Arc<Snapshot> {
    let start = Instant::now();
    loop {
        let s = ctrl.snapshot();
        if done(&s) && s.busy.is_none() {
            return s;
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "timed out waiting for {what}: {:?}",
            s.toast
        );
        std::thread::sleep(Duration::from_millis(20));
    }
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
    let _turn = one_network_at_a_time();
    const PASSCODE: &str = "correct horse";
    const PIN: &str = "13579024";
    let dir = temp_dir("decoy");
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    wait(&ctrl, "wallet", |s| s.ready());
    let (first, first_tx) = signed_code([0x21; 32], 11, 2);
    ctrl.send(Command::Outbox(OutboxCommand::Keep { code: first }));
    let real = wait(&ctrl, "kept", |s| {
        s.outbox.items.iter().any(|i| i.tx_id == first_tx)
    });
    assert_eq!(outbox_files(&dir).len(), 1);

    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PASSCODE.into(),
        pin: PIN.into(),
        decoy_words: String::new(),
    }));
    wait(&ctrl, "duress on", |s| s.safety.duress_on);
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    ctrl.send(Command::Unlock {
        passcode: PIN.into(),
    });
    let decoy = wait(&ctrl, "decoy", |s| {
        s.ready() && s.short_address != real.short_address
    });
    assert!(
        decoy.outbox.items.is_empty(),
        "the decoy shows the real outbox"
    );
    let (second, second_tx) = signed_code([0x22; 32], 12, 1);
    ctrl.send(Command::Outbox(OutboxCommand::Keep { code: second }));
    let decoy = wait(&ctrl, "kept in decoy", |s| {
        s.outbox.items.iter().any(|i| i.tx_id == second_tx)
    });
    assert!(!decoy.outbox.items.iter().any(|i| i.tx_id == first_tx));
    // The app's folder still holds only the real wallet's outbox.
    assert_eq!(outbox_files(&dir).len(), 1);

    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    ctrl.send(Command::Unlock {
        passcode: PASSCODE.into(),
    });
    ctrl.send(Command::Outbox(OutboxCommand::Load));
    let back = wait(&ctrl, "real again", |s| {
        s.ready() && s.short_address == real.short_address && !s.outbox.items.is_empty()
    });
    assert!(back.outbox.items.iter().any(|i| i.tx_id == first_tx));
    assert!(!back.outbox.items.iter().any(|i| i.tx_id == second_tx));
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    let _ = std::fs::remove_dir_all(&dir);
}

fn screen(snap: Snapshot) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    app.open_outbox();
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 2600.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run_steps(2);
    h
}

#[test]
fn the_outbox_says_what_each_item_is_and_what_happens_next() {
    let h = screen(demo_snapshot(Appearance::Light));
    // Someone else's payment says it moves none of your money.
    assert!(
        h.query_all_by_label_contains("It moves none of your money")
            .next()
            .is_some()
    );
    // One this phone stopped trying offers the two choices, and says why.
    assert!(h.query_by_label("Try again").is_some());
    assert!(h.query_all_by_label("Remove").next().is_some());
    assert!(
        h.query_all_by_label_contains("so it stopped trying")
            .next()
            .is_some()
    );
    // One waiting after a failed try says when the next one is.
    assert!(
        h.query_all_by_label_contains("Next try about")
            .next()
            .is_some()
    );
    // One the network already had says nothing was sent twice.
    assert!(
        h.query_all_by_label_contains("nothing was sent twice")
            .next()
            .is_some()
    );

    // Offline, nothing waiting: it says when they'll go, and offers no "Send now".
    let mut snap = demo_snapshot(Appearance::Dark);
    snap.online = false;
    snap.outbox.items.clear();
    let h = screen(snap);
    assert!(h.query_by_label("Send now").is_none());
    assert!(h.query_by_label("Nothing waiting").is_some());
    assert!(
        h.query_all_by_label_contains("go out by themselves when this phone is back online")
            .next()
            .is_some()
    );
}
