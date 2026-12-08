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

//! Tests for the Safeguards tab.

use std::net::SocketAddr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_p2p::LegacyOwnerStatusWire;
use xcr_primitives::{Address, Amount};
use xcr_sdk::{SlotRole, encode_mnemonic_24};
use xcr_sdk::{UnlockedSeed, ZeroizingSeed};

use crate::backend::{ActiveNetworkMode, SharedUiState, UiSnapshot, UserCommand, read_state};
use crate::review::Review;

use super::command::SafetyCommand;
use super::handler::handle;
use super::send_review::annotate_review;
use super::session::{begin_session, data_dir, decoy_open, end_session, real_dir};
use super::view::{SafetyUi, render_savings, urgent};

#[test]
fn a_decoy_session_writes_to_its_own_folder_and_cleans_up() {
    let _guards = crate::backend::guards_test_lock();
    let app = std::env::temp_dir().join(format!("xcr-desk-safety-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&app);
    let mut st = UiSnapshot::default();
    begin_session(&app, &mut st, &[5; 32], SlotRole::Decoy);
    assert!(decoy_open(&app));
    let scratch = data_dir(&app);
    assert_ne!(scratch, app);
    assert!(scratch.exists());
    assert_eq!(real_dir(&scratch), app);
    assert!(!st.safety.duress_on, "the decoy shows the PIN as off");
    assert!(end_session(&app, &mut st).is_some());
    assert!(!scratch.exists());
    assert_eq!(data_dir(&app), app);

    begin_session(&app, &mut st, &[5; 32], SlotRole::Guarded);
    assert!(!decoy_open(&app));
    assert!(st.safety.duress_on);
    assert!(end_session(&app, &mut st).is_none());
    let _ = std::fs::remove_dir_all(&app);
}

#[test]
fn a_decoy_session_belongs_to_its_own_app_folder() {
    let _guards = crate::backend::guards_test_lock();
    let base = std::env::temp_dir().join(format!("xcr-desk-two-apps-{}", std::process::id()));
    let (a, b) = (base.join("a"), base.join("b"));
    let _ = std::fs::create_dir_all(&a);
    let _ = std::fs::create_dir_all(&b);
    let (mut sa, mut sb) = (UiSnapshot::default(), UiSnapshot::default());
    begin_session(&a, &mut sa, &[5; 32], SlotRole::Decoy);
    begin_session(&b, &mut sb, &[6; 32], SlotRole::Guarded);

    // The decoy in `a` is not seen from `b`: its data stays in its own folder.
    assert!(decoy_open(&a));
    assert!(!decoy_open(&b));
    assert_eq!(data_dir(&b), b);
    let scratch = data_dir(&a);
    assert_ne!(scratch, a);
    assert_eq!(real_dir(&scratch), a);
    assert_eq!(real_dir(&b), b);

    // A duress PIN set in `a`'s session belongs to it alone.
    super::session::with_session_pin(&a, |p| {
        *p = Some(super::session::SessionPin {
            pin: super::duress_ops::pin_hash("731905"),
            master: ZeroizingSeed::new([9; 32]),
        });
    });
    assert_eq!(super::session_decoy(&a, "731905"), Some([9; 32]));
    assert_eq!(super::session_decoy(&b, "731905"), None);

    // Locking `b` leaves `a`'s session as it is; locking `a` ends it.
    assert!(end_session(&b, &mut sb).is_none());
    assert!(decoy_open(&a) && scratch.exists());
    assert!(end_session(&a, &mut sa).is_some());
    assert!(!scratch.exists());
    assert_eq!(super::session_decoy(&a, "731905"), None);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_look_alike_review_warns_first_and_renames_the_button() {
    let mut snap = UiSnapshot::default();
    snap.safety
        .notebook
        .add_contact("Maya", "address:9f2c41aa0b7e", 0)
        .unwrap();
    let cmd = UserCommand::LockWallet;
    let r = Review::new("You're sending", "Send 5.00 XCR", cmd).warn("Payments can't be undone.");
    let r = annotate_review(
        r,
        &snap,
        "address:9f2000000b7e",
        Amount::from_credits(5).unwrap(),
    );
    assert_eq!(r.confirm_text(), "Send anyway");
    assert!(r.warning_texts()[0].contains("Maya's address"));
    assert_eq!(
        r.warning_texts().last().unwrap(),
        "Payments can't be undone."
    );
}

#[test]
fn shamir_split_and_combine_roundtrips_via_safeguards_handler() {
    let app = std::env::temp_dir().join(format!("xcr-desk-shamir-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&app);
    let wallet_file = app.join("wallet.dat");
    let master = [0x4D; 32];
    let expected_words = encode_mnemonic_24(&master);
    let unlocked = Arc::new(Mutex::new(Some(UnlockedSeed::new(
        ZeroizingSeed::new(master),
        ActiveNetworkMode::PracticeTestnet.network(),
    ))));
    let state: SharedUiState = Arc::new(Mutex::new(Arc::new(UiSnapshot {
        initialized: true,
        ..UiSnapshot::default()
    })));
    let dummy_ep: SocketAddr = "127.0.0.1:9".parse().unwrap();

    handle(
        SafetyCommand::SplitShamirShares {
            threshold: 2,
            total_shares: 3,
        },
        &app,
        &wallet_file,
        &state,
        &unlocked,
        dummy_ep,
        dummy_ep,
    );
    let snap = read_state(&state);
    assert_eq!(snap.shamir.generated_shares.len(), 3);
    let two_shares = format!(
        "{}\n{}",
        snap.shamir.generated_shares[0].1, snap.shamir.generated_shares[2].1
    );

    // Export executor card also derives deterministic `xcrlegacy1_` URI:
    handle(
        SafetyCommand::ExportExecutorCard,
        &app,
        &wallet_file,
        &state,
        &unlocked,
        dummy_ep,
        dummy_ep,
    );
    let snap = read_state(&state);
    assert!(
        snap.legacy
            .executor_card
            .as_ref()
            .is_some_and(|(_, u)| u.starts_with("xcrlegacy1_"))
    );

    // Reconstruct from shares #1 and #3:
    handle(
        SafetyCommand::CombineShamirShares {
            raw_shares: two_shares,
        },
        &app,
        &wallet_file,
        &state,
        &unlocked,
        dummy_ep,
        dummy_ep,
    );
    let snap = read_state(&state);
    assert_eq!(
        snap.shamir.reconstructed.as_ref().map(|(_, w)| w.as_str()),
        Some(expected_words.as_str())
    );
    let _ = std::fs::remove_dir_all(&app);
}

#[test]
fn live_veto_banner_renders_and_dispatches_one_tap_cancel() {
    let (tx, rx) = mpsc::channel();
    let me = Address::from_bytes([0x77; 32]);
    let mut snap = UiSnapshot {
        initialized: true,
        locked: false,
        account_address: me,
        short_address: me.short_hex(),
        ..UiSnapshot::default()
    };
    snap.legacy.owner_status = Some(LegacyOwnerStatusWire {
        owner: me,
        has_policy: true,
        recipient_count: 2,
        inactivity_epochs: 525_600,
        grace_epochs: 43_200,
        last_active_epoch: 10,
        claim_started_epoch: Some(525_620),
        finalized_epoch: None,
        active_epoch: 525_625,
    });
    let pal = xcr_ui::Palette::light();
    let mut st = SafetyUi::default();
    let mut h = Harness::builder()
        .with_size(egui::vec2(1000.0, 1400.0))
        .build(move |ctx| {
            if !crate::kit::fonts_ready(ctx) {
                return;
            }
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    urgent(ui, &snap, &pal, &tx);
                    render_savings(ui, &snap, &pal, &mut st, &tx);
                });
            });
        });
    crate::theme_qr::install_fonts(&h.ctx);
    crate::theme_qr::apply_credits_theme(&h.ctx, false);
    h.run();
    let _ = rx.try_iter().collect::<Vec<_>>();

    assert!(
        h.query_all_by_label_contains("Someone started a Legacy claim on your wallet")
            .next()
            .is_some()
    );
    h.query_all_by_label("Cancel claim").next().unwrap().click();
    h.run();
    let cmds: Vec<UserCommand> = rx.try_iter().collect();
    assert!(matches!(
        cmds.as_slice(),
        [UserCommand::Safety(SafetyCommand::CancelLegacyClaim)]
    ));
}
