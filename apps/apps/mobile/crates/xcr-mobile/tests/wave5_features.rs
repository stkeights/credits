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

//! Wave 5 integration & UI tests: Private Balance (`ShieldedPoolEngine`), Post-Quantum Key
//! Rotation (`key_rotation`), Multisig (`m`-of-`n`), Watch-Only / Cold Sign (`xcrwatch1:` /
//! `cold_sign`), and Subscriptions (`XCRSUBS2`).

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_mobile::Insets;
use xcr_mobile::core::demo::demo_snapshot;
use xcr_mobile::core::{Appearance, Controller};
use xcr_mobile::ui::{MobileApp, PaymentsScreen, Route};
use xcr_primitives::Amount;

fn build_harness(setup: impl FnOnce(&mut MobileApp)) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(Appearance::Light)));
    setup(&mut app);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 2400.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run_steps(2);
    h
}

#[test]
fn private_balance_screen_shows_viewing_keys_and_innocence_and_gates_deposits() {
    let mut h = build_harness(|a| a.open(Route::PrivatePool));
    assert!(
        h.query_all_by_label_contains("Private balance")
            .next()
            .is_some()
    );
    assert!(h.query_by_label("Copy address").is_some());

    // Viewing keys tab reveals FVK and IVK with Copy buttons.
    h.get_by_label("Viewing keys").click();
    h.run_steps(2);
    h.get_by_label("Show FVK").click();
    h.run_steps(2);
    assert!(h.query_by_label("Copy FVK").is_some());
    assert!(h.query_by_label_contains("xcrfvk1_").is_some());
    h.get_by_label("Show IVK").click();
    h.run_steps(2);
    assert!(h.query_by_label("Copy IVK").is_some());
    assert!(h.query_by_label_contains("xcrivk1_").is_some());

    // Clean-funds proof tab renders both sender & recipient flows.
    h.get_by_label("Clean-funds proof").click();
    h.run_steps(2);
    assert!(h.query_by_label_contains("Prove clean funds").is_some());
    assert!(
        h.query_by_label_contains("Verify & accept clean funds")
            .is_some()
    );

    // Return to Balance tab, tap Max, and verify private deposit opens Review + hold_to_confirm.
    h.get_by_label("Balance").click();
    h.run_steps(2);
    h.get_by_label("Max").click();
    h.run_steps(2);
    h.get_by_label("Review private deposit").click();
    h.run_steps(2);
    assert!(
        h.query_by_label("Press and hold to confirm").is_some(),
        "Private pool deposit must open Review + hold_to_confirm"
    );
}

#[test]
fn key_upgrade_screen_renders_pq_suites_and_gates_escape_registration_with_review() {
    let mut h = build_harness(|a| a.open(Route::KeyUpgrade));
    assert!(
        h.query_all_by_label_contains("Hybrid (ML-DSA-65)")
            .next()
            .is_some()
    );
    assert!(h.query_by_label("High-Security (ML-DSA-87)").is_some());
    assert!(h.query_by_label("Hash-Only (SLH-DSA-256s)").is_some());

    // Tapping Register FORS escape key must open the Review sheet.
    h.get_by_label("Register FORS escape key").click();
    h.run_steps(2);
    assert!(
        h.query_by_label("Press and hold to confirm").is_some(),
        "FORS escape registration must open Review + hold_to_confirm"
    );
}

#[test]
fn subscriptions_screen_renders_schedules_and_gates_cycle_payment_with_review() {
    let mut h = build_harness(|a| a.open_payments(PaymentsScreen::Subscriptions));
    assert!(h.query_by_label_contains("Cloud backup").is_some());

    h.get_by_label("Pay cycle").click();
    h.run_steps(2);
    assert!(
        h.query_by_label("Press and hold to confirm").is_some(),
        "Subscription cycle payment must open Review + hold_to_confirm"
    );
}

#[test]
fn multisig_and_cold_sign_screens_and_sdk_backends_work_end_to_end() {
    // UI smoke + key presence for Shared accounts and Watch-only & offline signing.
    let h_msig = build_harness(|a| a.open(Route::Multisig));
    assert!(h_msig.query_by_label("Copy my key").is_some());
    assert!(h_msig.query_by_label("Sign share").is_some());
    assert!(h_msig.query_by_label("Combine").is_some());

    let h_cold = build_harness(|a| a.open(Route::ColdSign));
    assert!(h_cold.query_by_label("Copy watch code").is_some());
    assert!(h_cold.query_by_label("Prepare").is_some());
    assert!(h_cold.query_by_label("Sign offline").is_some());
    assert!(h_cold.query_by_label("Broadcast").is_some());

    // Real production SDK/wallet backend round-trips:
    // 1. 2-of-3 PQ Multisig policy creation.
    let keys: Vec<String> = [[0x11u8; 32], [0x22; 32], [0x33; 32]]
        .iter()
        .map(|s| xcr_wallet::cold_signing::cli_export_watch_pubkey_hex_with_seed(s).1)
        .collect();
    let (policy_uri, watch_hex, _addr) =
        xcr_wallet::multisig_accounts::cli_multisig_create(2, &keys.join(","))
            .expect("2-of-3 multisig policy creation");
    assert!(policy_uri.starts_with("xcrmsig1_"));
    assert_eq!(watch_hex.len(), 66);

    // 2. Watch-only xcrwatch1: descriptor round-trip.
    let watch_uri = xcr_wallet::watch_only::cli_export_watch_descriptor_with_seed(
        &[0x44; 32],
        Some("@alice.xcr"),
    );
    assert!(watch_uri.starts_with("xcrwatch1:"));
    let decoded = xcr_sdk::WatchOnlyDescriptor::decode_uri(&watch_uri).expect("decode watch URI");
    assert_eq!(decoded.handle_hint.as_deref(), Some("@alice.xcr"));

    // 3. AEAD-encrypted XCRSUBS2 SubscriptionBook save/load/cancel round-trip.
    let dir = std::env::temp_dir().join(format!(
        "xcr_mobile_subs_test_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
    let subs_file = dir.join("test.subs");
    let seed = [0x77u8; 32];
    let mut book = xcr_sdk::SubscriptionBook::load_checked(&subs_file, &seed).unwrap();
    let id = book.add_mandate(
        "News",
        "@news.xcr",
        Amount::from_credits(2).unwrap(),
        30 * 86_400,
        1_000,
    );
    book.save(&subs_file, &seed).unwrap();
    let mut loaded = xcr_sdk::SubscriptionBook::load_checked(&subs_file, &seed).unwrap();
    assert_eq!(loaded.mandates().len(), 1);
    assert!(loaded.cancel(id));
    loaded.save(&subs_file, &seed).unwrap();
    let after = xcr_sdk::SubscriptionBook::load_checked(&subs_file, &seed).unwrap();
    assert!(!after.mandates()[0].active);
    let _ = std::fs::remove_dir_all(&dir);
}
