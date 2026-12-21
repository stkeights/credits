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

//! Lightning invoices on Pay, More, through the real shell: a pasted invoice or code opens the
//! right side, the button says what's missing, the review says what can't be undone and what
//! is public, the code and the states show, the person with Lightning is told not to pay when
//! the network says so and can't claim with a wrong proof, and search finds it. Light and dark.

use std::path::Path;
use std::sync::mpsc;

use eframe::egui::Vec2;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::{Amount, Hash32};

use super::sample::invoice;
use super::{LightningUi, TITLE};
use crate::backend::{UiSnapshot, UserCommand};
use crate::exchange::PriceFeedView;
use crate::lightning::{LockCode, encode_code};
use crate::nav::{Screen, Target};
use crate::shell::{DesktopUi, Host, NoSecrets};

struct Scene {
    ui: DesktopUi,
    snap: UiSnapshot,
    tx: mpsc::Sender<UserCommand>,
    ready: bool,
}

fn harness(
    snap: UiSnapshot,
    dark: bool,
    setup: impl FnOnce(&mut LightningUi),
) -> Harness<'static, Scene> {
    let (tx, _rx) = mpsc::channel();
    let mut ui = DesktopUi::new(Target::segment(Screen::Pay, crate::nav::pay::MORE).card(TITLE));
    setup(&mut ui.pay.lightning);
    let mut h = Harness::builder()
        .with_size(Vec2::new(1440.0, 3200.0))
        .with_pixels_per_point(1.0)
        .with_max_steps(12)
        .build_state(
            move |ctx, s: &mut Scene| {
                if !s.ready {
                    crate::theme_qr::install_fonts(ctx);
                    crate::theme_qr::apply_credits_theme(ctx, dark);
                    s.ready = true;
                    ctx.request_repaint();
                    return;
                }
                let host = Host {
                    cmd_tx: &s.tx,
                    app_dir: Path::new("/home/you/.local/share/credits"),
                    secrets: &NoSecrets,
                };
                s.ui.show(ctx, &s.snap, &host);
            },
            Scene {
                ui,
                snap,
                tx,
                ready: false,
            },
        );
    h.run();
    h
}

fn has(h: &Harness<'static, Scene>, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

fn lightning<'a>(h: &'a mut Harness<'static, Scene>) -> &'a mut LightningUi {
    &mut h.state_mut().ui.pay.lightning
}

fn sample() -> UiSnapshot {
    crate::screenshots::sample(false)
}

#[test]
fn the_card_draws_both_sides_in_light_and_dark() {
    for dark in [false, true] {
        let mut snap = crate::screenshots::sample(dark);
        snap.dark_mode = dark;
        let mut h = harness(snap, dark, |_| {});
        assert_eq!(h.state().ui.pay.segment, crate::nav::pay::MORE);
        for label in [
            TITLE,
            "Pay an invoice",
            "Pay for someone",
            "Pay with XCR through someone with Lightning",
            "Lightning invoice",
            "Invoices you're paying",
            "Coffee and cake, table 4",
            "Waiting for them",
            "Paid",
        ] {
            assert!(has(&h, label), "dark={dark}: nothing labelled {label:?}");
        }
        lightning(&mut h).side = 1;
        h.run();
        for label in [
            "Pay someone's Lightning invoice for XCR",
            "Code from the person paying",
            "Invoices you're paying for others",
            "Train ticket",
            "Your turn",
        ] {
            assert!(has(&h, label), "dark={dark}: nothing labelled {label:?}");
        }
    }
}

#[test]
fn a_pasted_invoice_shows_with_its_text_made_safe() {
    let (text, _, _) = invoice(0x51, 42_000, "Cake\u{202e}EVIL\n\nshop", 60, 10_800);
    let h = harness(sample(), false, |l| {
        l.open_invoice(&format!("lightning:{text}"))
    });
    assert!(has(&h, "42,000 sats"));
    assert!(has(&h, "CakeEVIL shop"));
    assert!(!has(&h, "\u{202e}"));
    assert!(has(&h, "Enter their address"));
    assert!(has(&h, "The lock is public"));
}

#[test]
fn the_button_says_whats_missing_then_the_review_says_what_happens() {
    let (text, _, _) = invoice(0x52, 42_000, "Coffee", 60, 10_800);
    let mut h = harness(sample(), false, |l| {
        l.open_invoice(&text);
        l.maker = String::from("address:short");
    });
    assert!(has(&h, "isn't a full Credits address"));
    assert!(has(&h, "Check their address"));
    lightning(&mut h).maker = "4c".repeat(32);
    h.run();
    assert!(has(&h, "Enter the XCR you agreed"));
    lightning(&mut h).xcr = String::from("999999999");
    h.run();
    assert!(has(&h, "Not enough XCR"));
    lightning(&mut h).xcr = String::from("30");
    h.run();
    // 42,000 sats for 30 XCR.
    assert!(has(&h, "1 XCR = 1,400 sats"));
    assert!(has(&h, "no reference price for Bitcoin"));
    h.get_by_label("Review").click();
    h.run();
    // The review, with what can't be undone and what is public.
    assert!(crate::review::is_open(&h.ctx), "no review");
    assert!(has(
        &h,
        "You lock 30.00 XCR for a Lightning invoice of 42,000 sats"
    ));
    assert!(h.query_by_label("Lock").is_some());
    assert!(has(&h, "comes back to you automatically"));
    assert!(has(&h, "links this Lightning payment to your wallet"));
}

#[test]
fn a_rate_far_from_the_reference_price_is_warned_about() {
    let mut snap = sample();
    // 800 sats per XCR, fresh.
    snap.exchange.price_feeds = vec![PriceFeedView {
        feed_id: "BTC/XCR".into(),
        median_micros: 8,
        reporter_count: 5,
        updated_unix: crate::kit::now_unix(),
    }];
    let (text, _, _) = invoice(0x53, 42_000, "Coffee", 60, 10_800);
    let h = harness(snap, false, |l| {
        l.open_invoice(&text);
        l.maker = "4c".repeat(32);
        // 1,000 XCR for 42,000 sats: 42 sats per XCR.
        l.xcr = String::from("1000");
    });
    assert!(has(&h, "1 XCR = 800 sats"));
    assert!(has(&h, "This rate looks far off"));
}

#[test]
fn an_invoice_that_runs_out_too_soon_or_for_another_network_is_refused() {
    let (soon, _, _) = invoice(0x54, 1_000, "Soon", 3_000, 3_600);
    let h = harness(sample(), false, |l| l.open_invoice(&soon));
    assert!(has(&h, "less than 75 minutes"));
    assert!(!has(&h, "Their Credits address"));
    let (_, _, real) =
        xcr_wallet::cli_generate_bolt11_swap_invoice("lnbc", 1_000, "x", 3_600, 1, [1; 32])
            .unwrap();
    let h = harness(sample(), false, |l| l.open_invoice(&real));
    assert!(has(&h, "another network"));
}

#[test]
fn the_payers_list_shows_the_code_to_send() {
    let snap = sample();
    let waiting = snap.lightning.items[0].clone();
    let h = harness(snap, false, |l| l.open = Some(waiting.escrow_id));
    assert!(has(&h, "Code to send them"));
    assert!(has(&h, "comes back to you automatically"));
    assert!(has(&h, &waiting.code()));
}

#[test]
fn the_person_with_lightning_is_told_not_to_pay_when_the_lock_is_wrong() {
    let snap = sample();
    // The sample's own waiting lock pays someone else, not this wallet.
    let code = snap.lightning.items[0].code();
    let h = harness(snap, false, |l| l.open_code(&code));
    assert!(has(&h, "pays a different wallet"));
    assert!(has(&h, "Don't pay"));
    // A lock that isn't on the network.
    let (text, _, _) = invoice(0x55, 1_000, "x", 60, 3_600);
    let code = encode_code(&LockCode {
        escrow_id: Hash32([0x77; 32]),
        xcr: Amount::from_bits(1_000_000),
        invoice: text,
    });
    let h = harness(sample(), false, |l| l.open_code(&code));
    assert!(has(&h, "isn't on the Credits network"));
}

#[test]
fn a_kept_lock_asks_for_the_proof_and_refuses_a_wrong_one() {
    let snap = sample();
    let theirs = snap.lightning.items[1].clone();
    let code = theirs.code();
    let mut h = harness(snap, false, |l| {
        l.open_code(&code);
        l.open = Some(theirs.escrow_id);
    });
    assert!(has(&h, "The lock is on the network, for this wallet"));
    assert!(has(&h, "1. Pay the invoice"));
    assert!(has(&h, "Paste the payment proof"));
    lightning(&mut h).proof = "ab".repeat(32);
    h.run();
    assert!(has(&h, "isn't the proof for this invoice"));
    assert!(h.query_by_label("Claim").is_none());
    // The right proof (the sample invoice's own).
    let (_, pre, _) = invoice(0x83, 120_000, "Train ticket", 600, 14_400);
    lightning(&mut h).proof = xcr_sdk::hex_encode(&pre);
    h.run();
    assert!(has(&h, "This proof fits the invoice"));
    h.get_by_label("Claim").click();
    h.run();
    assert!(crate::review::is_open(&h.ctx), "no review");
    assert!(has(&h, "You claim 80.00 XCR with the proof"));
    assert!(has(&h, "becomes public"));
}

#[test]
fn a_code_or_invoice_pasted_into_send_opens_its_side() {
    let mut l = LightningUi::default();
    let mut to = String::from("  hello  ");
    assert!(!l.take_code_from_send_box(&mut to));
    assert_eq!(to, "  hello  ");
    let code = sample().lightning.items[1].code();
    let mut to = code.clone();
    assert!(l.take_code_from_send_box(&mut to));
    assert!(to.is_empty());
    assert_eq!((l.side, l.code.as_str()), (1, code.as_str()));
    let (text, _, _) = invoice(0x56, 1_000, "x", 60, 3_600);
    let mut to = format!("LIGHTNING:{}", text.to_uppercase());
    assert!(l.take_code_from_send_box(&mut to));
    assert_eq!(l.side, 0);
    assert!(!l.invoice.is_empty());
    // A locked wallet forgets a typed proof.
    l.proof = String::from("ab");
    l.scrub_secrets();
    assert!(l.proof.is_empty());
}

#[test]
fn search_finds_it_on_pay_more() {
    use crate::nav::{Action, COMMANDS, matches};
    for query in ["lightning", "lnbc", "preimage"] {
        let c = COMMANDS
            .iter()
            .find(|c| {
                c.title == "Pay a Lightning invoice"
                    && matches(query, &format!("{} {}", c.title, c.keywords))
            })
            .unwrap_or_else(|| panic!("{query:?} doesn't find Lightning invoices"));
        let Action::Go(t) = c.action else {
            panic!("not a destination");
        };
        assert_eq!(
            (t.screen, t.segment, t.card),
            (Screen::Pay, Some(crate::nav::pay::MORE), Some(TITLE))
        );
    }
}
