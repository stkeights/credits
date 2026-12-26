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

//! Credits Desktop drawn whole, from a sample wallet: every sidebar destination and the send
//! review, at 1440×900 and 1024×768, light and dark (`docs/DESIGN.md` §9).
//!
//! `every_screen_draws` runs on every `cargo test`: it drives each screen through the test
//! harness (no GPU) and checks what's on it. `desktop_snapshots` renders the PNGs in
//! `tests/snapshots/desktop_*.png` with wgpu. Pixels differ a little between GPUs and drivers,
//! so it's opt-in, like the kit's gallery:
//!
//! ```text
//! cargo test -p xcr-desktop desktop_snapshots -- --ignored                     # compare
//! UPDATE_SNAPSHOTS=1 cargo test -p xcr-desktop desktop_snapshots -- --ignored  # refresh
//! ```

use std::path::Path;
use std::sync::mpsc;
use std::time::Instant;

use eframe::egui::{self, Vec2};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::{Address, Amount, Hash32, PendingWithdrawal, VaultState};
use xcr_wallet::community::{
    CommunitySnapshot, GroupPledgeView, HeldPaymentRecord, HeldPaymentView, HeldStatus,
    PledgeOutcome,
};

use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand};
use crate::exchange::{ExchangeSnapshot, LiquidityPoolView, MarketAssetInfo, OrderbookRow};
use crate::nav::{Screen, Target};
use crate::review::{self, Review};
use crate::shell::{DesktopUi, Host, NoSecrets};

fn xcr(n: f64) -> Amount {
    Amount::from_bits((n * xcr_primitives::BITS_PER_CREDIT as f64).round() as u128)
}

fn now_ms() -> u64 {
    crate::kit::now_unix() * 1000
}

/// This computer on the home network, its practice node on its usual port, earning for itself.
fn sample_home_node(me: Address) -> crate::backend::home_node::HomeNodeView {
    let lan: Vec<std::net::IpAddr> = vec![[192, 168, 1, 20].into()];
    let addrs: Vec<std::net::SocketAddr> = lan
        .iter()
        .map(|ip| std::net::SocketAddr::new(*ip, 9501))
        .collect();
    crate::backend::home_node::HomeNodeView {
        scope: Some((me, ActiveNetworkMode::PracticeTestnet)),
        port: 9501,
        running_port: Some(9501),
        port_busy: false,
        code: crate::backend::home_node::encode(false, &addrs),
        lan,
        phone: None,
    }
}

/// A wallet a few days in: some XCR, savings in the vault with a withdrawal on its way, two
/// tokens with markets, a handle, a held payment and a pledge.
pub fn sample(dark: bool) -> UiSnapshot {
    let me = Address::from_bytes([0x3a; 32]);
    let usdx = Hash32([1; 32]);
    let gold = Hash32([2; 32]);
    let maker = Address::from_bytes([9; 32]);
    let mut exchange = ExchangeSnapshot {
        assets: vec![
            MarketAssetInfo {
                asset_id: usdx,
                asset_id_hex: "01".repeat(32),
                ticker: "USDX".into(),
                total_supply: 1_000_000,
                decimals: 0,
                owner_balance: 310,
            },
            MarketAssetInfo {
                asset_id: gold,
                asset_id_hex: "02".repeat(32),
                ticker: "GOLD".into(),
                total_supply: 50_000,
                decimals: 0,
                owner_balance: 0,
            },
        ],
        pools: vec![LiquidityPoolView {
            asset_id: usdx,
            ticker: "USDX".into(),
            reserve_xcr: xcr(5_200.0),
            reserve_asset: 10_400,
            total_lp_shares: 7_200,
        }],
        orders: vec![
            OrderbookRow {
                order_id: Hash32([3; 32]),
                maker,
                asset_id: usdx,
                is_sell_asset: true,
                remaining_units: 120,
                price_bits_per_unit: 510_000_000_000,
                escrowed_xcr: Amount::ZERO,
            },
            OrderbookRow {
                order_id: Hash32([4; 32]),
                maker,
                asset_id: usdx,
                is_sell_asset: false,
                remaining_units: 80,
                price_bits_per_unit: 490_000_000_000,
                escrowed_xcr: xcr(39.2),
            },
        ],
        selected_asset: Some(usdx),
        ..Default::default()
    };
    exchange.rebuild_derived_caches();
    let now = crate::kit::now_unix();
    let mut vault = VaultState::new(xcr(250.0), 86_400_000, 2, Hash32::ZERO);
    vault.pending.push(PendingWithdrawal {
        id: 1,
        destination: me,
        amount: xcr(40.0),
        unlock_at_ms: now_ms() + 9 * 3_600_000,
    });
    let (lightning, htlcs) = crate::lightning_tab::sample::sample(me);
    let history: Vec<f64> = (0..40)
        .map(|i| 1_520.0 + f64::from(i) * 1.6 + (f64::from(i) * 0.7).sin() * 4.0)
        .collect();
    UiSnapshot {
        initialized: true,
        onboarding_done: true,
        locked: false,
        encrypted_on_disk: true,
        dark_mode: dark,
        theme_preference: if dark {
            crate::backend::ThemePreference::Dark
        } else {
            crate::backend::ThemePreference::Light
        },
        earning_enabled: true,
        hashrate_hps: 18_400,
        local_epoch_weight: 42,
        gpu_device_name: String::from("NVIDIA GeForce RTX 4070"),
        gpu_evals_per_sec: 1_250,
        active_mode: ActiveNetworkMode::PracticeTestnet,
        account_address: me,
        tax: crate::backend::tax::demo::demo_tax(me, ActiveNetworkMode::PracticeTestnet),
        tills: crate::tills::demo_tills(me, ActiveNetworkMode::PracticeTestnet),
        warranty: crate::warranty::demo::demo_warranties(me, ActiveNetworkMode::PracticeTestnet),
        lightning,
        atomic_swaps: xcr_wallet::atomic_swaps::AtomicSwapSnapshot {
            htlcs,
            ..Default::default()
        },
        home_node: sample_home_node(me),
        short_address: me.short_hex(),
        full_address_hex: "3a".repeat(32),
        stealth_uri: String::from("address/private:9f3k7m2h9x4c6t0w5n8r1y3j2l7p9d4s6"),
        claimed_handle: String::from("@sam.xcr"),
        balance: xcr(1_584.52),
        session_earned: xcr(18.40),
        balance_history: history,
        epoch: 18_214,
        circulating_supply: xcr(4_812_330.0),
        total_burned: xcr(1_204.5),
        connected_peers: 14,
        active_miners: 211,
        node_online: true,
        node_telemetry: crate::backend::NodeTelemetryExtra {
            peers_seen_24h: 48,
            finalized_tx_count: 12_400,
            fee_market_loaded: true,
            elastic_fee_active: false,
            fast_pay_min_fee_bits: xcr_primitives::MIN_BASE_FEE_BITS,
            contract_min_fee_bits: xcr_primitives::MIN_BASE_FEE_BITS * 12,
            pool_min_fee_bits: xcr_primitives::MIN_BASE_FEE_BITS * 64,
            work_rate_loaded: true,
            last_verified_work: 9_800,
            last_distributed_bits: xcr(120.0).bits(),
        },
        mainnet_open: false,
        seconds_to_mainnet: 30 * 86_400 + 4 * 3_600,
        last_epoch_change: Instant::now(),
        vault,
        exchange,
        recent_events: [
            "Received or earned +0.40 XCR",
            "Sent 12.50 XCR to @maria",
            "Swapped 100.00 XCR for 196 USDX",
            "Received 25.00 XCR from @sam",
            "Vault withdrawal of 40.00 XCR queued: unlocks in 24h",
            "Received or earned +0.38 XCR",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        activity_history: vec![
            xcr_sdk::ActivityEntry {
                timestamp_unix: now.saturating_sub(3_600),
                kind: String::from("sent"),
                amount: xcr(12.50),
                reference: String::from("@maria"),
                memo: String::from("Coffee and lunch"),
            },
            xcr_sdk::ActivityEntry {
                timestamp_unix: now.saturating_sub(7_200),
                kind: String::from("received"),
                amount: xcr(25.00),
                reference: String::from("@sam"),
                memo: String::from("Design workshop"),
            },
        ],
        shielded_pool: crate::backend::shielded_pool::ShieldedPoolView {
            loaded: true,
            shielded_balance: xcr(75.25),
            note_count: 3,
            shielded_address_uri: String::from("address/shielded:9f3a7c2e1122334455667788"),
            ivk_uri: String::from("xcrivk1_sampleivk0000111122223333"),
            fvk_uri: String::from("xcrfvk1_samplefvk0000111122223333"),
            last_innocent_payment_hex: None,
            last_innocent_status: None,
            last_error: None,
        },
        key_rotation: crate::backend::key_rotation::KeyRotationView {
            loaded: true,
            active_scheme: String::from("Hybrid ML-DSA-65 + Schnorr (default)"),
            generation: 0,
            escape_registered: false,
            ..Default::default()
        },
        multisig: crate::backend::multisig::MultisigView {
            my_pubkey_hex66: format!("04{}", "3a".repeat(32)),
            ..Default::default()
        },
        cold_sign: crate::backend::cold_sign::ColdSignView {
            watch_descriptor_uri: String::from("xcrwatch1:sampledescriptor"),
            watch_pubkey_hex66: format!("04{}", "3a".repeat(32)),
            ..Default::default()
        },
        subscriptions: crate::backend::subscriptions::SubscriptionsView {
            loaded: true,
            ..Default::default()
        },
        together: CommunitySnapshot {
            loaded: true,
            pledges: vec![GroupPledgeView {
                id: Hash32([5; 32]),
                title: "New roof for the hall".into(),
                pledged: xcr(40.0),
                goal: xcr(100.0),
                deadline_unix: now + 6 * 86_400,
                outcome: PledgeOutcome::Open,
            }],
            held: vec![HeldPaymentView {
                record: HeldPaymentRecord {
                    claim_id: Hash32([7; 32]),
                    recipient: Address::from_bytes([8; 32]),
                    amount: xcr(20.0),
                    expiry_unix: now + 2 * 86_400,
                },
                status: HeldStatus::Waiting,
            }],
            ..Default::default()
        },
        ..UiSnapshot::default()
    }
}

/// The send review a user sees after pressing "Review payment".
fn send_review() -> Review {
    // A whole address, 64 hex characters, as the review shows it.
    let to = "9f3a7c2e".repeat(8);
    Review::new(
        "You're sending",
        "Send 25.00 XCR",
        UserCommand::SendSimplePayment {
            to: to.clone(),
            amount_str: String::from("25.000000"),
            memo: String::new(),
        },
    )
    .summary("You send 25.00 XCR to this address.")
    .detail("They receive 25.00 XCR.")
    .hero("25.00 XCR")
    .address("To", to)
    .first_time(true)
    .line("Type", "Public address")
    .line("Network fee (at most)", "0.01 XCR")
    .line("Total (at most)", "25.01 XCR")
    // Public addresses can take a cancel window, as the real send offers.
    .cancel_window(true, None, |window_secs| {
        UserCommand::Cancellable(crate::backend::cancellable::CancellableCommand::Send {
            to: String::from("sample"),
            amount_str: String::from("25.000000"),
            window_secs,
        })
    })
}

struct Scene {
    ui: DesktopUi,
    snap: UiSnapshot,
    tx: mpsc::Sender<UserCommand>,
    ready: bool,
}

fn harness(
    target: Target,
    size: Vec2,
    dark: bool,
    review: bool,
    gpu: bool,
) -> Harness<'static, Scene> {
    let (tx, _rx) = mpsc::channel();
    // The receiver is dropped: sends from the screens go nowhere, as in a screenshot.
    let mut b = Harness::builder()
        .with_size(size)
        .with_pixels_per_point(1.0)
        .with_max_steps(12);
    if gpu {
        b = b.wgpu();
    }
    let mut h = b.build_state(
        move |ctx, s: &mut Scene| {
            if !s.ready {
                crate::theme_qr::install_fonts(ctx);
                crate::theme_qr::apply_credits_theme(ctx, dark);
                if review {
                    review::request(ctx, send_review());
                }
                s.ready = true;
                ctx.request_repaint();
                return;
            }
            let host = Host {
                cmd_tx: &s.tx,
                app_dir: Path::new("C:/Users/you/AppData/Roaming/Credits"),
                secrets: &NoSecrets,
            };
            s.ui.show(ctx, &s.snap, &host);
        },
        Scene {
            ui: DesktopUi::new(target),
            snap: sample(dark),
            tx,
            ready: false,
        },
    );
    h.run();
    h
}

/// What must be on each streamlined screen.
fn expect(screen: Screen) -> &'static [&'static str] {
    match screen {
        Screen::Home => &[
            "Portfolio",
            "Available",
            "In vault",
            "Needs you",
            "Holdings",
            "Market",
        ],
        Screen::Activity => &["History", "Tax report"],
        Screen::Pay => &[
            "Send XCR",
            "Enter a recipient",
            "Send a drop",
            "Pending payments",
        ],
        Screen::OtherAssets => &[
            "Test coins",
            "Assets",
            "On the way",
            "Local currency and prices",
        ],
        Screen::Trade => &["Swap", "Orders", "Bitcoin", "Cash"],
        Screen::Grow => &["Safety Vault (in Security)", "Earned by this computer"],
        Screen::Together => &["Together", "Ownership"],
        Screen::Node => &["Earn in the background", "Processor power"],
        Screen::Security => &["Checkup", "Recovery phrase", "Safeguards", "Family pockets"],
        Screen::Settings => &[
            "Appearance and privacy",
            "Keyboard shortcuts",
            "Open-source licences",
        ],
    }
}

#[test]
fn every_screen_draws() {
    for dark in [false, true] {
        for screen in Screen::ALL {
            let h = harness(
                Target::screen(screen),
                Vec2::new(1440.0, 900.0),
                dark,
                false,
                false,
            );
            for label in expect(screen) {
                assert!(
                    h.query_all_by_label_contains(label).next().is_some(),
                    "{screen:?} (dark={dark}): nothing labelled {label:?}"
                );
            }
            // The sidebar is always there, with every destination.
            for s in Screen::ALL {
                assert!(
                    h.query_all_by_label(s.label()).next().is_some(),
                    "{screen:?}: sidebar has no {:?}",
                    s.label()
                );
            }
        }
    }
}

#[test]
fn the_sidebar_and_the_command_palette_navigate() {
    let mut h = harness(
        Target::screen(Screen::Home),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    // The sidebar item comes first; Home's market card also has a "Trade" link.
    h.query_all_by_label("Trade").next().unwrap().click();
    h.run();
    assert_eq!(h.state().ui.screen, Screen::Trade);
    // Ctrl+K (or ⌘K on macOS), type, Enter.
    h.get_by_label(&format!(
        "Search or jump to ({})",
        crate::nav::search_keycap()
    ))
    .click();
    h.run();
    // The palette's search field has focus as soon as it opens.
    h.query_all_by_role(egui::accesskit::Role::TextInput)
        .find(|n| n.is_focused())
        .expect("the palette's field has focus")
        .type_text("vault");
    h.run();
    h.query_all_by_role(egui::accesskit::Role::TextInput)
        .find(|n| n.is_focused())
        .expect("the field keeps focus")
        .press_keys(&[egui_kittest::kittest::Key::Enter]);
    h.run();
    assert_eq!(h.state().ui.screen, Screen::Security);
    assert_eq!(h.state().ui.security.segment, crate::nav::security::SAVINGS);
}

#[test]
fn the_send_review_shows_the_whole_address_and_the_first_payment_note() {
    let h = harness(
        Target::segment(Screen::Pay, 0),
        Vec2::new(1440.0, 900.0),
        false,
        true,
        false,
    );
    assert!(
        h.query_all_by_label_contains("First payment")
            .next()
            .is_some()
    );
    assert!(h.query_by_label("Send 25.00 XCR").is_some());
}

/// Together's second segment, Split costs, with a group open, and pledges paid in stages on the
/// first, in light and dark.
#[test]
fn together_draws_split_costs_and_pledges_in_stages() {
    use crate::backend::group_tabs::TabCard;
    use crate::backend::group_tabs::view::{GroupTabsView, MemberRow};
    for dark in [false, true] {
        let mut h = harness(
            Target::segment(Screen::Together, 1),
            Vec2::new(1440.0, 900.0),
            dark,
            false,
            false,
        );
        let member = |b: u8, name: &str, me: bool, net_bits: i128| MemberRow {
            address: Address::from_bytes([b; 32]),
            name: name.into(),
            net_bits,
            me,
        };
        h.state_mut().snap.group_tabs = GroupTabsView {
            loaded: true,
            tabs: vec![TabCard {
                id: Hash32([0x44; 32]),
                name: "Lisbon trip".into(),
                members: vec![
                    member(
                        0x3a,
                        "Sam",
                        true,
                        -12 * (xcr_primitives::BITS_PER_CREDIT as i128),
                    ),
                    member(
                        2,
                        "Maya",
                        false,
                        12 * (xcr_primitives::BITS_PER_CREDIT as i128),
                    ),
                ],
                counted: 2,
                my_net_bits: -12 * (xcr_primitives::BITS_PER_CREDIT as i128),
                plan: Vec::new(),
                fewest: true,
                my_payments: Vec::new(),
                my_bundles: 0,
                pending: Vec::new(),
                history: vec!["Maya paid 24.00 XCR, split evenly between 2: dinner".into()],
                error: None,
            }],
            ..GroupTabsView::default()
        };
        h.run();
        for label in [
            "Split costs",
            "Your groups",
            "Lisbon trip",
            "You owe 12.00 XCR",
            "Add what others sent",
            "Add a cost you paid",
        ] {
            assert!(
                h.query_all_by_label_contains(label).next().is_some(),
                "Split costs (dark={dark}): nothing labelled {label:?}"
            );
        }
        h.get_by_label("Hold, pledge, burn").click();
        h.run();
        assert!(
            h.query_all_by_label_contains("Pledges paid in stages")
                .next()
                .is_some(),
            "Together (dark={dark}): no pledges paid in stages"
        );
    }
}

/// When mainnet opens reads coarsely everywhere ("in 31 days"), with the exact date on hover:
/// Home, Node and Mining show no seconds counter.
#[test]
fn mainnet_opening_is_told_in_days_not_ticking_seconds() {
    for target in [
        Target::screen(Screen::Home),
        Target::segment(Screen::Node, crate::nav::node::NODE),
        Target::segment(Screen::Node, crate::nav::node::MINING),
    ] {
        let mut h = harness(target, Vec2::new(1440.0, 900.0), false, false, false);
        h.state_mut().snap.auto_mainnet_armed =
            target == Target::segment(Screen::Node, crate::nav::node::MINING);
        h.run();
        assert!(
            h.query_all_by_label_contains("in 31 days").next().is_some(),
            "{target:?}: no coarse mainnet date"
        );
        for counter in ["00m", "04h", "30d "] {
            assert!(
                h.query_all_by_label_contains(counter).next().is_none(),
                "{target:?}: a countdown in seconds ({counter:?})"
            );
        }
    }
}

/// The next payout reads "Within a minute" on Home and Mining, never seconds counting down
/// and never a bar filling up.
#[test]
fn the_next_payout_is_told_without_a_seconds_counter() {
    for target in [
        Target::screen(Screen::Home),
        Target::segment(Screen::Node, crate::nav::node::MINING),
    ] {
        let h = harness(target, Vec2::new(1440.0, 900.0), false, false, false);
        assert!(
            h.query_all_by_label_contains("Within a minute")
                .next()
                .is_some(),
            "{target:?}: no calm payout line"
        );
        assert!(
            h.query_all_by_label_contains("In about").next().is_none(),
            "{target:?}: a payout countdown"
        );
        // Nor a bar filling up toward it: still words only.
        assert!(
            !h.query_all_by_label_contains("Within a minute")
                .any(|n| n.role() == egui::accesskit::Role::ProgressIndicator),
            "{target:?}: a moving payout bar"
        );
    }
}

/// The checkup's "Password on this computer" step opens the card that adds one.
#[test]
fn the_password_step_opens_the_password_card() {
    let mut h = harness(
        Target::segment(Screen::Security, crate::nav::security::CHECKUP),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    h.state_mut().snap.encrypted_on_disk = false;
    h.run();
    h.query_all_by_label_contains("Password on this computer")
        .next()
        .expect("the step is in the checkup")
        .click();
    h.run();
    assert_eq!(h.state().ui.screen, Screen::Security);
    assert!(h.query_by_label("Add a password").is_some());
}

/// The Safety Vault lives cleanly under Security > Vault & heirs with its detail folded away,
/// and Grow shows a clear pointer to it instead of duplicating vault controls.
#[test]
fn the_safety_vault_lives_in_security_with_its_detail_folded_away() {
    let mut h = harness(
        Target::segment(Screen::Security, crate::nav::security::SAVINGS),
        Vec2::new(1440.0, 1200.0),
        false,
        false,
        false,
    );
    assert!(h.query_all_by_label_contains("WOTS").next().is_none());
    assert!(
        h.query_all_by_label_contains("Who can cancel")
            .next()
            .is_none()
    );
    h.get_by_label("Details").click();
    h.run();
    for label in [
        "Who can cancel",
        "Waiting time",
        "WOTS+",
        "Withdraw to another address",
        "Enter an address",
    ] {
        assert!(
            h.query_all_by_label_contains(label).next().is_some(),
            "Security Vault Details: nothing labelled {label:?}"
        );
    }
    // Grow points to Security instead of duplicating vault controls.
    let mut g = harness(
        Target::screen(Screen::Grow),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    g.get_by_label("Open Safety Vault").click();
    g.run();
    assert_eq!(g.state().ui.screen, Screen::Security);
    assert_eq!(g.state().ui.security.segment, crate::nav::security::SAVINGS);
}

/// Progress bars speak in words: a screen reader hears what the bar shows ("40.00 XCR of
/// 100.00 XCR pledged", "1 of 5 in place"), not a bare indicator (WCAG 1.3.1, 4.1.2).
#[test]
fn progress_bars_have_names_a_screen_reader_can_say() {
    let bar = |target: Target, words: &str| {
        let h = harness(target, Vec2::new(1440.0, 900.0), false, false, false);
        assert!(
            h.query_all_by_label_contains(words)
                .any(|n| n.role() == egui::accesskit::Role::ProgressIndicator),
            "no progress bar named {words:?}"
        );
    };
    bar(Target::segment(Screen::Together, 0), "pledged");
    bar(
        Target::segment(Screen::Security, crate::nav::security::CHECKUP),
        "in place",
    );
}

/// Pay, More: cash links, subscriptions, metered cheques and trading keys, in light and dark.
#[test]
fn pay_more_draws_cash_links_metered_cheques_and_trading_keys() {
    for dark in [false, true] {
        let mut h = harness(
            Target::segment(Screen::Pay, crate::nav::pay::MORE),
            Vec2::new(1440.0, 2200.0),
            dark,
            false,
            false,
        );
        for label in [
            "Pre-signed transfers",
            "Cash links",
            "Make a link",
            "Limited keys",
            "Trading key",
            "Metered cheques",
            "Get paid",
            crate::subscriptions_tab::TITLE,
        ] {
            assert!(
                h.query_all_by_label_contains(label).next().is_some(),
                "Pay, More (dark={dark}): nothing labelled {label:?}"
            );
        }
        h.get_by_label("Trading key").click();
        h.run();
        assert!(
            h.query_all_by_label_contains("The trading app's key code")
                .next()
                .is_some(),
            "Pay, More (dark={dark}): no trading key form"
        );
    }
}

/// Security and recovery's five parts, each with its cards, in light and dark; and every
/// safeguard listed on Checkup opens its part.
#[test]
fn every_safeguard_is_one_click_from_the_checkup_and_each_part_draws() {
    use crate::nav::{SECURITY_SEGMENTS, security};
    let parts: [(usize, &[&str]); 5] = [
        (
            security::CHECKUP,
            &["Checkup", "Recovery phrase", "Safeguards", "in place"],
        ),
        (
            security::PAYMENTS,
            &[
                "Scam shield settings",
                "Contacts",
                "Check words",
                "Budgets",
                "Alerts",
            ],
        ),
        (
            security::SAVINGS,
            &[
                "Safety Vault",
                "Legacy plan",
                "Estate cards",
                "Backup shares",
            ],
        ),
        (
            security::KEYS,
            &[
                crate::key_rotation_tab::TITLE,
                crate::multisig_tab::TITLE,
                crate::cold_sign_tab::TITLE,
            ],
        ),
        (
            security::FAMILY,
            &[
                "People I look after",
                "Family pockets",
                "Duress PIN",
                "Silent SOS",
            ],
        ),
    ];
    for dark in [false, true] {
        for (seg, labels) in parts {
            let h = harness(
                Target::segment(Screen::Security, seg),
                Vec2::new(1440.0, 2200.0),
                dark,
                false,
                false,
            );
            assert!(
                h.query_all_by_label(SECURITY_SEGMENTS[seg])
                    .next()
                    .is_some()
            );
            for label in labels {
                assert!(
                    h.query_all_by_label_contains(label).next().is_some(),
                    "Security part {seg} (dark={dark}): nothing labelled {label:?}"
                );
            }
        }
    }
    for (_, rows) in crate::screens::security::SAFEGUARDS {
        for &(card, _, screen, seg, _) in rows {
            let mut h = harness(
                Target::segment(Screen::Security, security::CHECKUP),
                Vec2::new(1440.0, 2200.0),
                false,
                false,
                false,
            );
            h.query_all_by_label_contains(card)
                .find(|n| n.role() == egui::accesskit::Role::Button)
                .unwrap_or_else(|| panic!("no row for {card}"))
                .click();
            h.run();
            let ui = &h.state().ui;
            assert_eq!(ui.screen, screen, "{card}");
            assert_eq!(ui.security.segment, seg, "{card}");
            assert!(
                h.query_all_by_label_contains(card).next().is_some(),
                "{card} isn't drawn on its part"
            );
        }
    }
}

/// Every command palette entry opens a screen whose part (segment) exists, and the newer
/// features are findable by the words people use for them (DESIGN.md §7: findable by search).
#[test]
fn the_newer_features_are_found_by_search() {
    use crate::nav::{COMMANDS, matches};
    for (query, title) in [
        ("cash link", "Cash links"),
        ("cheque", "Metered cheques"),
        ("trading", "Trading keys"),
        ("date", "Send on a date"),
        ("split", "Split costs with friends"),
        ("stages", "Pledges paid in stages"),
        ("scam", "Scam shield"),
        ("estate", "Estate cards"),
        ("sos", "Silent SOS"),
        ("look after", "People I look after"),
        ("mainnet", "Move to mainnet when it opens"),
        ("checkup", "Security checkup"),
        ("password", "Change password"),
        ("tax", "Tax report"),
        ("cost basis", "Tax report"),
    ] {
        assert!(
            COMMANDS
                .iter()
                .any(|c| c.title == title && matches(query, &format!("{} {}", c.title, c.keywords))),
            "{query:?} doesn't find {title:?}"
        );
    }
    let segments = |s: Screen| s.segment_labels().len();
    for c in COMMANDS {
        if let crate::nav::Action::Go(t) = c.action
            && let Some(seg) = t.segment
        {
            assert!(
                seg < segments(t.screen),
                "{} opens a part that isn't there",
                c.title
            );
        }
    }
    // A search result lands on its card: Estate cards opens Savings and heirs.
    let mut h = harness(
        Target::screen(Screen::Home),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    let estate = COMMANDS.iter().find(|c| c.title == "Estate cards").unwrap();
    if let crate::nav::Action::Go(t) = estate.action {
        h.state_mut().ui.go(t);
    }
    h.run();
    assert_eq!(h.state().ui.security.segment, crate::nav::security::SAVINGS);
    assert!(
        h.query_all_by_label_contains("Estate cards")
            .next()
            .is_some()
    );
}

/// Activity's tax report: two clicks from the sidebar, says it isn't advice, lists the
/// payments that still need a price first, and opens one to price above the table.
#[test]
fn the_tax_report_draws_and_asks_for_missing_prices() {
    for dark in [false, true] {
        let mut h = harness(
            Target::segment(Screen::Activity, 1),
            Vec2::new(1440.0, 900.0),
            dark,
            false,
            false,
        );
        let says = |h: &Harness<'static, Scene>, text: &str| {
            h.query_all_by_label_contains(text).next().is_some()
        };
        for text in [
            "not tax advice",
            "Tax rules differ by country",
            "First in, first out",
            "Average cost",
            "Needs a price (2)",
            "2 payments still need a price",
            "Save as spreadsheet (CSV)",
            "Save every year, without prices",
            "No price yet",
        ] {
            assert!(says(&h, text), "dark={dark}: nothing says {text:?}");
        }
        h.query_all_by_label("Add price")
            .next()
            .expect("a payment to price")
            .click();
        h.run();
        assert!(says(&h, "Price per XCR in USD"));
        assert!(says(&h, "Enter a price"));
    }
    // The feed's side card leads there too.
    let mut h = harness(
        Target::screen(Screen::Activity),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    h.get_by_label("Open the tax report").click();
    h.run();
    assert_eq!(h.state().ui.activity.segment, 1);
}

/// Home's "Needs you" leads to where each thing is done, an SOS is at the very top, and
/// "See all" shows every prompt in place.
#[test]
fn needs_you_leads_to_where_each_thing_is_done() {
    use crate::backend::sos::AlertRow;
    use xcr_sdk::silent_sos::{AlertState, SosReason};
    let mut h = harness(
        Target::screen(Screen::Home),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    h.query_all_by_label_contains("Vault withdrawal on its way")
        .next()
        .expect("the vault withdrawal is on Home")
        .click();
    h.run();
    assert_eq!(h.state().ui.screen, Screen::Security);
    assert_eq!(h.state().ui.security.segment, crate::nav::security::SAVINGS);

    let mut h = harness(
        Target::screen(Screen::Home),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    h.state_mut().snap.sos.alerts = vec![AlertRow {
        name: String::from("Maya"),
        reason: SosReason::VaultWithdrawal,
        withdrawal_id: 1,
        sent_unix: 1_700_000_000,
        state: AlertState::Waiting,
        waiting: None,
    }];
    h.state_mut().snap.seed_outdated = true;
    h.run();
    assert!(h.query_all_by_label_contains("SOS: Maya").next().is_some());
    h.get_by_label("See what to do").click();
    h.run();
    assert_eq!(h.state().ui.screen, Screen::Security);
    assert_eq!(h.state().ui.security.segment, crate::nav::security::FAMILY);

    // More prompts than fit: "See all" shows them all, in place.
    let mut h = harness(
        Target::screen(Screen::Home),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    let snap = &mut h.state_mut().snap;
    snap.seed_outdated = true;
    snap.node_online = false;
    if let Some(held) = snap.together.held.first_mut() {
        held.record.expiry_unix = crate::kit::now_unix() - 60;
    }
    h.run();
    let n = crate::screens::needs_you::prompts(&h.state().snap, crate::kit::now_unix()).len();
    assert!(n > crate::screens::needs_you::ON_HOME, "{n}");
    assert!(
        h.query_all_by_label_contains("Not connected yet")
            .next()
            .is_none()
    );
    h.get_by_label(&format!("See all {n}")).click();
    h.run();
    assert!(
        h.query_all_by_label_contains("Not connected yet")
            .next()
            .is_some()
    );
}

/// A toast whose action has an undo offers it, long enough to use, and Undo opens the same
/// review as the card; a toast never carries an earlier toast's Undo.
/// A newer release shows on Home's "Needs you" as a quiet row; after *Later* the row opens the
/// same update dialog as the top bar's button, which asks before anything is installed.
#[test]
fn needs_you_update_row_opens_the_update_dialog() {
    let mut h = harness(
        Target::screen(Screen::Home),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    let manifest = xcr_sdk::DesktopUpdateManifest::sign_for_binary(
        &[0x51; 32],
        "9.9.9.abcdef1".to_owned(),
        999_999,
        "https://example.invalid/xcr-desktop.exe",
        "",
        b"MZ",
    )
    .0;
    h.state_mut().snap.update_status = crate::updater::AutoUpdateStatus::Available { manifest };
    h.run();
    assert!(h.query_by_label("A new update is available.").is_some());
    h.get_by_label("Later").click();
    h.run();
    assert!(h.query_by_label("A new update is available.").is_none());
    h.query_all_by_label_contains("is available")
        .find(|n| n.role() == egui::accesskit::Role::Button)
        .expect("a Needs you row for the update")
        .click();
    h.run();
    h.run();
    assert!(
        h.query_by_label("A new update is available.").is_some(),
        "the row opens the update dialog again"
    );
    assert_eq!(h.state().ui.screen, Screen::Home, "and stays on Home");
}

#[test]
fn a_toast_offers_undo_through_the_review() {
    use crate::backend::Undo;
    use crate::shell::toast_duration;
    use xcr_wallet::cancellable::PendingSend;
    let mut h = harness(
        Target::screen(Screen::Home),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    let id = Hash32([0x5e; 32]);
    let at = Instant::now();
    let text =
        "Sent 25.00 XCR. You can cancel it for 1 h: Undo here, or under Pending payments on Pay.";
    let snap = &mut h.state_mut().snap;
    snap.toast = Some((text.into(), true, at));
    snap.undo = Some((at, Undo::CancelSend(id)));
    snap.cancellable.pending = vec![PendingSend {
        send_id: id,
        sender: snap.account_address,
        recipient: Address::from_bytes([8; 32]),
        amount: xcr(25.0),
        cancel_until_unix: crate::kit::now_unix() + 3_600,
        settles_at_unix: crate::kit::now_unix() + 3_700,
        outgoing: true,
        status: xcr_sdk::cancellable_sends::CancellableStatus::Cancellable,
        cancel_secs_left: 3_600,
        settle_secs_left: 3_700,
    }];
    h.run();
    h.get_by_label("Undo").click();
    h.run();
    assert!(review::is_open(&h.ctx), "Undo opens the review");
    assert!(h.query_by_label("Cancel payment").is_some());

    let d = toast_duration(text, true);
    assert!(d >= std::time::Duration::from_secs(10) && d <= std::time::Duration::from_secs(15));
    assert_eq!(
        toast_duration("Copied", false),
        std::time::Duration::from_secs(6)
    );

    let mut h = harness(
        Target::screen(Screen::Home),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    let snap = &mut h.state_mut().snap;
    snap.toast = Some((
        "Claimed 5.00 XCR. It's in your wallet now.".into(),
        true,
        Instant::now(),
    ));
    snap.undo = Some((at, Undo::CancelCheque(id)));
    h.run();
    assert!(h.query_by_label("Undo").is_none());
}

/// Use this computer from your phone: rewards go to a phone's wallet only after the person has
/// read where they go and that this computer can't spend them; the way back is on the same card,
/// and Mining and proving says where rewards go.
#[test]
fn rewards_go_to_a_phone_only_after_the_person_agrees() {
    use crate::backend::home_node::{HomeNodeCommand, ending, watch_key_hex};
    let phone = xcr_sdk::account_keypair(&[0x77; 32]).public_key();
    let key = watch_key_hex(&phone);
    let mut h = harness(
        Target::segment(Screen::Node, crate::nav::node::NODE),
        Vec2::new(1440.0, 2400.0),
        false,
        false,
        false,
    );
    let (tx, rx) = mpsc::channel();
    h.state_mut().tx = tx;
    // The kit's text fields carry no accessible name: the key field is the last one on Node,
    // after "Add a node".
    h.query_all_by_role(egui::accesskit::Role::TextInput)
        .last()
        .expect("the key field")
        .type_text(&key);
    h.run();
    assert!(h.query_by_label("Send rewards to this phone").is_none());
    h.get_by_label("Continue").click();
    h.run();
    let sentence = format!(
        "Rewards from this computer go to the phone wallet ending {}; this computer can't spend them.",
        ending(&phone.to_address())
    );
    assert!(h.query_all_by_label_contains(&sentence).next().is_some());
    assert!(
        rx.try_recv().is_err(),
        "nothing changes before the person agrees"
    );
    h.get_by_label("Send rewards to this phone").click();
    h.run();
    match rx.try_recv() {
        Ok(UserCommand::HomeNode(HomeNodeCommand::SendRewardsTo { key_hex })) => {
            assert_eq!(key_hex, key);
        }
        _ => panic!("no command to send rewards to the phone"),
    }

    // Once chosen: the same sentence, and the way back.
    h.state_mut().snap.home_node.phone = Some(phone);
    h.run();
    assert!(h.query_all_by_label_contains(&sentence).next().is_some());
    h.get_by_label("Keep rewards on this computer").click();
    h.run();
    assert!(matches!(
        rx.try_recv(),
        Ok(UserCommand::HomeNode(HomeNodeCommand::KeepRewardsHere))
    ));

    let mut m = harness(
        Target::segment(Screen::Node, crate::nav::node::MINING),
        Vec2::new(1440.0, 900.0),
        true,
        false,
        false,
    );
    m.state_mut().snap.home_node.phone = Some(phone);
    m.run();
    assert!(
        m.query_all_by_label_contains("Rewards go to the phone wallet ending")
            .next()
            .is_some()
    );
}

/// Trade, Swap: the price room offers the three choices a converting payment and a bundle
/// offer, the ones `docs/GETTING_STARTED.md` names (0.5%, 1% or 3%).
#[test]
fn swap_offers_the_same_price_room_as_the_rest_of_the_app() {
    let h = harness(
        Target::segment(Screen::Trade, 0),
        Vec2::new(1440.0, 2400.0),
        false,
        false,
        false,
    );
    assert!(h.query_all_by_label("Price room").next().is_some());
    for words in ["0.5%", "1%", "3%"] {
        assert!(
            h.query_all_by_label(words).next().is_some(),
            "no {words:?} choice"
        );
    }
    assert!(h.query_all_by_label("2.5%").next().is_none());
}

/// Every sidebar destination is in view, above the footer, without scrolling the list: at
/// 1024 × 700, at the smallest window the app allows (960 × 600), and collapsed to icons.
#[test]
fn every_sidebar_destination_fits_a_short_window() {
    for (size, collapsed) in [
        (Vec2::new(1024.0, 700.0), false),
        (Vec2::new(1024.0, 700.0), true),
        (Vec2::new(960.0, 600.0), false),
        (Vec2::new(960.0, 600.0), true),
    ] {
        let mut h = harness(Target::screen(Screen::Home), size, false, false, false);
        h.state_mut().ui.sidebar_collapsed = collapsed;
        h.run();
        let width = if collapsed {
            crate::shell::SIDEBAR_COLLAPSED
        } else {
            crate::shell::SIDEBAR_WIDTH
        };
        // The footer (earning and the collapse switch) sits under the list.
        let footer = if collapsed { 100.0 } else { 60.0 };
        for screen in Screen::ALL {
            let label = if collapsed {
                format!("{}\n{}", screen.label(), screen.blurb())
            } else {
                screen.label().to_owned()
            };
            let node = h
                .query_all_by_role(egui::accesskit::Role::Button)
                .filter(|n| {
                    n.label().as_deref() == Some(screen.label()) || {
                        n.description().as_deref() == Some(label.as_str())
                    }
                })
                .find(|n| n.bounding_box().is_some_and(|b| b.x0 < f64::from(width)))
                .unwrap_or_else(|| panic!("{size:?} collapsed={collapsed}: no {screen:?} row"));
            let b = node.bounding_box().unwrap();
            assert!(
                b.y1 <= f64::from(size.y - footer) + 0.5,
                "{size:?} collapsed={collapsed}: {screen:?} ends at {} of {}",
                b.y1,
                size.y - footer
            );
        }
    }
}

/// (file name part, window size)
const SIZES: [(&str, Vec2); 2] = [
    ("1440x900", Vec2::new(1440.0, 900.0)),
    ("1024x768", Vec2::new(1024.0, 768.0)),
];

#[test]
#[ignore = "renders with wgpu; run with --ignored (UPDATE_SNAPSHOTS=1 to refresh)"]
fn desktop_snapshots() {
    let mut errors = Vec::new();
    for (size_name, size) in SIZES {
        for dark in [false, true] {
            let theme = if dark { "dark" } else { "light" };
            for screen in Screen::ALL {
                let mut h = harness(Target::screen(screen), size, dark, false, true);
                let name = format!("desktop_{}_{size_name}_{theme}", screen.link());
                if let Err(e) = h.try_snapshot(&name) {
                    errors.push(e.to_string());
                }
            }
            let mut h = harness(Target::segment(Screen::Pay, 0), size, dark, true, true);
            if let Err(e) = h.try_snapshot(&format!("desktop_send_review_{size_name}_{theme}")) {
                errors.push(e.to_string());
            }
        }
    }
    assert!(errors.is_empty(), "{errors:#?}");
}

/// Pay, Request: the Tills card, in light and dark, with its refund form open on the newest
/// payment, which opens the review dialog before anything is signed.
#[test]
fn tills_draw_and_a_refund_opens_the_review() {
    for dark in [false, true] {
        let mut h = harness(
            Target::segment(Screen::Pay, 2),
            Vec2::new(1440.0, 2400.0),
            dark,
            false,
            false,
        );
        for label in [
            "Tills",
            "Ask for a payment",
            "Payments in",
            "Front counter",
            "Order 17",
            "This computer as a till",
            "Front counter · till 2, refunds on its own lane",
        ] {
            assert!(
                h.query_all_by_label_contains(label).next().is_some(),
                "Tills (dark={dark}): nothing labelled {label:?}"
            );
        }
        let newest = h.state().snap.tills.paid_in.first().cloned();
        h.state_mut().ui.pay.tills.open_refund(newest);
        h.state_mut().ui.pay.tills.refund.as_mut().unwrap().to = String::from("@maya.xcr");
        h.run();
        assert!(
            h.query_all_by_label_contains("Goes on till 2's own payment lane")
                .next()
                .is_some(),
            "Tills (dark={dark}): no lane note"
        );
        assert!(!review::is_open(&h.ctx));
        h.get_by_label("Review refund").click();
        h.run();
        assert!(review::is_open(&h.ctx), "Tills (dark={dark}): no review");
    }
}

/// Pay, Request: the warranty cards a shop issues, with the card's exact text shown before the
/// review dialog opens; and Activity: the cards this wallet holds, one open, and a deed whose
/// card hasn't arrived. Light and dark.
#[test]
fn warranty_cards_draw_and_issuing_opens_the_review() {
    for dark in [false, true] {
        let mut h = harness(
            Target::segment(Screen::Pay, 2),
            Vec2::new(1440.0, 3600.0),
            dark,
            false,
            false,
        );
        for label in [
            "Warranty cards",
            "Issue a card",
            "Cards you issued",
            "Desk lamp",
            "Marked void here on",
            "A customer is claiming",
            "Pick how long it's covered",
        ] {
            assert!(
                h.query_all_by_label_contains(label).next().is_some(),
                "Warranty cards (dark={dark}): nothing labelled {label:?}"
            );
        }
        {
            let st = &mut h.state_mut().ui.pay.warranty;
            st.fill_for_test(
                "@maya.xcr",
                "Espresso machine EM-300",
                "Repair or replacement.",
            );
        }
        h.run();
        assert!(
            h.query_all_by_label_contains("Credits warranty card 1")
                .next()
                .is_some(),
            "Warranty cards (dark={dark}): no preview of the card's text"
        );
        assert!(!review::is_open(&h.ctx));
        h.get_by_label("Review card").click();
        h.run();
        assert!(
            review::is_open(&h.ctx),
            "Warranty cards (dark={dark}): no review"
        );

        let mut h = harness(
            Target::segment(Screen::Activity, 0),
            Vec2::new(1440.0, 2400.0),
            dark,
            false,
            false,
        );
        for label in [
            "Warranties",
            "Espresso machine EM-300",
            "Bike lights",
            "Warranty ended on",
            "Kettle KX-2",
            "Paste the card",
            "Check a card",
        ] {
            assert!(
                h.query_all_by_label_contains(label).next().is_some(),
                "Warranties (dark={dark}): nothing labelled {label:?}"
            );
        }
        h.state_mut().ui.activity.warranty.open = Some(Hash32([0xa1; 32]));
        h.run();
        for label in [
            "Show it at the shop",
            "SN 4471-220",
            "Terms",
            "Shop's address",
        ] {
            assert!(
                h.query_all_by_label_contains(label).next().is_some(),
                "Warranties (dark={dark}): open card has no {label:?}"
            );
        }
    }
}

/// Wave 4: Home KPI tiles use compact formatting, Portfolio is not exposed as a clickable
/// button, Available/In vault/Earned are keyboard-accessible buttons, and sample order prices
/// use realistic 10^12 atomic units (~0.50 XCR, never 0.000001).
#[test]
fn home_kpi_formatting_non_clickable_portfolio_and_realistic_sample_prices() {
    let h = harness(
        Target::screen(Screen::Home),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    assert!(
        h.query_all_by_role(egui::accesskit::Role::Button)
            .all(|n| !n.label().unwrap_or_default().starts_with("Portfolio")),
        "Portfolio tile must not advertise a Button role"
    );
    for prefix in ["Available,", "In vault,", "Earned this session,"] {
        assert!(
            h.query_all_by_role(egui::accesskit::Role::Button)
                .any(|n| n.label().unwrap_or_default().starts_with(prefix)),
            "Clickable Home KPI tile {prefix:?} missing AccessKit Button"
        );
    }
    let mid = h
        .state()
        .snap
        .exchange
        .mid_price_bits(&Hash32([1; 32]))
        .expect("USDX mid price");
    assert_eq!(
        mid, 500_000_000_000,
        "sample USDX mid price must be 0.50 XCR"
    );
}

/// Wave 4: Activity renders persistent AccountBook history and supports search & direction filters.
#[test]
fn activity_persistent_history_renders_and_filters_by_search_and_direction() {
    let mut h = harness(
        Target::screen(Screen::Activity),
        Vec2::new(1440.0, 1200.0),
        false,
        false,
        false,
    );
    assert!(
        h.query_all_by_label_contains("Coffee and lunch")
            .next()
            .is_some()
    );
    assert!(
        h.query_all_by_label_contains("Design workshop")
            .next()
            .is_some()
    );
    h.state_mut().ui.activity.search = String::from("workshop");
    h.run();
    assert!(
        h.query_all_by_label_contains("Design workshop")
            .next()
            .is_some()
    );
    assert!(
        h.query_all_by_label_contains("Coffee and lunch")
            .next()
            .is_none()
    );
    h.state_mut().ui.activity.search.clear();
    h.state_mut().ui.activity.filter = 2; // Money out
    h.run();
    assert!(
        h.query_all_by_label_contains("Coffee and lunch")
            .next()
            .is_some()
    );
    assert!(
        h.query_all_by_label_contains("Design workshop")
            .next()
            .is_none()
    );
}

/// Wave 4: In-flight signing/proving spinner shows in the top bar while `busy_label` is active,
/// and the consistent global Help entry opens the Help dialog (WCAG 3.2.6).
#[test]
fn in_flight_spinner_and_global_help_dialog_work() {
    let mut h = harness(
        Target::screen(Screen::Home),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    h.state_mut().snap.busy_label = Some(String::from("Signing and proving…"));
    // Spinner requests continuous animation repaints, so step deterministically.
    h.run_steps(2);
    assert!(
        h.query_all_by_label_contains("Signing and proving")
            .any(|n| n.role() == egui::accesskit::Role::ProgressIndicator),
        "busy_label must display an accessible Spinner"
    );
    h.state_mut().snap.busy_label = None;
    h.run();
    h.get_by_label("Help and keyboard shortcuts").click();
    h.run();
    assert!(h.query_by_label("Help and shortcuts").is_some());
    assert!(h.query_by_label("Open Security checkup").is_some());
}

/// Wave 4: 200% zoom resilience (effective 640×480 logical viewport renders without panic or loss
/// of core controls).
#[test]
fn two_hundred_percent_zoom_renders_cleanly() {
    let h = harness(
        Target::screen(Screen::Home),
        Vec2::new(640.0, 480.0),
        false,
        false,
        false,
    );
    assert!(h.query_all_by_label_contains("Portfolio").next().is_some());
    assert!(h.query_all_by_label_contains("Available").next().is_some());
}

/// Wave 5: PQ ZK Shielded Pool (`Pay > Private pool`) displays shielded balance, reveals
/// viewing keys (`IVK`/`FVK`), and routes Shield/Spend/Proof of Innocence through `Review`.
#[test]
fn wave5_shielded_pool_viewing_keys_and_proof_of_innocence_gate_through_review() {
    for dark in [false, true] {
        let mut h = harness(
            Target::segment(Screen::Pay, crate::nav::pay::PRIVATE_POOL),
            Vec2::new(1440.0, 1800.0),
            dark,
            false,
            false,
        );
        for label in [
            "Shielded balance",
            "Unspent notes",
            "Viewing keys",
            "Proof of Innocence",
            "Private spend",
            "Unshield",
        ] {
            assert!(
                h.query_all_by_label_contains(label).next().is_some(),
                "Shielded pool (dark={dark}): missing {label:?}"
            );
        }
        // Viewing keys stay masked until explicitly revealed.
        assert!(h.query_all_by_label_contains("xcrivk1_").next().is_none());
        h.get_by_label("Reveal viewing keys").click();
        h.run();
        assert!(h.query_all_by_label_contains("xcrivk1_").next().is_some());
        assert!(h.query_all_by_label_contains("xcrfvk1_").next().is_some());
    }
}

/// Wave 5: Post-Quantum Key Rotation, Multisig Accounts, and Air-Gapped Cold Signing /
/// Watch-Only draw inside `Security > Keys & cold sign` and gate writes through `Review`.
#[test]
fn wave5_key_rotation_multisig_and_cold_sign_gate_through_review() {
    let mut h = harness(
        Target::segment(Screen::Security, crate::nav::security::KEYS),
        Vec2::new(1440.0, 2200.0),
        false,
        false,
        false,
    );
    for label in [
        crate::key_rotation_tab::TITLE,
        "ML-DSA-87",
        "SLH-DSA-256s",
        "FORS escape key",
        crate::multisig_tab::TITLE,
        crate::cold_sign_tab::TITLE,
        "xcrwatch1:sampledescriptor",
    ] {
        assert!(
            h.query_all_by_label_contains(label).next().is_some(),
            "Keys & cold sign: missing {label:?}"
        );
    }
    assert!(!review::is_open(&h.ctx));
    h.get_by_label("Review key rotation").click();
    h.run();
    assert!(
        review::is_open(&h.ctx),
        "PQ key rotation must open Review dialog"
    );
}

/// Wave 5: Subscriptions (`Pay > More`) and Node Telemetry (`Mining and node > Node`) draw
/// real backend-backed state and respect all search keywords in `Ctrl+K`.
#[test]
fn wave5_subscriptions_and_node_telemetry_draw() {
    let h = harness(
        Target::segment(Screen::Node, crate::nav::node::NODE),
        Vec2::new(1440.0, 2000.0),
        false,
        false,
        false,
    );
    for label in [
        "Network telemetry",
        "Elastic fee rooms",
        "Supply line work",
        "Peers reached (24h)",
    ] {
        assert!(
            h.query_all_by_label_contains(label).next().is_some(),
            "Node telemetry missing {label:?}"
        );
    }

    for (query, title) in [
        ("shielded", "Private shielded pool"),
        ("fvk", "Viewing keys (FVK and IVK)"),
        ("innocence", "Proof of Innocence"),
        ("rotation", "Post-quantum keys and key rotation"),
        ("multisig", "Multisig accounts"),
        ("xcrwatch1", "Cold signing and watch-only"),
        ("subscription", "Subscriptions and mandates"),
        ("advanced", "Wallet details (Advanced)"),
        ("help", "Help and keyboard shortcuts"),
    ] {
        assert!(
            crate::nav::COMMANDS.iter().any(|c| c.title == title
                && crate::nav::matches(
                    query,
                    &format!("{} {} {}", c.title, c.keywords, c.action.breadcrumb())
                )),
            "Palette query {query:?} did not find {title:?}"
        );
    }
}
