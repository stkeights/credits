// SPDX-License-Identifier: AGPL-3.0-only
//! Pure zero-I/O dashboard views (`Wallet` ⇄ `Miner & Node`) and floating dimmed-backdrop
//! modal overlays for `xcr-console`.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`) with zero disk, network, or subprocess I/O on the
//! render path.

#![forbid(unsafe_code)]

mod chrome;
mod modal;
mod model;
mod node_tab;
mod wallet_tab;

pub use chrome::{hit_test_action_bar, hit_test_top_bar_tab};
pub use modal::{
    build_approve_handle_pin_modal, build_escape_key_recovery_modal,
    build_pair_approve_result_modal, build_pair_device_choose_modal, build_pq_key_rotation_modal,
    build_stateless_guardian_modal, overlay_modal,
};
pub use model::{
    AccountBalanceView, AccountSignatureScheme, AppTab, ConnectionVia, CutoverStatus,
    DashboardExtras, DashboardSampleView, DashboardSnapshotView, DialogLine, GuardianDisplayStatus,
    Identity, MAX_DASHBOARD_HISTORY_SAMPLES, ModalInput, ModalSpec, ModalView, NODE_ACTIONS,
    NetworkMetricsView, NodeStatusView, START_NODE_HINT, WALLET_ACTIONS, WALLET_ACTIONS_LOCKED,
    WALLET_ACTIONS_MISSING, WOTS_LOW_LEAVES_WARNING_THRESHOLD, WalletSecurityStatus,
    action_cols_per_row, actions_for_tab, actions_for_wallet, container_bounds,
};
pub use xcr_console_render::{
    is_unsafe_terminal_char, sanitize, sanitize_terminal_multiline,
    sanitize_terminal_preserve_spaces, sanitize_terminal_text,
};

use xcr_console_render::{BackdropCache, Canvas, RainField};

/// Builds the full-screen live dashboard `Canvas` with ZERO disk, network, or subprocess I/O.
#[allow(clippy::too_many_arguments)]
pub fn build_dashboard_canvas(
    tab: AppTab,
    network_name: &str,
    who: &Identity,
    snap: &DashboardSnapshotView,
    selected_action: usize,
    cols: usize,
    rows: usize,
    cache: &mut BackdropCache,
    rain: Option<&RainField>,
) -> Canvas {
    build_dashboard_canvas_with_extras(
        tab,
        network_name,
        who,
        snap,
        &DashboardExtras::default(),
        selected_action,
        cols,
        rows,
        cache,
        rain,
    )
}

/// Builds the full-screen live dashboard `Canvas` with extended zero-I/O metadata (`S5-E5`,
/// `S5-C4`, `CRIT-1`): Post-Lattice `SLH-DSA-256s` signature scheme badge, Stateless Guardian /
/// WOTS+ low-leaves warning, and pre-genesis Testnet → Mainnet automatic cutover banner.
#[allow(clippy::too_many_arguments)]
pub fn build_dashboard_canvas_with_extras(
    tab: AppTab,
    network_name: &str,
    who: &Identity,
    snap: &DashboardSnapshotView,
    extras: &DashboardExtras,
    selected_action: usize,
    cols: usize,
    rows: usize,
    cache: &mut BackdropCache,
    rain: Option<&RainField>,
) -> Canvas {
    let cols = cols.max(1);
    let rows = rows.max(1);
    let (cx, cw) = container_bounds(cols);
    let mut canvas = Canvas::with_backdrop(cols, rows, cw, cache, rain);

    chrome::draw_top_bar(&mut canvas, tab, network_name, snap.via, cx, cw);

    match tab {
        AppTab::Wallet => wallet_tab::draw_wallet_body(
            &mut canvas,
            network_name,
            who,
            snap,
            &extras.wallet_security,
            extras.hide_balance,
            selected_action,
            cx,
            cw,
        ),
        AppTab::Node => node_tab::draw_node_body(
            &mut canvas,
            network_name,
            snap,
            &extras.cutover,
            selected_action,
            cx,
            cw,
        ),
    }

    chrome::draw_bottom_status_bar(
        &mut canvas,
        snap.readings,
        network_name,
        extras.desktop_container,
        cx,
        cw,
    );
    canvas
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use xcr_console_render::{Mode, Tone, str_display_width};

    /// Canonical 12-decimal protocol base units (`1 XCR = 10^12 bits`).
    const BITS_PER_CREDIT: u128 = 1_000_000_000_000;

    fn sample_snapshot() -> DashboardSnapshotView {
        let mut snap = DashboardSnapshotView::empty("testnet");
        // 29,400,000 XCR in 12-decimal bits = 29.4 * 10^18 > u64::MAX (~18.446 * 10^18).
        let supply_bits = 29_400_000u128 * BITS_PER_CREDIT;
        assert!(supply_bits > u128::from(u64::MAX));
        snap.apply_sample(DashboardSampleView {
            network_name: "testnet".to_owned(),
            node_status: NodeStatusView {
                running: true,
                pid: Some(4242),
                network: "testnet".to_owned(),
                reward_line: "Rewards go to the wallet address:abcd1234.".to_owned(),
                rpc: Some("127.0.0.1:9502".to_owned()),
            },
            net: Some(NetworkMetricsView {
                epoch: 1_234,
                supply_bits,
                burned_bits: 12_345u128 * BITS_PER_CREDIT,
                payments: 98_765,
                peers: 12,
                miners: 7,
            }),
            via: Some(ConnectionVia::Local),
            account: Some(AccountBalanceView::public_only(
                true,
                1_234u128 * BITS_PER_CREDIT + 560_000_000_000u128,
            )),
            log_lines: vec![
                "epoch 1233 finalised in 840ms".to_owned(),
                "epoch 1234 quorum=12 active_miners=7".to_owned(),
            ],
            outdated_notice: None,
        });
        snap
    }

    #[test]
    fn wallet_and_node_canvases_fit_across_compact_standard_and_widescreen_viewports() {
        let id = Identity::Open {
            text: format!("address:{}", "ab12".repeat(16)),
        };
        let snap = sample_snapshot();
        let mut cache = BackdropCache::new();

        for (cols, rows) in [(64, 22), (100, 30), (144, 42)] {
            let mut rain = RainField::new(cols, rows);
            rain.step(0.025);

            for tab in [AppTab::Wallet, AppTab::Node] {
                let canvas = build_dashboard_canvas(
                    tab,
                    "testnet",
                    &id,
                    &snap,
                    1,
                    cols,
                    rows,
                    &mut cache,
                    Some(&rain),
                );
                let ansi = canvas.render_full(Mode::True, None);
                assert!(ansi.contains("\x1b[48;2;"));

                let plain = canvas.render_full(Mode::Plain, None);
                assert!(plain.contains("CREDITS"), "size={cols}x{rows}\n{plain}");
                assert!(plain.contains("LIVE"), "size={cols}x{rows}\n{plain}");
                if tab == AppTab::Wallet {
                    assert!(plain.contains("[s] Send"), "size={cols}x{rows}\n{plain}");
                    assert!(
                        plain.contains("[?] Commands"),
                        "size={cols}x{rows}\n{plain}"
                    );
                    assert!(
                        plain.contains("1,234.56 XCR"),
                        "size={cols}x{rows}\n{plain}"
                    );
                    if rows >= 28 {
                        assert!(
                            plain.contains("Balance & network pulse"),
                            "size={cols}x{rows}\n{plain}"
                        );
                    }
                } else {
                    assert!(plain.contains("[1] Start"), "size={cols}x{rows}\n{plain}");
                    assert!(plain.contains("[l] Logs"), "size={cols}x{rows}\n{plain}");
                    assert!(plain.contains("4242"), "size={cols}x{rows}\n{plain}");
                    if rows >= 28 {
                        assert!(
                            plain.contains("Connected peers & epoch pulse"),
                            "size={cols}x{rows}\n{plain}"
                        );
                    }
                }

                if cols >= 72 {
                    assert!(
                        plain.contains("29,400,000"),
                        "circulating supply missing on {tab:?} {cols}x{rows}\n{plain}"
                    );
                }

                for line in plain.lines() {
                    assert!(
                        str_display_width(line) <= cols,
                        "overflow on {tab:?} {cols}x{rows}: {line:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn locked_missing_and_offline_states_render_honest_messages() {
        let snap = DashboardSnapshotView::empty("testnet");
        let mut cache = BackdropCache::new();

        let missing = build_dashboard_canvas(
            AppTab::Wallet,
            "testnet",
            &Identity::Missing,
            &snap,
            0,
            100,
            30,
            &mut cache,
            None,
        )
        .render_full(Mode::Plain, None);
        assert!(missing.contains("No wallet yet"));
        assert!(missing.contains("Offline"));

        let locked = build_dashboard_canvas(
            AppTab::Wallet,
            "testnet",
            &Identity::Locked,
            &snap,
            5,
            100,
            30,
            &mut cache,
            None,
        )
        .render_full(Mode::Plain, None);
        assert!(locked.contains("Wallet locked"));
        assert!(locked.contains("press [u]"));
    }

    #[test]
    fn modal_overlay_dims_backdrop_masks_secrets_and_tracks_cursor() {
        let snap = sample_snapshot();
        let mut cache = BackdropCache::new();
        let mut canvas = build_dashboard_canvas(
            AppTab::Wallet,
            "testnet",
            &Identity::Locked,
            &snap,
            0,
            100,
            30,
            &mut cache,
            None,
        );

        let lines = [DialogLine::Muted(
            "Enter your passphrase to unlock this session.".to_owned(),
        )];
        let cursor = overlay_modal(
            &mut canvas,
            &ModalView {
                title: "Unlock Wallet",
                tone: Tone::Primary,
                lines: &lines,
                input: Some(ModalInput {
                    label: "Passphrase or PIN",
                    value: "supersecret",
                    secret: true,
                    placeholder: "8+ chars or 6-digit PIN",
                    cursor: None,
                }),
                footer_hint: "[Enter] Unlock  ·  [Esc] Leave locked",
                scroll: 0,
            },
        );
        assert!(cursor.is_some());
        let plain = canvas.render_full(Mode::Plain, cursor);
        assert!(plain.contains("Unlock Wallet"));
        assert!(plain.contains("•••••••••••"));
        assert!(!plain.contains("supersecret"));
    }

    #[test]
    fn wallet_tab_renders_handle_badge_and_new_action_shortcuts() {
        let snap = sample_snapshot();
        let mut cache = BackdropCache::new();
        let id = Identity::Open {
            text: format!("@sam.xcr · profile: sam\naddress:{}", "cd34".repeat(16)),
        };
        let plain = build_dashboard_canvas(
            AppTab::Wallet,
            "testnet",
            &id,
            &snap,
            0,
            100,
            30,
            &mut cache,
            None,
        )
        .render_full(Mode::Plain, None);
        assert!(plain.contains("@sam.xcr · profile: sam"), "{plain}");
        assert!(plain.contains("[s] Send"), "{plain}");
        assert!(plain.contains("[r] Receive"), "{plain}");
        assert!(plain.contains("[h] History"), "{plain}");
        assert!(plain.contains("[z] Shielded"), "{plain}");
        assert!(plain.contains("[v] Vault"), "{plain}");
        assert!(plain.contains("[b] Hide"), "{plain}");
        assert!(plain.contains("[?] Commands"), "{plain}");
    }

    #[test]
    fn backup_modal_anchors_to_top_so_all_24_words_stay_visible_on_24_row_terminal() {
        let snap = sample_snapshot();
        let mut cache = BackdropCache::new();
        let mut canvas = build_dashboard_canvas(
            AppTab::Wallet,
            "testnet",
            &Identity::Locked,
            &snap,
            0,
            80,
            24,
            &mut cache,
            None,
        );
        let card = concat!(
            " 1. alpha    7. golf    13. mike    19. sierra\n",
            " 2. bravo    8. hotel   14. novem   20. tango\n",
            " 3. charlie  9. india   15. oscar   21. uniform\n",
            " 4. delta   10. juliet  16. papa    22. victor\n",
            " 5. echo    11. kilo    17. quebec  23. whiskey\n",
            " 6. foxtrot 12. lima    18. romeo   24. xray"
        );
        let lines = vec![
            DialogLine::Chip(Tone::Warning, "Write these 24 words on paper in order.".to_owned()),
            DialogLine::Code(card.to_owned()),
            DialogLine::Blank,
            DialogLine::Code("xcrsid1_short_code".to_owned()),
            DialogLine::Address(format!("address:{}", "ab12".repeat(16))),
            DialogLine::Muted("Extra trailing note line 1\nExtra trailing note line 2\nExtra trailing note line 3".to_owned()),
        ];
        let _ = overlay_modal(
            &mut canvas,
            &ModalView {
                title: "Backup Your 24 Recovery Words",
                tone: Tone::Warning,
                lines: &lines,
                input: Some(ModalInput {
                    label: "Written down?",
                    value: "",
                    secret: false,
                    placeholder: "type yes once written on paper",
                    cursor: None,
                }),
                footer_hint: "Type 'yes' + [Enter] to finish",
                scroll: 0,
            },
        );
        let plain = canvas.render_full(Mode::Plain, None);
        assert!(
            plain.contains("1. alpha"),
            "row 1 clipped on 80x24:\n{plain}"
        );
        assert!(
            plain.contains("19. sierra"),
            "col 4 clipped on 80x24:\n{plain}"
        );
        assert!(
            plain.contains("6. foxtrot"),
            "row 6 clipped on 80x24:\n{plain}"
        );
        assert!(
            plain.contains("24. xray"),
            "word 24 clipped on 80x24:\n{plain}"
        );
    }

    #[test]
    fn u128_twelve_decimal_supply_burned_balance_and_earned_render_without_u64_truncation() {
        // Every monetary value here exceeds u64::MAX (~18,446,744.073709551615 XCR in 10^12 bits).
        let supply_bits = 42_500_000u128 * BITS_PER_CREDIT + 999_999_999_999u128;
        let burned_bits = 19_000_000u128 * BITS_PER_CREDIT + 123_450_000_000u128;
        let start_bits = 25_000_000u128 * BITS_PER_CREDIT;
        let earned_delta = 10_000_000u128; // 0.00001 XCR (exact 12-decimal fee scale)
        let current_bits = start_bits + earned_delta;

        assert!(supply_bits > u128::from(u64::MAX));
        assert!(burned_bits > u128::from(u64::MAX));
        assert!(current_bits > u128::from(u64::MAX));

        let mut snap = DashboardSnapshotView::empty("mainnet");
        let mk_data = |bits: u128| DashboardSampleView {
            network_name: "mainnet".to_owned(),
            node_status: NodeStatusView {
                running: true,
                pid: Some(777),
                network: "mainnet".to_owned(),
                reward_line: "Rewards go to the wallet address:abcd1234.".to_owned(),
                rpc: Some("127.0.0.1:9502".to_owned()),
            },
            net: Some(NetworkMetricsView {
                epoch: 5_000,
                supply_bits,
                burned_bits,
                payments: 1_000_000,
                peers: 24,
                miners: 11,
            }),
            via: Some(ConnectionVia::Local),
            account: Some(AccountBalanceView::public_only(true, bits)),
            log_lines: Vec::new(),
            outdated_notice: None,
        };
        snap.apply_sample(mk_data(start_bits));
        snap.apply_sample(mk_data(current_bits));

        let id = Identity::Open {
            text: format!("address:{}", "ab12".repeat(16)),
        };
        let mut cache = BackdropCache::new();
        let wallet_plain = build_dashboard_canvas(
            AppTab::Wallet,
            "mainnet",
            &id,
            &snap,
            0,
            132,
            38,
            &mut cache,
            None,
        )
        .render_full(Mode::Plain, None);

        assert!(
            wallet_plain.contains("25,000,000.00001 XCR"),
            "hero balance must preserve exact 12-decimal u128 precision:\n{wallet_plain}"
        );
        assert!(
            wallet_plain.contains("+0.00001 XCR earned this session"),
            "session earnings must preserve sub-cent 12-decimal u128 bits:\n{wallet_plain}"
        );
        assert!(
            wallet_plain.contains("42,500,000 XCR"),
            "network card Supply must divide by 10^12 (BITS_PER_CREDIT):\n{wallet_plain}"
        );
        assert!(
            wallet_plain.contains("19,000,000.12345"),
            "Burned tile must format u128 bits above u64::MAX:\n{wallet_plain}"
        );
        assert!(
            wallet_plain.contains("Latest 25,000,000.00001 XCR"),
            "sparkline Latest caption must render exact u128 amount:\n{wallet_plain}"
        );
        // Ensure old 10^6 mis-scaling never appears anywhere:
        assert!(!wallet_plain.contains("42,500,000,000,000"));
        assert!(!wallet_plain.contains("25,000,000,000,000"));

        let node_plain = build_dashboard_canvas(
            AppTab::Node,
            "mainnet",
            &id,
            &snap,
            0,
            132,
            38,
            &mut cache,
            None,
        )
        .render_full(Mode::Plain, None);
        assert!(node_plain.contains("42,500,000 XCR"), "{node_plain}");
        assert!(node_plain.contains("19,000,000.12345"), "{node_plain}");
    }

    #[test]
    fn untrusted_display_strings_are_sanitized_across_dashboard_and_modals() {
        let mut snap = sample_snapshot();
        snap.node_status.reward_line =
            "\x1b]52;c;cHdu\x07\u{202e}Rewards to \x1b[31mwallet\x1b[0m\u{e0041}".to_owned();
        snap.node_status.rpc = Some("\x1b]52;c;pwn\x07\u{202e}127.0.0.1:9502\x1b[31m".to_owned());
        snap.log_lines = vec![
            "\x1bP1;2|dcs-secret\x1b\\\u{2066}peer-connected\u{200b}\u{feff}".to_owned(),
            "\u{009b}31m\u{009d}0;spoofed-title\u{009c}quorum=12\rspoof".to_owned(),
        ];
        let hostile_net = "\x1b[31mtestnet\x1b[0m\u{202e}\u{e0001}";
        let hostile_id = Identity::Open {
            text: format!(
                "\x1b]52;c;evil\x07@alice.xcr\u{202e}\n\x1b[32maddress:{}\x1b[0m\u{e007f}",
                "ab12".repeat(16)
            ),
        };
        let mut cache = BackdropCache::new();

        for tab in [AppTab::Wallet, AppTab::Node] {
            let mut canvas = build_dashboard_canvas(
                tab,
                hostile_net,
                &hostile_id,
                &snap,
                0,
                110,
                36,
                &mut cache,
                None,
            );
            let lines = vec![
                DialogLine::Text(
                    "\x1b]52;c;osc-line1\nosc-line2-must-not-leak\x07safe-body-text".to_owned(),
                ),
                DialogLine::Muted(
                    "\x1bPdcs-line1\ndcs-line2-must-not-leak\x1b\\safe-muted-note".to_owned(),
                ),
                DialogLine::Chip(Tone::Primary, "\x1b[31m\u{202e}chip-clean".to_owned()),
                DialogLine::KeyVal(
                    "\x1b[33mMemo\x1b[0m".to_owned(),
                    "\x1b]52;c;pwn\x07\u{202e}\u{061c}invoice-42\u{e0041}".to_owned(),
                ),
                DialogLine::Address("\x1b[31maddress:deadbeefcafebabe\x1b[0m".to_owned()),
                DialogLine::Code("\x1b[32m2026-01-01\t+1.00 XCR\tmemo-ok\x1b[0m".to_owned()),
            ];
            let cursor = overlay_modal(
                &mut canvas,
                &ModalView {
                    title: "\x1b[31mReview\x1b[0m Payment\u{202e}",
                    tone: Tone::Warning,
                    lines: &lines,
                    input: Some(ModalInput {
                        label: "\x1b[36mConfirm\x1b[0m",
                        value: "\x1b]52;c;pwn\x07typed-ok\u{202e}",
                        secret: false,
                        placeholder: "\x1b[31mplaceholder",
                        cursor: None,
                    }),
                    footer_hint: "\x1b[32m[Enter] Send\u{2066}",
                    scroll: 0,
                },
            );
            assert!(cursor.is_some());
            let plain = canvas.render_full(Mode::Plain, cursor);

            for forbidden in [
                '\x1b',
                '\u{009b}',
                '\u{009c}',
                '\u{009d}',
                '\u{202e}',
                '\u{2066}',
                '\u{061c}',
                '\u{200b}',
                '\u{feff}',
                '\u{e0001}',
                '\u{e0041}',
                '\u{e007f}',
            ] {
                assert!(
                    !plain.contains(forbidden),
                    "forbidden char {forbidden:?} leaked on {tab:?}:\n{plain}"
                );
            }
            assert!(!plain.contains("osc-line2-must-not-leak"), "{plain}");
            assert!(!plain.contains("dcs-line2-must-not-leak"), "{plain}");
            assert!(!plain.contains("dcs-secret"), "{plain}");
            assert!(!plain.contains("spoofed-title"), "{plain}");

            assert!(plain.contains("Review Payment"), "{plain}");
            assert!(plain.contains("safe-body-text"), "{plain}");
            assert!(plain.contains("safe-muted-note"), "{plain}");
            assert!(plain.contains("chip-clean"), "{plain}");
            assert!(plain.contains("invoice-42"), "{plain}");
            assert!(plain.contains("dead beef cafe babe"), "{plain}");
            assert!(plain.contains("memo-ok"), "{plain}");
            assert!(plain.contains("typed-ok"), "{plain}");
            assert!(plain.contains("[Enter] Send"), "{plain}");

            for line in plain.lines() {
                assert!(
                    str_display_width(line) <= 110,
                    "sanitized {tab:?} overflowed 110 cols: {line:?}"
                );
            }
        }
    }

    #[test]
    fn wide_glyphs_and_combining_marks_respect_viewport_columns_and_input_tail_scrolling() {
        let mut snap = sample_snapshot();
        snap.log_lines = vec!["peer=東京ノード🚀 finalized epoch 1234 世界".to_owned()];
        let wide_id = Identity::Open {
            text: format!("@太郎.xcr · 钱包🚀\naddress:{}", "ab12".repeat(16)),
        };
        let mut cache = BackdropCache::new();

        for cols in [64usize, 80, 104] {
            let rows = 30;
            for tab in [AppTab::Wallet, AppTab::Node] {
                let mut canvas = build_dashboard_canvas(
                    tab,
                    "テスト网🚀",
                    &wide_id,
                    &snap,
                    0,
                    cols,
                    rows,
                    &mut cache,
                    None,
                );
                let wide_tail_value = "前缀很长很长很长很长很长很长很长很长很长很长很长很长很长很长很长很长末尾🚀世界";
                let lines = vec![
                    DialogLine::KeyVal(
                        "备注名前".to_owned(),
                        "支付给朋友🎉你好世界123456".to_owned(),
                    ),
                    DialogLine::Text(
                        "Cafe\u{0301} 你好世界🚀 wide glyph wrap verification".to_owned(),
                    ),
                    DialogLine::Code("记录：你好世界🚀ＡＢＣＤＥＦＧＨＩＪＫＬＭＮＯＰ".to_owned()),
                ];
                let cursor = overlay_modal(
                    &mut canvas,
                    &ModalView {
                        title: "支付确认 🚀",
                        tone: Tone::Primary,
                        lines: &lines,
                        input: Some(ModalInput {
                            label: "备注输入",
                            value: wide_tail_value,
                            secret: false,
                            placeholder: "输入备注",
                            cursor: None,
                        }),
                        footer_hint: "[Enter] 确认",
                        scroll: 0,
                    },
                );
                let (cx, cy) = cursor.expect("cursor must be active for modal input");
                assert!(cx < cols, "cursor x={cx} out of bounds for cols={cols}");
                assert!(cy < rows, "cursor y={cy} out of bounds for rows={rows}");

                let plain = canvas.render_full(Mode::Plain, cursor);
                assert!(
                    plain.contains("末尾🚀世界"),
                    "wide-glyph non-secret input must show tail on cols={cols}:\n{plain}"
                );
                for line in plain.lines() {
                    let w = str_display_width(line);
                    assert!(
                        w <= cols,
                        "wide-glyph overflow on {tab:?} {cols}x{rows} (width {w} > {cols}): {line:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn post_lattice_slh_dsa_guardian_warning_and_cutover_render_safely_across_viewports() {
        let snap = sample_snapshot();
        let id = Identity::Open {
            text: format!("@alice.xcr · profile: main\naddress:{}", "ab12".repeat(16)),
        };
        let mut cache = BackdropCache::new();

        // 1. Rotated Post-Lattice SLH-DSA-256s + WOTS+ low-leaves (< 100) warning + pre-genesis cutover:
        let low_wots_extras = DashboardExtras {
            wallet_security: WalletSecurityStatus {
                signature_scheme: AccountSignatureScheme::SlhDsa256s,
                key_rotated: true,
                rotated_account_address: Some("address:deadbeef12345678".to_owned()),
                escape_key_registered: true,
                escape_signed_only: false,
                guardian: GuardianDisplayStatus::LegacyWots {
                    remaining_leaves: 42,
                    total_leaves: 1_024,
                },
            },
            cutover: CutoverStatus::from_unix_clock(
                1_798_761_600 - (11 * 86_400 + 21 * 3_600 + 15 * 60),
                1_798_761_600,
                "testnet",
                true,
            ),
            hide_balance: false,
            desktop_container: false,
        };
        assert!(
            low_wots_extras
                .wallet_security
                .guardian
                .needs_rotation_warning()
        );

        for (cols, rows) in [(64, 22), (80, 24), (100, 30), (144, 42)] {
            let wallet_plain = build_dashboard_canvas_with_extras(
                AppTab::Wallet,
                "testnet",
                &id,
                &snap,
                &low_wots_extras,
                0,
                cols,
                rows,
                &mut cache,
                None,
            )
            .render_full(Mode::Plain, None);
            assert!(
                wallet_plain.contains("SLH-DSA-256s (Post-Lattice)"),
                "missing SLH-DSA-256s badge on {cols}x{rows}:\n{wallet_plain}"
            );
            assert!(
                wallet_plain.contains("WOTS+ LOW"),
                "missing WOTS+ <100 leaves warning on {cols}x{rows}:\n{wallet_plain}"
            );
            assert!(
                wallet_plain.contains("[?] Commands"),
                "missing [?] Commands shortcut on {cols}x{rows}:\n{wallet_plain}"
            );
            for line in wallet_plain.lines() {
                assert!(
                    str_display_width(line) <= cols,
                    "wallet overflow on {cols}x{rows}: {line:?}"
                );
            }

            let node_plain = build_dashboard_canvas_with_extras(
                AppTab::Node,
                "testnet",
                &id,
                &snap,
                &low_wots_extras,
                0,
                cols,
                rows,
                &mut cache,
                None,
            )
            .render_full(Mode::Plain, None);
            assert!(
                node_plain.contains("AUTO-CUTOVER"),
                "missing cutover chip on {cols}x{rows}:\n{node_plain}"
            );
            assert!(
                node_plain.contains("11d 21h 15m"),
                "missing cutover countdown on {cols}x{rows}:\n{node_plain}"
            );
            for line in node_plain.lines() {
                assert!(
                    str_display_width(line) <= cols,
                    "node overflow on {cols}x{rows}: {line:?}"
                );
            }
        }

        // 2. Stateless SLH-DSA-256s Guardian renders cleanly across viewports:
        let stateless_extras = DashboardExtras {
            wallet_security: WalletSecurityStatus {
                signature_scheme: AccountSignatureScheme::SlhDsa256s,
                key_rotated: true,
                rotated_account_address: None,
                escape_key_registered: true,
                escape_signed_only: true,
                guardian: GuardianDisplayStatus::StatelessSlhDsa256s {
                    label: Some("yubikey-vault".to_owned()),
                },
            },
            cutover: CutoverStatus::AwaitingBeacon {
                target_unix: 1_798_761_600,
                auto_cutover_armed: true,
            },
            hide_balance: false,
            desktop_container: false,
        };
        assert!(
            !stateless_extras
                .wallet_security
                .guardian
                .needs_rotation_warning()
        );
        for (cols, rows) in [(64, 22), (100, 30), (144, 42)] {
            let plain = build_dashboard_canvas_with_extras(
                AppTab::Wallet,
                "testnet",
                &id,
                &snap,
                &stateless_extras,
                0,
                cols,
                rows,
                &mut cache,
                None,
            )
            .render_full(Mode::Plain, None);
            assert!(
                plain.contains("Stateless SLH-DSA-256s"),
                "missing Stateless SLH-DSA-256s guardian status on {cols}x{rows}:\n{plain}"
            );
            for line in plain.lines() {
                assert!(str_display_width(line) <= cols);
            }
        }
    }

    #[test]
    fn security_modals_and_extras_sanitize_ansi_osc_and_bidi_payloads() {
        let snap = sample_snapshot();
        let id = Identity::Open {
            text: format!("address:{}", "ab12".repeat(16)),
        };
        let mut cache = BackdropCache::new();
        let hostile_security = WalletSecurityStatus {
            signature_scheme: AccountSignatureScheme::SlhDsa256s,
            key_rotated: true,
            rotated_account_address: Some(
                "\x1b]52;c;evil\x07\u{202e}address:cafe0123\x1b[31m\u{e0041}".to_owned(),
            ),
            escape_key_registered: true,
            escape_signed_only: true,
            guardian: GuardianDisplayStatus::StatelessSlhDsa256s {
                label: Some("\x1bP1;2|dcs\x1b\\\u{2066}guardian-ok\u{200b}".to_owned()),
            },
        };
        let hostile_extras = DashboardExtras {
            wallet_security: hostile_security.clone(),
            cutover: CutoverStatus::Countdown {
                seconds_remaining: 3_660,
                target_unix: 1_798_761_600,
                auto_cutover_armed: true,
                target_label: Some("\x1b[31m2027-01-01\u{202e}\x1b]0;pwn\x07".to_owned()),
            },
            hide_balance: false,
            desktop_container: false,
        };

        for tab in [AppTab::Wallet, AppTab::Node] {
            let canvas = build_dashboard_canvas_with_extras(
                tab,
                "testnet",
                &id,
                &snap,
                &hostile_extras,
                0,
                110,
                36,
                &mut cache,
                None,
            );
            let plain = canvas.render_full(Mode::Plain, None);
            for forbidden in ['\x1b', '\u{202e}', '\u{2066}', '\u{200b}', '\u{e0041}'] {
                assert!(!plain.contains(forbidden), "leaked {forbidden:?}:\n{plain}");
            }
            assert!(!plain.contains("dcs"), "{plain}");
        }

        let specs = [
            build_pq_key_rotation_modal(
                "\x1b[31maddress:deadbeef\u{202e}",
                &hostile_security,
                "\x1b]52;c;x\x07slh-dsa-256s\u{202e}",
                Some("\x1b[31merr-clean\u{2066}"),
            ),
            build_escape_key_recovery_modal(
                "\x1b[32maddress:deadbeef\u{202e}",
                &hostile_security,
                "rotate-slh-dsa-256s\u{e0001}",
                None,
            ),
            build_stateless_guardian_modal(
                "\x1b[33maddress:deadbeef\u{202e}",
                &GuardianDisplayStatus::LegacyWots {
                    remaining_leaves: 12,
                    total_leaves: 1_024,
                },
                "rotate-stateless\x1b[0m",
                Some("\x1bPbad\x1b\\retry-clean"),
            ),
        ];

        for spec in &specs {
            let mut canvas = build_dashboard_canvas(
                AppTab::Wallet,
                "testnet",
                &id,
                &snap,
                0,
                100,
                30,
                &mut cache,
                None,
            );
            let view = spec.as_view();
            let cursor = overlay_modal(&mut canvas, &view);
            assert!(cursor.is_some());
            let plain = canvas.render_full(Mode::Plain, cursor);
            for forbidden in [
                '\x1b',
                '\u{202e}',
                '\u{2066}',
                '\u{200b}',
                '\u{e0001}',
                '\u{e0041}',
            ] {
                assert!(
                    !plain.contains(forbidden),
                    "modal leaked {forbidden:?}:\n{plain}"
                );
            }
            for line in plain.lines() {
                assert!(str_display_width(line) <= 100, "modal overflow: {line:?}");
            }
        }
    }

    #[test]
    fn narrow_80_col_tiles_format_100_billion_xcr_without_magnitude_truncation() {
        let hundred_billion_bits = 100_000_000_000u128 * BITS_PER_CREDIT;
        let treasury_bits = 1_234_567_890u128 * BITS_PER_CREDIT + 120_000_000_000u128;
        let mut snap = DashboardSnapshotView::empty("mainnet");
        snap.apply_sample(DashboardSampleView {
            network_name: "mainnet".to_owned(),
            node_status: NodeStatusView {
                running: true,
                pid: Some(9001),
                network: "mainnet".to_owned(),
                reward_line: "Rewards go to your wallet.".to_owned(),
                rpc: Some("127.0.0.1:9502".to_owned()),
            },
            net: Some(NetworkMetricsView {
                epoch: 500_000_000,
                supply_bits: hundred_billion_bits,
                burned_bits: treasury_bits,
                payments: 999_999_999,
                peers: 64,
                miners: 1_000,
            }),
            via: Some(ConnectionVia::Local),
            account: Some(AccountBalanceView::public_only(true, treasury_bits)),
            log_lines: Vec::new(),
            outdated_notice: None,
        });
        let id = Identity::Open {
            text: format!("address:{}", "ab12".repeat(16)),
        };
        let mut cache = BackdropCache::new();
        let plain = build_dashboard_canvas(
            AppTab::Wallet,
            "mainnet",
            &id,
            &snap,
            0,
            80,
            30,
            &mut cache,
            None,
        )
        .render_full(Mode::Plain, None);
        // Hero preserves full precision + XCR unit, while 15-col narrow tiles scale cleanly to "1.23B":
        assert!(plain.contains("1,234,567,890.12 XCR"), "{plain}");
        assert!(plain.contains("1.23B"), "{plain}");
        assert!(!plain.contains("1,234,567,890.…"), "{plain}");
        assert!(!plain.contains("100,000,000,00…"), "{plain}");
        for line in plain.lines() {
            assert!(str_display_width(line) <= 80, "overflow: {line:?}");
        }
    }

    #[test]
    fn reexported_canonical_sanitizer_and_snapshot_history_cap_behave_deterministically() {
        assert_eq!(
            sanitize::sanitize_terminal_text("\x1b]52;c;pwn\x07\u{202e}clean\x00!"),
            "clean!"
        );
        assert_eq!(
            sanitize::sanitize_terminal_multiline("\x1b[31ma\r\nb\tc"),
            "a\nb c"
        );

        let mut snap = DashboardSnapshotView::empty("\x1b[31mtestnet\x1b[0m");
        assert_eq!(snap.network_name, "testnet");
        assert_eq!(snap.earned_bits(500), 0);

        for i in 0..(MAX_DASHBOARD_HISTORY_SAMPLES + 25) {
            snap.apply_sample(DashboardSampleView {
                network_name: "testnet".to_owned(),
                node_status: NodeStatusView::default(),
                net: Some(NetworkMetricsView {
                    epoch: i as u64,
                    supply_bits: 0,
                    burned_bits: 0,
                    payments: 0,
                    peers: i as u64,
                    miners: 1,
                }),
                via: Some(ConnectionVia::Seed),
                account: Some(AccountBalanceView::public_only(
                    true,
                    (100u128 + i as u128) * BITS_PER_CREDIT,
                )),
                log_lines: Vec::new(),
                outdated_notice: None,
            });
        }
        assert_eq!(snap.peer_history.len(), MAX_DASHBOARD_HISTORY_SAMPLES);
        assert_eq!(snap.balance_history.len(), MAX_DASHBOARD_HISTORY_SAMPLES);
        assert_eq!(snap.readings, MAX_DASHBOARD_HISTORY_SAMPLES + 25);
        assert_eq!(
            snap.earned_bits(150 * BITS_PER_CREDIT),
            50 * BITS_PER_CREDIT
        );
        assert_eq!(snap.earned_bits(50 * BITS_PER_CREDIT), 0);
    }

    #[test]
    fn mainnet_shielded_pool_and_stealth_balances_render_combined_hero_never_zero() {
        let mut snap = DashboardSnapshotView::empty("mainnet");
        // Private-by-default Mainnet recipient: public account not yet registered (`found=false,
        // public_bits=0`), holding 42 XCR in Shielded Pool + 3 XCR pending Stealth V3!
        snap.apply_sample(DashboardSampleView {
            network_name: "mainnet".to_owned(),
            node_status: NodeStatusView {
                running: true,
                pid: Some(9001),
                network: "mainnet".to_owned(),
                reward_line: "Rewards go to the node's own wallet.".to_owned(),
                rpc: Some("127.0.0.1:9501".to_owned()),
            },
            net: Some(NetworkMetricsView {
                epoch: 77,
                supply_bits: 1_000_000 * BITS_PER_CREDIT,
                burned_bits: 100 * BITS_PER_CREDIT,
                payments: 500,
                peers: 8,
                miners: 4,
            }),
            via: Some(ConnectionVia::Local),
            account: Some(AccountBalanceView::combined(
                false,
                0,
                42 * BITS_PER_CREDIT,
                3 * BITS_PER_CREDIT,
            )),
            log_lines: Vec::new(),
            outdated_notice: None,
        });

        let id = Identity::Open {
            text: format!("@private.xcr\naddress:{}", "ab12".repeat(16)),
        };
        let mut cache = BackdropCache::new();
        let plain = build_dashboard_canvas(
            AppTab::Wallet,
            "mainnet",
            &id,
            &snap,
            0,
            120,
            34,
            &mut cache,
            None,
        )
        .render_full(Mode::Plain, None);

        assert!(
            plain.contains("45.00 XCR"),
            "Mainnet private hero must show combined 45.00 XCR (never 0 XCR):\n{plain}"
        );
        assert!(
            plain.contains("Shielded 42.00 XCR") && plain.contains("Public 0.00 XCR"),
            "Hero subline must cleanly break down Shielded vs Public:\n{plain}"
        );
        assert!(
            plain.contains("+3.00 stealth pending"),
            "Hero subline must show pending stealth:\n{plain}"
        );
        assert!(plain.contains("[z] Shielded"), "{plain}");
        assert!(plain.contains("[v] Vault"), "{plain}");
        assert!(plain.contains("[?] Commands"), "{plain}");

        // Verify pure modal specs for IFR-05 TOFU & IFR-21 V2 Pairing sanitize hostile text:
        let tofu = build_approve_handle_pin_modal(
            &["\x1b[31m@alice.xcr epoch=10".to_owned()],
            "@alice.xcr",
            None,
        );
        assert!(tofu.title.contains("TOFU"));
        let pair_choose = build_pair_device_choose_modal(true);
        assert!(pair_choose.title.contains("IFR-21"));
        let pair_res = build_pair_approve_result_modal(
            true,
            "alpha bravo charlie delta echo foxtrot",
            "address:deadbeef",
            Some("address:cafebabe"),
            "xcrpaired2:abc123",
        );
        assert!(pair_res.title.contains("Mutual SAS"));
    }

    #[test]
    fn year_3027_millennium_epoch_and_supply_render_cleanly_across_all_viewports() {
        // Year 3027 (1,000 years post-Genesis): `EpochId(525_600_000)` / Unix `33_355_766_400`.
        let epoch_3027: u64 = 525_600_000;
        let unix_3027: u64 = 33_355_766_400;
        let genesis_2027: u64 = 1_798_761_600;
        let cutover = CutoverStatus::from_unix_clock(unix_3027, genesis_2027, "mainnet", true);
        assert_eq!(cutover, CutoverStatus::Inactive);

        let mut snap = DashboardSnapshotView::empty("mainnet");
        let supply_bits = 120_000_000_000u128 * BITS_PER_CREDIT;
        let burned_bits = 5_432_100_000u128 * BITS_PER_CREDIT;
        snap.apply_sample(DashboardSampleView {
            network_name: "mainnet".to_owned(),
            node_status: NodeStatusView {
                running: true,
                pid: Some(999_999),
                network: "mainnet".to_owned(),
                reward_line: "Rewards go to @millennium.xcr.".to_owned(),
                rpc: Some("127.0.0.1:9501".to_owned()),
            },
            net: Some(NetworkMetricsView {
                epoch: epoch_3027,
                supply_bits,
                burned_bits,
                payments: 987_654_321_000,
                peers: 64,
                miners: 32,
            }),
            via: Some(ConnectionVia::Local),
            account: Some(AccountBalanceView::combined(
                true,
                12_345u128 * BITS_PER_CREDIT,
                67_890u128 * BITS_PER_CREDIT,
                0,
            )),
            log_lines: vec!["epoch 525600000 finalised in 720ms (Year 3027)".to_owned()],
            outdated_notice: None,
        });

        let id = Identity::Open {
            text: format!("@millennium.xcr\naddress:{}", "ab12".repeat(16)),
        };
        let extras = DashboardExtras {
            wallet_security: WalletSecurityStatus {
                signature_scheme: AccountSignatureScheme::SlhDsa256s,
                key_rotated: true,
                rotated_account_address: None,
                escape_key_registered: true,
                escape_signed_only: false,
                guardian: GuardianDisplayStatus::StatelessSlhDsa256s {
                    label: Some("gen 5".to_owned()),
                },
            },
            cutover,
            hide_balance: false,
            desktop_container: false,
        };
        let mut cache = BackdropCache::new();
        for (cols, rows) in [(64, 22), (72, 22), (80, 24), (84, 25), (104, 32), (144, 42)] {
            for tab in [AppTab::Wallet, AppTab::Node] {
                let plain = build_dashboard_canvas_with_extras(
                    tab, "mainnet", &id, &snap, &extras, 0, cols, rows, &mut cache, None,
                )
                .render_full(Mode::Plain, None);
                assert!(
                    plain.contains("525,600,000"),
                    "Year 3027 epoch 525,600,000 missing on {tab:?} {cols}x{rows}:\n{plain}"
                );
                for line in plain.lines() {
                    assert!(
                        str_display_width(line) <= cols,
                        "overflow on Year 3027 {tab:?} {cols}x{rows}: {line:?}"
                    );
                }
            }
        }

        // Also verify locked wallet and hidden-balance privacy mode keep epoch 525,600,000 visible on 80x24:
        let hidden_extras = DashboardExtras {
            hide_balance: true,
            ..extras
        };
        for (label, ident, ext) in [
            ("locked", Identity::Locked, &hidden_extras),
            ("hidden", id, &hidden_extras),
        ] {
            let plain = build_dashboard_canvas_with_extras(
                AppTab::Wallet,
                "mainnet",
                &ident,
                &snap,
                ext,
                0,
                80,
                24,
                &mut cache,
                None,
            )
            .render_full(Mode::Plain, None);
            assert!(
                plain.contains("525,600,000"),
                "Year 3027 epoch 525,600,000 missing on Wallet ({label}) 80x24:\n{plain}"
            );
            for line in plain.lines() {
                assert!(
                    str_display_width(line) <= 80,
                    "overflow on Wallet ({label}) 80x24: {line:?}"
                );
            }
        }
    }

    #[test]
    fn layout_80x24_preserves_full_wallet_address_balance_and_pq_guardian_badges() {
        let snap = sample_snapshot();
        let addr_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef";
        let id = Identity::Open {
            text: format!("@alice.xcr\naddress:{addr_hex}"),
        };
        let extras = DashboardExtras {
            wallet_security: WalletSecurityStatus {
                signature_scheme: AccountSignatureScheme::SlhDsa256s,
                key_rotated: true,
                rotated_account_address: None,
                escape_key_registered: true,
                escape_signed_only: false,
                guardian: GuardianDisplayStatus::StatelessSlhDsa256s { label: None },
            },
            cutover: CutoverStatus::Inactive,
            hide_balance: false,
            desktop_container: false,
        };
        let mut cache = BackdropCache::new();
        let plain = build_dashboard_canvas_with_extras(
            AppTab::Wallet,
            "mainnet",
            &id,
            &snap,
            &extras,
            0,
            80,
            24,
            &mut cache,
            None,
        )
        .render_full(Mode::Plain, None);

        // Balance, PQ badge, Guardian badge, and full start+end of payable address MUST be visible on 80x24:
        assert!(
            plain.contains("1,234.56 XCR"),
            "80x24 missing balance:\n{plain}"
        );
        assert!(
            plain.contains("SLH-DSA-256s"),
            "80x24 missing PQ badge:\n{plain}"
        );
        assert!(
            plain.contains("Stateless SLH-DSA-256s"),
            "80x24 missing Guardian badge:\n{plain}"
        );
        assert!(
            plain.contains("a1b2") && plain.contains("cdef"),
            "80x24 Wallet Card collapsed and hid address:\n{plain}"
        );
        assert!(plain.contains("[s] Send"), "80x24 missing footer:\n{plain}");
        assert!(
            plain.contains("[?] Commands"),
            "80x24 missing palette hint:\n{plain}"
        );
        for line in plain.lines() {
            assert!(str_display_width(line) <= 80, "80x24 overflow: {line:?}");
        }
    }

    #[test]
    fn hide_balance_masks_hero_tiles_and_sparkline_amounts() {
        let snap = sample_snapshot();
        let id = Identity::Open {
            text: format!("address:{}", "ab12".repeat(16)),
        };
        let extras = DashboardExtras {
            hide_balance: true,
            ..DashboardExtras::default()
        };
        let mut cache = BackdropCache::new();
        let plain = build_dashboard_canvas_with_extras(
            AppTab::Wallet,
            "testnet",
            &id,
            &snap,
            &extras,
            0,
            104,
            32,
            &mut cache,
            None,
        )
        .render_full(Mode::Plain, None);

        assert!(plain.contains("•••••• XCR"), "{plain}");
        assert!(
            !plain.contains("1,234.56"),
            "balance leaked while hidden:\n{plain}"
        );
    }

    #[test]
    fn modal_vertical_scrolling_and_mid_string_cursor_render_cleanly() {
        let snap = sample_snapshot();
        let mut cache = BackdropCache::new();
        let lines: Vec<DialogLine> = (1..=48)
            .map(|i| DialogLine::Code(format!("entry-{i:02}: +1.00 XCR")))
            .collect();

        let mut c_top = build_dashboard_canvas(
            AppTab::Wallet,
            "testnet",
            &Identity::Locked,
            &snap,
            0,
            80,
            24,
            &mut cache,
            None,
        );
        let _ = overlay_modal(
            &mut c_top,
            &ModalView {
                title: "History",
                tone: Tone::Primary,
                lines: &lines,
                input: None,
                footer_hint: "[↑/↓] Scroll · [Esc] Close",
                scroll: 0,
            },
        );
        let p_top = c_top.render_full(Mode::Plain, None);
        assert!(p_top.contains("entry-01"), "{p_top}");
        assert!(p_top.contains("/48"), "missing scroll indicator:\n{p_top}");

        let mut c_mid = build_dashboard_canvas(
            AppTab::Wallet,
            "testnet",
            &Identity::Locked,
            &snap,
            0,
            80,
            24,
            &mut cache,
            None,
        );
        let cur = overlay_modal(
            &mut c_mid,
            &ModalView {
                title: "History",
                tone: Tone::Primary,
                lines: &lines,
                input: Some(ModalInput {
                    label: "Edit",
                    value: "abcdef",
                    secret: false,
                    placeholder: "",
                    cursor: Some(2),
                }),
                footer_hint: "[↑/↓] Scroll",
                scroll: 30,
            },
        );
        let p_mid = c_mid.render_full(Mode::Plain, cur);
        assert!(
            p_mid.contains("entry-31"),
            "scroll offset 30 failed:\n{p_mid}"
        );
        assert!(
            p_mid.contains("▲"),
            "missing upward scroll indicator:\n{p_mid}"
        );
        assert!(cur.is_some());
    }

    #[test]
    fn desktop_container_footer_and_mouse_hit_testing_resolve_tabs_and_actions() {
        let snap = DashboardSnapshotView::empty("mainnet");
        let extras = DashboardExtras {
            desktop_container: true,
            ..DashboardExtras::default()
        };
        let mut cache = BackdropCache::new();
        let canvas = build_dashboard_canvas_with_extras(
            AppTab::Wallet,
            "mainnet",
            &Identity::Locked,
            &snap,
            &extras,
            0,
            104,
            32,
            &mut cache,
            None,
        );
        let plain = canvas.render_full(Mode::Plain, None);
        assert!(plain.contains("[X]/[q] Tray"), "{plain}");
        assert!(plain.contains("[Q] Quit+Stop"), "{plain}");

        // Top bar tab hit-testing at 104 cols (cx = 2, prefix = 15 -> seg_start = 17):
        assert_eq!(hit_test_top_bar_tab(18, 0, 104, AppTab::Wallet), Some(AppTab::Wallet));
        assert_eq!(hit_test_top_bar_tab(30, 0, 104, AppTab::Wallet), Some(AppTab::Node));
        assert_eq!(hit_test_top_bar_tab(18, 1, 104, AppTab::Wallet), None);
        assert_eq!(hit_test_top_bar_tab(5, 0, 104, AppTab::Wallet), None);

        // Action bar hit-testing at 104×32:
        // - Wallet (Locked) has 6 actions -> 1-row bar on row 30 (`[u] Unlock`, `[p] Profiles`, ...):
        assert_eq!(
            hit_test_action_bar(5, 30, 104, 32, AppTab::Wallet, &Identity::Locked, 0),
            Some((0, "u"))
        );
        // After " [u] Unlock " (width 12) + 1 gap -> "[p] Profiles" begins at col 16:
        assert_eq!(
            hit_test_action_bar(18, 30, 104, 32, AppTab::Wallet, &Identity::Locked, 0),
            Some((1, "p"))
        );
        // - Node has 8 actions -> 2-row bar on rows 29..=30 (`[1]` on row 29, `[i]` on row 30):
        assert_eq!(
            hit_test_action_bar(5, 29, 104, 32, AppTab::Node, &Identity::Locked, 0),
            Some((0, "1"))
        );
        assert_eq!(
            hit_test_action_bar(5, 30, 104, 32, AppTab::Node, &Identity::Locked, 0),
            Some((4, "i"))
        );
        assert_eq!(
            hit_test_action_bar(5, 10, 104, 32, AppTab::Node, &Identity::Locked, 0),
            None
        );
    }
}
