// SPDX-License-Identifier: Apache-2.0
//! Pure zero-I/O dashboard views (`Wallet` ⇄ `Miner & Node`) and floating dimmed-backdrop
//! modal overlays for `xcr-console`.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`) with zero disk, network, or subprocess I/O on the
//! render path.

mod chrome;
mod modal;
mod model;
mod node_tab;
mod wallet_tab;

pub use modal::overlay_modal;
pub use model::{
    AppTab, DialogLine, Identity, ModalInput, ModalView, NODE_ACTIONS, WALLET_ACTIONS,
    action_cols_per_row, actions_for_tab, container_bounds,
};

use xcr_console_node::LiveSnapshot;
use xcr_console_render::{BackdropCache, Canvas, RainField};

/// Builds the full-screen live dashboard `Canvas` with ZERO disk, network, or subprocess I/O.
#[allow(clippy::too_many_arguments)]
pub fn build_dashboard_canvas(
    tab: AppTab,
    network_name: &str,
    who: &Identity,
    snap: &LiveSnapshot,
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
            selected_action,
            cx,
            cw,
        ),
        AppTab::Node => {
            node_tab::draw_node_body(&mut canvas, network_name, snap, selected_action, cx, cw)
        }
    }

    chrome::draw_bottom_status_bar(&mut canvas, snap.readings, network_name, cx, cw);
    canvas
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_console_node::{Account, LiveData, Net, NodeStatus, Via};
    use xcr_console_render::{Mode, Tone};

    fn sample_snapshot() -> LiveSnapshot {
        let mut snap = LiveSnapshot::empty("testnet".to_owned());
        snap.apply(LiveData {
            network_name: "testnet".to_owned(),
            node_status: NodeStatus {
                running: true,
                pid: Some(4242),
                network: "testnet".to_owned(),
                reward_line: "Rewards go to the wallet address:abcd1234.".to_owned(),
                rpc: Some("127.0.0.1:9502".parse().expect("socket addr")),
            },
            net: Some(Net {
                epoch: 1_234,
                supply_bits: 29_400_000_000_000,
                burned_bits: 12_345_000_000,
                payments: 98_765,
                peers: 12,
                miners: 7,
            }),
            via: Some(Via::Local),
            account: Some(Account {
                found: true,
                bits: 1_234_560_000,
            }),
            log_lines: vec![
                "epoch 1233 finalised in 840ms".to_owned(),
                "epoch 1234 quorum=12 active_miners=7".to_owned(),
            ],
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
                assert!(plain.contains("[1]"), "size={cols}x{rows}\n{plain}");
                if tab == AppTab::Wallet {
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
                    assert!(plain.contains("4242"), "size={cols}x{rows}\n{plain}");
                    if rows >= 28 {
                        assert!(
                            plain.contains("Connected peers & epoch pulse"),
                            "size={cols}x{rows}\n{plain}"
                        );
                    }
                }

                for line in plain.lines() {
                    assert!(
                        line.chars().count() <= cols,
                        "overflow on {tab:?} {cols}x{rows}: {line:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn locked_missing_and_offline_states_render_honest_messages() {
        let snap = LiveSnapshot::empty("testnet".to_owned());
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
        assert!(locked.contains("[u] Unlock/Lock"));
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
                }),
                footer_hint: "[Enter] Unlock  ·  [Esc] Leave locked",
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
        assert!(plain.contains("[h] History"), "{plain}");
        assert!(plain.contains("[p] Profiles"), "{plain}");
        assert!(plain.contains("[v] Verify backup"), "{plain}");
        assert!(plain.contains("[s] Sweep node"), "{plain}");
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
                }),
                footer_hint: "Type 'yes' + [Enter] to finish",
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
}
