// SPDX-License-Identifier: AGPL-3.0-only
//! Multi-Wallet Vaults & Discovery view (`wallet.xcr`, `*.watch`, `wallets/*.wallet`,
//! `wallets/*.wallet.watch`, and legacy `wallet.dat`).

use xcr_mia_ui::{Align, Edges, FontFamily, SizeSpec, Style, Ui};

use crate::domain::state::{DesktopCommand, DesktopSnapshot, format_bytes};
use crate::domain::wallet_catalog::{DiscoveredWallet, WalletKind};
use crate::ui::theme::{
    Palette, abbreviate_middle, card_style, danger_button, input_style, kv_row, primary_button,
    secondary_button,
};
use crate::ui::{ActiveModal, NavPage, UiAction, UiLocalState, take_secret_passphrase};

/// Draws the Vaults & Multi-Wallet Discovery workspace.
pub fn draw(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    // Ensure a valid selected wallet index/path when wallets exist.
    let selected_wallet: Option<&DiscoveredWallet> = state
        .selected_vault_path
        .as_ref()
        .and_then(|sel| snap.wallets.iter().find(|w| &w.path == sel))
        .or_else(|| snap.wallets.iter().find(|w| w.is_active))
        .or_else(|| snap.wallets.first());

    let selected_path = selected_wallet.map(|w| w.path.clone());
    if state.selected_vault_path.is_none() {
        state.selected_vault_path = selected_path.clone();
    }

    // Two-column responsive layout
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(16.0)
            .with_align(Align::Start),
        |ui| {
            // Left column: Discovered Wallets on This Computer
            ui.col(
                Style::col()
                    .with_width(SizeSpec::FillWeight(1.15))
                    .with_gap(12.0)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_gap(10.0)
                                .with_align(Align::Center),
                            |ui| {
                                ui.heading("Discovered Wallets", 15.5, p.text);
                                let count_badge = format!("{} found", snap.wallets.len());
                                ui.badge(&count_badge, p.primary, p.pill_bg(p.primary));
                                ui.spacer(1.0);
                                if secondary_button(ui, p, "vaults_rescan_btn", "Rescan").clicked {
                                    actions.push(UiAction::Command(DesktopCommand::RefreshWallets));
                                }
                            },
                        );

                        if !snap.data_dir_display.is_empty() {
                            let dir_line = format!("Data directory: {}", snap.data_dir_display);
                            ui.styled_label(&dir_line, FontFamily::Mono, 11.5, p.text_dim, true);
                        }

                        ui.divider(p.border);

                        if snap.wallets.is_empty() {
                            ui.wrapped_label(
                                "No local Credits wallets were discovered in your data directory yet. Create a new wallet, recover an existing 24-word phrase, or import a watch-only treasury descriptor.",
                                FontFamily::UiRegular,
                                13.0,
                                p.text_muted,
                            );
                        } else {
                            for (idx, wallet) in snap.wallets.iter().enumerate() {
                                let is_selected = selected_wallet
                                    .is_some_and(|sel| sel.path == wallet.path);
                                draw_wallet_row(ui, p, idx, wallet, is_selected, state);
                            }
                        }
                    });
                },
            );

            // Right column: Unlock / Open panel + Create/Recover/Import actions
            ui.col(
                Style::col()
                    .with_width(SizeSpec::FillWeight(1.0))
                    .with_gap(16.0)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        if let Some(wallet) = selected_wallet {
                            draw_selected_wallet_panel(ui, p, snap, wallet, state, actions);
                        } else {
                            ui.heading("No Wallet Selected", 15.5, p.text);
                            ui.wrapped_label(
                                "Select a discovered vault on the left, or create a new encrypted Credits wallet below.",
                                FontFamily::UiRegular,
                                13.0,
                                p.text_muted,
                            );
                        }
                    });

                    // Bottom card: Create / Recover / Import Watch-Only
                    ui.card(card_style(p), |ui| {
                        ui.heading("Add or Restore a Vault", 15.0, p.text);
                        ui.wrapped_label(
                            "Every vault is sealed locally with Argon2id + XChaCha20-Poly1305 and keeps its own isolated encrypted contacts sidecar.",
                            FontFamily::UiRegular,
                            12.5,
                            p.text_muted,
                        );
                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_gap(8.0)
                                .with_align(Align::Center),
                            |ui| {
                                if primary_button(ui, p, "vaults_new_wallet_btn", "New Wallet")
                                    .clicked
                                {
                                    actions.push(UiAction::OpenModal(ActiveModal::CreateWallet));
                                }
                                if secondary_button(
                                    ui,
                                    p,
                                    "vaults_recover_btn",
                                    "Recover Phrase / Plate",
                                )
                                .clicked
                                {
                                    actions.push(UiAction::OpenModal(ActiveModal::RecoverWallet));
                                }
                                if secondary_button(
                                    ui,
                                    p,
                                    "vaults_import_watch_btn",
                                    "Import Watch-Only",
                                )
                                .clicked
                                {
                                    actions.push(UiAction::OpenModal(ActiveModal::ImportWatchOnly));
                                }
                            },
                        );
                    });
                },
            );
        },
    );
}

fn draw_wallet_row(
    ui: &mut Ui<'_>,
    p: Palette,
    idx: usize,
    wallet: &DiscoveredWallet,
    is_selected: bool,
    state: &mut UiLocalState,
) {
    let border_col = if is_selected { p.primary } else { p.border };
    let row_bg = if is_selected {
        p.surface_raised
    } else {
        p.surface
    };

    ui.col(
        Style::col()
            .with_width(SizeSpec::Fill)
            .with_bg(row_bg)
            .with_border(border_col, 1.0)
            .with_radius(10.0)
            .with_padding(Edges::all(12.0))
            .with_gap(6.0)
            .with_align(Align::Stretch),
        |ui| {
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(8.0)
                    .with_align(Align::Center),
                |ui| {
                    let select_id = format!("vault_row_select_{idx}");
                    let btn_bg = if is_selected {
                        p.pill_bg(p.primary)
                    } else {
                        p.secondary_btn_bg()
                    };
                    let btn_fg = if is_selected { p.primary } else { p.text };
                    if ui
                        .button(
                            &select_id,
                            &wallet.label,
                            btn_bg,
                            p.secondary_btn_hover(),
                            btn_fg,
                            Style::row()
                                .with_radius(7.0)
                                .with_padding(Edges::xy(10.0, 4.0))
                                .with_min_size(0.0, 28.0),
                        )
                        .clicked
                    {
                        state.selected_vault_path = Some(wallet.path.clone());
                        state.vault_passphrase.clear();
                    }

                    let (kind_fg, kind_bg) = match wallet.kind {
                        WalletKind::Encrypted => (p.primary, p.pill_bg(p.primary)),
                        WalletKind::WatchOnly => (p.success, p.pill_bg(p.success)),
                        WalletKind::LegacyDat => (p.warning, p.pill_bg(p.warning)),
                        WalletKind::NodeSeed => (p.text_muted, p.surface_sunken),
                    };
                    ui.badge(wallet.kind.label(), kind_fg, kind_bg);

                    if !wallet.location_label.is_empty() {
                        ui.badge(&wallet.location_label, p.text_muted, p.surface_sunken);
                    }

                    if wallet.is_active {
                        ui.badge("● Active", p.success, p.pill_bg(p.success));
                    }
                    if wallet.has_address_book {
                        ui.badge("Contacts", p.text_muted, p.surface_sunken);
                    }
                },
            );

            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(10.0)
                    .with_align(Align::Center),
                |ui| {
                    if let Some(ref handle) = wallet.handle_preview {
                        ui.mono_label(handle, 11.5, p.primary);
                    }
                    if let Some(ref addr) = wallet.address_preview {
                        ui.styled_label(addr, FontFamily::Mono, 11.5, p.text_muted, true);
                    } else {
                        let fname = wallet
                            .path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("wallet");
                        ui.styled_label(fname, FontFamily::Mono, 11.5, p.text_muted, true);
                    }
                    ui.spacer(1.0);
                    let size_txt = format_bytes(wallet.file_size_bytes);
                    ui.mono_label(&size_txt, 11.0, p.text_dim);
                },
            );

            let path_sub = abbreviate_middle(&wallet.path.display().to_string(), 22, 26);
            ui.styled_label(&path_sub, FontFamily::Mono, 10.5, p.text_dim, true);
        },
    );
}

fn draw_selected_wallet_panel(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    wallet: &DiscoveredWallet,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(8.0)
            .with_align(Align::Center),
        |ui| {
            ui.heading(&wallet.label, 16.5, p.text);
            ui.spacer(1.0);
            ui.badge(wallet.kind.label(), p.primary, p.pill_bg(p.primary));
        },
    );

    let file_display = wallet
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wallet.xcr");
    if !wallet.location_label.is_empty() {
        kv_row(ui, p, "Location", &wallet.location_label, false);
    }
    kv_row(ui, p, "Vault File", file_display, true);
    let path_abbrev = abbreviate_middle(&wallet.path.display().to_string(), 18, 22);
    kv_row(ui, p, "Path", &path_abbrev, true);
    kv_row(ui, p, "File Size", &format_bytes(wallet.file_size_bytes), true);
    if let Some(ref handle) = wallet.handle_preview {
        kv_row(ui, p, "Handle", handle, true);
    }
    if let Some(ref addr) = wallet.address_preview {
        kv_row(ui, p, "Address Preview", addr, true);
    }

    ui.divider(p.border);

    let is_currently_open = wallet.is_active && snap.wallet_unlocked;

    match wallet.kind {
        WalletKind::Encrypted | WalletKind::LegacyDat => {
            if wallet.kind == WalletKind::LegacyDat {
                ui.wrapped_label(
                    "Credits Desktop keystore (XCRENC06) — unlocks directly with your passphrase.",
                    FontFamily::UiMedium,
                    12.0,
                    p.primary,
                );
            }
            if is_currently_open {
                let badge_text = if snap.duress_active {
                    "● Duress Decoy Session Active"
                } else {
                    "● Vault Unlocked in RAM"
                };
                let badge_col = if snap.duress_active {
                    p.warning
                } else {
                    p.success
                };
                ui.badge(badge_text, badge_col, p.pill_bg(badge_col));
                ui.wrapped_label(
                    "Keys are held in zeroizing RAM and will be wiped automatically when you lock or quit. Background mining is completely independent.",
                    FontFamily::UiRegular,
                    12.5,
                    p.text_muted,
                );
                ui.row(
                    Style::row()
                        .with_width(SizeSpec::Fill)
                        .with_gap(10.0)
                        .with_align(Align::Center),
                    |ui| {
                        if primary_button(ui, p, "vault_open_wallet_view", "Open Wallet →").clicked
                        {
                            actions.push(UiAction::Navigate(NavPage::Wallet));
                        }
                        if danger_button(ui, p, "vault_lock_btn", "Lock Wallet").clicked {
                            actions.push(UiAction::Command(DesktopCommand::LockWallet));
                        }
                    },
                );
            } else {
                ui.styled_label(
                    "Passphrase, PIN, or Recovery Code",
                    FontFamily::UiMedium,
                    12.5,
                    p.text_muted,
                    false,
                );
                let pass_resp = ui.secret_input(
                    "vault_unlock_passphrase",
                    &mut state.vault_passphrase,
                    "Enter vault passphrase (Enter submits)",
                    input_style(p),
                );
                ui.row(
                    Style::row()
                        .with_width(SizeSpec::Fill)
                        .with_gap(10.0)
                        .with_align(Align::Center),
                    |ui| {
                        let btn = primary_button(ui, p, "vault_unlock_btn", "Unlock Wallet");
                        if (btn.clicked || pass_resp.submitted) && !state.vault_passphrase.is_empty()
                        {
                            let pass = take_secret_passphrase(&mut state.vault_passphrase);
                            actions.push(UiAction::Command(DesktopCommand::UnlockWallet {
                                path: wallet.path.clone(),
                                passphrase: pass,
                            }));
                            actions.push(UiAction::Navigate(NavPage::Wallet));
                        }
                    },
                );
                ui.wrapped_label(
                    "✓ Unlocking or switching wallets never interrupts background mining or validation.",
                    FontFamily::UiMedium,
                    12.0,
                    p.success,
                );
            }
        }
        WalletKind::WatchOnly => {
            ui.wrapped_label(
                "Watch-only descriptors carry zero spending keys. Open instantly to inspect balances, verify incoming stealth deposits, and audit cold treasury activity.",
                FontFamily::UiRegular,
                12.5,
                p.text_muted,
            );
            if is_currently_open {
                if primary_button(ui, p, "vault_open_watch_active", "View Watch-Only Wallet →")
                    .clicked
                {
                    actions.push(UiAction::Navigate(NavPage::Wallet));
                }
            } else if primary_button(ui, p, "vault_open_watch_btn", "Open Watch-Only").clicked {
                actions.push(UiAction::Command(DesktopCommand::OpenWatchOnly {
                    path: wallet.path.clone(),
                }));
                actions.push(UiAction::Navigate(NavPage::Wallet));
            }
        }
        WalletKind::NodeSeed => {
            ui.badge("Node / Miner Seed", p.warning, p.pill_bg(p.warning));
            ui.wrapped_label(
                "Unencrypted local node/miner seed (XCRSEED1) — inspect balance & rewards.",
                FontFamily::UiRegular,
                12.5,
                p.text_muted,
            );
            if is_currently_open {
                ui.row(
                    Style::row()
                        .with_width(SizeSpec::Fill)
                        .with_gap(10.0)
                        .with_align(Align::Center),
                    |ui| {
                        if primary_button(ui, p, "vault_open_node_active", "Open Wallet →").clicked
                        {
                            actions.push(UiAction::Navigate(NavPage::Wallet));
                        }
                        if danger_button(ui, p, "vault_node_lock_btn", "Close Session").clicked {
                            actions.push(UiAction::Command(DesktopCommand::LockWallet));
                        }
                    },
                );
            } else if primary_button(ui, p, "vault_open_node_seed_btn", "Open Node Wallet").clicked
            {
                actions.push(UiAction::Command(DesktopCommand::OpenNodeSeedWallet {
                    path: wallet.path.clone(),
                }));
                actions.push(UiAction::Navigate(NavPage::Wallet));
            }
        }
    }
}
