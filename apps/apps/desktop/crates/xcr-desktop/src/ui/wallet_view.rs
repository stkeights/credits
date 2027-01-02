// SPDX-License-Identifier: AGPL-3.0-only
//! Wallet workspace: single Hero Gradient Balance card, Overview, Send (with local contacts
//! quick-picker, look-alike poisoning shield & 4-word Check-Words), Receive, Activity, and
//! Security & Backup (RAM-only non-copyable 24-word grid).

use xcr_mia_gpu::{Color, clipboard_set_text};
use xcr_mia_ui::{Align, Edges, FontFamily, Justify, SizeSpec, Style, Ui};

use crate::domain::address_book::{AddressBookEntry, check_words_for_address};
use crate::domain::state::{
    BalanceSyncState, DesktopCommand, DesktopSnapshot, WalletTab, format_xcr_bits_u128,
};
use crate::ui::theme::{
    Palette, abbreviate_middle, card_style, chip_button, input_style, kv_row, primary_button,
    secondary_button,
};
use crate::ui::{NavPage, UiAction, UiLocalState, WalletSubTab, take_secret_passphrase};

/// Draws the Wallet workspace with strictly ONE gradient surface (the Balance Hero card).
pub fn draw(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    // 1. Single Hero Gradient Card (only gradient on the screen!)
    draw_hero_balance_card(ui, p, snap, state, actions);

    // 2. Sub-tab bar: Overview | Send | Receive | Activity | Security & Backup
    let tabs = ["Overview", "Send", "Receive", "Activity", "Security & Backup"];
    if let Some(next_idx) = ui.tab_bar(
        "wallet_sub_tabs",
        &tabs,
        state.wallet_sub_tab.index(),
        p.primary,
        p.text_muted,
        p.surface,
    ) {
        let next_tab = WalletSubTab::from_index(next_idx);
        state.wallet_sub_tab = next_tab;
        if let Some(domain_tab) = next_tab.to_domain_tab() {
            actions.push(UiAction::Command(DesktopCommand::SetWalletTab(domain_tab)));
        }
    }

    // 3. Active sub-tab content
    match state.wallet_sub_tab {
        WalletSubTab::Overview => draw_overview(ui, p, snap, actions),
        WalletSubTab::Send => draw_send(ui, p, snap, state, actions),
        WalletSubTab::Receive => draw_receive(ui, p, snap, state),
        WalletSubTab::Activity => draw_activity(ui, p, snap),
        WalletSubTab::SecurityBackup => draw_security_backup(ui, p, snap, state, actions),
    }
}

fn draw_hero_balance_card(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    let on_hero_muted = Color::rgba(255, 255, 255, 205);
    let hero_pill_bg = Color::rgba(255, 255, 255, 34);
    let hero_btn_hover = Color::rgba(255, 255, 255, 58);

    ui.hero_card(
        p.hero_top,
        p.hero_bottom,
        Color::rgba(255, 255, 255, 42),
        Style::col()
            .with_width(SizeSpec::Fill)
            .with_radius(14.0)
            .with_padding(Edges::all(22.0))
            .with_gap(14.0)
            .with_align(Align::Stretch),
        |ui| {
            // Top label row
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(10.0)
                    .with_align(Align::Center),
                |ui| {
                    ui.styled_label(
                        "Combined Balance",
                        FontFamily::UiMedium,
                        13.0,
                        on_hero_muted,
                        false,
                    );
                    if let Some(ref handle) = snap.handle_badge {
                        ui.badge(handle, Color::WHITE, hero_pill_bg);
                    }
                    ui.spacer(1.0);
                    match &snap.balance_sync {
                        BalanceSyncState::Syncing => {
                            ui.badge("● Syncing balance...", Color::WHITE, hero_pill_bg);
                        }
                        BalanceSyncState::Synced {
                            source_label,
                            epoch,
                            ..
                        } => {
                            let sync_lbl = format!("● Synced · Ep {epoch} ({source_label})");
                            ui.badge(&sync_lbl, Color::WHITE, hero_pill_bg);
                        }
                        BalanceSyncState::Offline { .. } => {
                            ui.badge("○ Offline", on_hero_muted, hero_pill_bg);
                        }
                        BalanceSyncState::Idle => {}
                    }
                    let status_badge = if snap.duress_active {
                        "● Duress Mode"
                    } else if snap.wallet_watch_only && snap.wallet_unlocked {
                        "● Watch-Only"
                    } else if snap.wallet_unlocked {
                        "● Shielded Default"
                    } else {
                        "○ Locked"
                    };
                    ui.badge(status_badge, Color::WHITE, hero_pill_bg);
                },
            );

            // Hero numeric balance + Quick action buttons
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(16.0)
                    .with_align(Align::Center),
                |ui| {
                    let balance_str = format_xcr_bits_u128(snap.total_balance_bits);
                    ui.heading(&balance_str, 34.0, Color::WHITE);
                    ui.spacer(1.0);

                    if ui
                        .button(
                            "hero_send_btn",
                            "Send →",
                            Color::WHITE,
                            Color::hex(0xe8f4fb),
                            p.hero_bottom,
                            Style::row()
                                .with_radius(8.0)
                                .with_padding(Edges::xy(16.0, 8.0))
                                .with_min_size(0.0, 36.0),
                        )
                        .clicked
                    {
                        state.wallet_sub_tab = WalletSubTab::Send;
                        actions.push(UiAction::Command(DesktopCommand::SetWalletTab(
                            WalletTab::Send,
                        )));
                    }

                    if ui
                        .button(
                            "hero_receive_btn",
                            "Receive",
                            hero_pill_bg,
                            hero_btn_hover,
                            Color::WHITE,
                            Style::row()
                                .with_border(Color::rgba(255, 255, 255, 70), 1.0)
                                .with_radius(8.0)
                                .with_padding(Edges::xy(14.0, 8.0))
                                .with_min_size(0.0, 36.0),
                        )
                        .clicked
                    {
                        state.wallet_sub_tab = WalletSubTab::Receive;
                        actions.push(UiAction::Command(DesktopCommand::SetWalletTab(
                            WalletTab::Receive,
                        )));
                    }

                    if ui
                        .button(
                            "hero_shield_btn",
                            "Shield",
                            hero_pill_bg,
                            hero_btn_hover,
                            Color::WHITE,
                            Style::row()
                                .with_border(Color::rgba(255, 255, 255, 70), 1.0)
                                .with_radius(8.0)
                                .with_padding(Edges::xy(14.0, 8.0))
                                .with_min_size(0.0, 36.0),
                        )
                        .clicked
                    {
                        state.wallet_sub_tab = WalletSubTab::Send;
                        state.send_shielded = true;
                        if let Some(ref sh) = snap.shielded_address {
                            state.send_recipient = sh.clone();
                        }
                        actions.push(UiAction::Command(DesktopCommand::SetWalletTab(
                            WalletTab::Send,
                        )));
                    }
                },
            );

            // Subtle divider on hero
            ui.divider(Color::rgba(255, 255, 255, 38));

            // Breakdown row: Shielded Pool / Pending Stealth / Public Account / Safety Vault
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(14.0)
                    .with_align(Align::Center),
                |ui| {
                    hero_breakdown_col(
                        ui,
                        "Shielded Pool",
                        &format_xcr_bits_u128(snap.shielded_balance_bits),
                        on_hero_muted,
                    );
                    hero_breakdown_col(
                        ui,
                        "Pending Stealth",
                        &format_xcr_bits_u128(snap.pending_stealth_bits),
                        on_hero_muted,
                    );
                    hero_breakdown_col(
                        ui,
                        "Public Account",
                        &format_xcr_bits_u128(snap.public_balance_bits),
                        on_hero_muted,
                    );
                    hero_breakdown_col(
                        ui,
                        "Safety Vault",
                        &format_xcr_bits_u128(snap.vault_balance_bits),
                        on_hero_muted,
                    );
                },
            );
        },
    );
}

fn hero_breakdown_col(ui: &mut Ui<'_>, label: &str, value: &str, muted: Color) {
    ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(2.0), |ui| {
        ui.styled_label(label, FontFamily::UiRegular, 11.5, muted, true);
        ui.styled_label(value, FontFamily::Mono, 13.5, Color::WHITE, true);
    });
}

fn draw_overview(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    actions: &mut Vec<UiAction>,
) {
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(16.0)
            .with_align(Align::Start),
        |ui| {
            // Left: Recent Activity card
            ui.col(
                Style::col()
                    .with_width(SizeSpec::FillWeight(1.35))
                    .with_gap(12.0)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_align(Align::Center),
                            |ui| {
                                ui.heading("Recent Activity", 15.0, p.text);
                                ui.spacer(1.0);
                                let count = format!("{} entries", snap.activity_count);
                                ui.mono_label(&count, 11.5, p.text_dim);
                            },
                        );
                        ui.divider(p.border);

                        if snap.activity.is_empty() {
                            ui.wrapped_label(
                                if snap.wallet_unlocked {
                                    "No local activity recorded yet. Payments and PoNC rewards appear here as soon as they confirm."
                                } else {
                                    "Unlock a vault in Vaults to decrypt your private local activity history."
                                },
                                FontFamily::UiRegular,
                                12.5,
                                p.text_muted,
                            );
                        } else {
                            for row in snap.activity.iter().take(5) {
                                draw_activity_row(ui, p, snap, row);
                            }
                        }
                    });
                },
            );

            // Right: Privacy Default + Mining Reward Routing
            ui.col(
                Style::col()
                    .with_width(SizeSpec::FillWeight(1.0))
                    .with_gap(16.0)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_align(Align::Center),
                            |ui| {
                                ui.heading("Privacy Default", 15.0, p.text);
                                ui.spacer(1.0);
                                ui.badge("✓ Shielded", p.success, p.pill_bg(p.success));
                            },
                        );
                        ui.wrapped_label(
                            "Outgoing transfers default to shielded PQ notes and one-time ML-KEM-768 stealth outputs. Memos and contacts stay encrypted locally and never leave your device.",
                            FontFamily::UiRegular,
                            12.5,
                            p.text_muted,
                        );
                        kv_row(ui, p, "Signing Scheme", &snap.security.scheme_badge, false);
                        kv_row(
                            ui,
                            p,
                            "Local Contacts",
                            &format!("{} sealed locally", snap.contacts.len()),
                            false,
                        );
                    });

                    ui.card(card_style(p), |ui| {
                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_align(Align::Center),
                            |ui| {
                                ui.heading("Mining Reward Routing", 15.0, p.text);
                                ui.spacer(1.0);
                                let badge_col = if snap.mining_active_now {
                                    p.success
                                } else {
                                    p.text_dim
                                };
                                ui.badge(snap.node_run_mode.label(), badge_col, p.pill_bg(badge_col));
                            },
                        );
                        ui.wrapped_label(
                            &snap.reward_routing,
                            FontFamily::UiRegular,
                            12.5,
                            p.text_muted,
                        );
                        if secondary_button(ui, p, "overview_goto_miner", "Open Miner & Node →")
                            .clicked
                        {
                            actions.push(UiAction::Navigate(NavPage::Miner));
                        }
                    });
                },
            );
        },
    );
}

fn draw_send(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    ui.card(card_style(p), |ui| {
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_align(Align::Center),
            |ui| {
                ui.heading("Send Payment", 15.5, p.text);
                ui.spacer(1.0);
                let priv_txt = if state.send_shielded {
                    "✓ Shielded (Private Default)"
                } else {
                    "Public Account Transfer"
                };
                let priv_col = if state.send_shielded {
                    p.success
                } else {
                    p.warning
                };
                ui.badge(priv_txt, priv_col, p.pill_bg(priv_col));
            },
        );

        if snap.wallet_watch_only {
            ui.wrapped_label(
                "This vault is open in Watch-Only mode (zero spending keys). Switch to an encrypted vault in Vaults to sign payments.",
                FontFamily::UiMedium,
                12.5,
                p.warning,
            );
            return;
        }

        // Recipient field
        ui.styled_label(
            "Recipient (@handle.xcr, shielded URI, or address)",
            FontFamily::UiMedium,
            12.0,
            p.text_muted,
            false,
        );
        let recip_resp = ui.text_input(
            "send_recipient_input",
            &mut state.send_recipient,
            "@alice.xcr or address/shielded:xcrpq1...",
            input_style(p),
        );
        if recip_resp.changed {
            state.send_lookalike_override = false;
            actions.push(UiAction::Command(DesktopCommand::CheckSendRecipient {
                recipient: state.send_recipient.clone(),
            }));
        }

        // Local Contacts quick-picker chips
        if !snap.contacts.is_empty() {
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(8.0)
                    .with_align(Align::Center),
                |ui| {
                    ui.styled_label("Contacts:", FontFamily::UiMedium, 11.5, p.text_dim, false);
                    for (idx, contact) in snap.contacts.iter().take(5).enumerate() {
                        let primary_addr = contact
                            .addresses
                            .first()
                            .map(|a| a.address.as_str())
                            .unwrap_or("");
                        let is_selected =
                            !primary_addr.is_empty() && state.send_recipient == primary_addr;
                        let chip_id = format!("send_contact_chip_{idx}");
                        if chip_button(ui, p, &chip_id, &contact.display_name, is_selected).clicked
                            && !primary_addr.is_empty()
                        {
                            state.send_recipient = primary_addr.to_owned();
                            state.send_lookalike_override = false;
                            actions.push(UiAction::Command(DesktopCommand::CheckSendRecipient {
                                recipient: state.send_recipient.clone(),
                            }));
                        }
                    }
                },
            );
        }

        // Live 4-word Check-Words preview for non-empty recipient
        let trimmed_recip = state.send_recipient.trim();
        if !trimmed_recip.is_empty() {
            let words = check_words_for_address(trimmed_recip);
            let matched_contact = find_contact_by_address(&snap.contacts, trimmed_recip);
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_bg(p.surface_sunken)
                    .with_border(p.border, 1.0)
                    .with_radius(8.0)
                    .with_padding(Edges::xy(12.0, 8.0))
                    .with_gap(10.0)
                    .with_align(Align::Center),
                |ui| {
                    ui.styled_label("Check-Words:", FontFamily::UiMedium, 12.0, p.text_muted, false);
                    ui.mono_label(&words, 12.5, p.primary);
                    ui.spacer(1.0);
                    if let Some(c) = matched_contact {
                        let label = format!("✓ Saved: {}", c.display_name);
                        ui.badge(&label, p.success, p.pill_bg(p.success));
                    } else {
                        ui.badge("Unsaved recipient", p.text_dim, p.surface_raised);
                    }
                },
            );
        }

        // Live Address-Book Look-Alike / Poisoning Shield warning
        if let Some(ref warn) = snap.lookalike_warning {
            ui.col(
                Style::col()
                    .with_width(SizeSpec::Fill)
                    .with_bg(p.pill_bg(p.danger))
                    .with_border(p.danger, 1.0)
                    .with_radius(10.0)
                    .with_padding(Edges::all(12.0))
                    .with_gap(6.0)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.heading(
                        "▲ Address-Poisoning Look-Alike Shield Triggered",
                        13.5,
                        p.danger,
                    );
                    let detail = format!(
                        "Matches edges of saved contact '{}'. {}",
                        warn.matched_contact_name, warn.reason
                    );
                    ui.wrapped_label(&detail, FontFamily::UiRegular, 12.0, p.text);
                    ui.row(
                        Style::row()
                            .with_width(SizeSpec::Fill)
                            .with_gap(10.0)
                            .with_align(Align::Center),
                        |ui| {
                            let _ = ui.toggle_switch(
                                "send_lookalike_override_toggle",
                                &mut state.send_lookalike_override,
                                p.danger,
                                p.surface_sunken,
                                Color::WHITE,
                            );
                            ui.styled_label(
                                "I verified the full Check-Words out-of-band (override warning)",
                                FontFamily::UiMedium,
                                12.0,
                                p.text,
                                true,
                            );
                        },
                    );
                },
            );
        }

        // Amount + Memo side-by-side
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(12.0)
                .with_align(Align::Start),
            |ui| {
                ui.col(Style::col().with_width(SizeSpec::FillWeight(0.8)).with_gap(6.0), |ui| {
                    ui.styled_label("Amount (XCR)", FontFamily::UiMedium, 12.0, p.text_muted, false);
                    let _ = ui.text_input(
                        "send_amount_input",
                        &mut state.send_amount,
                        "0.0000",
                        input_style(p),
                    );
                });
                ui.col(Style::col().with_width(SizeSpec::FillWeight(1.4)).with_gap(6.0), |ui| {
                    ui.styled_label(
                        "Private Memo (encrypted locally)",
                        FontFamily::UiMedium,
                        12.0,
                        p.text_muted,
                        false,
                    );
                    let _ = ui.text_input(
                        "send_memo_input",
                        &mut state.send_memo,
                        "Optional payment note",
                        input_style(p),
                    );
                });
            },
        );

        // Shielded toggle + Signing passphrase + Submit
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(12.0)
                .with_align(Align::Center),
            |ui| {
                let _ = ui.toggle_switch(
                    "send_shielded_toggle",
                    &mut state.send_shielded,
                    p.success,
                    p.surface_sunken,
                    Color::WHITE,
                );
                ui.styled_label(
                    "Shielded (Private Default)",
                    FontFamily::UiMedium,
                    12.5,
                    p.text,
                    false,
                );
            },
        );

        ui.styled_label(
            "Signing Passphrase",
            FontFamily::UiMedium,
            12.0,
            p.text_muted,
            false,
        );
        let pass_resp = ui.secret_input(
            "send_passphrase_input",
            &mut state.send_passphrase,
            "Confirm vault passphrase to authorize transfer",
            input_style(p),
        );

        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_justify(Justify::End),
            |ui| {
                let send_btn = primary_button(ui, p, "send_submit_btn", "Send Payment →");
                if (send_btn.clicked || pass_resp.submitted)
                    && !state.send_recipient.trim().is_empty()
                    && !state.send_amount.trim().is_empty()
                {
                    let pass = take_secret_passphrase(&mut state.send_passphrase);
                    actions.push(UiAction::Command(DesktopCommand::SendPayment {
                        recipient: state.send_recipient.trim().to_owned(),
                        amount_xcr: state.send_amount.trim().to_owned(),
                        memo: state.send_memo.trim().to_owned(),
                        allow_public: !state.send_shielded,
                        confirm_lookalike_override: state.send_lookalike_override,
                        passphrase: pass,
                    }));
                }
            },
        );
    });
}

fn draw_receive(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
) {
    ui.card(card_style(p), |ui| {
        ui.heading("Receive Credits", 15.5, p.text);
        ui.wrapped_label(
            "Share your @handle.xcr, shielded URI, or stealth short code. Incoming funds arrive into unique one-time outputs that cannot be linked on-chain.",
            FontFamily::UiRegular,
            12.5,
            p.text_muted,
        );
        ui.divider(p.border);

        if let Some(ref handle) = snap.handle_badge {
            draw_copyable_address_row(ui, p, "recv_handle", "Registered Handle", handle, state);
        }
        if let Some(ref shielded) = snap.shielded_address {
            draw_copyable_address_row(
                ui,
                p,
                "recv_shielded",
                "Shielded Payment URI (Recommended)",
                shielded,
                state,
            );
        }
        if let Some(ref short) = snap.stealth_short_code {
            draw_copyable_address_row(ui, p, "recv_short", "Stealth Short Code", short, state);
        }
        if let Some(ref pub_addr) = snap.receive_address {
            draw_copyable_address_row(
                ui,
                p,
                "recv_public",
                "Public Account Address",
                pub_addr,
                state,
            );
        } else {
            ui.wrapped_label(
                "Unlock a vault or open a watch-only descriptor to view receiving addresses.",
                FontFamily::UiRegular,
                12.5,
                p.text_muted,
            );
        }
    });
}

fn draw_copyable_address_row(
    ui: &mut Ui<'_>,
    p: Palette,
    id: &str,
    label: &str,
    value: &str,
    state: &mut UiLocalState,
) {
    let check_words = check_words_for_address(value);
    ui.col(
        Style::col()
            .with_width(SizeSpec::Fill)
            .with_bg(p.surface_sunken)
            .with_border(p.border, 1.0)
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
                    ui.styled_label(label, FontFamily::UiMedium, 12.0, p.text_muted, false);
                    ui.spacer(1.0);
                    let is_copied = state.last_copied_id.as_deref() == Some(id);
                    let btn_label = if is_copied {
                        "✓ Copied"
                    } else {
                        "Copy Address"
                    };
                    let copy_id = format!("{id}_copy_btn");
                    if secondary_button(ui, p, &copy_id, btn_label).clicked {
                        let _ = clipboard_set_text(value);
                        state.last_copied_id = Some(id.to_owned());
                    }
                },
            );
            ui.styled_label(value, FontFamily::Mono, 12.0, p.text, true);
            let cw_line = format!("Check-Words: {check_words}");
            ui.styled_label(&cw_line, FontFamily::Mono, 11.0, p.primary, true);
        },
    );
}

fn draw_activity(ui: &mut Ui<'_>, p: Palette, snap: &DesktopSnapshot) {
    ui.card(card_style(p), |ui| {
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_align(Align::Center),
            |ui| {
                ui.heading("Encrypted Local Activity History", 15.5, p.text);
                ui.spacer(1.0);
                let count = format!("{} total", snap.activity_count);
                ui.badge(&count, p.primary, p.pill_bg(p.primary));
            },
        );
        ui.divider(p.border);

        if snap.activity.is_empty() {
            ui.wrapped_label(
                "No transactions found in this wallet's local rolling AEAD history.",
                FontFamily::UiRegular,
                12.5,
                p.text_muted,
            );
        } else {
            for row in &snap.activity {
                draw_activity_row(ui, p, snap, row);
            }
        }
    });
}

fn draw_activity_row(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    row: &crate::domain::state::ActivityRow,
) {
    let resolved_counterparty = resolve_contact_name(&snap.contacts, &row.counterparty);
    let amt_col = if row.amount_display.starts_with('+') {
        p.success
    } else if row.amount_display.starts_with('-') {
        p.text
    } else {
        p.primary
    };

    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_bg(p.surface_raised)
            .with_border(p.border, 1.0)
            .with_radius(9.0)
            .with_padding(Edges::xy(12.0, 10.0))
            .with_gap(12.0)
            .with_align(Align::Center),
        |ui| {
            let dir_col = if row.direction.eq_ignore_ascii_case("received") {
                p.success
            } else if row.direction.eq_ignore_ascii_case("reward") {
                p.primary
            } else {
                p.warning
            };
            ui.badge(&row.direction, dir_col, p.pill_bg(dir_col));

            ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(2.0), |ui| {
                let primary_line = if resolved_counterparty.is_empty() {
                    row.reference.clone()
                } else {
                    resolved_counterparty
                };
                ui.styled_label(&primary_line, FontFamily::UiMedium, 13.0, p.text, true);
                let sub = if !row.memo.is_empty() && !row.timestamp.is_empty() {
                    format!("{} · {}", row.memo, row.timestamp)
                } else if !row.memo.is_empty() {
                    row.memo.clone()
                } else {
                    row.timestamp.clone()
                };
                if !sub.is_empty() {
                    ui.styled_label(&sub, FontFamily::UiRegular, 11.5, p.text_muted, true);
                }
            });

            ui.badge(&row.privacy_badge, p.text_muted, p.surface_sunken);
            ui.mono_label(&row.amount_display, 13.0, amt_col);
        },
    );
}

fn draw_security_backup(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    // 1. Custody, Safety Vault, Daily Limit & PQ Posture
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(16.0)
            .with_align(Align::Start),
        |ui| {
            ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(12.0), |ui| {
                ui.card(card_style(p), |ui| {
                    ui.heading("Post-Quantum Custody Posture", 15.0, p.text);
                    kv_row(ui, p, "Active Signing Scheme", &snap.security.scheme_badge, false);
                    kv_row(ui, p, "Cold Archive Reserve", "SLH-DSA-256s + FORS Escape Key", false);
                    kv_row(ui, p, "Stealth Encapsulation", "ML-KEM-768 (FIPS 203)", false);
                    kv_row(
                        ui,
                        p,
                        "Owner-Only Permissions",
                        if snap.security.owner_only_verified {
                            "Verified (0600 / User ACL)"
                        } else {
                            "Pending readiness check"
                        },
                        false,
                    );
                });
            });

            ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(12.0), |ui| {
                ui.card(card_style(p), |ui| {
                    ui.heading("Safety Vault & Guardians", 15.0, p.text);
                    kv_row(ui, p, "Daily Spend Limit", &snap.security.daily_limit_label, true);
                    kv_row(ui, p, "Stateless Guardian", &snap.security.guardian_summary, false);
                    kv_row(
                        ui,
                        p,
                        "Duress Decoy Protection",
                        if snap.security.duress_configured {
                            "Configured (isolated RAM decoy)"
                        } else {
                            "Not configured"
                        },
                        false,
                    );
                    kv_row(
                        ui,
                        p,
                        "Backup Verification",
                        if snap.security.backup_verified {
                            "Verified on paper / metal"
                        } else {
                            "Unverified"
                        },
                        false,
                    );
                });
            });
        },
    );

    // 2. RAM-Only Backup Reveal (strictly non-copyable — ZERO clipboard buttons!)
    ui.card(card_style(p), |ui| {
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(10.0)
                .with_align(Align::Center),
            |ui| {
                ui.heading("RAM-Only Recovery Backup Grid", 15.0, p.text);
                ui.badge("Clipboard Disabled", p.warning, p.pill_bg(p.warning));
                ui.spacer(1.0);
                if snap.recent_recovery_words.is_some()
                    && secondary_button(ui, p, "backup_wipe_words_btn", "Hide & Wipe from View")
                        .clicked
                {
                    actions.push(UiAction::Command(DesktopCommand::DismissRecoveryWords));
                }
            },
        );
        ui.wrapped_label(
            "Recovery words are displayed strictly in RAM for hand transcription onto paper or a Century titanium plate. Clipboard copy is permanently disabled for recovery material.",
            FontFamily::UiRegular,
            12.5,
            p.text_muted,
        );

        if let Some(ref words) = snap.recent_recovery_words {
            draw_non_copyable_word_grid(ui, p, words);
        } else {
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(10.0)
                    .with_align(Align::Center),
                |ui| {
                    let toggle_lbl = if state.show_backup_slots_preview {
                        "Hide Empty Verification Grid"
                    } else {
                        "Preview 24-Slot Transcription Layout"
                    };
                    if secondary_button(ui, p, "backup_toggle_preview_btn", toggle_lbl).clicked {
                        state.show_backup_slots_preview = !state.show_backup_slots_preview;
                    }
                },
            );
            if state.show_backup_slots_preview {
                let placeholders: Vec<String> = (1..=24).map(|_| "••••••••".to_owned()).collect();
                draw_non_copyable_word_grid(ui, p, &placeholders);
            }
        }
    });
}

/// Renders 24 numbered word tiles in a non-selectable, non-copyable 4x6 grid.
/// Never connects to the OS clipboard.
pub fn draw_non_copyable_word_grid(ui: &mut Ui<'_>, p: Palette, words: &[String]) {
    ui.col(
        Style::col()
            .with_width(SizeSpec::Fill)
            .with_gap(8.0)
            .with_align(Align::Stretch),
        |ui| {
            for row_idx in 0..6 {
                ui.row(
                    Style::row()
                        .with_width(SizeSpec::Fill)
                        .with_gap(8.0)
                        .with_align(Align::Center),
                    |ui| {
                        for col_idx in 0..4 {
                            let idx = row_idx * 4 + col_idx;
                            let word = words.get(idx).map_or("—", String::as_str);
                            let num = format!("{:02}", idx + 1);
                            ui.row(
                                Style::row()
                                    .with_width(SizeSpec::Fill)
                                    .with_bg(p.surface_sunken)
                                    .with_border(p.border, 1.0)
                                    .with_radius(8.0)
                                    .with_padding(Edges::xy(10.0, 8.0))
                                    .with_gap(8.0)
                                    .with_align(Align::Center),
                                |ui| {
                                    ui.mono_label(&num, 11.0, p.text_dim);
                                    ui.styled_label(word, FontFamily::Mono, 12.5, p.text, true);
                                },
                            );
                        }
                    },
                );
            }
        },
    );
}

fn find_contact_by_address<'a>(
    contacts: &'a [AddressBookEntry],
    candidate: &str,
) -> Option<&'a AddressBookEntry> {
    let q = candidate.trim().to_ascii_lowercase();
    if q.is_empty() {
        return None;
    }
    contacts.iter().find(|c| {
        c.addresses.iter().any(|a| {
            a.address.to_ascii_lowercase() == q
                || a.handle
                    .as_deref()
                    .is_some_and(|h| h.to_ascii_lowercase() == q)
        })
    })
}

fn resolve_contact_name(contacts: &[AddressBookEntry], raw: &str) -> String {
    if let Some(found) = find_contact_by_address(contacts, raw) {
        return found.display_name.clone();
    }
    if raw.len() > 42 {
        abbreviate_middle(raw, 18, 10)
    } else {
        raw.to_owned()
    }
}
