// SPDX-License-Identifier: AGPL-3.0-only
//! Strictly local, wallet-encrypted Address Book (`XCRWFL02`) view.
//! Performs ZERO networking — contacts never leave this machine.

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_mia_ui::{Align, Edges, FontFamily, SizeSpec, Style, Ui};

use crate::domain::address_book::{
    AddressBookEntry, ContactAddress, address_book_path_for_wallet, check_words_for_address,
};
use crate::domain::state::{DesktopCommand, DesktopSnapshot, WalletTab};
use crate::ui::theme::{
    Palette, abbreviate_middle, card_style, danger_button, input_style, primary_button,
    secondary_button,
};
use crate::ui::{ActiveModal, NavPage, UiAction, UiLocalState, WalletSubTab};

/// Draws the Local-Only Encrypted Address Book workspace.
pub fn draw(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    // 1. Emerald Privacy Assurance Banner (or Duress Ephemeral Notice)
    let (banner_accent, banner_title, banner_detail) = if snap.duress_active {
        (
            p.warning,
            "▲ Duress Ephemeral Session · Real .contacts.xcr Untouched",
            "Edits stay strictly in RAM and never touch your hidden vault's sealed address book."
                .to_owned(),
        )
    } else {
        let sidecar = snap
            .active_wallet_path
            .as_ref()
            .map(|wp| address_book_path_for_wallet(wp).display().to_string())
            .unwrap_or_else(|| "<wallet>.contacts.xcr".to_owned());
        (
            p.success,
            "✓ 100% Local · XCRWFL02 Encrypted · 0 Bytes Sent to Network",
            format!("Sidecar file: {sidecar}"),
        )
    };

    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_bg(p.pill_bg(banner_accent))
            .with_border(banner_accent.with_alpha(120), 1.0)
            .with_radius(10.0)
            .with_padding(Edges::xy(16.0, 10.0))
            .with_gap(12.0)
            .with_align(Align::Center),
        |ui| {
            ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(2.0), |ui| {
                ui.styled_label(banner_title, FontFamily::UiSemiBold, 13.0, banner_accent, true);
                ui.styled_label(&banner_detail, FontFamily::Mono, 11.0, p.text_muted, true);
            });
            let count_txt = format!("{} contacts", snap.contacts.len());
            ui.badge(&count_txt, banner_accent, p.surface);
        },
    );

    // Sync editor from selected contact on first visit or selection change.
    if !state.contact_editor_dirty && state.contact_editor_id.is_none() {
        let initial = snap
            .selected_contact_id
            .as_deref()
            .and_then(|id| snap.contacts.iter().find(|c| c.id == id))
            .or_else(|| snap.contacts.first());
        if let Some(entry) = initial {
            load_contact_into_editor(state, entry);
        }
    }

    // 2. Two-column workspace: Search + Contact List (left) | Contact Editor (right)
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(16.0)
            .with_align(Align::Start),
        |ui| {
            // Left column: Search + List + New Contact
            ui.col(
                Style::col()
                    .with_width(SizeSpec::FillWeight(0.95))
                    .with_gap(12.0)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_gap(8.0)
                                .with_align(Align::Center),
                            |ui| {
                                let _ = ui.text_input(
                                    "contacts_search_input",
                                    &mut state.contacts_search,
                                    "Search name, @handle, tag, or check-words…",
                                    input_style(p),
                                );
                                if primary_button(ui, p, "contacts_new_btn", "+ New").clicked {
                                    clear_contact_editor(state);
                                    state.contact_editor_dirty = true;
                                    actions.push(UiAction::Command(DesktopCommand::SelectContact(
                                        None,
                                    )));
                                }
                            },
                        );

                        ui.divider(p.border);

                        let query = state.contacts_search.trim().to_ascii_lowercase();
                        let filtered: Vec<&AddressBookEntry> = snap
                            .contacts
                            .iter()
                            .filter(|c| matches_contact_query(c, &query))
                            .collect();

                        if filtered.is_empty() {
                            ui.wrapped_label(
                                if snap.contacts.is_empty() {
                                    "No saved contacts yet. Add trusted recipients to enable automatic 4-word Check-Words and look-alike poisoning protection."
                                } else {
                                    "No contacts match your search query."
                                },
                                FontFamily::UiRegular,
                                12.5,
                                p.text_muted,
                            );
                        } else {
                            for (idx, contact) in filtered.iter().enumerate() {
                                let selected =
                                    state.contact_editor_id.as_deref() == Some(contact.id.as_str());
                                draw_contact_list_item(ui, p, idx, contact, selected, state, actions);
                            }
                        }
                    });
                },
            );

            // Right column: Contact Editor & Local Encrypted Backup
            ui.col(
                Style::col()
                    .with_width(SizeSpec::FillWeight(1.25))
                    .with_gap(16.0)
                    .with_align(Align::Stretch),
                |ui| {
                    draw_contact_editor(ui, p, snap, state, actions);
                },
            );
        },
    );
}

fn draw_contact_list_item(
    ui: &mut Ui<'_>,
    p: Palette,
    idx: usize,
    contact: &AddressBookEntry,
    selected: bool,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    let primary_addr = contact.addresses.first();
    let verified = primary_addr.is_some_and(|a| a.verified);
    let border_col = if selected { p.primary } else { p.border };
    let bg = if selected {
        p.surface_raised
    } else {
        p.surface
    };

    ui.col(
        Style::col()
            .with_width(SizeSpec::Fill)
            .with_bg(bg)
            .with_border(border_col, 1.0)
            .with_radius(10.0)
            .with_padding(Edges::all(11.0))
            .with_gap(5.0)
            .with_align(Align::Stretch),
        |ui| {
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(6.0)
                    .with_align(Align::Center),
                |ui| {
                    let btn_id = format!("contact_item_select_{idx}");
                    let btn_bg = if selected {
                        p.pill_bg(p.primary)
                    } else {
                        p.secondary_btn_bg()
                    };
                    let btn_fg = if selected { p.primary } else { p.text };
                    if ui
                        .button(
                            &btn_id,
                            &contact.display_name,
                            btn_bg,
                            p.secondary_btn_hover(),
                            btn_fg,
                            Style::row()
                                .with_radius(6.0)
                                .with_padding(Edges::xy(10.0, 4.0))
                                .with_min_size(0.0, 26.0),
                        )
                        .clicked
                    {
                        load_contact_into_editor(state, contact);
                        actions.push(UiAction::Command(DesktopCommand::SelectContact(Some(
                            contact.id.clone(),
                        ))));
                    }

                    if verified {
                        ui.badge("✓ Verified", p.success, p.pill_bg(p.success));
                    }
                    ui.spacer(1.0);
                    let addr_cnt = format!("{} addr", contact.addresses.len());
                    ui.mono_label(&addr_cnt, 10.5, p.text_dim);
                },
            );

            if let Some(addr) = primary_addr {
                ui.row(
                    Style::row()
                        .with_width(SizeSpec::Fill)
                        .with_gap(8.0)
                        .with_align(Align::Center),
                    |ui| {
                        if let Some(ref handle) = addr.handle {
                            ui.mono_label(handle, 11.5, p.primary);
                        }
                        ui.styled_label(&addr.check_words, FontFamily::Mono, 11.0, p.text_muted, true);
                    },
                );
            }

            if !contact.tags.is_empty() {
                ui.row(
                    Style::row()
                        .with_width(SizeSpec::Fill)
                        .with_gap(6.0)
                        .with_align(Align::Center),
                    |ui| {
                        for tag in contact.tags.iter().take(4) {
                            ui.badge(tag, p.text_muted, p.surface_sunken);
                        }
                    },
                );
            }
        },
    );
}

fn draw_contact_editor(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    let existing = state
        .contact_editor_id
        .as_deref()
        .and_then(|id| snap.contacts.iter().find(|c| c.id == id));
    let is_verified = existing
        .and_then(|c| c.addresses.first())
        .is_some_and(|a| a.verified);

    ui.card(card_style(p), |ui| {
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(8.0)
                .with_align(Align::Center),
            |ui| {
                let heading = if existing.is_some() {
                    "Contact Details"
                } else {
                    "New Local Contact"
                };
                ui.heading(heading, 15.5, p.text);
                ui.spacer(1.0);
                if is_verified {
                    ui.badge("✓ Check-Words Verified", p.success, p.pill_bg(p.success));
                } else if existing.is_some() {
                    ui.badge("Unverified", p.warning, p.pill_bg(p.warning));
                }
            },
        );

        ui.divider(p.border);

        ui.styled_label("Display Name", FontFamily::UiMedium, 12.0, p.text_muted, false);
        if ui
            .text_input(
                "contact_ed_name",
                &mut state.contact_ed_name,
                "e.g. Alice Mercer",
                input_style(p),
            )
            .changed
        {
            state.contact_editor_dirty = true;
        }

        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(12.0)
                .with_align(Align::Start),
            |ui| {
                ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(6.0), |ui| {
                    ui.styled_label("Handle (@handle.xcr)", FontFamily::UiMedium, 12.0, p.text_muted, false);
                    if ui
                        .text_input(
                            "contact_ed_handle",
                            &mut state.contact_ed_handle,
                            "@alice.xcr",
                            input_style(p),
                        )
                        .changed
                    {
                        state.contact_editor_dirty = true;
                    }
                });
                ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(6.0), |ui| {
                    ui.styled_label("Tags (comma separated)", FontFamily::UiMedium, 12.0, p.text_muted, false);
                    if ui
                        .text_input(
                            "contact_ed_tags",
                            &mut state.contact_ed_tags,
                            "trusted, peer",
                            input_style(p),
                        )
                        .changed
                    {
                        state.contact_editor_dirty = true;
                    }
                });
            },
        );

        ui.styled_label(
            "Primary Address (shielded URI or payable address)",
            FontFamily::UiMedium,
            12.0,
            p.text_muted,
            false,
        );
        if ui
            .text_input(
                "contact_ed_address",
                &mut state.contact_ed_address,
                "address/shielded:xcrpq1... or address:...",
                input_style(p),
            )
            .changed
        {
            state.contact_editor_dirty = true;
        }

        // Live deterministic 4-word Check-Words pill
        let live_addr = state.contact_ed_address.trim();
        let live_words = if live_addr.is_empty() {
            "Enter an address to derive deterministic 4-word Check-Words".to_owned()
        } else {
            check_words_for_address(live_addr)
        };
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
                ui.styled_label("4-Word Check-Words:", FontFamily::UiMedium, 12.0, p.text_muted, false);
                ui.styled_label(
                    &live_words,
                    FontFamily::Mono,
                    12.5,
                    if live_addr.is_empty() {
                        p.text_dim
                    } else {
                        p.primary
                    },
                    true,
                );
            },
        );

        ui.styled_label("Private Local Notes", FontFamily::UiMedium, 12.0, p.text_muted, false);
        if ui
            .text_input(
                "contact_ed_notes",
                &mut state.contact_ed_notes,
                "Verification details, role, or reminder (stored strictly locally)",
                input_style(p),
            )
            .changed
        {
            state.contact_editor_dirty = true;
        }

        // Primary action bar
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(8.0)
                .with_align(Align::Center),
            |ui| {
                if primary_button(ui, p, "contact_save_btn", "Save Contact").clicked
                    && !state.contact_ed_name.trim().is_empty()
                    && !state.contact_ed_address.trim().is_empty()
                {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let tags: Vec<String> = state
                        .contact_ed_tags
                        .split(',')
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .map(str::to_owned)
                        .collect();
                    let handle = {
                        let t = state.contact_ed_handle.trim();
                        (!t.is_empty()).then(|| t.to_owned())
                    };
                    let addr_clean = state.contact_ed_address.trim().to_owned();
                    let entry = AddressBookEntry {
                        id: state.contact_editor_id.clone().unwrap_or_default(),
                        display_name: state.contact_ed_name.trim().to_owned(),
                        notes: state.contact_ed_notes.trim().to_owned(),
                        tags,
                        addresses: vec![ContactAddress {
                            label: "Primary".to_owned(),
                            check_words: check_words_for_address(&addr_clean),
                            address: addr_clean,
                            handle,
                            tofu_pinned: true,
                            verified: is_verified,
                            last_used_unix_secs: existing
                                .and_then(|c| c.addresses.first())
                                .and_then(|a| a.last_used_unix_secs),
                        }],
                        created_unix_secs: existing.map_or(now, |c| c.created_unix_secs),
                        updated_unix_secs: now,
                    };
                    state.contact_editor_dirty = false;
                    actions.push(UiAction::Command(DesktopCommand::UpsertContact(entry)));
                }

                if let Some(ref cid) = state.contact_editor_id
                    && !state.contact_ed_address.trim().is_empty()
                    && secondary_button(ui, p, "contact_verify_btn", "Verify ✓").clicked
                {
                    actions.push(UiAction::Command(DesktopCommand::MarkContactVerified {
                        contact_id: cid.clone(),
                        address: state.contact_ed_address.trim().to_owned(),
                    }));
                }

                if !state.contact_ed_address.trim().is_empty()
                    && secondary_button(ui, p, "contact_send_to_btn", "Send to Contact →").clicked
                {
                    state.send_recipient = state.contact_ed_address.trim().to_owned();
                    state.wallet_sub_tab = WalletSubTab::Send;
                    actions.push(UiAction::Command(DesktopCommand::CheckSendRecipient {
                        recipient: state.send_recipient.clone(),
                    }));
                    actions.push(UiAction::Command(DesktopCommand::SetWalletTab(
                        WalletTab::Send,
                    )));
                    actions.push(UiAction::Navigate(NavPage::Wallet));
                }

                ui.spacer(1.0);

                if let Some(ref cid) = state.contact_editor_id
                    && danger_button(ui, p, "contact_delete_btn", "Delete").clicked
                {
                    let to_delete = cid.clone();
                    clear_contact_editor(state);
                    actions.push(UiAction::Command(DesktopCommand::DeleteContact(to_delete)));
                }
            },
        );
    });

    // Local Encrypted Backup card
    ui.card(card_style(p), |ui| {
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(10.0)
                .with_align(Align::Center),
            |ui| {
                ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(2.0), |ui| {
                    ui.heading("Local Backup & Portability", 14.5, p.text);
                    let sub = existing.map_or_else(
                        || "Export or restore your local encrypted contacts without any cloud sync.".to_owned(),
                        |e| format!(
                            "Selected: {} ({})",
                            e.display_name,
                            e.addresses
                                .first()
                                .map_or("—".to_owned(), |a| abbreviate_middle(&a.address, 14, 8))
                        ),
                    );
                    ui.styled_label(&sub, FontFamily::UiRegular, 11.5, p.text_muted, true);
                });
                if secondary_button(ui, p, "contacts_export_btn", "Export Encrypted Backup")
                    .clicked
                {
                    actions.push(UiAction::OpenModal(ActiveModal::ExportImportContacts {
                        is_import: false,
                    }));
                }
                if secondary_button(ui, p, "contacts_import_btn", "Import Encrypted Backup")
                    .clicked
                {
                    actions.push(UiAction::OpenModal(ActiveModal::ExportImportContacts {
                        is_import: true,
                    }));
                }
            },
        );
    });
}

fn load_contact_into_editor(state: &mut UiLocalState, entry: &AddressBookEntry) {
    state.contact_editor_id = Some(entry.id.clone());
    state.contact_ed_name = entry.display_name.clone();
    state.contact_ed_notes = entry.notes.clone();
    state.contact_ed_tags = entry.tags.join(", ");
    if let Some(first) = entry.addresses.first() {
        state.contact_ed_address = first.address.clone();
        state.contact_ed_handle = first.handle.clone().unwrap_or_default();
    } else {
        state.contact_ed_address.clear();
        state.contact_ed_handle.clear();
    }
    state.contact_editor_dirty = false;
}

fn clear_contact_editor(state: &mut UiLocalState) {
    state.contact_editor_id = None;
    state.contact_ed_name.clear();
    state.contact_ed_notes.clear();
    state.contact_ed_tags.clear();
    state.contact_ed_address.clear();
    state.contact_ed_handle.clear();
    state.contact_editor_dirty = false;
}

fn matches_contact_query(entry: &AddressBookEntry, q: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    entry.display_name.to_ascii_lowercase().contains(q)
        || entry.notes.to_ascii_lowercase().contains(q)
        || entry
            .tags
            .iter()
            .any(|t| t.to_ascii_lowercase().contains(q))
        || entry.addresses.iter().any(|a| {
            a.address.to_ascii_lowercase().contains(q)
                || a.check_words.to_ascii_lowercase().contains(q)
                || a.handle
                    .as_deref()
                    .is_some_and(|h| h.to_ascii_lowercase().contains(q))
        })
}
