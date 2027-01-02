// SPDX-License-Identifier: AGPL-3.0-only
//! Backdrop-dimmed centered modal overlays for wallet creation, 24-word/Century recovery,
//! watch-only import, and local-only encrypted Address Book backup/import.

use std::path::PathBuf;

use xcr_mia_gpu::Color;
use xcr_mia_ui::{Align, Edges, FontFamily, Justify, SizeSpec, Style, Ui};

use crate::domain::state::DesktopCommand;
use crate::ui::theme::{Palette, input_style, primary_button, secondary_button};
use crate::ui::{
    ActiveModal, UiAction, UiLocalState, take_secret_passphrase, wipe_secret_buffer,
};

/// Draws the currently active modal dialog centered inside the viewport.
pub fn draw_modal(
    ui: &mut Ui<'_>,
    p: Palette,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    let Some(modal) = state.modal else {
        return;
    };

    ui.col(
        Style::col()
            .with_fill()
            .with_align(Align::Center)
            .with_justify(Justify::Center)
            .with_padding(Edges::all(24.0)),
        |ui| {
            ui.card(
                Style::col()
                    .with_width(SizeSpec::Px(520.0))
                    .with_bg(p.surface_raised)
                    .with_border(p.border_strong, 1.0)
                    .with_radius(14.0)
                    .with_padding(Edges::all(22.0))
                    .with_gap(14.0)
                    .with_align(Align::Stretch),
                |ui| match modal {
                    ActiveModal::CreateWallet => draw_create_wallet(ui, p, state, actions),
                    ActiveModal::RecoverWallet => draw_recover_wallet(ui, p, state, actions),
                    ActiveModal::ImportWatchOnly => draw_import_watch_only(ui, p, state, actions),
                    ActiveModal::ExportImportContacts { is_import } => {
                        draw_contacts_transfer(ui, p, state, is_import, actions)
                    }
                },
            );
        },
    );
}

fn modal_header(
    ui: &mut Ui<'_>,
    p: Palette,
    title: &str,
    subtitle: &str,
    actions: &mut Vec<UiAction>,
) {
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(10.0)
            .with_align(Align::Center),
        |ui| {
            ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(2.0), |ui| {
                ui.heading(title, 17.0, p.text);
                ui.styled_label(subtitle, FontFamily::UiRegular, 12.0, p.text_muted, true);
            });
            if ui
                .icon_button(
                    "modal_close_x",
                    "✕",
                    Color::TRANSPARENT,
                    p.nav_hover_bg(),
                    p.text_muted,
                    28.0,
                )
                .clicked
            {
                actions.push(UiAction::CloseModal);
            }
        },
    );
    ui.divider(p.border);
}

fn draw_create_wallet(
    ui: &mut Ui<'_>,
    p: Palette,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    modal_header(
        ui,
        p,
        "Create New Wallet",
        "Generates an Argon2id + XChaCha20-Poly1305 encrypted vault with a 24-word recovery phrase.",
        actions,
    );

    ui.styled_label("Wallet Name", FontFamily::UiMedium, 12.0, p.text_muted, false);
    let _ = ui.text_input(
        "modal_create_name",
        &mut state.modal_name,
        "e.g. Savings or Everyday",
        input_style(p),
    );

    ui.styled_label("Optional @handle.xcr", FontFamily::UiMedium, 12.0, p.text_muted, false);
    let _ = ui.text_input(
        "modal_create_handle",
        &mut state.modal_handle,
        "@name.xcr (optional)",
        input_style(p),
    );

    ui.styled_label("Vault Passphrase", FontFamily::UiMedium, 12.0, p.text_muted, false);
    let _ = ui.secret_input(
        "modal_create_pass",
        &mut state.modal_pass,
        "Strong passphrase or PIN",
        input_style(p),
    );

    ui.styled_label("Confirm Passphrase", FontFamily::UiMedium, 12.0, p.text_muted, false);
    let confirm_resp = ui.secret_input(
        "modal_create_confirm",
        &mut state.modal_pass_confirm,
        "Re-enter passphrase",
        input_style(p),
    );

    if let Some(ref err) = state.modal_error {
        ui.wrapped_label(err, FontFamily::UiMedium, 12.0, p.danger);
    }

    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(10.0)
            .with_justify(Justify::End),
        |ui| {
            if secondary_button(ui, p, "modal_cancel_btn", "Cancel").clicked {
                actions.push(UiAction::CloseModal);
            }
            if primary_button(ui, p, "modal_submit_create", "Create Vault").clicked
                || confirm_resp.submitted
            {
                if state.modal_pass.is_empty() {
                    state.modal_error = Some("Passphrase cannot be empty.".to_owned());
                } else if state.modal_pass != state.modal_pass_confirm {
                    state.modal_error = Some("Passphrases do not match.".to_owned());
                } else {
                    let name = if state.modal_name.trim().is_empty() {
                        "default".to_owned()
                    } else {
                        state.modal_name.trim().to_owned()
                    };
                    let handle = {
                        let t = state.modal_handle.trim();
                        (!t.is_empty()).then(|| t.to_owned())
                    };
                    let pass = take_secret_passphrase(&mut state.modal_pass);
                    wipe_secret_buffer(&mut state.modal_pass_confirm);
                    actions.push(UiAction::Command(DesktopCommand::CreateWallet {
                        name,
                        handle,
                        passphrase: pass,
                    }));
                    actions.push(UiAction::CloseModal);
                }
            }
        },
    );
}

fn draw_recover_wallet(
    ui: &mut Ui<'_>,
    p: Palette,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    modal_header(
        ui,
        p,
        "Recover from Phrase or Century Plate",
        "Restores keys strictly locally in RAM and seals them under a new local vault passphrase.",
        actions,
    );

    ui.styled_label("Wallet Profile Name", FontFamily::UiMedium, 12.0, p.text_muted, false);
    let _ = ui.text_input(
        "modal_recover_name",
        &mut state.modal_name,
        "e.g. default or restored",
        input_style(p),
    );

    ui.styled_label(
        "24-Word Recovery Phrase or Century Plate",
        FontFamily::UiMedium,
        12.0,
        p.text_muted,
        false,
    );
    let _ = ui.secret_input(
        "modal_recover_words",
        &mut state.modal_recovery_input,
        "Enter 24 words separated by spaces (masked)",
        input_style(p),
    );

    ui.styled_label("New Local Passphrase", FontFamily::UiMedium, 12.0, p.text_muted, false);
    let pass_resp = ui.secret_input(
        "modal_recover_pass",
        &mut state.modal_pass,
        "Passphrase to seal restored wallet",
        input_style(p),
    );

    if let Some(ref err) = state.modal_error {
        ui.wrapped_label(err, FontFamily::UiMedium, 12.0, p.danger);
    }

    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(10.0)
            .with_justify(Justify::End),
        |ui| {
            if secondary_button(ui, p, "modal_cancel_btn", "Cancel").clicked {
                actions.push(UiAction::CloseModal);
            }
            if primary_button(ui, p, "modal_submit_recover", "Restore Wallet").clicked
                || pass_resp.submitted
            {
                if state.modal_recovery_input.trim().is_empty() {
                    state.modal_error =
                        Some("Enter your 24 recovery words or Century plate code.".to_owned());
                } else if state.modal_pass.is_empty() {
                    state.modal_error = Some("Enter a new passphrase for the local vault.".to_owned());
                } else {
                    let name = if state.modal_name.trim().is_empty() {
                        "default".to_owned()
                    } else {
                        state.modal_name.trim().to_owned()
                    };
                    let words = take_secret_passphrase(&mut state.modal_recovery_input);
                    let pass = take_secret_passphrase(&mut state.modal_pass);
                    actions.push(UiAction::Command(DesktopCommand::RecoverWallet {
                        name,
                        recovery_words: words,
                        passphrase: pass,
                    }));
                    actions.push(UiAction::CloseModal);
                }
            }
        },
    );
}

fn draw_import_watch_only(
    ui: &mut Ui<'_>,
    p: Palette,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    modal_header(
        ui,
        p,
        "Import Watch-Only Descriptor",
        "Monitor balances and incoming payments with zero spending keys on this machine.",
        actions,
    );

    ui.styled_label("Label", FontFamily::UiMedium, 12.0, p.text_muted, false);
    let _ = ui.text_input(
        "modal_watch_name",
        &mut state.modal_name,
        "e.g. Cold Treasury",
        input_style(p),
    );

    ui.styled_label(
        "Watch-Only URI or Public Address",
        FontFamily::UiMedium,
        12.0,
        p.text_muted,
        false,
    );
    let uri_resp = ui.text_input(
        "modal_watch_uri",
        &mut state.modal_watch_uri,
        "xcrwatch1... or address:...",
        input_style(p),
    );

    if let Some(ref err) = state.modal_error {
        ui.wrapped_label(err, FontFamily::UiMedium, 12.0, p.danger);
    }

    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(10.0)
            .with_justify(Justify::End),
        |ui| {
            if secondary_button(ui, p, "modal_cancel_btn", "Cancel").clicked {
                actions.push(UiAction::CloseModal);
            }
            if primary_button(ui, p, "modal_submit_watch", "Import Watch-Only").clicked
                || uri_resp.submitted
            {
                if state.modal_watch_uri.trim().is_empty() {
                    state.modal_error = Some("Paste a watch-only URI or address.".to_owned());
                } else {
                    let name = if state.modal_name.trim().is_empty() {
                        "watch-vault".to_owned()
                    } else {
                        state.modal_name.trim().to_owned()
                    };
                    let uri = state.modal_watch_uri.trim().to_owned();
                    actions.push(UiAction::Command(DesktopCommand::ImportWatchOnlyUri {
                        name,
                        uri,
                    }));
                    actions.push(UiAction::CloseModal);
                }
            }
        },
    );
}

fn draw_contacts_transfer(
    ui: &mut Ui<'_>,
    p: Palette,
    state: &mut UiLocalState,
    is_import: bool,
    actions: &mut Vec<UiAction>,
) {
    let title = if is_import {
        "Import Local Contacts Backup"
    } else {
        "Export Local Contacts Backup"
    };
    let subtitle = if is_import {
        "Reads a strictly local backup file from disk — zero network traffic."
    } else {
        "Writes a local owner-only backup of your private Address Book to disk."
    };
    modal_header(ui, p, title, subtitle, actions);

    ui.styled_label("Local File Path", FontFamily::UiMedium, 12.0, p.text_muted, false);
    let path_resp = ui.text_input(
        "modal_contacts_path",
        &mut state.modal_contacts_path,
        "e.g. C:\\Users\\you\\Documents\\credits-contacts.json",
        input_style(p),
    );

    ui.wrapped_label(
        "Your live contacts remain sealed inside <wallet>.contacts.xcr using XCRWFL02 XChaCha20-Poly1305 AEAD.",
        FontFamily::UiRegular,
        11.5,
        p.text_dim,
    );

    if let Some(ref err) = state.modal_error {
        ui.wrapped_label(err, FontFamily::UiMedium, 12.0, p.danger);
    }

    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(10.0)
            .with_justify(Justify::End),
        |ui| {
            if secondary_button(ui, p, "modal_cancel_btn", "Cancel").clicked {
                actions.push(UiAction::CloseModal);
            }
            let btn_label = if is_import {
                "Close"
            } else {
                "Export Local File"
            };
            if primary_button(ui, p, "modal_submit_contacts_io", btn_label).clicked
                || path_resp.submitted
            {
                let trimmed = state.modal_contacts_path.trim();
                if is_import {
                    if trimmed.is_empty() {
                        state.modal_error =
                            Some("Provide the path to a local .contacts.xcr file.".to_owned());
                    } else {
                        state.modal_error = Some(
                            "Copy a sealed .contacts.xcr sidecar beside your wallet file and unlock to restore."
                                .to_owned(),
                        );
                    }
                } else if trimmed.is_empty() {
                    state.modal_error = Some("Enter a destination file path.".to_owned());
                } else {
                    actions.push(UiAction::Command(DesktopCommand::ExportAddressBookJson {
                        target_path: PathBuf::from(trimmed),
                    }));
                    actions.push(UiAction::CloseModal);
                }
            }
        },
    );
}
