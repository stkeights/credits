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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Private balance screen (`Pay › Private balance` and `Home › Holdings`): private deposits,
//! private spends, withdrawals to a public account, viewing keys (`FVK` / `IVK`), and
//! Proof of Innocence (clean-funds proofs).

use egui::{RichText, Ui};
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::{QrCode, parse_decimal_xcr};
use xcr_ui::{Banner, Button, Card, Icon, TextRole, Weight};

use super::Review;
use super::theme::{CAPTION, Palette};
use super::widgets;
use crate::core::controller::private_pool::PrivatePoolCommand;
use crate::core::{Command, Controller, Snapshot, format_xcr_bits, plain_xcr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    Overview,
    Spend,
    ViewingKeys,
    Innocence,
}

const SECTIONS: &[(Section, &str)] = &[
    (Section::Overview, "Balance"),
    (Section::Spend, "Spend"),
    (Section::ViewingKeys, "Viewing keys"),
    (Section::Innocence, "Clean-funds proof"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    SpendTo,
    UnshieldTo,
    InnocentTo,
    CleanSetHex,
    AcceptPaymentHex,
    AcceptRootsCsv,
}

#[derive(Default)]
pub struct State {
    pub(super) section: Section,
    pub(super) paste: Option<PasteField>,
    deposit_amount: String,
    spend_to: String,
    spend_amount: String,
    spend_memo: String,
    unshield_to: String,
    unshield_amount: String,
    show_address_qr: bool,
    reveal_fvk: bool,
    reveal_ivk: bool,
    innocent_to: String,
    innocent_amount: String,
    innocent_memo: String,
    clean_set_hex: String,
    accept_payment_hex: String,
    accept_roots_csv: String,
}

impl State {
    pub(super) fn scrub_secrets(&mut self) {
        self.reveal_fvk = false;
        self.reveal_ivk = false;
        self.show_address_qr = false;
        super::backup::scrub_string(&mut self.clean_set_hex);
        super::backup::scrub_string(&mut self.accept_payment_hex);
    }

    pub(super) fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match field {
            PasteField::SpendTo => self.spend_to = t,
            PasteField::UnshieldTo => self.unshield_to = t,
            PasteField::InnocentTo => self.innocent_to = t,
            PasteField::CleanSetHex => self.clean_set_hex = t,
            PasteField::AcceptPaymentHex => self.accept_payment_hex = t,
            PasteField::AcceptRootsCsv => self.accept_roots_csv = t,
        }
    }
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let busy = snap.busy.is_some();
    let pv = &snap.private_pool;
    let mut review = None;

    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
        ui.horizontal(|ui| {
            ui.label(
                Icon::Security
                    .text(20.0, xcr_ui::IconStyle::Regular)
                    .color(pal.primary),
            );
            widgets::label(ui, pal, "Private balance");
        });
        ui.label(
            TextRole::Display
                .text(snap.show(pv.balance))
                .font(egui::FontId::new(32.0, Weight::Semibold.family()))
                .color(pal.text),
        );
        let status = if pv.synced {
            format!("{} private note(s) synced", pv.note_count)
        } else {
            String::from("Tap Refresh to scan private notes from the network")
        };
        widgets::note(ui, pal, &status);
        ui.horizontal_wrapped(|ui| {
            let refresh = Button::secondary("Refresh balance")
                .icon(Icon::Refresh)
                .compact()
                .blocked(busy.then_some("Please wait…"))
                .show(ui, &theme);
            if refresh.clicked() {
                ctrl.send(Command::PrivatePool(PrivatePoolCommand::Refresh));
            }
            if pv.note_count > 4 {
                let merge = Button::secondary("Consolidate notes")
                    .icon(Icon::Bundle)
                    .compact()
                    .blocked(busy.then_some("Please wait…"))
                    .show(ui, &theme);
                if merge.clicked() {
                    review = Some(
                        Review::new(
                            "Consolidate private notes",
                            "Consolidate",
                            Command::PrivatePool(PrivatePoolCommand::Consolidate),
                        )
                        .summary(format!(
                            "Combine your {} private notes into fewer notes for faster private payments.",
                            pv.note_count
                        ))
                        .line("Network fee", format_xcr_bits(MIN_BASE_FEE_BITS, false)),
                    );
                }
            }
        });
    });

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(xcr_ui::space::XS, xcr_ui::space::XS);
        for &(sec, lbl) in SECTIONS {
            if widgets::chip(ui, pal, lbl, st.section == sec).clicked() {
                st.section = sec;
            }
        }
    });

    match st.section {
        Section::Overview => {
            if let Some(r) = overview(ui, pal, snap, st, busy) {
                review = Some(r);
            }
        }
        Section::Spend => {
            if let Some(r) = spend_and_withdraw(ui, pal, snap, st, busy) {
                review = Some(r);
            }
        }
        Section::ViewingKeys => viewing_keys(ui, pal, snap, st),
        Section::Innocence => {
            if let Some(r) = innocence(ui, pal, snap, st, busy) {
                review = Some(r);
            }
        }
    }
    review
}

fn overview(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    busy: bool,
) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let mut review = None;
    let pv = &snap.private_pool;

    let _ = Card::new()
        .title("Move XCR into private balance")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Deposits move XCR from your public account into private notes protected by zero-knowledge proofs.",
            );
            let fee_amt = Amount::from_bits(MIN_BASE_FEE_BITS);
            let max_dep = snap
                .available()
                .checked_sub(fee_amt)
                .unwrap_or(Amount::ZERO);
            let available = format!("Spendable: {}", snap.show(snap.available()));
            let dep = parse_decimal_xcr(st.deposit_amount.trim()).filter(|a| !a.is_zero());
            let over = dep.is_some_and(|a| a.saturating_add(fee_amt) > snap.available());
            let (_, max_clicked) = widgets::amount_full(
                ui,
                pal,
                "Amount",
                &mut st.deposit_amount,
                "XCR",
                &available,
                over.then_some("More than your spendable balance"),
                true,
            );
            if max_clicked {
                st.deposit_amount = plain_xcr(max_dep.bits());
            }
            let dep = parse_decimal_xcr(st.deposit_amount.trim()).filter(|a| !a.is_zero());
            let (label, can) = if dep.is_none() {
                ("Enter an amount", false)
            } else if dep.is_some_and(|a| a.saturating_add(fee_amt) > snap.available()) {
                ("Not enough spendable XCR", false)
            } else if busy {
                ("Please wait…", false)
            } else {
                ("Review private deposit", true)
            };
            if widgets::primary(ui, pal, label, can).clicked()
                && let Some(amount) = dep
            {
                let amt_str = format_xcr_bits(amount.bits(), false);
                review = Some(
                    Review::new(
                        "Move into private balance",
                        "Deposit privately",
                        Command::PrivatePool(PrivatePoolCommand::Deposit { amount }),
                    )
                    .hero(amt_str.clone())
                    .summary(format!(
                        "Move {amt_str} from your public account into your private balance."
                    ))
                    .line("Network fee", format_xcr_bits(fee_amt.bits(), false))
                    .total(
                        "Total debit",
                        format_xcr_bits(amount.saturating_add(fee_amt).bits(), false),
                    ),
                );
                st.deposit_amount.clear();
            }
        });

    if !pv.private_address.is_empty() {
        let _ = Card::new()
            .title("Your private receive address")
            .show(ui, &theme, |ui| {
                ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                let preview: String = pv.private_address.chars().take(44).collect();
                ui.label(
                    RichText::new(format!("{preview}…"))
                        .size(CAPTION)
                        .monospace()
                        .color(pal.text),
                );
                ui.horizontal_wrapped(|ui| {
                    let uri = pv.private_address.clone();
                    if widgets::pill_icon(ui, pal, Icon::Copy, "Copy address").clicked() {
                        ui.ctx().copy_text(uri);
                    }
                    let qr_lbl = if st.show_address_qr {
                        "Hide QR"
                    } else {
                        "Show QR"
                    };
                    if widgets::pill(ui, pal, qr_lbl).clicked() {
                        st.show_address_qr = !st.show_address_qr;
                    }
                });
                if st.show_address_qr {
                    let code = QrCode::encode_str(&pv.private_address).ok();
                    widgets::qr(ui, code.as_ref(), 200.0, pal.border);
                }
            });
    }
    review
}

fn spend_and_withdraw(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    busy: bool,
) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let pv = &snap.private_pool;
    let mut review = None;

    let _ = Card::new().title("Private spend").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        let (_, pasted) = widgets::field_with_action(
            ui,
            pal,
            "Recipient private address",
            &mut st.spend_to,
            "address/shielded:…",
            Some("Paste"),
        );
        if pasted {
            st.paste = Some(PasteField::SpendTo);
        }
        let avail = format!("Private balance: {}", snap.show(pv.balance));
        let amt = parse_decimal_xcr(st.spend_amount.trim()).filter(|a| !a.is_zero());
        let over = amt.is_some_and(|a| a > pv.balance);
        widgets::amount_full(
            ui,
            pal,
            "Amount",
            &mut st.spend_amount,
            "XCR",
            &avail,
            over.then_some("More than your private balance"),
            false,
        );
        widgets::field(
            ui,
            pal,
            "Private note (optional)",
            &mut st.spend_memo,
            "Encrypted for recipient only",
        );
        let amt = parse_decimal_xcr(st.spend_amount.trim()).filter(|a| !a.is_zero());
        let to_ok = !st.spend_to.trim().is_empty();
        let (label, can) = if !to_ok {
            ("Enter a private address", false)
        } else if amt.is_none() {
            ("Enter an amount", false)
        } else if amt.is_some_and(|a| a > pv.balance) {
            ("Not enough private balance", false)
        } else if busy {
            ("Please wait…", false)
        } else {
            ("Review private spend", true)
        };
        if widgets::primary(ui, pal, label, can).clicked()
            && let Some(amount) = amt
        {
            let to = std::mem::take(&mut st.spend_to);
            let memo = std::mem::take(&mut st.spend_memo);
            let amt_str = format_xcr_bits(amount.bits(), false);
            review = Some(
                Review::new(
                    "Private payment",
                    "Send privately",
                    Command::PrivatePool(PrivatePoolCommand::PrivateSpend {
                        to: to.clone(),
                        amount,
                        memo,
                    }),
                )
                .hero(amt_str.clone())
                .summary(format!(
                    "Send {amt_str} privately with a zero-knowledge proof."
                ))
                .address("Private recipient", to)
                .total("Amount", amt_str),
            );
            st.spend_amount.clear();
        }
    });

    let _ = Card::new()
        .title("Move to public account")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            let (_, pasted) = widgets::field_with_action(
                ui,
                pal,
                "Public destination (blank = this wallet)",
                &mut st.unshield_to,
                "Leave blank for your own account",
                Some("Paste"),
            );
            if pasted {
                st.paste = Some(PasteField::UnshieldTo);
            }
            let avail = format!("Private balance: {}", snap.show(pv.balance));
            let amt = parse_decimal_xcr(st.unshield_amount.trim()).filter(|a| !a.is_zero());
            let over = amt.is_some_and(|a| a > pv.balance);
            widgets::amount_full(
                ui,
                pal,
                "Amount",
                &mut st.unshield_amount,
                "XCR",
                &avail,
                over.then_some("More than your private balance"),
                false,
            );
            let amt = parse_decimal_xcr(st.unshield_amount.trim()).filter(|a| !a.is_zero());
            let (label, can) = if amt.is_none() {
                ("Enter an amount", false)
            } else if amt.is_some_and(|a| a > pv.balance) {
                ("Not enough private balance", false)
            } else if busy {
                ("Please wait…", false)
            } else {
                ("Review withdrawal to public", true)
            };
            if Button::secondary(label)
                .icon(Icon::Send)
                .blocked((!can).then_some(label))
                .full_width()
                .show(ui, &theme)
                .clicked()
                && let Some(amount) = amt
            {
                let to = std::mem::take(&mut st.unshield_to);
                let dest_label = if to.trim().is_empty() {
                    String::from("This wallet")
                } else {
                    to.trim().to_owned()
                };
                let amt_str = format_xcr_bits(amount.bits(), false);
                review = Some(
                    Review::new(
                        "Move to public account",
                        "Withdraw to public",
                        Command::PrivatePool(PrivatePoolCommand::Unshield { to, amount }),
                    )
                    .hero(amt_str.clone())
                    .summary(format!(
                        "Withdraw {amt_str} from your private balance to a public account."
                    ))
                    .line("Destination", dest_label)
                    .total("Amount", amt_str),
                );
                st.unshield_amount.clear();
            }
        });
    review
}

fn viewing_keys(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) {
    let theme = widgets::th(ui, pal);
    let pv = &snap.private_pool;

    let _ = Banner::info("Read-only audit keys")
        .message(
            "Viewing keys let an auditor, accountant, or tax tool inspect your private activity \
             without any ability to spend your funds.",
        )
        .show(ui, &theme);

    let _ = Card::new()
        .title("Full viewing key (FVK)")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Reveals both incoming and outgoing private payments. Share only with someone you trust to see your full private history.",
            );
            let lbl = if st.reveal_fvk { "Hide FVK" } else { "Show FVK" };
            if Button::secondary(lbl)
                .icon(if st.reveal_fvk { Icon::Hide } else { Icon::Key })
                .full_width()
                .show(ui, &theme)
                .clicked()
            {
                st.reveal_fvk = !st.reveal_fvk;
            }
            if st.reveal_fvk && !pv.fvk_uri.is_empty() {
                pal.well().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(
                            RichText::new(&pv.fvk_uri)
                                .size(CAPTION)
                                .monospace()
                                .color(pal.text),
                        )
                        .wrap(),
                    );
                });
                let fvk = pv.fvk_uri.clone();
                if widgets::pill_icon(ui, pal, Icon::Copy, "Copy FVK").clicked() {
                    ui.ctx().copy_text(fvk);
                }
            }
        });

    let _ = Card::new()
        .title("Incoming viewing key (IVK)")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Reveals incoming private payments only, without showing outgoing spends.",
            );
            let lbl = if st.reveal_ivk {
                "Hide IVK"
            } else {
                "Show IVK"
            };
            if Button::secondary(lbl)
                .icon(if st.reveal_ivk { Icon::Hide } else { Icon::Key })
                .full_width()
                .show(ui, &theme)
                .clicked()
            {
                st.reveal_ivk = !st.reveal_ivk;
            }
            if st.reveal_ivk && !pv.ivk_uri.is_empty() {
                pal.well().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(
                            RichText::new(&pv.ivk_uri)
                                .size(CAPTION)
                                .monospace()
                                .color(pal.text),
                        )
                        .wrap(),
                    );
                });
                let ivk = pv.ivk_uri.clone();
                if widgets::pill_icon(ui, pal, Icon::Copy, "Copy IVK").clicked() {
                    ui.ctx().copy_text(ivk);
                }
            }
        });
}

fn innocence(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    busy: bool,
) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let pv = &snap.private_pool;
    let mut review = None;

    let _ = Card::new()
        .title("Prove clean funds (sender)")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Proves in zero knowledge that your private payment comes from an approved clean-deposit set without revealing which deposit is yours.",
            );
            let (_, p1) = widgets::field_with_action(
                ui,
                pal,
                "Recipient private address",
                &mut st.innocent_to,
                "address/shielded:…",
                Some("Paste"),
            );
            if p1 {
                st.paste = Some(PasteField::InnocentTo);
            }
            let avail = format!("Private balance: {}", snap.show(pv.balance));
            widgets::amount_full(
                ui,
                pal,
                "Amount",
                &mut st.innocent_amount,
                "XCR",
                &avail,
                None,
                false,
            );
            widgets::field(
                ui,
                pal,
                "Private note (optional)",
                &mut st.innocent_memo,
                "Optional memo",
            );
            let (_, p2) = widgets::field_with_action(
                ui,
                pal,
                "Clean-deposit set (hex)",
                &mut st.clean_set_hex,
                "Hex clean-set bytes",
                Some("Paste"),
            );
            if p2 {
                st.paste = Some(PasteField::CleanSetHex);
            }
            let amt = parse_decimal_xcr(st.innocent_amount.trim()).filter(|a| !a.is_zero());
            let ready = !st.innocent_to.trim().is_empty()
                && amt.is_some()
                && !st.clean_set_hex.trim().is_empty()
                && !busy;
            if widgets::primary(ui, pal, "Review clean-funds proof", ready).clicked()
                && let Some(amount) = amt
            {
                let to = st.innocent_to.trim().to_owned();
                let amt_str = format_xcr_bits(amount.bits(), false);
                review = Some(
                    Review::new(
                        "Build proof of clean funds",
                        "Build proof",
                        Command::PrivatePool(PrivatePoolCommand::BuildInnocentPayment {
                            to: to.clone(),
                            amount,
                            memo: st.innocent_memo.trim().to_owned(),
                            clean_set_hex: st.clean_set_hex.trim().to_owned(),
                        }),
                    )
                    .hero(amt_str.clone())
                    .summary(format!(
                        "Prove and build a {amt_str} private payment against the supplied clean-deposit set."
                    ))
                    .address("Recipient", to)
                    .total("Amount", amt_str),
                );
            }
            if !pv.last_proof_hex.is_empty() {
                widgets::ok_line(ui, pal, "Proof ready to share with the recipient.");
                let proof = pv.last_proof_hex.clone();
                if widgets::pill_icon(ui, pal, Icon::Copy, "Copy proof").clicked() {
                    ui.ctx().copy_text(proof);
                }
            }
        });

    let _ = Card::new()
        .title("Verify & accept clean funds (recipient)")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            let (_, p1) = widgets::field_with_action(
                ui,
                pal,
                "Incoming proof (hex)",
                &mut st.accept_payment_hex,
                "Paste payment proof hex",
                Some("Paste"),
            );
            if p1 {
                st.paste = Some(PasteField::AcceptPaymentHex);
            }
            let (_, p2) = widgets::field_with_action(
                ui,
                pal,
                "Accepted clean-set root(s)",
                &mut st.accept_roots_csv,
                "64-hex root(s), comma-separated",
                Some("Paste"),
            );
            if p2 {
                st.paste = Some(PasteField::AcceptRootsCsv);
            }
            let ready = !st.accept_payment_hex.trim().is_empty()
                && !st.accept_roots_csv.trim().is_empty()
                && !busy;
            if Button::secondary("Review & accept payment")
                .icon(Icon::Check)
                .blocked((!ready).then_some("Enter proof and accepted root"))
                .full_width()
                .show(ui, &theme)
                .clicked()
            {
                review = Some(
                    Review::new(
                        "Verify & accept clean funds",
                        "Verify & accept",
                        Command::PrivatePool(PrivatePoolCommand::AcceptInnocentPayment {
                            payment_hex: st.accept_payment_hex.trim().to_owned(),
                            accepted_roots_csv: st.accept_roots_csv.trim().to_owned(),
                        }),
                    )
                    .summary(
                        "Verify the zero-knowledge proof of innocence locally and submit the payment if valid.",
                    ),
                );
            }
            if let Some(summary) = &pv.last_accepted_summary {
                widgets::ok_line(ui, pal, summary);
            }
        });
    review
}
