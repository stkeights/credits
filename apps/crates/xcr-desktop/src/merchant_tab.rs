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

//! "Receipts, refunds and reserves" on the Send & Receive tab: pay a shop or exchange with an
//! encrypted receipt (travel-rule details and a one-time return address included when wanted),
//! take customers' receipts and refund them privately, and check an exchange's proof of
//! reserves.
//!
//! The wallet logic is shared with Credits Mobile, `xcr-cli` and `xcr-gateway`
//! (`xcr_wallet::merchant`). Anything that moves money goes through [`review`] first.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{self, RichText};
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::payment_receipts::{
    NATIONAL_ID_TYPES, RECEIPT_PREFIX, TravelRuleData, TravelRuleParty,
};
use xcr_sdk::reserves::{RESERVES_ENTRY_PREFIX, RESERVES_REPORT_PREFIX};
use xcr_sdk::{format_utc_minute, parse_decimal_xcr};
use xcr_wallet::merchant::{MerchantAction, MerchantCtx, ReceiptLink, read_receipt_link, run};

use crate::backend::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, UserCommand, mutate_state, read_state, set_toast,
};
use crate::kit;
use crate::review::{self, Review};
use crate::theme_qr::{ThemePalette, primary_button};

/// Input boxes on the receipts, refunds and reserves cards.
#[derive(Default)]
pub struct MerchantUi {
    loaded_for: Option<(Address, ActiveNetworkMode)>,
    open_next: Option<&'static str>,
    pay_to: String,
    pay_amount: String,
    pay_memo: String,
    /// On by default: a receipt with a return address lets the shop refund privately.
    no_return_address: bool,
    travel_rule: bool,
    /// The sender's details, filled from the saved profile when it loads.
    me: TravelRuleParty,
    me_loaded: bool,
    /// The recipient's account at the exchange and their customer number there.
    their_account: String,
    their_customer_id: String,
    /// Sending to someone else's exchange account (not the sender's own).
    someone_else: bool,
    their_family: String,
    their_given: String,
    exchange_name: String,
    accept_code: String,
    refund_amounts: Vec<(Hash32, String)>,
    reserves_source: String,
    reserves_entry: String,
    /// Typed by the customer, never filled in from the entry: the check is only worth
    /// something if these come from the customer's own records.
    reserves_customer_id: String,
    reserves_balance: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn network_label(mode: ActiveNetworkMode) -> &'static str {
    match mode {
        ActiveNetworkMode::PracticeTestnet => "practice",
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
    }
}

fn send(cmd_tx: &Sender<UserCommand>, action: MerchantAction) {
    let _ = cmd_tx.send(UserCommand::Merchant(action));
}

/// Runs an action on the backend thread and shows the outcome.
pub(crate) fn handle(
    action: MerchantAction,
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<crate::backend::UnlockedSeed>>>,
    node: SocketAddr,
) {
    let seed = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes());
    let snap = read_state(state);
    let ctx = MerchantCtx {
        seed,
        node,
        dir: app_dir,
        network: network_label(snap.active_mode),
        now_unix: now_unix(),
    };
    let quiet = action.is_background();
    let mut view = snap.merchant.clone();
    let res = run(action, &ctx, &mut view);
    mutate_state(state, |st| {
        st.merchant = view;
        match res {
            Ok(m) if !m.is_empty() => set_toast(st, m, true),
            Err(e) if !quiet => set_toast(st, e, false),
            _ => {}
        }
    });
}

/// Moves a receipt, a reserves entry, or a payment link that asks for a receipt from the Send
/// box to the card that handles it.
pub fn take_code_from_send_box(st: &mut MerchantUi, send_to: &mut String) {
    let t = send_to.trim();
    let (field, key) = if t.starts_with(RECEIPT_PREFIX) {
        (&mut st.accept_code, "receipts")
    } else if t.starts_with(RESERVES_ENTRY_PREFIX) {
        (&mut st.reserves_entry, "reserves")
    } else if t.starts_with(RESERVES_REPORT_PREFIX) || t.ends_with("/api/reserves") {
        (&mut st.reserves_source, "reserves")
    } else if xcr_sdk::payment_receipts::receipt_url(t).is_some() {
        (&mut st.pay_to, "pay_receipt")
    } else {
        return;
    };
    *field = t.to_owned();
    st.open_next = Some(key);
    send_to.clear();
}

/// Opens the customers' receipts on the next frame (from the Tills card's "Refund from a
/// receipt").
pub fn open_receipts(st: &mut MerchantUi) {
    st.open_next = Some("receipts");
}

fn force_open(st: &mut MerchantUi, key: &str) -> Option<bool> {
    (st.open_next == Some(key)).then(|| {
        st.open_next = None;
        true
    })
}

/// Draws the cards after "More ways to pay".
pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let here = (snap.account_address, snap.active_mode);
    if st.loaded_for != Some(here) {
        st.loaded_for = Some(here);
        st.me_loaded = false;
        send(cmd_tx, MerchantAction::Refresh);
    }
    if !st.me_loaded
        && let Some(p) = &snap.merchant.travel_profile
    {
        st.me = p.clone();
        st.me_loaded = true;
    }
    ui.add_space(4.0);
    ui.label(
        RichText::new("Receipts, refunds and reserves")
            .size(17.0)
            .strong()
            .color(pal.text),
    );
    pay_with_receipt_card(ui, snap, pal, st, cmd_tx);
    shop_receipts_card(ui, snap, pal, st, cmd_tx);
    reserves_card(ui, snap, pal, st, cmd_tx);
}

// ---------------------------------------------------------------------------------------------
// Paying with a receipt
// ---------------------------------------------------------------------------------------------

fn field(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str) {
    ui.label(RichText::new(label).small());
    ui.add(
        kit::input(value)
            .hint_text(hint)
            .desired_width(ui.available_width() - 16.0),
    );
}

fn pay_with_receipt_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Pay with a receipt", |ui| {
        ui.label(
            RichText::new(
                "Your wallet hands the shop or exchange an encrypted receipt, never on the network. It \
                 can carry a one-time return address, so they can refund you without learning \
                 an address you use again, and your sender details: who you are, which an \
                 exchange must record about anyone who sends it money.",
            )
            .small()
            .color(pal.text_muted),
        );
        if !snap.merchant.receipt_code.is_empty() {
            let code = snap.merchant.receipt_code.clone();
            ui.label(
                RichText::new("Receipt ready: send it to the shop (it's encrypted for them only).")
                    .small()
                    .strong()
                    .color(pal.warning),
            );
            let head: String = code.chars().take(40).collect();
            ui.label(
                RichText::new(format!("{head}… ({} characters)", code.len()))
                    .small()
                    .monospace()
                    .color(pal.text_muted),
            );
            ui.horizontal(|ui| {
                if ui.button("Copy receipt").clicked() {
                    ui.ctx().copy_text(code.clone());
                }
                if ui.button("Done").clicked() {
                    send(cmd_tx, MerchantAction::DismissReceiptCode);
                }
            });
        }
        egui::CollapsingHeader::new("Pay a shop or exchange")
            .id_salt("pay_receipt")
            .open(force_open(st, "pay_receipt"))
            .show(ui, |ui| pay_form(ui, snap, pal, st, cmd_tx));
    });
}

fn pay_form(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    field(
        ui,
        "Payment link or address",
        &mut st.pay_to,
        "xcr:…?receipt=http://… or address/private:…",
    );
    let to = st.pay_to.trim().to_owned();
    let link: Option<Result<ReceiptLink, String>> =
        (!to.is_empty()).then(|| read_receipt_link(&to));
    if let Some(Err(e)) = &link {
        ui.label(RichText::new(e.to_string()).small().color(pal.danger));
    }
    let info = link.as_ref().and_then(|l| l.as_ref().ok()).cloned();
    if let Some(i) = &info {
        let mut notes = Vec::new();
        // The invoice reference comes from the link: untrusted text.
        if let Some(inv) = crate::tills::label_of(Some(&i.invoice)) {
            notes.push(format!("Invoice {inv}"));
        }
        notes.push(match &i.post_to {
            Some(u) => format!("receipt goes to {}", host_of(u)),
            None => String::from("you'll copy the receipt and send it yourself"),
        });
        if i.wants_travel_rule {
            notes.push(String::from("asks for your sender details"));
        }
        ui.label(
            RichText::new(notes.join(" · "))
                .small()
                .color(pal.text_muted),
        );
        if i.wants_travel_rule {
            st.travel_rule = true;
        }
        if st.exchange_name.is_empty() && !i.vasp.is_empty() {
            st.exchange_name = crate::untrusted::shown(&i.vasp, 80);
        }
    }
    let fixed = info.as_ref().and_then(|i| i.amount);
    if fixed.is_none() {
        field(ui, "Amount (XCR)", &mut st.pay_amount, "4.95");
    }
    field(ui, "Note (optional)", &mut st.pay_memo, "");
    let mut with_return = !st.no_return_address;
    ui.checkbox(
        &mut with_return,
        "Add a one-time return address, so they can refund me privately",
    );
    st.no_return_address = !with_return;
    let must = info.as_ref().is_some_and(|i| i.wants_travel_rule);
    ui.add_enabled_ui(!must, |ui| {
        // The rule's name stays in the tooltip, for those who know it from an exchange or
        // the guide: the label says what it asks for (DESIGN.md §1.5).
        ui.checkbox(
            &mut st.travel_rule,
            "Add my sender details (sending to an exchange)",
        )
        .on_hover_text(
            "Exchanges must record who sends them money (the travel rule). Your details go \
             only inside the encrypted receipt, to that exchange.",
        );
    });
    if st.travel_rule {
        travel_rule_form(ui, snap, pal, st, cmd_tx);
    }

    let amount = fixed
        .or_else(|| parse_decimal_xcr(st.pay_amount.trim()))
        .filter(|a| !a.is_zero());
    let details = st.travel_rule.then(|| travel_rule_data(snap, st));
    let details_err = details
        .as_ref()
        .and_then(|d| d.check().err().map(|e| e.to_string()));
    if let Some(e) = &details_err {
        ui.label(RichText::new(e.to_string()).small().color(pal.danger));
    }
    let fee = if info.as_ref().is_some_and(|i| i.public_account) {
        Amount::ZERO
    } else {
        Amount::from_bits(MIN_BASE_FEE_BITS)
    };
    let (label, can) = match (&info, amount) {
        (None, _) => ("Paste a payment link or address", false),
        (_, None) => ("Enter an amount", false),
        (_, Some(a)) if a.saturating_add(fee) > snap.available_wallet_balance() => {
            ("Not enough XCR available", false)
        }
        _ if details_err.is_some() => ("Complete your sender details", false),
        _ => ("Review payment", true),
    };
    if primary_button(ui, pal, label, can).clicked()
        && let (Some(i), Some(amount)) = (info, amount)
    {
        let mut r = Review::new(
            "You're paying",
            format!("Pay {}", amount.format_display()),
            UserCommand::Merchant(MerchantAction::PayWithReceipt {
                to: to.clone(),
                amount,
                memo: st.pay_memo.trim().to_owned(),
                travel_rule: details.clone().map(Box::new),
                return_address: with_return,
            }),
        )
        .hero(amount.format_display())
        .address("To", i.recipient.clone())
        .line(
            "Network fee",
            if fee.is_zero() {
                String::from("Free (daily public transfer)")
            } else {
                fee.format_display()
            },
        )
        .line("Network", network_label(snap.active_mode))
        .line(
            "Receipt",
            match &i.post_to {
                Some(u) => format!("Sent to {}, encrypted", host_of(u)),
                None => String::from("Shown for you to copy"),
            },
        )
        .line(
            "Return address",
            if with_return {
                "Included (one-time)"
            } else {
                "Not included"
            },
        );
        if let Some(inv) = crate::tills::label_of(Some(&i.invoice)) {
            r = r.line("Invoice", inv);
        }
        if let Some(d) = &details {
            r = r
                .line("Your details", d.originator.display_name())
                .line(
                    "Receiving exchange",
                    if d.beneficiary_vasp.is_empty() {
                        String::from("(not named)")
                    } else {
                        crate::untrusted::shown(&d.beneficiary_vasp, 80)
                    },
                )
                .warn("Your name and details go only to this exchange, inside the encrypted receipt. They're never put on the network.");
        }
        let r = crate::safety_tab::annotate_review(r, snap, &i.recipient, amount);
        review::request(
            ui.ctx(),
            r.warn("Check the address. Payments can't be undone."),
        );
    }
}

fn plain_xcr(amount: Amount) -> String {
    amount.to_decimal_string()
}

fn host_of(url: &str) -> String {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    // Strip URL userinfo (`trusted.com@evil.com`) so a phishing link cannot disguise the real host.
    let host = authority.rsplit('@').next().unwrap_or(authority);
    crate::untrusted::shown(host, 120)
}

fn travel_rule_form(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    pal.card_frame(10, 6).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new("Your details (sender)").strong());
        ui.label(
            RichText::new(
                "Exchanges must record who sends them money. Give your name, plus your town and \
                 country, an id number, or your date and place of birth.",
            )
            .small()
            .color(pal.text_muted),
        );
        ui.columns(2, |c| {
            field(&mut c[0], "Given names", &mut st.me.secondary_name, "Alice");
            field(&mut c[1], "Family name", &mut st.me.primary_name, "Citizen");
        });
        ui.columns(3, |c| {
            field(&mut c[0], "Street", &mut st.me.street, "");
            field(&mut c[1], "Town", &mut st.me.town, "Hobart");
            field(&mut c[2], "Country (2 letters)", &mut st.me.country, "AU");
        });
        ui.columns(3, |c| {
            field(&mut c[0], "Postcode", &mut st.me.postcode, "");
            field(
                &mut c[1],
                "Date of birth",
                &mut st.me.date_of_birth,
                "1990-04-30",
            );
            field(&mut c[2], "Place of birth", &mut st.me.place_of_birth, "");
        });
        ui.columns(2, |c| {
            c[0].label(RichText::new("Id type").small());
            let current = NATIONAL_ID_TYPES
                .iter()
                .find(|(code, _)| *code == st.me.national_id_type)
                .map(|(_, l)| *l)
                .unwrap_or("None");
            egui::ComboBox::from_id_salt("tr_id_type")
                .selected_text(current)
                .show_ui(&mut c[0], |ui| {
                    ui.selectable_value(&mut st.me.national_id_type, String::new(), "None");
                    for (code, label) in NATIONAL_ID_TYPES {
                        ui.selectable_value(&mut st.me.national_id_type, code.to_owned(), label);
                    }
                });
            field(&mut c[1], "Id number", &mut st.me.national_id, "");
        });
        ui.horizontal(|ui| {
            if ui.button("Remember my details on this device").clicked() {
                let mut me = st.me.clone();
                me.account.clear();
                send(cmd_tx, MerchantAction::SaveTravelProfile(Box::new(me)));
            }
            if snap.merchant.travel_profile.is_some() && ui.button("Forget them").clicked() {
                send(cmd_tx, MerchantAction::ForgetTravelProfile);
                st.me = TravelRuleParty::default();
            }
        });
        ui.separator();
        ui.label(RichText::new("Where it's going (recipient)").strong());
        field(ui, "Exchange", &mut st.exchange_name, "Example Exchange");
        ui.checkbox(
            &mut st.someone_else,
            "It's someone else's account, not mine",
        );
        if st.someone_else {
            ui.columns(2, |c| {
                field(&mut c[0], "Their given names", &mut st.their_given, "");
                field(&mut c[1], "Their family name", &mut st.their_family, "");
            });
        }
        ui.columns(2, |c| {
            field(
                &mut c[0],
                "Account at the exchange",
                &mut st.their_account,
                "EX-88213",
            );
            field(
                &mut c[1],
                "Customer number (if any)",
                &mut st.their_customer_id,
                "",
            );
        });
    });
}

fn travel_rule_data(snap: &UiSnapshot, st: &MerchantUi) -> TravelRuleData {
    let mut originator = st.me.clone();
    originator.legal_person = false;
    originator.account = snap.account_address.short_hex();
    let beneficiary = TravelRuleParty {
        primary_name: if st.someone_else {
            st.their_family.clone()
        } else {
            st.me.primary_name.clone()
        },
        secondary_name: if st.someone_else {
            st.their_given.clone()
        } else {
            st.me.secondary_name.clone()
        },
        account: st.their_account.clone(),
        customer_id: st.their_customer_id.clone(),
        ..TravelRuleParty::default()
    };
    let mut d = TravelRuleData {
        originator,
        beneficiary,
        originating_vasp: String::new(),
        beneficiary_vasp: st.exchange_name.clone(),
    };
    d.tidy();
    d
}

// ---------------------------------------------------------------------------------------------
// Shop side
// ---------------------------------------------------------------------------------------------

fn shop_receipts_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(
        ui,
        &kit::theme(pal),
        "Customers' receipts and refunds",
        |ui| {
            ui.label(
            RichText::new(
                "For shops: take a customer's receipt, read any sender details in it, and refund \
                 to their one-time return address. You never learn an address they reuse.",
            )
            .small()
            .color(pal.text_muted),
        );
            egui::CollapsingHeader::new(format!("Receipts ({})", snap.merchant.receipts.len()))
                .id_salt("receipts")
                .open(force_open(st, "receipts"))
                .show(ui, |ui| {
                    field(
                        ui,
                        "A customer's receipt",
                        &mut st.accept_code,
                        "xcrreceipt1_…",
                    );
                    let code = st.accept_code.trim().to_owned();
                    let ok = code.starts_with(RECEIPT_PREFIX);
                    if primary_button(
                        ui,
                        pal,
                        if ok {
                            "Check and keep receipt"
                        } else {
                            "Paste a receipt"
                        },
                        ok,
                    )
                    .clicked()
                    {
                        send(cmd_tx, MerchantAction::AcceptReceipt { code });
                        st.accept_code.clear();
                    }
                    for r in &snap.merchant.receipts {
                        receipt_row(ui, snap, pal, st, r);
                    }
                });
        },
    );
}

fn receipt_row(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    r: &xcr_wallet::merchant::ReceiptRow,
) {
    ui.separator();
    ui.label(
        RichText::new(format!(
            "{}  {}",
            snap.display_amount(r.amount),
            // The invoice reference came from the customer's payment link: untrusted text.
            crate::tills::label_of(Some(&r.invoice)).unwrap_or_else(|| String::from("-"))
        ))
        .strong(),
    );
    ui.label(
        RichText::new(format!(
            "{} · from {} · {}",
            format_utc_minute(r.received_unix),
            crate::untrusted::shown(&r.payer, 80),
            if r.confirmed {
                "confirmed on the network"
            } else {
                "match it to the deposit you received"
            }
        ))
        .small()
        .color(pal.text_muted),
    );
    if !r.travel_rule.is_empty() {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "Sender: {}",
                    crate::untrusted::shown(&r.travel_rule, 160)
                ))
                .small(),
            );
            if ui
                .small_button("Copy IVMS101")
                .on_hover_text(
                    "The sender's details in IVMS101, the format compliance systems read.",
                )
                .clicked()
            {
                ui.ctx().copy_text(r.ivms101_json.clone());
            }
        });
    }
    if !r.refunded.is_zero() {
        ui.label(
            RichText::new(format!("Refunded {}", snap.display_amount(r.refunded)))
                .small()
                .color(pal.warning),
        );
    }
    if r.can_refund {
        let idx = match st.refund_amounts.iter().position(|(id, _)| *id == r.id) {
            Some(i) => i,
            None => {
                st.refund_amounts.push((r.id, plain_xcr(r.amount)));
                st.refund_amounts.len() - 1
            }
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new("Refund (XCR)").small());
            ui.add(kit::input(&mut st.refund_amounts[idx].1).desired_width(90.0));
            let amt = parse_decimal_xcr(st.refund_amounts[idx].1.trim())
                .filter(|a| !a.is_zero() && *a <= r.amount);
            if ui
                .add_enabled(amt.is_some(), egui::Button::new("Review refund"))
                .clicked()
                && let Some(amount) = amt
            {
                let rev = Review::new(
                    "You're refunding",
                    format!("Refund {}", amount.format_display()),
                    UserCommand::Merchant(MerchantAction::Refund {
                        receipt: r.id,
                        amount,
                    }),
                )
                .hero(amount.format_display())
                .line(
                    "For",
                    crate::tills::label_of(Some(&r.invoice)).unwrap_or_else(|| String::from("-")),
                )
                .line("Paid", r.amount.format_display())
                .line("To", "The customer's one-time return address")
                .line(
                    "Network fee",
                    Amount::from_bits(MIN_BASE_FEE_BITS).format_display(),
                )
                .warn("A return address takes one refund. Refunds can't be undone.");
                review::request(
                    ui.ctx(),
                    crate::safety_tab::annotate_review(rev, snap, &r.payer, amount),
                );
            }
        });
    }
}

// ---------------------------------------------------------------------------------------------
// Reserves
// ---------------------------------------------------------------------------------------------

/// What "Check reserves" sends, or what the button says while something is missing.
///
/// With an entry, the customer's id and the balance they expect are both required and come
/// from what they typed. A balance of zero would agree with any entry, so it counts as missing.
/// Without an entry only the report is checked, and nothing about the customer is sent.
fn reserves_request(st: &MerchantUi) -> Result<MerchantAction, &'static str> {
    let report = st.reserves_source.trim();
    if report.is_empty() {
        return Err("Add the report");
    }
    let entry = st.reserves_entry.trim();
    if entry.is_empty() {
        return Ok(MerchantAction::CheckReserves {
            report: report.to_owned(),
            entry: String::new(),
            customer_id: String::new(),
            expected_balance: None,
        });
    }
    let customer_id = st.reserves_customer_id.trim();
    if customer_id.is_empty() {
        return Err("Enter your customer id");
    }
    let Some(expected) = parse_decimal_xcr(st.reserves_balance.trim()).filter(|a| !a.is_zero())
    else {
        return Err("Enter the balance you expect");
    };
    Ok(MerchantAction::CheckReserves {
        report: report.to_owned(),
        entry: entry.to_owned(),
        customer_id: customer_id.to_owned(),
        expected_balance: Some(expected),
    })
}

/// What is wrong with the typed balance, shown under the field. Nothing while it is empty.
fn reserves_balance_problem(typed: &str) -> Option<&'static str> {
    let typed = typed.trim();
    if typed.is_empty() {
        return None;
    }
    match parse_decimal_xcr(typed) {
        None => Some("Enter an amount like 5 or 2.50"),
        Some(amount) if amount.is_zero() => Some("Enter a balance above zero"),
        Some(_) => None,
    }
}

fn reserves_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Check an exchange's reserves", |ui| {
        ui.label(
            RichText::new(
                "An exchange that holds XCR for you can prove it holds at least what it owes \
                 every customer, without showing anyone's balance. Check its report, and with \
                 your entry, your customer id and the balance you expect, that your own \
                 balance is counted.",
            )
            .small()
            .color(pal.text_muted),
        );
        egui::CollapsingHeader::new("Check a report")
            .id_salt("reserves")
            .open(force_open(st, "reserves"))
            .show(ui, |ui| {
                field(
                    ui,
                    "The exchange's report (web address, file, or the report itself)",
                    &mut st.reserves_source,
                    "http://exchange.example/api/reserves",
                );
                field(
                    ui,
                    "Your entry from the exchange (optional)",
                    &mut st.reserves_entry,
                    "xcrreserve1_…",
                );
                if !st.reserves_entry.trim().is_empty() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "An entry alone doesn't show it was made for you. Type your \
                             customer id exactly as the exchange has it (your account email or \
                             number), and the balance you expect from your own records.",
                        )
                        .small()
                        .color(pal.text_muted),
                    );
                    field(
                        ui,
                        "Your customer id",
                        &mut st.reserves_customer_id,
                        "alice@example.com",
                    );
                    field(
                        ui,
                        "Balance you expect (XCR)",
                        &mut st.reserves_balance,
                        "2.50",
                    );
                    if let Some(problem) = reserves_balance_problem(&st.reserves_balance) {
                        ui.label(RichText::new(problem).small().color(pal.danger));
                    }
                }
                let request = reserves_request(st);
                let label = match &request {
                    Ok(_) => "Check reserves",
                    Err(missing) => missing,
                };
                if primary_button(ui, pal, label, request.is_ok()).clicked()
                    && let Ok(action) = request
                {
                    send(cmd_tx, action);
                }
                if let Some(c) = &snap.merchant.reserves {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(if c.ok {
                            "Reserves check out"
                        } else {
                            "Don't rely on this report"
                        })
                        .strong()
                        .color(if c.ok {
                            pal.success
                        } else {
                            pal.danger
                        }),
                    );
                    ui.label(RichText::new(crate::untrusted::shown(&c.message, 240)).small());
                    let safe_addrs: Vec<String> = c
                        .addresses
                        .iter()
                        .map(|a| crate::untrusted::shown(a, 80))
                        .collect();
                    ui.label(
                        RichText::new(format!(
                            "{} · made {} · {} entries · held {} then, {} now · pockets {}",
                            crate::untrusted::shown(&c.label, 80),
                            format_utc_minute(c.as_of_unix),
                            c.entries,
                            snap.display_amount(c.asset_total),
                            snap.display_amount(c.asset_total_now),
                            safe_addrs.join(", ")
                        ))
                        .small()
                        .color(pal.text_muted),
                    );
                    if let Some(b) = c.your_balance {
                        ui.label(
                            RichText::new(format!(
                                "Your balance in it: {}",
                                snap.display_amount(b)
                            ))
                            .small(),
                        );
                    }
                    if ui.small_button("Clear").clicked() {
                        send(cmd_tx, MerchantAction::DismissReserves);
                    }
                }
            });
    });
}

#[cfg(test)]
mod reserves_tests {
    use super::*;

    fn ui(report: &str, entry: &str, id: &str, balance: &str) -> MerchantUi {
        MerchantUi {
            reserves_source: report.to_owned(),
            reserves_entry: entry.to_owned(),
            reserves_customer_id: id.to_owned(),
            reserves_balance: balance.to_owned(),
            ..MerchantUi::default()
        }
    }

    #[test]
    fn an_entry_is_only_checked_with_the_customers_own_id_and_balance() {
        let report = "http://exchange.example/api/reserves";
        assert_eq!(
            reserves_request(&ui("", "", "", "")).err(),
            Some("Add the report")
        );
        assert_eq!(
            reserves_request(&ui(report, "xcrreserve1_abc", "", "2.50")).err(),
            Some("Enter your customer id")
        );
        for balance in ["", "0", "0.00", "abc", "-1"] {
            assert_eq!(
                reserves_request(&ui(report, "xcrreserve1_abc", "alice@example.com", balance))
                    .err(),
                Some("Enter the balance you expect"),
                "balance {balance:?}"
            );
        }
        match reserves_request(&ui(
            report,
            " xcrreserve1_abc ",
            " alice@example.com ",
            "2.50",
        )) {
            Ok(MerchantAction::CheckReserves {
                report: r,
                entry,
                customer_id,
                expected_balance,
            }) => {
                assert_eq!(r, report);
                assert_eq!(entry, "xcrreserve1_abc");
                assert_eq!(customer_id, "alice@example.com");
                assert_eq!(expected_balance, parse_decimal_xcr("2.50"));
                assert!(expected_balance.is_some());
            }
            _ => panic!("expected a reserves check"),
        }
    }

    #[test]
    fn a_report_alone_is_checked_without_sending_anything_about_the_customer() {
        // An id and balance left over from an earlier check are not sent.
        match reserves_request(&ui("report.txt", "  ", "alice@example.com", "2.50")) {
            Ok(MerchantAction::CheckReserves {
                entry,
                customer_id,
                expected_balance,
                ..
            }) => {
                assert!(entry.is_empty());
                assert!(customer_id.is_empty());
                assert_eq!(expected_balance, None);
            }
            _ => panic!("expected a reserves check"),
        }
    }

    #[test]
    fn a_pasted_entry_never_fills_in_the_id_or_balance() {
        let mut st = MerchantUi::default();
        let mut send_to = format!("{RESERVES_ENTRY_PREFIX}abc");
        take_code_from_send_box(&mut st, &mut send_to);
        assert_eq!(st.reserves_entry, format!("{RESERVES_ENTRY_PREFIX}abc"));
        assert!(st.reserves_customer_id.is_empty());
        assert!(st.reserves_balance.is_empty());
        assert_eq!(
            reserves_request(&MerchantUi {
                reserves_source: "report.txt".to_owned(),
                ..st
            })
            .err(),
            Some("Enter your customer id")
        );
    }

    #[test]
    fn the_balance_field_explains_what_is_wrong() {
        assert_eq!(reserves_balance_problem(""), None);
        assert_eq!(reserves_balance_problem("2.50"), None);
        assert_eq!(
            reserves_balance_problem("abc"),
            Some("Enter an amount like 5 or 2.50")
        );
        assert_eq!(
            reserves_balance_problem("0"),
            Some("Enter a balance above zero")
        );
    }

    #[test]
    fn host_of_strips_userinfo_and_plain_xcr_has_no_commas() {
        assert_eq!(
            host_of("https://trusted.com@evil.com/receipt?x=1"),
            "evil.com"
        );
        assert_eq!(
            host_of("http://shop.example:8080/api#frag"),
            "shop.example:8080"
        );
        let big = Amount::from_credits(1_234).unwrap();
        let text = plain_xcr(big);
        assert!(!text.contains(','));
        assert_eq!(parse_decimal_xcr(&text), Some(big));
    }
}
