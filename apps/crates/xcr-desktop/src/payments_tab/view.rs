// SPDX-License-Identifier: Apache-2.0

//! The payments cards' input state, the backend handler and the two entry points that lay the cards out.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui;
use xcr_cli::payments::{PaymentsAction, PaymentsCtx, run};
use xcr_types::Address;

use crate::backend::{
    ActiveNetworkMode, SharedUiState, UserCommand, mutate_state, read_state, set_toast,
};
use crate::kit;
use crate::shell::Cx;

use super::covered_fees::covered_fees_card;
use super::limited_keys::limited_keys_card;
use super::local_invoices::local_currency_card;
use super::pay_buttons::pay_buttons_card;
use super::presigned::presigned_card;

/// Input boxes and choices on the payments cards.
pub struct PaymentsUi {
    /// The wallet and network the key list was last loaded for.
    pub(super) loaded_for: Option<(Address, ActiveNetworkMode)>,
    pub(super) key_label: String,
    pub(super) key_limit: String,
    pub(super) key_recipient: String,
    pub(super) key_duration: usize,
    pub(super) cover_link: String,
    pub(super) cover_amount: String,
    pub(super) ask_to: String,
    pub(super) ask_amount: String,
    pub(super) cover_code: String,
    pub(super) pre_from: String,
    pub(super) pre_to: String,
    pub(super) pre_amount: String,
    pub(super) pre_unsigned_in: String,
    pub(super) pre_signed_in: String,
    pub(super) pre_saved: Option<Result<String, String>>,
    pub(super) qr_cache: Option<(String, xcr_sdk::QrCode)>,
    /// A section to open on the next frame, after a code was pasted into the Send box.
    pub(super) open_next: Option<&'static str>,
    pub(super) pb_source: String,
    pub(super) pb_pay_amount: String,
    pub(super) pb_make_label: String,
    pub(super) pb_make_amount: String,
    pub(super) pb_gateway: String,
    pub(super) pb_qr: Option<(String, xcr_sdk::QrCode)>,
    pub(super) local_link: String,
    pub(super) local_make_price: String,
    pub(super) local_make_currency: usize,
    pub(super) local_make_memo: String,
    pub(super) local_qr: Option<(String, xcr_sdk::QrCode)>,
}

impl Default for PaymentsUi {
    fn default() -> Self {
        Self {
            loaded_for: None,
            key_label: String::new(),
            key_limit: String::from("10"),
            key_recipient: String::new(),
            key_duration: 1,
            cover_link: String::new(),
            cover_amount: String::new(),
            ask_to: String::new(),
            ask_amount: String::new(),
            cover_code: String::new(),
            pre_from: String::new(),
            pre_to: String::new(),
            pre_amount: String::new(),
            pre_unsigned_in: String::new(),
            pre_signed_in: String::new(),
            pre_saved: None,
            qr_cache: None,
            open_next: None,
            pb_source: String::new(),
            pb_pay_amount: String::new(),
            pb_make_label: String::new(),
            pb_make_amount: String::new(),
            pb_gateway: String::new(),
            pb_qr: None,
            local_link: String::new(),
            local_make_price: String::new(),
            local_make_currency: 0,
            local_make_memo: String::new(),
            local_qr: None,
        }
    }
}

pub(super) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn network_label(mode: ActiveNetworkMode) -> &'static str {
    match mode {
        ActiveNetworkMode::PracticeTestnet => "practice",
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
    }
}

pub(super) fn send(cmd_tx: &Sender<UserCommand>, action: PaymentsAction) {
    let _ = cmd_tx.send(UserCommand::Payments(action));
}

/// Runs a payments action on the backend thread and shows the outcome.
pub(crate) fn handle(
    action: PaymentsAction,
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
    let ctx = PaymentsCtx {
        seed,
        node,
        dir: app_dir,
        network: network_label(snap.active_mode),
        now_unix: now_unix(),
    };
    // Background refreshes stay quiet when they fail; the list just keeps what it had.
    let quiet = action.is_background();
    let mut view = snap.payments.clone();
    let res = run(action, &ctx, &mut view);
    mutate_state(state, |st| {
        st.payments = view;
        match res {
            Ok(m) if !m.is_empty() => set_toast(st, m, true),
            Err(e) if !quiet => set_toast(st, e, false),
            _ => {}
        }
    });
}

/// On Pay, Request: invoices priced in dollars or euros and pay buttons. Merchant tools
/// (`crate::merchant_tab`) follow them.
pub fn render_requests(ui: &mut egui::Ui, cx: &Cx, st: &mut PaymentsUi) {
    let (snap, cmd_tx, pal) = (cx.snap, cx.host.cmd_tx, &cx.th.pal);
    if !snap.initialized || snap.locked {
        return;
    }
    if kit::wide(ui) {
        kit::columns(ui, 2, |c| {
            local_currency_card(&mut c[0], snap, pal, st, cmd_tx);
            pay_buttons_card(&mut c[1], snap, pal, st, cmd_tx);
        });
    } else {
        local_currency_card(ui, snap, pal, st, cmd_tx);
        pay_buttons_card(ui, snap, pal, st, cmd_tx);
    }
}

/// On Pay, More: pre-signed transfers on their payment lanes, limited keys and covered fees.
pub fn render_more(ui: &mut egui::Ui, cx: &Cx, st: &mut PaymentsUi) {
    let (snap, cmd_tx, pal) = (cx.snap, cx.host.cmd_tx, &cx.th.pal);
    if !snap.initialized || snap.locked {
        return;
    }
    let here = (snap.pocket_address, snap.active_mode);
    if st.loaded_for != Some(here) {
        st.loaded_for = Some(here);
        send(cmd_tx, PaymentsAction::RefreshLimitedKeys);
    }
    if kit::wide(ui) {
        kit::columns(ui, 2, |c| {
            presigned_card(&mut c[0], snap, pal, st, cmd_tx);
            limited_keys_card(&mut c[1], snap, pal, st, cmd_tx);
            covered_fees_card(&mut c[1], snap, pal, st, cmd_tx);
        });
    } else {
        presigned_card(ui, snap, pal, st, cmd_tx);
        limited_keys_card(ui, snap, pal, st, cmd_tx);
        covered_fees_card(ui, snap, pal, st, cmd_tx);
    }
}

pub(super) fn short(addr: &Address) -> String {
    addr.short_hex()
}

/// `Some(true)` once for the section a pasted code asked to open, so the header opens.
pub(super) fn force_open(st: &mut PaymentsUi, key: &str) -> Option<bool> {
    (st.open_next == Some(key)).then(|| {
        st.open_next = None;
        true
    })
}

/// Moves a code pasted into the Send box (a prepared or signed transfer, a covered-fee request
/// or link...) to the card that handles it, opens that card, and says which Pay segment it's on.
pub fn take_code_from_send_box(st: &mut PaymentsUi, send_to: &mut String) -> Option<usize> {
    let t = send_to.trim();
    let (field, key) = if t.starts_with(xcr_sdk::PresignedTransfer::PREFIX) {
        if t.contains(':') {
            (&mut st.pre_signed_in, "presigned_send")
        } else {
            (&mut st.pre_unsigned_in, "presigned_sign")
        }
    } else if t.starts_with(xcr_sdk::checkout::FeeCoverRequest::PREFIX) {
        (&mut st.cover_code, "cover_someone")
    } else if xcr_sdk::checkout::fee_cover_url(t).is_some() {
        (&mut st.cover_link, "pay_covered_link")
    } else if xcr_sdk::checkout::LocalCurrencyInvoice::parse(t).is_some() {
        (&mut st.local_link, "pay_local_invoice")
    } else if t.contains("/api/pay-button") || t.starts_with("{\"schema\":\"xcr-pay") {
        (&mut st.pb_source, "open_pay_button")
    } else {
        return None;
    };
    *field = t.to_owned();
    st.open_next = Some(key);
    send_to.clear();
    Some(if matches!(key, "pay_local_invoice" | "open_pay_button") {
        2
    } else {
        3
    })
}

// ---------------------------------------------------------------------------------------------
// Limited keys
// ---------------------------------------------------------------------------------------------
