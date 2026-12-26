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

//! The payments cards' input state, the backend handler and the two entry points that lay the cards out.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui;
use xcr_primitives::Address;
use xcr_wallet::payments::{PaymentsAction, PaymentsCtx, run};

use crate::backend::cash_links::CashLinkCommand;
use crate::backend::metered::MeteredCommand;
use crate::backend::trade_keys::TradeKeyCommand;
use crate::backend::{
    ActiveNetworkMode, SharedUiState, UserCommand, mutate_state, read_state, set_toast,
};
use crate::kit;
use crate::shell::Cx;

use super::cash_links::{CashState, cash_links_card};
use super::covered_fees::covered_fees_card;
use super::limited_keys::limited_keys_card;
use super::local_invoices::local_currency_card;
use super::metered::{MeterState, metered_card};
use super::pay_buttons::pay_buttons_card;
use super::presigned::presigned_card;
use super::presigned_later::LaterForm;
use super::trade_keys::TradeKeyState;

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
    /// Cash links: the form, a received link and its PIN.
    pub(super) cash: CashState,
    /// Metered cheques, as payer and as payee.
    pub(super) meter: MeterState,
    /// Which kind of limited key is being set up, and a trading key's band.
    pub(super) trade: TradeKeyState,
    /// When a new pre-signed transfer can first be sent.
    pub(super) pre_later: LaterForm,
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
            cash: CashState::default(),
            meter: MeterState::default(),
            trade: TradeKeyState::default(),
            pre_later: LaterForm::default(),
        }
    }
}

impl PaymentsUi {
    /// Forgets typed text that is worth money by itself: a received cash link and its PIN, and
    /// the PIN chosen for a new link. Called while the wallet is locked.
    pub fn scrub_secrets(&mut self) {
        self.cash.scrub();
    }
}

/// A short row of choices, one selected (Hick's law: a few presets rather than free input).
/// Selectable labels, so each one can be reached with the keyboard and read by a screen reader.
pub(super) fn choices(ui: &mut egui::Ui, selected: &mut usize, options: &[&str]) {
    ui.horizontal_wrapped(|ui| {
        for (i, label) in options.iter().enumerate() {
            if ui.selectable_label(*selected == i, *label).clicked() {
                *selected = i;
            }
        }
    });
}

/// "in 3 days", "2 hours ago".
pub(super) fn when(unix: u64, now: u64) -> String {
    let (d, future) = if unix >= now {
        (unix - now, true)
    } else {
        (now - unix, false)
    };
    let span = match d {
        0..=89 => String::from("a minute"),
        90..=5_399 => format!("{} minutes", d.div_ceil(60)),
        5_400..=129_599 => format!("{} hours", d.div_ceil(3_600)),
        _ => format!("{} days", d.div_ceil(86_400)),
    };
    if future {
        format!("in {span}")
    } else {
        format!("{span} ago")
    }
}

/// The smallest network fee, which each of the newer payments pays.
pub(super) fn fee() -> xcr_primitives::Amount {
    xcr_primitives::Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS)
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

/// On Pay, More: pre-signed transfers on their payment lanes, cash links, limited keys (for
/// spending or trading), metered cheques and covered fees.
pub fn render_more(ui: &mut egui::Ui, cx: &Cx, st: &mut PaymentsUi) {
    let (snap, cmd_tx, pal) = (cx.snap, cx.host.cmd_tx, &cx.th.pal);
    if !snap.initialized || snap.locked {
        return;
    }
    let here = (snap.account_address, snap.active_mode);
    if st.loaded_for != Some(here) {
        st.loaded_for = Some(here);
        send(cmd_tx, PaymentsAction::RefreshLimitedKeys);
        cx.send(UserCommand::CashLinks(CashLinkCommand::Refresh));
        cx.send(UserCommand::Metered(MeteredCommand::Refresh));
        cx.send(UserCommand::TradeKeys(TradeKeyCommand::Refresh));
    }
    if kit::wide(ui) {
        kit::columns(ui, 2, |c| {
            presigned_card(&mut c[0], snap, pal, st, cmd_tx);
            cash_links_card(&mut c[0], cx, st);
            limited_keys_card(&mut c[1], snap, pal, st, cmd_tx);
            metered_card(&mut c[1], cx, st);
            covered_fees_card(&mut c[1], snap, pal, st, cmd_tx);
        });
    } else {
        presigned_card(ui, snap, pal, st, cmd_tx);
        cash_links_card(ui, cx, st);
        limited_keys_card(ui, snap, pal, st, cmd_tx);
        metered_card(ui, cx, st);
        covered_fees_card(ui, snap, pal, st, cmd_tx);
    }
}

/// Whether `t` is a cash link in either form: `xcrcash1_…`, or a web link whose `#k=` part
/// carries the code. Only looks at how the text starts, so any pasted text is answered at once.
pub(super) fn is_cash_link(t: &str) -> bool {
    t.starts_with(xcr_sdk::CASH_LINK_PREFIX)
        || (t.starts_with("https://")
            && t.contains("/claim#k=")
            && !t.contains(char::is_whitespace))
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
/// or link, a cash link, a metered cheque or reading...) to the card that handles it, opens
/// that card, and says which Pay segment it's on.
pub fn take_code_from_send_box(st: &mut PaymentsUi, send_to: &mut String) -> Option<usize> {
    let t = send_to.trim();
    let (field, key) = if t.starts_with(xcr_sdk::PresignedTransfer::PREFIX)
        || t.starts_with(xcr_sdk::PresignedTransferV2::PREFIX)
    {
        if t.contains(':') {
            (&mut st.pre_signed_in, "presigned_send")
        } else {
            (&mut st.pre_unsigned_in, "presigned_sign")
        }
    } else if t.starts_with(xcr_sdk::merchant_checkout::FeeCoverRequest::PREFIX) {
        (&mut st.cover_code, "cover_someone")
    } else if xcr_sdk::merchant_checkout::fee_cover_url(t).is_some() {
        (&mut st.cover_link, "pay_covered_link")
    } else if xcr_sdk::merchant_checkout::LocalCurrencyInvoice::parse(t).is_some() {
        (&mut st.local_link, "pay_local_invoice")
    } else if t.contains("/api/pay-button") || t.starts_with("{\"schema\":\"xcr-pay") {
        (&mut st.pb_source, "open_pay_button")
    } else if is_cash_link(t) {
        st.cash.open_claim();
        (&mut st.cash.link_in, "cash_links")
    } else if t.starts_with(xcr_sdk::MeteredCheque::PREFIX) {
        st.meter.open_get_paid();
        (&mut st.meter.cheque_in, "metered")
    } else if t.starts_with(xcr_sdk::MeterReading::PREFIX) {
        st.meter.open_get_paid();
        (&mut st.meter.reading_in, "metered")
    } else {
        return None;
    };
    *field = t.to_owned();
    st.open_next = Some(key);
    send_to.clear();
    Some(if matches!(key, "pay_local_invoice" | "open_pay_button") {
        crate::nav::pay::REQUEST
    } else {
        crate::nav::pay::MORE
    })
}

// ---------------------------------------------------------------------------------------------
// Limited keys
// ---------------------------------------------------------------------------------------------
