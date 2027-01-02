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

//! "More ways to pay", under the Send tab: limited keys, covered fees, pre-signed transfers,
//! pay buttons, local-currency invoices, cash links and metered cheques.
//!
//! The wallet logic is shared with Credits Desktop (`xcr_wallet::payments`). Anything that moves
//! money or hands out spending power returns a [`Review`] for the sheet; nothing is signed from
//! here directly.

use egui::Ui;
use xcr_primitives::Address;
use xcr_wallet::payments::PaymentsAction;

use super::Review;
use super::theme::Palette;
use crate::core::controller::cash_links::CashLinkCommand;
use crate::core::controller::metered::MeteredCommand;
use crate::core::controller::trade_keys::TradeKeyCommand;
use crate::core::{Command, Controller, Network, Snapshot};

mod cash_links;
mod covered_fees;
mod limited_keys;
mod local_currency;
mod metered;
mod pay_buttons;
mod presigned;
mod presigned_later;
mod shared;
mod subscriptions;
mod trade_keys;

pub use cash_links::CashMode;
use cash_links::{CashState, cash_links};
use covered_fees::{CoverMode, covered_fees};
use limited_keys::limited_keys;
use local_currency::{LocalMode, local_currency};
pub use metered::MeterMode;
use metered::{MeterState, metered};
use pay_buttons::{ButtonMode, pay_buttons};
use presigned::{PreMode, presigned};
use subscriptions::{SubsState, subscriptions};
use trade_keys::TradeKeyState;

/// Which part of "More ways to pay" is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    Closed,
    LimitedKeys,
    CoveredFees,
    Presigned,
    PayButtons,
    LocalCurrency,
    CashLinks,
    Metered,
    Subscriptions,
}

impl Section {
    /// The screen title (and the row on Pay that opens it).
    pub fn title(self) -> &'static str {
        match self {
            Section::Closed => "More ways to pay",
            Section::LimitedKeys => "Limited keys",
            Section::CoveredFees => "Covered fees",
            Section::Presigned => "Pre-signed sends",
            Section::PayButtons => "Pay buttons",
            Section::LocalCurrency => "Request in dollars or euros",
            Section::CashLinks => "Cash links",
            Section::Metered => "Metered cheques",
            Section::Subscriptions => "Subscriptions",
        }
    }
}

/// Which input a Paste button is filling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    KeyRecipient,
    CoverLink,
    CoverTo,
    CoverCode,
    PreTo,
    PreUnsigned,
    PreSigned,
    PbSource,
    LocalLink,
    CashLink,
    MeterPayee,
    MeterCheque,
    MeterReading,
    TradeKey,
    SubsRecipient,
    SubsNetPayee,
    SubsCancelId,
}

pub struct State {
    pub(super) section: Section,
    /// The wallet and network the key list was last loaded for.
    loaded_for: Option<(Address, Network)>,
    key_label: String,
    key_limit: String,
    key_recipient: String,
    key_duration: usize,
    cover_mode: CoverMode,
    cover_link: String,
    cover_amount: String,
    ask_to: String,
    ask_amount: String,
    cover_code: String,
    pre_mode: PreMode,
    pre_from: String,
    pre_to: String,
    pre_amount: String,
    pre_unsigned_in: String,
    pre_signed_in: String,
    qr_cache: Option<(String, xcr_sdk::QrCode)>,
    pre_later: presigned_later::LaterForm,
    pb_mode: ButtonMode,
    pb_source: String,
    pb_pay_amount: String,
    pb_make_label: String,
    pb_make_amount: String,
    local_mode: LocalMode,
    local_link: String,
    local_make_price: String,
    local_make_currency: usize,
    local_make_memo: String,
    pub(super) cash: CashState,
    pub(super) meter: MeterState,
    trade: TradeKeyState,
    subs: SubsState,
    /// The phone has a camera the scanner can use.
    pub(super) can_scan: bool,
    /// A Scan button was tapped; the shell opens the scanner and routes what it reads.
    pub(super) scan_requested: bool,
    /// A Paste button was tapped; the shell delivers the clipboard next frame.
    pub(super) paste: Option<PasteField>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            section: Section::Closed,
            loaded_for: None,
            key_label: String::new(),
            key_limit: String::from("10"),
            key_recipient: String::new(),
            key_duration: 1,
            cover_mode: CoverMode::PayLink,
            cover_link: String::new(),
            cover_amount: String::new(),
            ask_to: String::new(),
            ask_amount: String::new(),
            cover_code: String::new(),
            pre_mode: PreMode::Prepare,
            pre_from: String::new(),
            pre_to: String::new(),
            pre_amount: String::new(),
            pre_unsigned_in: String::new(),
            pre_signed_in: String::new(),
            qr_cache: None,
            pre_later: Default::default(),
            pb_mode: ButtonMode::Open,
            pb_source: String::new(),
            pb_pay_amount: String::new(),
            pb_make_label: String::new(),
            pb_make_amount: String::new(),
            local_mode: LocalMode::Pay,
            local_link: String::new(),
            local_make_price: String::new(),
            local_make_currency: 0,
            local_make_memo: String::new(),
            cash: CashState::default(),
            meter: MeterState::default(),
            trade: TradeKeyState::default(),
            subs: SubsState::default(),
            can_scan: false,
            scan_requested: false,
            paste: None,
        }
    }
}

impl State {
    /// Opens the right screen for a code scanned or pasted on the Send screen. Returns false
    /// for anything that isn't one of ours (a normal recipient or payment link).
    pub(super) fn accept_code(&mut self, text: &str) -> bool {
        let t = text.trim();
        if t.starts_with(xcr_sdk::PresignedTransfer::PREFIX)
            || t.starts_with(xcr_sdk::PresignedTransferV2::PREFIX)
        {
            if t.contains(':') {
                self.pre_signed_in = t.to_owned();
                self.pre_mode = PreMode::Send;
            } else {
                self.pre_unsigned_in = t.to_owned();
                self.pre_mode = PreMode::Sign;
            }
            self.section = Section::Presigned;
        } else if t.starts_with(xcr_sdk::merchant_checkout::FeeCoverRequest::PREFIX) {
            self.cover_code = t.to_owned();
            self.cover_mode = CoverMode::Cover;
            self.section = Section::CoveredFees;
        } else if xcr_sdk::merchant_checkout::fee_cover_url(t).is_some() {
            self.cover_link = t.to_owned();
            self.cover_mode = CoverMode::PayLink;
            self.section = Section::CoveredFees;
        } else if xcr_sdk::merchant_checkout::LocalCurrencyInvoice::parse(t).is_some() {
            self.local_link = t.to_owned();
            self.local_mode = LocalMode::Pay;
            self.section = Section::LocalCurrency;
        } else if is_cash_link(t) {
            self.cash.open_claim(t);
            self.section = Section::CashLinks;
        } else if t.starts_with(xcr_sdk::MeteredCheque::PREFIX) {
            self.meter.open_cheque(t);
            self.section = Section::Metered;
        } else if t.starts_with(xcr_sdk::MeterReading::PREFIX) {
            self.meter.open_reading(t);
            self.section = Section::Metered;
        } else if t.contains("/api/pay-button") || t.starts_with("{\"schema\":\"xcr-pay") {
            self.pb_source = t.to_owned();
            self.pb_mode = ButtonMode::Open;
            self.section = Section::PayButtons;
        } else {
            return false;
        }
        true
    }

    /// Opens Limited keys on trading keys.
    pub(super) fn show_trading_keys(&mut self) {
        self.section = Section::LimitedKeys;
        self.trade.kind = trade_keys::KeyKind::Trading;
    }

    /// Forgets typed text that is worth money by itself: a received cash link and its PIN, and
    /// the PIN chosen for a new link.
    pub(super) fn scrub_secrets(&mut self) {
        self.cash.scrub();
    }

    pub(super) fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match field {
            PasteField::KeyRecipient => self.key_recipient = t,
            PasteField::CoverLink => self.cover_link = t,
            PasteField::CoverTo => self.ask_to = t,
            PasteField::CoverCode => self.cover_code = t,
            PasteField::PreTo => self.pre_to = t,
            PasteField::PreUnsigned => self.pre_unsigned_in = t,
            PasteField::PreSigned => self.pre_signed_in = t,
            PasteField::PbSource => self.pb_source = t,
            PasteField::LocalLink => self.local_link = t,
            PasteField::CashLink => self.cash.link_in = t,
            PasteField::MeterPayee => self.meter.payee = t,
            PasteField::MeterCheque => self.meter.cheque_in = t,
            PasteField::MeterReading => self.meter.reading_in = t,
            PasteField::TradeKey => self.trade.delegate = t,
            PasteField::SubsRecipient => self.subs.deliver_local_recipient(&t),
            PasteField::SubsNetPayee => self.subs.deliver_net_payee(&t),
            PasteField::SubsCancelId => self.subs.deliver_cancel_id(&t),
        }
    }
}

/// Whether `t` is a cash link in either form: `xcrcash1_…`, or a web link whose `#k=` part
/// carries the code. Only looks at how the text starts, so any pasted text is answered at once.
fn is_cash_link(t: &str) -> bool {
    t.starts_with(xcr_sdk::CASH_LINK_PREFIX)
        || (t.starts_with("https://")
            && t.contains("/claim#k=")
            && !t.contains(char::is_whitespace))
}

fn act(ctrl: &Controller, a: PaymentsAction) {
    ctrl.send(Command::Payments(a));
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let here = (snap.address, snap.network);
    if st.loaded_for != Some(here) {
        st.loaded_for = Some(here);
        act(ctrl, PaymentsAction::RefreshLimitedKeys);
        ctrl.send(Command::CashLinks(CashLinkCommand::Refresh));
        ctrl.send(Command::Metered(MeteredCommand::Refresh));
        ctrl.send(Command::TradeKeys(TradeKeyCommand::Refresh));
    }
    let mut review = None;
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        match st.section {
            Section::Closed => {}
            Section::LimitedKeys => review = limited_keys(ui, pal, snap, ctrl, st),
            Section::CoveredFees => review = covered_fees(ui, pal, snap, ctrl, st),
            Section::Presigned => review = presigned(ui, pal, snap, ctrl, st),
            Section::PayButtons => review = pay_buttons(ui, pal, snap, ctrl, st),
            Section::LocalCurrency => review = local_currency(ui, pal, snap, ctrl, st),
            Section::CashLinks => review = cash_links(ui, pal, snap, ctrl, st),
            Section::Metered => review = metered(ui, pal, snap, ctrl, st),
            Section::Subscriptions => {
                review = subscriptions(ui, pal, snap, ctrl, &mut st.subs, &mut st.paste);
            }
        }
    });
    review
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod links_tests;

#[cfg(test)]
mod cheques_tests;

#[cfg(test)]
mod keys_tests;

#[cfg(test)]
mod dates_tests;
