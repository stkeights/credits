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

//! Recurring subscriptions & mandates under `Pay › Subscriptions`:
//! - Sovereign pull-free local schedules (`XCRSUBS2` encrypted book): zero merchant pull power,
//!   1-tap instant local cancel, Review-gated cycle payment.
//! - Bounded network recurring mandates (`RecurringMandate`): capped amount per period with a
//!   payer undo window and instant cancel returning the refundable 0.10 XCR bond.

use egui::Ui;
use xcr_primitives::Amount;
use xcr_sdk::parse_decimal_xcr;
use xcr_ui::{Banner, Button, Card, Icon, ListRow, StatusChip, Tone};

use super::PasteField;
use crate::core::controller::subscriptions::SubscriptionsCommand;
use crate::core::{Command, Controller, Snapshot, format_xcr_bits, now_secs};
use crate::ui::Review;
use crate::ui::theme::Palette;
use crate::ui::widgets;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum SubsMode {
    #[default]
    Local,
    Network,
}

pub(super) struct SubsState {
    mode: SubsMode,
    loaded_once: bool,
    label: String,
    recipient: String,
    amount: String,
    interval_days: u64,
    net_payee: String,
    net_max_amount: String,
    net_period_days: u64,
    net_undo_hours: u64,
    cancel_mandate_id: String,
}

impl Default for SubsState {
    fn default() -> Self {
        Self {
            mode: SubsMode::Local,
            loaded_once: false,
            label: String::new(),
            recipient: String::new(),
            amount: String::new(),
            interval_days: 30,
            net_payee: String::new(),
            net_max_amount: String::new(),
            net_period_days: 30,
            net_undo_hours: 24,
            cancel_mandate_id: String::new(),
        }
    }
}

impl SubsState {
    pub(super) fn deliver_local_recipient(&mut self, text: &str) {
        self.recipient = text.trim().to_owned();
    }

    pub(super) fn deliver_net_payee(&mut self, text: &str) {
        self.net_payee = text.trim().to_owned();
    }

    pub(super) fn deliver_cancel_id(&mut self, text: &str) {
        self.cancel_mandate_id = text.trim().to_owned();
    }
}

const INTERVAL_CHOICES: [u64; 4] = [7, 14, 30, 90];

pub(super) fn subscriptions(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut SubsState,
    paste: &mut Option<PasteField>,
) -> Option<Review> {
    if !st.loaded_once && !snap.subscriptions.loaded {
        st.loaded_once = true;
        ctrl.send(Command::Subscriptions(SubscriptionsCommand::Refresh));
    }
    let theme = widgets::th(ui, pal);
    let busy = snap.busy.is_some();
    let mut review = None;

    widgets::segmented(
        ui,
        pal,
        &mut st.mode,
        &[
            (SubsMode::Local, "My schedules"),
            (SubsMode::Network, "Capped mandates"),
        ],
    );

    match st.mode {
        SubsMode::Local => {
            let _ = Banner::info("You stay in control")
                .message(
                    "Merchants can never pull money from your wallet. Each cycle is sent by you \
                     after a review, and cancelling takes one tap.",
                )
                .show(ui, &theme);

            let _ = Card::new().title("Saved schedules").show(ui, &theme, |ui| {
                ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
                if snap.subscriptions.mandates.is_empty() {
                    widgets::note(ui, pal, "No recurring schedules saved yet.");
                }
                let now = now_secs();
                for m in &snap.subscriptions.mandates {
                    let days = (m.interval_secs / 86_400).max(1);
                    let amt = snap.show(m.amount);
                    let sub = format!(
                        "{} · every {}d · {} paid",
                        m.recipient, days, m.completed_cycles
                    );
                    let chip = if !m.active {
                        StatusChip::new(Tone::Neutral, Icon::Close, "Cancelled")
                    } else if now >= m.next_due_unix {
                        StatusChip::new(Tone::Warning, Icon::Timer, "Due")
                    } else {
                        StatusChip::new(Tone::Success, Icon::Confirmed, "Active")
                    };
                    let _ = ListRow::new(&m.label)
                        .subtitle(&sub)
                        .value(&amt)
                        .chip(chip)
                        .static_row()
                        .show(ui, &theme);
                    if m.active {
                        ui.horizontal(|ui| {
                            if Button::secondary("Pay cycle")
                                .icon(Icon::Send)
                                .compact()
                                .blocked(busy.then_some("Please wait…"))
                                .show(ui, &theme)
                                .clicked()
                            {
                                let amt_plain = format_xcr_bits(m.amount.bits(), false);
                                review = Some(
                                    Review::new(
                                        "Pay subscription cycle",
                                        "Pay cycle",
                                        Command::Subscriptions(SubscriptionsCommand::PayDueCycle {
                                            id: m.id,
                                        }),
                                    )
                                    .hero(amt_plain.clone())
                                    .summary(format!("Pay {} for \"{}\".", amt_plain, m.label))
                                    .line("Recipient", m.recipient.clone())
                                    .total("Amount", amt_plain),
                                );
                            }
                            if Button::destructive("Cancel")
                                .compact()
                                .show(ui, &theme)
                                .clicked()
                            {
                                ctrl.send(Command::Subscriptions(
                                    SubscriptionsCommand::CancelLocal { id: m.id },
                                ));
                            }
                        });
                    }
                    widgets::row_divider(ui, pal, 0.0);
                }
            });

            let _ = Card::new()
                .title("New recurring schedule")
                .show(ui, &theme, |ui| {
                    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                    widgets::field(ui, pal, "Name", &mut st.label, "e.g. Cloud storage");
                    let (_, pasted) = widgets::field_with_action(
                        ui,
                        pal,
                        "Recipient (@handle or address)",
                        &mut st.recipient,
                        "@service.xcr or address:…",
                        Some("Paste"),
                    );
                    if pasted {
                        *paste = Some(PasteField::SubsRecipient);
                    }
                    let avail = format!("Available: {}", snap.show(snap.available()));
                    widgets::amount_full(
                        ui,
                        pal,
                        "Amount per cycle",
                        &mut st.amount,
                        "XCR",
                        &avail,
                        None,
                        false,
                    );
                    widgets::label(ui, pal, "Repeat every");
                    ui.horizontal_wrapped(|ui| {
                        for d in INTERVAL_CHOICES {
                            if widgets::chip(ui, pal, &format!("{d} days"), st.interval_days == d)
                                .clicked()
                            {
                                st.interval_days = d;
                            }
                        }
                    });
                    let amt = parse_decimal_xcr(st.amount.trim()).filter(|a| !a.is_zero());
                    let can = !st.label.trim().is_empty()
                        && !st.recipient.trim().is_empty()
                        && amt.is_some();
                    if widgets::primary(ui, pal, "Save schedule", can).clicked()
                        && let Some(amount) = amt
                    {
                        ctrl.send(Command::Subscriptions(SubscriptionsCommand::AddLocal {
                            label: std::mem::take(&mut st.label),
                            recipient: std::mem::take(&mut st.recipient),
                            amount,
                            interval_days: st.interval_days,
                        }));
                        st.amount.clear();
                    }
                });
        }
        SubsMode::Network => {
            let _ = Card::new()
                .title("Create capped recurring mandate")
                .show(ui, &theme, |ui| {
                    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                    widgets::note(
                        ui,
                        pal,
                        "Lets a payee pull up to your cap once per period. Every pull has an undo window, and cancelling returns your 0.10 XCR bond.",
                    );
                    let (_, pasted) = widgets::field_with_action(
                        ui,
                        pal,
                        "Payee (@handle or public address)",
                        &mut st.net_payee,
                        "@service.xcr or address:…",
                        Some("Paste"),
                    );
                    if pasted {
                        *paste = Some(PasteField::SubsNetPayee);
                    }
                    let avail = format!("Available: {}", snap.show(snap.available()));
                    widgets::amount_full(
                        ui,
                        pal,
                        "Maximum per period",
                        &mut st.net_max_amount,
                        "XCR",
                        &avail,
                        None,
                        false,
                    );
                    widgets::label(ui, pal, "Billing period");
                    ui.horizontal_wrapped(|ui| {
                        for d in INTERVAL_CHOICES {
                            if widgets::chip(
                                ui,
                                pal,
                                &format!("{d} days"),
                                st.net_period_days == d,
                            )
                            .clicked()
                            {
                                st.net_period_days = d;
                            }
                        }
                    });
                    widgets::label(ui, pal, "Undo window after a pull");
                    ui.horizontal_wrapped(|ui| {
                        for h in [24u64, 72, 168] {
                            let lbl = if h == 168 {
                                String::from("7 days")
                            } else {
                                format!("{h} hours")
                            };
                            if widgets::chip(ui, pal, &lbl, st.net_undo_hours == h).clicked() {
                                st.net_undo_hours = h;
                            }
                        }
                    });
                    let max_amt =
                        parse_decimal_xcr(st.net_max_amount.trim()).filter(|a| !a.is_zero());
                    let can = !st.net_payee.trim().is_empty() && max_amt.is_some() && !busy;
                    if widgets::primary(ui, pal, "Review recurring mandate", can).clicked()
                        && let Some(max_amount) = max_amt
                    {
                        let payee = std::mem::take(&mut st.net_payee);
                        let cap_str = format_xcr_bits(max_amount.bits(), false);
                        let bond = Amount::from_bits(
                            xcr_sdk::recurring_mandates::MANDATE_DEPOSIT_BOND_BITS,
                        );
                        review = Some(
                            Review::new(
                                "Create recurring mandate",
                                "Create mandate",
                                Command::Subscriptions(
                                    SubscriptionsCommand::CreateNetworkMandate {
                                        payee: payee.clone(),
                                        max_amount,
                                        period_days: st.net_period_days,
                                        undo_hours: st.net_undo_hours,
                                    },
                                ),
                            )
                            .hero(cap_str.clone())
                            .summary(format!(
                                "Allow {payee} to pull up to {cap_str} every {} days.",
                                st.net_period_days
                            ))
                            .line("Payee", payee)
                            .line("Undo window", format!("{} hours", st.net_undo_hours))
                            .line("Refundable bond", format_xcr_bits(bond.bits(), false)),
                        );
                        st.net_max_amount.clear();
                    }
                    if let Some(id) = &snap.subscriptions.last_mandate_id {
                        widgets::ok_line(ui, pal, "Latest mandate ID ready.");
                        let id_copy = id.clone();
                        if widgets::pill_icon(ui, pal, Icon::Copy, "Copy mandate ID").clicked() {
                            ui.ctx().copy_text(id_copy);
                        }
                    }
                });

            let _ = Card::new()
                .title("Cancel mandate or reverse pull")
                .show(ui, &theme, |ui| {
                    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                    let (_, pasted) = widgets::field_with_action(
                        ui,
                        pal,
                        "Mandate ID (64 hex)",
                        &mut st.cancel_mandate_id,
                        "Paste 64-hex mandate ID",
                        Some("Paste"),
                    );
                    if pasted {
                        *paste = Some(PasteField::SubsCancelId);
                    }
                    let ready = st.cancel_mandate_id.trim().len() == 64 && !busy;
                    ui.horizontal_wrapped(|ui| {
                        if Button::secondary("Reverse latest pull")
                            .compact()
                            .blocked((!ready).then_some("Enter 64-hex ID"))
                            .show(ui, &theme)
                            .clicked()
                        {
                            let id = st.cancel_mandate_id.trim().to_owned();
                            review = Some(
                                Review::new(
                                    "Reverse mandate pull",
                                    "Reverse pull",
                                    Command::Subscriptions(
                                        SubscriptionsCommand::CancelNetworkMandate {
                                            mandate_id_hex: id,
                                            is_cancel: false,
                                        },
                                    ),
                                )
                                .summary("Reverse the latest pull within the undo window."),
                            );
                        }
                        if Button::destructive("Cancel mandate")
                            .compact()
                            .blocked((!ready).then_some("Enter 64-hex ID"))
                            .show(ui, &theme)
                            .clicked()
                        {
                            let id = st.cancel_mandate_id.trim().to_owned();
                            review = Some(
                                Review::new(
                                    "Cancel recurring mandate",
                                    "Cancel mandate",
                                    Command::Subscriptions(
                                        SubscriptionsCommand::CancelNetworkMandate {
                                            mandate_id_hex: id,
                                            is_cancel: true,
                                        },
                                    ),
                                )
                                .summary(
                                    "Cancel this mandate permanently and return the 0.10 XCR bond.",
                                ),
                            );
                        }
                    });
                });
        }
    }
    review
}
