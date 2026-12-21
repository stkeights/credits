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

//! Subscriptions (`XCRSUBS1` local pull-free schedules) and bounded recurring pull mandates
//! UI card (`Pay > More`).

use eframe::egui;
use xcr_ui::{AmountInput, Banner, Button, EmptyState, Icon, StatusChip, TextField, Tone, space};

use crate::backend::UserCommand;
use crate::backend::subscriptions::SubscriptionsCommand;
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;

pub const TITLE: &str = "Subscriptions and mandates";

pub struct SubscriptionsUi {
    mode: usize, // 0 = Recurring mandates, 1 = Local schedules
    payee: String,
    max_amount: String,
    period_days: String,
    duration_days: String,
    undo_hours: String,
    pull_mandate_id: String,
    pull_amount: String,
    local_label: String,
    local_recipient: String,
    local_amount: String,
    local_interval_days: String,
    requested_initial: bool,
}

impl Default for SubscriptionsUi {
    fn default() -> Self {
        Self {
            mode: 0,
            payee: String::new(),
            max_amount: String::new(),
            period_days: String::from("30"),
            duration_days: String::from("365"),
            undo_hours: String::from("24"),
            pull_mandate_id: String::new(),
            pull_amount: String::new(),
            local_label: String::new(),
            local_recipient: String::new(),
            local_amount: String::new(),
            local_interval_days: String::from("30"),
            requested_initial: false,
        }
    }
}

pub fn render(ui: &mut egui::Ui, cx: &mut Cx, st: &mut SubscriptionsUi) {
    let th = cx.th;
    let snap = cx.snap;
    let subs = &snap.subscriptions;

    if !subs.loaded && !st.requested_initial {
        st.requested_initial = true;
        cx.send(UserCommand::Subscriptions(SubscriptionsCommand::Refresh));
    }

    let (_, refresh) = kit::card_with_action(ui, &th, TITLE, "Refresh", |ui| {
        kit::para(
            ui,
            &th,
            "Set up bounded recurring mandates with a per-period cap and undo window, or keep \
             pull-free local recurring schedules encrypted on this computer.",
        );
        if let Some(err) = &subs.last_error {
            ui.add_space(space::XS);
            let _ = Banner::warning(err).show(ui, &th);
        }
        ui.add_space(space::SM);
        kit::segments(
            ui,
            &th,
            &mut st.mode,
            &["Recurring mandates", "Local schedules"],
        );
        ui.add_space(space::SM);

        if st.mode == 0 {
            render_mandates(ui, cx, st);
        } else {
            render_local_schedules(ui, cx, st);
        }
    });

    if refresh {
        cx.send(UserCommand::Subscriptions(SubscriptionsCommand::Refresh));
    }
}

fn render_mandates(ui: &mut egui::Ui, cx: &mut Cx, st: &mut SubscriptionsUi) {
    let th = cx.th;
    let snap = cx.snap;
    let subs = &snap.subscriptions;

    kit::subheading(ui, &th, "Open a recurring mandate");
    ui.add_space(space::XS);
    kit::form(ui, |ui| {
        TextField::new("Payee (@handle or public address)", &mut st.payee)
            .hint("@service.xcr or address:…")
            .mono()
            .show(ui, &th);
        ui.add_space(space::XS);
        AmountInput::new("Max amount per period", &mut st.max_amount, "XCR").show(ui, &th);
        ui.add_space(space::XS);
        kit::columns(ui, 3, |c| {
            TextField::new("Period (days)", &mut st.period_days)
                .hint("30")
                .show(&mut c[0], &th);
            TextField::new("Expires in (days)", &mut st.duration_days)
                .hint("365")
                .show(&mut c[1], &th);
            TextField::new("Undo window (hours)", &mut st.undo_hours)
                .hint("24")
                .show(&mut c[2], &th);
        });
        ui.add_space(space::XS);
        let amt = xcr_sdk::parse_decimal_xcr(st.max_amount.trim()).filter(|a| !a.is_zero());
        let period = st
            .period_days
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&d| (1..=365).contains(&d));
        let duration = st
            .duration_days
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&d| (1..=3650).contains(&d));
        let undo_h = st
            .undo_hours
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&h| h <= 168);
        let blocked = if st.payee.trim().is_empty() {
            Some("Enter a payee")
        } else if amt.is_none() {
            Some("Enter a max amount")
        } else if period.is_none() || duration.is_none() || undo_h.is_none() {
            Some("Check period, expiry, and undo hours")
        } else {
            None
        };
        if Button::secondary("Review recurring mandate")
            .icon(Icon::Timer)
            .blocked(blocked)
            .show(ui, &th)
            .clicked()
            && let (Some(a), Some(p), Some(d), Some(u)) = (amt, period, duration, undo_h)
        {
            let payee = st.payee.trim().to_owned();
            review::request(
                ui.ctx(),
                Review::new(
                    "You're opening a recurring mandate",
                    "Create recurring mandate",
                    UserCommand::Subscriptions(SubscriptionsCommand::CreateMandate {
                        payee: payee.clone(),
                        max_amount_str: a.to_decimal_string(),
                        period_days: p,
                        duration_days: d,
                        undo_hours: u,
                    }),
                )
                .summary(format!(
                    "Allow {payee} to request up to {} every {p} day(s) for {d} days.",
                    a.format_display()
                ))
                .address("Payee", payee)
                .line("Max per period", a.format_display())
                .line("Undo window", format!("{u} hours"))
                .line("Refundable bond", "0.10 XCR")
                .warn("You can undo any pull within the undo window or cancel the mandate at any time."),
            );
        }
    });

    kit::divider(ui, &th);
    kit::subheading(ui, &th, "Active mandates");
    ui.add_space(space::XS);
    if subs.mandates.is_empty() {
        EmptyState::new(
            Icon::Timer,
            "No active mandates",
            "Mandates you open as a payer or receive as a payee appear here.",
        )
        .show(ui, &th);
    } else {
        for m in &subs.mandates {
            let is_payer = m.payer == snap.account_address;
            let short_id = if m.mandate_id_hex.len() >= 12 {
                format!("{}…", &m.mandate_id_hex[..12])
            } else {
                m.mandate_id_hex.clone()
            };
            ui.horizontal_wrapped(|ui| {
                StatusChip::new(
                    if m.active {
                        Tone::Success
                    } else {
                        Tone::Neutral
                    },
                    Icon::Timer,
                    if is_payer { "Payer" } else { "Payee" },
                )
                .show(ui, &th);
                kit::kv(
                    ui,
                    &th,
                    &format!("Mandate {short_id}"),
                    &format!(
                        "Up to {} / {}d",
                        snap.display_amount(m.max_amount_per_period),
                        (m.period_secs / 86_400).max(1)
                    ),
                );
            });
            kit::button_row(ui, |ui| {
                if is_payer
                    && m.pending_pull.is_some()
                    && Button::secondary("Undo pull")
                        .compact()
                        .show(ui, &th)
                        .clicked()
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're undoing a recurring pull",
                            "Undo pull",
                            UserCommand::Subscriptions(SubscriptionsCommand::UndoPull {
                                mandate_id_hex: m.mandate_id_hex.clone(),
                            }),
                        )
                        .summary(
                            "Reverse the pending recurring charge while the mandate stays open.",
                        )
                        .line("Mandate", short_id.clone()),
                    );
                }
                if is_payer
                    && m.active
                    && Button::destructive("Cancel mandate")
                        .compact()
                        .show(ui, &th)
                        .clicked()
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're cancelling a recurring mandate",
                            "Cancel mandate",
                            UserCommand::Subscriptions(SubscriptionsCommand::CancelMandate {
                                mandate_id_hex: m.mandate_id_hex.clone(),
                            }),
                        )
                        .summary("Close this recurring mandate and reclaim its refundable 0.10 XCR bond.")
                        .line("Mandate", short_id),
                    );
                }
            });
            kit::divider(ui, &th);
        }
    }

    egui::CollapsingHeader::new("Pull as payee")
        .id_salt("mandate-pull")
        .show(ui, |ui| {
            TextField::new("Mandate ID (64 hex)", &mut st.pull_mandate_id)
                .hint("64-character mandate ID")
                .mono()
                .show(ui, &th);
            ui.add_space(space::XS);
            AmountInput::new(
                "Amount (blank = settle matured)",
                &mut st.pull_amount,
                "XCR",
            )
            .show(ui, &th);
            ui.add_space(space::XS);
            let blocked = (st.pull_mandate_id.trim().len() != 64)
                .then_some("Enter a 64-character mandate ID");
            if Button::secondary("Review pull")
                .icon(Icon::Download)
                .blocked(blocked)
                .show(ui, &th)
                .clicked()
            {
                review::request(
                    ui.ctx(),
                    Review::new(
                        "You're pulling a recurring installment",
                        "Submit pull",
                        UserCommand::Subscriptions(SubscriptionsCommand::PullMandate {
                            mandate_id_hex: st.pull_mandate_id.trim().to_owned(),
                            amount_str: st.pull_amount.trim().to_owned(),
                        }),
                    )
                    .summary("Request the authorized recurring installment under this mandate.")
                    .line("Mandate ID", st.pull_mandate_id.trim()),
                );
            }
        });
}

fn render_local_schedules(ui: &mut egui::Ui, cx: &mut Cx, st: &mut SubscriptionsUi) {
    let th = cx.th;
    let snap = cx.snap;
    let subs = &snap.subscriptions;

    kit::subheading(ui, &th, "Add a local recurring schedule");
    ui.add_space(space::XS);
    kit::form(ui, |ui| {
        TextField::new("Label", &mut st.local_label)
            .hint("Rent, hosting, family support…")
            .show(ui, &th);
        ui.add_space(space::XS);
        TextField::new("Recipient", &mut st.local_recipient)
            .hint("@handle or address:…")
            .mono()
            .show(ui, &th);
        ui.add_space(space::XS);
        kit::columns(ui, 2, |c| {
            AmountInput::new("Amount", &mut st.local_amount, "XCR").show(&mut c[0], &th);
            TextField::new("Every (days)", &mut st.local_interval_days)
                .hint("30")
                .show(&mut c[1], &th);
        });
        ui.add_space(space::XS);
        let amt = xcr_sdk::parse_decimal_xcr(st.local_amount.trim()).filter(|a| !a.is_zero());
        let days = st
            .local_interval_days
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&d| (1..=365).contains(&d));
        let blocked = if st.local_label.trim().is_empty() {
            Some("Enter a label")
        } else if st.local_recipient.trim().is_empty() {
            Some("Enter a recipient")
        } else if amt.is_none() {
            Some("Enter an amount")
        } else if days.is_none() {
            Some("Enter days (1–365)")
        } else {
            None
        };
        if Button::secondary("Save local schedule")
            .icon(Icon::Add)
            .blocked(blocked)
            .show(ui, &th)
            .clicked()
            && let (Some(a), Some(d)) = (amt, days)
        {
            cx.send(UserCommand::Subscriptions(
                SubscriptionsCommand::AddLocalSchedule {
                    label: st.local_label.trim().to_owned(),
                    recipient: st.local_recipient.trim().to_owned(),
                    amount_str: a.to_decimal_string(),
                    interval_days: d,
                },
            ));
            st.local_label.clear();
            st.local_recipient.clear();
            st.local_amount.clear();
        }
    });

    kit::divider(ui, &th);
    if subs.local_schedules.is_empty() {
        EmptyState::new(
            Icon::Timer,
            "No local schedules",
            "Pull-free schedules stay encrypted on this computer; nobody can pull without you.",
        )
        .show(ui, &th);
        return;
    }
    for s in &subs.local_schedules {
        ui.horizontal_wrapped(|ui| {
            kit::kv(
                ui,
                &th,
                &s.label,
                &format!(
                    "{} every {}d to {}",
                    snap.display_amount(s.amount),
                    (s.interval_secs / 86_400).max(1),
                    crate::untrusted::shown_or(&s.recipient, 24, "recipient")
                ),
            );
            if s.active && Button::tertiary("Cancel").compact().show(ui, &th).clicked() {
                cx.send(UserCommand::Subscriptions(
                    SubscriptionsCommand::CancelLocalSchedule { id: s.id },
                ));
            }
        });
    }
}
