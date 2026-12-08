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

//! Together, "Split costs": share costs with friends (`xcr_wallet::group_tabs`).
//!
//! Friends keep a group on their own devices and pass codes to each other: an invitation to
//! join, an entry for each shared cost, and each person's agreement to their share. Nothing
//! touches the network until someone settles up, and each person settles their own share.
//! Recording a cost, agreeing to a share, confirming a payment and settling up all sign, so each
//! goes through the review dialog. The same as Credits Mobile's Split, laid out for a desktop:
//! the groups and the forms on the left, the open group on the right.

use std::time::{Duration, Instant};

use eframe::egui;
use xcr_primitives::Hash32;
use xcr_sdk::group_tabs::{
    GROUP_EXPENSE_PREFIX, GROUP_INVITE_PREFIX, GROUP_SIGNATURE_PREFIX, Group, MAX_GROUP_NAME_BYTES,
    MAX_MEMBER_NAME_BYTES,
};
use xcr_ui::{Avatar, Banner, Icon, ListRow, TextField, Tone, space};

use crate::backend::group_tabs::{GroupTabCommand, ShareCode};
use crate::backend::{ActiveNetworkMode, UserCommand};
use crate::kit;
use crate::qr_sequence::{QrParts, animated_qr};
use crate::shell::Cx;
use crate::theme_qr::primary_button;

mod expense;
mod group;

#[cfg(test)]
mod tests;

/// How often the groups are read again while Split is open, and payments to this wallet looked
/// for on the network.
const REFRESH_EVERY: Duration = Duration::from_secs(30);

/// What Split keeps between frames.
#[derive(Default)]
pub struct SplitUi {
    /// The name this person goes by in groups: kept for the next group.
    my_name: String,
    new_group: String,
    invite: String,
    codes: String,
    /// A pasted code waiting to be read on the next frame.
    incoming: Option<String>,
    starting: bool,
    joining: bool,
    /// The group shown on the right. `None` shows the first.
    open: Option<Hash32>,
    expense: expense::Form,
    history: bool,
    qr: QrParts,
    last_refresh: Option<(Instant, ActiveNetworkMode)>,
}

impl SplitUi {
    /// A code (or several) to read: an invitation to a group this wallet doesn't have goes to
    /// Join, anything else is added straight away. Adding signs nothing.
    pub fn take_codes(&mut self, text: String) {
        if !text.trim().is_empty() {
            self.incoming = Some(text);
        }
    }

    /// Takes a pasted group code (an invitation, an entry, an agreement). Returns true if it
    /// was one.
    pub fn accept_code(&mut self, text: &str) -> bool {
        if is_group_code(text) {
            self.take_codes(text.trim().to_owned());
            true
        } else {
            false
        }
    }
}

/// Whether `text` is a whole group code.
pub fn is_group_code(text: &str) -> bool {
    let t = text.trim();
    [
        GROUP_INVITE_PREFIX,
        GROUP_EXPENSE_PREFIX,
        GROUP_SIGNATURE_PREFIX,
    ]
    .iter()
    .any(|p| t.starts_with(p))
}

/// The group a lone invitation is for.
fn invited_to(text: &str) -> Option<Hash32> {
    let t = text.trim();
    // An invitation for the largest group is a few thousand characters; anything far longer
    // isn't one, and isn't worth decoding on every frame.
    if t.len() > 16_000 || t.contains(char::is_whitespace) {
        return None;
    }
    Group::from_invite(t).ok().map(|g| g.id)
}

/// Why a name can't be used, as the button says it, or `None` if it can.
fn name_problem(name: &str, max_bytes: usize, empty: &'static str) -> Option<&'static str> {
    let n = name.trim();
    if n.is_empty() {
        Some(empty)
    } else if n.len() > max_bytes {
        Some("Shorten the name")
    } else {
        None
    }
}

fn send(cx: &Cx, c: GroupTabCommand) {
    let _ = cx.host.cmd_tx.send(UserCommand::GroupTabs(c));
}

fn field(ui: &mut egui::Ui, cx: &Cx, label: &str, text: &mut String, hint: &str) {
    TextField::new(label, text).hint(hint).show(ui, &cx.th);
}

pub fn render(ui: &mut egui::Ui, cx: &Cx, st: &mut SplitUi) {
    let snap = cx.snap;
    let due = st
        .last_refresh
        .is_none_or(|(t, m)| t.elapsed() >= REFRESH_EVERY || m != snap.active_mode);
    if due && !snap.locked {
        st.last_refresh = Some((Instant::now(), snap.active_mode));
        send(cx, GroupTabCommand::Refresh);
    }
    ui.ctx().request_repaint_after(REFRESH_EVERY);

    let view = &snap.group_tabs;
    if let Some(text) = st.incoming.take() {
        match invited_to(&text) {
            Some(id) if view.tab(&id).is_none() => {
                st.invite = text.trim().to_owned();
                st.joining = true;
            }
            _ => {
                st.codes.clear();
                send(cx, GroupTabCommand::Import(text));
            }
        }
    }
    // A group that left this wallet's book (another wallet, another network) isn't kept open.
    if st.open.is_some_and(|id| view.tab(&id).is_none()) {
        st.open = None;
    }

    // Master and detail: the groups and what to add on the left, the open group on the right,
    // so its balances stay in view while codes are pasted beside them.
    kit::split_ratio(
        ui,
        0.42,
        st,
        |ui, st| {
            groups_card(ui, cx, st);
            add_codes(ui, cx, st);
            start_or_join(ui, cx, st);
        },
        |ui, st| {
            // What just happened and what to do next sits at the top of the detail, where the
            // person is looking (Nielsen 1: visibility of system status).
            if let Some(share) = &view.share {
                share_card(ui, cx, &mut st.qr, share);
            }
            let open = st.open.or_else(|| view.tabs.first().map(|t| t.id));
            match open.and_then(|id| view.tab(&id)) {
                Some(tab) => group::card(ui, cx, st, tab),
                None if view.share.is_none() => {
                    kit::plain_card(ui, &cx.th, |ui| {
                        xcr_ui::EmptyState::new(
                            Icon::Together,
                            "No group open",
                            "Start a group or join one with an invitation, and it shows here with who owes what.",
                        )
                        .show(ui, &cx.th);
                    });
                }
                None => {}
            }
        },
    );
}

/// The groups this wallet is in, one row each. The row opens the group on the right.
fn groups_card(ui: &mut egui::Ui, cx: &Cx, st: &mut SplitUi) {
    let snap = cx.snap;
    let view = &snap.group_tabs;
    kit::card(ui, &cx.th, "Your groups", |ui| {
        if let Some(e) = &view.error {
            let _ = Banner::danger(e).show(ui, &cx.th);
        }
        if view.tabs.is_empty() {
            kit::para(
                ui,
                &cx.th,
                if view.loaded {
                    "Split costs with friends. Record who paid for what, and each person agrees to their share on their own device. Nothing is paid until someone settles up, and each person settles their own share."
                } else {
                    "Loading…"
                },
            );
            return;
        }
        let open = st.open.or_else(|| view.tabs.first().map(|t| t.id));
        for tab in &view.tabs {
            let people = match tab.members.len() {
                1 => String::from("Just you so far"),
                n => format!("{n} people"),
            };
            let subtitle = format!("{people} · {}", group::my_standing(snap, tab.my_net_bits));
            let waiting = tab.pending.iter().filter(|p| p.waits_for_me).count();
            // Already cleaned by the backend (`backend/group_tabs/view.rs`).
            let name = &tab.name;
            let mut row = ListRow::new(name)
                .avatar(Avatar::Icon(Icon::Together, Tone::Info))
                .subtitle(&subtitle);
            let chip = if waiting > 0 {
                "Waiting for you"
            } else if open == Some(tab.id) {
                "Open"
            } else {
                ""
            };
            if waiting > 0 {
                row = row.chip(xcr_ui::StatusChip::new(Tone::Warning, Icon::Pending, chip));
            } else if !chip.is_empty() {
                row = row.chip(xcr_ui::StatusChip::new(Tone::Info, Icon::Show, chip));
            }
            let r = row.show(ui, &cx.th);
            // A screen reader hears the chip and the line under the name too, not only the
            // name (WCAG 1.3.1).
            kit::name_row(&r, true, &[name, chip, &subtitle]);
            if r.clicked() {
                st.open = Some(tab.id);
                st.history = false;
            }
        }
    });
}

/// A code to send to the others, as text to copy and as QR codes for a phone to scan.
fn share_card(ui: &mut egui::Ui, cx: &Cx, cache: &mut QrParts, share: &ShareCode) {
    kit::card(ui, &cx.th, &share.title, |ui| {
        kit::para(ui, &cx.th, &share.hint);
        ui.add_space(space::XS);
        animated_qr(ui, &cx.th.pal, cache, &share.qr_parts, 240.0);
        if share.qr_parts.is_empty() {
            kit::note(
                ui,
                &cx.th,
                "This is too long for QR codes: copy it and send it as a message.",
            );
        }
        ui.add_space(space::XS);
        kit::button_row(ui, |ui| {
            kit::copy_button(ui, &cx.th, &share.text);
            if kit::tertiary(ui, &cx.th, "Done").clicked() {
                send(cx, GroupTabCommand::DismissShare);
            }
        });
    });
}

/// Codes from the others: whatever they send is pasted here, in any order.
fn add_codes(ui: &mut egui::Ui, cx: &Cx, st: &mut SplitUi) {
    kit::card(ui, &cx.th, "Add what others sent", |ui| {
        kit::para(
            ui,
            &cx.th,
            "Paste the codes your group sends you: new costs, people agreeing, new members. Adding them signs nothing.",
        );
        ui.add(
            kit::input_multiline(&mut st.codes)
                .hint_text("Starts with xcrgroup")
                .desired_rows(3)
                .desired_width(f32::INFINITY),
        );
        ui.add_space(space::XS);
        let missing = st.codes.trim().is_empty().then_some("Paste a code");
        if primary_button(ui, &cx.th.pal, missing.unwrap_or("Add"), missing.is_none()).clicked() {
            let text = std::mem::take(&mut st.codes);
            st.take_codes(text);
        }
        for line in &cx.snap.group_tabs.imported {
            let (tone, icon) = if line.ok {
                (Tone::Success, Icon::Confirmed)
            } else {
                (Tone::Danger, Icon::Warning)
            };
            kit::status_line(ui, &cx.th, tone, icon, &line.text);
        }
    });
}

/// Starting and joining are behind a click each once there are groups (progressive
/// disclosure), and open from the start for someone with none.
fn start_or_join(ui: &mut egui::Ui, cx: &Cx, st: &mut SplitUi) {
    let first = cx.snap.group_tabs.tabs.is_empty();
    kit::card(ui, &cx.th, "New group", |ui| {
        if !(first || st.starting || st.joining) {
            kit::button_row(ui, |ui| {
                if kit::secondary(ui, &cx.th, Icon::Add, "Start a group").clicked() {
                    st.starting = true;
                }
                if kit::secondary(ui, &cx.th, Icon::Together, "Join with an invitation").clicked() {
                    st.joining = true;
                }
            });
            return;
        }
        if first || st.starting {
            kit::subheading(ui, &cx.th, "Start a group");
            field(ui, cx, "Group name", &mut st.new_group, "e.g. Lisbon trip");
            field(
                ui,
                cx,
                "Your name in it",
                &mut st.my_name,
                "What the others call you",
            );
            let missing = name_problem(&st.new_group, MAX_GROUP_NAME_BYTES, "Name the group")
                .or_else(|| name_problem(&st.my_name, MAX_MEMBER_NAME_BYTES, "Enter your name"));
            if primary_button(
                ui,
                &cx.th.pal,
                missing.unwrap_or("Start"),
                missing.is_none(),
            )
            .clicked()
            {
                // Starting signs nothing and costs nothing: no review needed.
                send(
                    cx,
                    GroupTabCommand::Create {
                        name: st.new_group.trim().to_owned(),
                        my_name: st.my_name.trim().to_owned(),
                    },
                );
                st.new_group.clear();
                st.starting = false;
            }
        }
        if first {
            kit::divider(ui, &cx.th);
        }
        if first || st.joining {
            kit::subheading(ui, &cx.th, "Join with an invitation");
            field(
                ui,
                cx,
                "Invitation",
                &mut st.invite,
                "Starts with xcrgroup1_",
            );
            // Its own id: "Start a group" shows a field with the same label above it when this
            // is the first group, and two fields with one id share their state and focus.
            ui.push_id("join_name", |ui| {
                field(
                    ui,
                    cx,
                    "Your name in it",
                    &mut st.my_name,
                    "What the others call you",
                );
            });
            let invite = st.invite.trim();
            let missing = if invite.is_empty() {
                Some("Paste the invitation")
            } else if invited_to(invite).is_none() {
                Some("That isn't an invitation")
            } else {
                name_problem(&st.my_name, MAX_MEMBER_NAME_BYTES, "Enter your name")
            };
            if primary_button(ui, &cx.th.pal, missing.unwrap_or("Join"), missing.is_none())
                .clicked()
            {
                // Joining signs nothing and owes nothing: nobody can be made to owe without
                // agreeing on their own device.
                send(
                    cx,
                    GroupTabCommand::Join {
                        invite: invite.to_owned(),
                        my_name: st.my_name.trim().to_owned(),
                    },
                );
                st.invite.clear();
                st.joining = false;
            }
        }
        if !first && kit::tertiary(ui, &cx.th, "Not now").clicked() {
            st.starting = false;
            st.joining = false;
        }
    });
}
