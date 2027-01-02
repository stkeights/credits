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

//! Split: share costs with friends (`xcr_wallet::group_tabs`).
//!
//! Friends keep a group on their own phones and pass codes to each other: an invitation to
//! join, an entry for each shared cost, and each person's agreement to their share. Nothing
//! touches the network until someone settles up, and each person settles their own share.
//! Recording a cost, agreeing to a share, confirming a payment and settling up all sign, so
//! each goes through the review sheet.

use std::time::Duration;

use egui::{RichText, Ui};
use xcr_primitives::Hash32;
use xcr_sdk::QrCode;
use xcr_sdk::group_tabs::{
    GROUP_EXPENSE_PREFIX, GROUP_INVITE_PREFIX, GROUP_SIGNATURE_PREFIX, Group, MAX_GROUP_NAME_BYTES,
    MAX_MEMBER_NAME_BYTES,
};

use super::{PasteField, State, paste_field};
use crate::core::controller::group_tabs::{GroupTabCommand, ShareCode};
use crate::core::{Command, Controller, Snapshot};
use crate::ui::Review;
use crate::ui::theme::{CAPTION, Palette};
use crate::ui::widgets::{self, Tone};

mod expense;
mod group;

/// How long each QR code of a sequence stays on screen.
const FRAME_SECS: f64 = 0.45;

/// What the Split section keeps between frames.
#[derive(Default)]
pub struct Form {
    /// The name this person goes by in groups: kept for the next group.
    my_name: String,
    new_group: String,
    pub(super) invite: String,
    codes: String,
    /// A scanned or pasted code waiting to be read on the next frame.
    incoming: Option<String>,
    starting: bool,
    joining: bool,
    /// The group whose details are open (one at a time keeps the screen short).
    open: Option<Hash32>,
    expense: expense::Form,
    history: bool,
    qr: Vec<(String, QrCode)>,
}

impl Form {
    pub(super) fn open_group(&mut self, group: Hash32) {
        self.open = Some(group);
    }

    /// A code (or several) to read: an invitation to a group this phone doesn't have goes to
    /// Join, anything else is added straight away. Adding signs nothing.
    pub(super) fn take_codes(&mut self, text: String) {
        if !text.trim().is_empty() {
            self.incoming = Some(text);
        }
    }
}

/// Whether `text` is a whole group code: what the scanner hands over.
pub(super) fn is_group_code(text: &str) -> bool {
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

pub(super) fn split(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let mut review = None;
    let view = snap.group_tabs.of((snap.address, snap.network));
    if let Some(text) = st.split.incoming.take() {
        match invited_to(&text) {
            Some(id) if view.tab(&id).is_none() => {
                st.split.invite = text.trim().to_owned();
                st.split.joining = true;
            }
            _ => {
                st.split.codes.clear();
                ctrl.send(Command::GroupTabs(GroupTabCommand::Import(text)));
            }
        }
    }

    // What just happened and what to do next sits at the top, where the person is looking
    // (Nielsen 1: visibility of system status).
    if let Some(share) = &view.share {
        share_card(ui, pal, ctrl, &mut st.split.qr, share);
    }
    if let Some(e) = &view.error {
        widgets::callout(ui, pal, Tone::Danger, e);
    }

    if view.tabs.is_empty() {
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            "Split costs with friends. Record who paid for what, and each person agrees to their share on their own phone. Nothing is paid until someone settles up, and each person settles their own share.",
        );
    } else {
        widgets::group_header(ui, pal, "Your groups");
        for tab in &view.tabs {
            if let Some(r) = group::card(ui, pal, snap, ctrl, st, tab) {
                review = Some(r);
            }
        }
    }

    add_codes(ui, pal, snap, st);
    start_or_join(ui, pal, ctrl, st, view.tabs.is_empty());
    review
}

/// A code to send to the others, as text to copy and as QR codes to scan.
fn share_card(
    ui: &mut Ui,
    pal: &Palette,
    ctrl: &Controller,
    cache: &mut Vec<(String, QrCode)>,
    share: &ShareCode,
) {
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, &share.title);
        widgets::note(ui, pal, &share.hint);
        animated_qr(ui, pal, cache, &share.qr_parts);
        if share.qr_parts.is_empty() {
            widgets::note(
                ui,
                pal,
                "This is too long for QR codes: copy it and send it as a message.",
            );
        }
        if widgets::secondary(ui, pal, "Copy").clicked() {
            ui.ctx().copy_text(share.text.clone());
        }
        if widgets::tertiary(ui, pal, "Done").clicked() {
            ctrl.send(Command::GroupTabs(GroupTabCommand::DismissShare));
        }
    });
}

/// One QR code, or a sequence that changes every half second for the other phone's camera,
/// which reads the parts in any order.
fn animated_qr(ui: &mut Ui, pal: &Palette, cache: &mut Vec<(String, QrCode)>, parts: &[String]) {
    if parts.is_empty() {
        return;
    }
    if cache.len() != parts.len() || cache.first().is_none_or(|(p, _)| *p != parts[0]) {
        *cache = parts
            .iter()
            .filter_map(|p| QrCode::encode_str(p).ok().map(|q| (p.clone(), q)))
            .collect();
    }
    let i = ((ui.input(|i| i.time) / FRAME_SECS) as usize) % cache.len().max(1);
    ui.vertical_centered(|ui| {
        let size = ui.available_width().min(280.0);
        widgets::qr(ui, cache.get(i).map(|(_, q)| q), size, pal.border);
        if cache.len() > 1 {
            ui.label(
                RichText::new(format!("Code {} of {}", i + 1, cache.len()))
                    .size(CAPTION)
                    .color(pal.text_muted),
            );
        }
    });
    if cache.len() > 1 {
        ui.ctx()
            .request_repaint_after(Duration::from_secs_f64(FRAME_SECS / 2.0));
    }
}

/// Codes from the others: whatever they send is pasted or scanned here, in any order.
fn add_codes(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) {
    widgets::group_header(ui, pal, "Add what others sent");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::note(
            ui,
            pal,
            "Paste or scan the codes your group sends you: new costs, people agreeing, new members. Adding them signs nothing.",
        );
        paste_field(
            ui,
            pal,
            "Codes",
            &mut st.split.codes,
            "Starts with xcrgroup",
            PasteField::GroupCodes,
            &mut st.paste,
        );
        if widgets::pill_icon(ui, pal, xcr_ui::Icon::Scan, "Scan").clicked() {
            st.scan_requested = true;
        }
        let missing = st.split.codes.trim().is_empty().then_some("Paste or scan a code");
        if widgets::primary(ui, pal, missing.unwrap_or("Add"), missing.is_none()).clicked() {
            let text = std::mem::take(&mut st.split.codes);
            st.split.take_codes(text);
        }
        for line in &snap.group_tabs.of((snap.address, snap.network)).imported {
            if line.ok {
                widgets::ok_line(ui, pal, &line.text);
            } else {
                widgets::error(ui, pal, &line.text);
            }
        }
    });
}

/// Starting and joining are behind a tap each once there are groups (progressive disclosure),
/// and open from the start for someone with none.
fn start_or_join(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State, first: bool) {
    let f = &mut st.split;
    widgets::group_header(ui, pal, "New group");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if !(first || f.starting || f.joining) {
            if widgets::secondary(ui, pal, "Start a group").clicked() {
                f.starting = true;
            }
            if widgets::secondary(ui, pal, "Join with an invitation").clicked() {
                f.joining = true;
            }
            return;
        }
        if first || f.starting {
            widgets::card_title(ui, pal, "Start a group");
            widgets::field(ui, pal, "Group name", &mut f.new_group, "e.g. Lisbon trip");
            widgets::field(
                ui,
                pal,
                "Your name in it",
                &mut f.my_name,
                "What the others call you",
            );
            let missing = name_problem(&f.new_group, MAX_GROUP_NAME_BYTES, "Name the group")
                .or_else(|| name_problem(&f.my_name, MAX_MEMBER_NAME_BYTES, "Enter your name"));
            if widgets::primary(ui, pal, missing.unwrap_or("Start"), missing.is_none()).clicked() {
                // Starting signs nothing and costs nothing: no review needed.
                ctrl.send(Command::GroupTabs(GroupTabCommand::Create {
                    name: f.new_group.trim().to_owned(),
                    my_name: f.my_name.trim().to_owned(),
                }));
                f.new_group.clear();
                f.starting = false;
            }
        }
        if first || f.joining {
            widgets::card_title(ui, pal, "Join with an invitation");
            paste_field(
                ui,
                pal,
                "Invitation",
                &mut f.invite,
                "Starts with xcrgroup1_",
                PasteField::GroupInvite,
                &mut st.paste,
            );
            if widgets::pill_icon(ui, pal, xcr_ui::Icon::Scan, "Scan").clicked() {
                st.scan_requested = true;
            }
            widgets::field(
                ui,
                pal,
                "Your name in it",
                &mut f.my_name,
                "What the others call you",
            );
            let invite = f.invite.trim();
            let missing = if invite.is_empty() {
                Some("Paste or scan the invitation")
            } else if invited_to(invite).is_none() {
                Some("That isn't an invitation")
            } else {
                name_problem(&f.my_name, MAX_MEMBER_NAME_BYTES, "Enter your name")
            };
            if widgets::primary(ui, pal, missing.unwrap_or("Join"), missing.is_none()).clicked() {
                // Joining signs nothing and owes nothing: nobody can be made to owe without
                // agreeing on their own phone.
                ctrl.send(Command::GroupTabs(GroupTabCommand::Join {
                    invite: invite.to_owned(),
                    my_name: f.my_name.trim().to_owned(),
                }));
                f.invite.clear();
                f.joining = false;
            }
        }
        if !first && widgets::tertiary(ui, pal, "Not now").clicked() {
            f.starting = false;
            f.joining = false;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_whole_group_codes_are_taken_from_the_scanner() {
        assert!(is_group_code(" xcrgroup1_abc "));
        assert!(is_group_code("xcrgroupiou1_abc"));
        assert!(is_group_code("xcrgroupsig1_abc"));
        assert!(!is_group_code("xcrpart1_abc"));
        assert!(!is_group_code("address:abc"));
    }

    #[test]
    fn names_are_checked_before_anything_is_sent() {
        assert_eq!(
            name_problem("  ", 32, "Enter your name"),
            Some("Enter your name")
        );
        assert_eq!(
            name_problem(&"é".repeat(17), 32, "x"),
            Some("Shorten the name")
        );
        assert_eq!(name_problem(" Sam ", 32, "x"), None);
        assert_eq!(invited_to("xcrgroup1_nonsense"), None);
        let g = Group::create(
            "Flat",
            xcr_primitives::Address::from_bytes([1; 32]),
            "A",
            1,
            [2; 16],
        )
        .unwrap();
        assert_eq!(invited_to(&format!(" {} ", g.to_invite())), Some(g.id));
        assert_eq!(invited_to(&format!("{} x", g.to_invite())), None);
    }
}
