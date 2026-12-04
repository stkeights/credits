// SPDX-License-Identifier: Apache-2.0

//! Together (`docs/DESIGN.md` §7): held payments, group pledges (all at once or in stages),
//! polls and burn receipts, and splitting costs with friends. The cards themselves live in
//! [`crate::together_tab`], [`crate::staged_tab`] and [`crate::split_tab`].

use eframe::egui;
use xcr_ui::space;

use crate::kit;
use crate::nav::{Screen, TOGETHER_SEGMENTS};
use crate::shell::Cx;
use crate::together_tab::{self, TogetherUi};

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut TogetherUi) {
    let th = cx.th;
    kit::page_header(ui, &th, "Together", Screen::Together.blurb(), |_| {});
    // Two segments rather than one long page: splitting costs is its own task with its own
    // master and detail (Hick's law: fewer things to choose from at once).
    kit::segments(ui, &th, &mut st.segment, &TOGETHER_SEGMENTS);
    ui.add_space(space::MD);
    match st.segment {
        1 => crate::split_tab::render(ui, cx, &mut st.split),
        _ => together_tab::render(ui, cx, st),
    }
}
