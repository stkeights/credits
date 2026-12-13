// SPDX-License-Identifier: Apache-2.0
//! Shared UI view-model types, tab definitions, action items, and responsive container geometry.

use xcr_console_render::Tone;

/// Active top-level dashboard tab (`Wallet` or `Node`), switchable live with `[Tab]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppTab {
    Wallet,
    Node,
}

impl AppTab {
    pub const fn toggle(self) -> Self {
        match self {
            Self::Wallet => Self::Node,
            Self::Node => Self::Wallet,
        }
    }
}

/// Interactive toolbar actions for the Wallet tab.
pub const WALLET_ACTIONS: &[(&str, &str)] = &[
    ("1", "Receive"),
    ("2", "Send"),
    ("3", "New wallet"),
    ("4", "Restore"),
    ("5", "Pay this wallet"),
    ("h", "History"),
    ("p", "Profiles"),
    ("v", "Verify backup"),
    ("s", "Sweep node"),
    ("u", "Unlock/Lock"),
    ("r", "Refresh"),
    ("q", "Quit"),
];

/// Interactive toolbar actions for the Node tab.
pub const NODE_ACTIONS: &[(&str, &str)] = &[
    ("1", "Start"),
    ("2", "Stop"),
    ("3", "Network"),
    ("r", "Refresh"),
    ("q", "Quit"),
];

pub const fn actions_for_tab(tab: AppTab) -> &'static [(&'static str, &'static str)] {
    match tab {
        AppTab::Wallet => WALLET_ACTIONS,
        AppTab::Node => NODE_ACTIONS,
    }
}

/// Current session wallet unlock state.
#[derive(Clone, Debug)]
pub enum Identity {
    Missing,
    Locked,
    Open { text: String },
}

/// A line inside a floating modal card.
#[derive(Clone, Debug)]
pub enum DialogLine {
    Blank,
    Text(String),
    Muted(String),
    Chip(Tone, String),
    KeyVal(String, String),
    Address(String),
    Code(String),
}

/// Optional interactive text / secret input well rendered inside a floating modal.
#[derive(Clone, Copy, Debug)]
pub struct ModalInput<'a> {
    pub label: &'a str,
    pub value: &'a str,
    pub secret: bool,
    pub placeholder: &'a str,
}

/// Specification for `overlay_modal`.
pub struct ModalView<'a> {
    pub title: &'a str,
    pub tone: Tone,
    pub lines: &'a [DialogLine],
    pub input: Option<ModalInput<'a>>,
    pub footer_hint: &'a str,
}

/// Computes `(container_x, container_w)` for `cols`.
pub fn container_bounds(cols: usize) -> (usize, usize) {
    if cols >= 124 {
        let cw = (cols - 14).min(132);
        ((cols - cw) / 2, cw)
    } else if cols >= 84 {
        (2, cols - 4)
    } else {
        (0, cols)
    }
}

/// Number of columns per row inside the interactive Actions bar for a given `inner_w`.
pub fn action_cols_per_row(inner_w: usize, item_count: usize) -> usize {
    if item_count <= 5 && inner_w >= 88 {
        item_count.max(1)
    } else if inner_w >= 88 {
        4
    } else if inner_w >= 54 {
        3
    } else {
        2
    }
}

pub(crate) fn action_rows_needed(inner_w: usize, item_count: usize) -> usize {
    let cols_per_row = action_cols_per_row(inner_w, item_count);
    item_count.div_ceil(cols_per_row) + 2
}
