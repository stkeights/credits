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

//! Your computer (You › Settings › Your computer): your own Credits Desktop as this phone's
//! node, added from the code it shows, and the key it can earn into this wallet with
//! (`core::home_node`, `core::controller::home_node`).
//!
//! Why it looks the way it does:
//!
//! - One job per card: "Your computer" (use it as a node) and "Let your computer earn for this
//!   wallet" (give it a key). Each card asks for one thing (Hick's law), and the second never
//!   asks for anything the phone signs.
//! - Recognition over recall: the code is scanned or pasted, never typed, and what it names is
//!   shown before anything is added (error prevention, Nielsen 5): the network and the
//!   addresses, with a plain line when the networks differ.
//! - The warning is specific: unencrypted, on the local network, so only on a network you
//!   trust; and what it can't do (control either device). No promise of anything more.
//! - The address to compare is shown the same way as on the computer (short address and its
//!   ending), so a wrong phone or a wrong network shows up at a glance.
//! - Removing says what changes and what doesn't (loss aversion: your money doesn't move), and
//!   adding the computer again is the same two taps.

use std::time::{Duration, Instant};

use egui::Ui;
use xcr_ui::{Avatar, Card, Icon, ListRow, StatusChip, TextRole, Tone as KitTone};

use super::nav::{Go, Route};
use super::theme::Palette;
use super::widgets::{self, Leading, Tone};
use crate::core::controller::home_node::HomeNodeCommand;
use crate::core::home_node::{self as core_home, HomeCode};
use crate::core::{Command, Controller, Network, Snapshot};

#[derive(Default)]
pub struct State {
    /// The code scanned or pasted, shown before it's added.
    code: String,
    /// The phone has a camera (set by the shell each frame).
    pub(super) can_scan: bool,
    pub(super) scan_requested: bool,
    pub(super) paste_requested: bool,
    /// "Use a new code" is open while a computer is already added.
    replacing: bool,
    /// "Remove your computer" was tapped: asking once more.
    confirm_remove: bool,
    key_qr: Option<(String, xcr_sdk::QrCode)>,
    key_copied_at: Option<Instant>,
}

impl State {
    /// Takes a code from Credits Desktop scanned or pasted anywhere in the app.
    pub fn accept_code(&mut self, text: &str) -> bool {
        let t = text.trim();
        if t.starts_with(core_home::PREFIX) {
            self.deliver_paste(t);
            true
        } else {
            false
        }
    }

    pub(super) fn deliver_paste(&mut self, text: &str) {
        self.code = text.trim().to_owned();
        self.replacing = true;
        self.confirm_remove = false;
    }
}

/// The row under Settings › Nodes that opens this screen.
pub fn entry(ui: &mut Ui, pal: &Palette, snap: &Snapshot, nav: &mut Option<Go>) {
    let computer = snap.home_node.computer_for(snap.address, snap.network);
    let sub = match (computer.first(), snap.home_node.reachable) {
        (Some(_), Some(up)) => format!("Asked first · {up}"),
        (Some(a), None) => format!("Not answering now · {a}"),
        (None, _) => String::from("Use your own Credits Desktop as this phone's node"),
    };
    if widgets::list_row(
        ui,
        pal,
        Leading::Icon(Icon::Node, KitTone::Info),
        "Your computer",
        &sub,
        "›",
        None,
    )
    .clicked()
    {
        *nav = Some(Go::Push(Route::HomeNode));
    }
}

fn network_words(n: Network) -> &'static str {
    match n {
        Network::Testnet => "practice network",
        Network::Mainnet => "Mainnet",
    }
}

fn addr_list(code: &[std::net::SocketAddr]) -> String {
    code.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let theme = widgets::th(ui, pal);
    let computer = snap
        .home_node
        .computer_for(snap.address, snap.network)
        .to_vec();
    let _ = Card::new().title("Your computer").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        if computer.is_empty() {
            st.replacing = true;
            widgets::note(
                ui,
                pal,
                "Use your own Credits Desktop as this phone's node, so the phone depends on nobody else's while you're home. On your computer open Node, then Use this computer from your phone, and scan the code it shows or paste it here.",
            );
        } else {
            added(ui, pal, snap, ctrl, st, &computer);
        }
        if st.replacing {
            add_from_code(ui, pal, snap, ctrl, st, !computer.is_empty());
        }
    });
    earn_key(ui, pal, snap, st);
}

/// The computer that's added: whether it answers, and Remove.
fn added(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    computer: &[std::net::SocketAddr],
) {
    let theme = widgets::th(ui, pal);
    let chip = match snap.home_node.reachable {
        Some(_) => StatusChip::new(KitTone::Success, Icon::Online, "Answering"),
        None => StatusChip::new(KitTone::Neutral, Icon::Offline, "Not answering"),
    };
    let _ = ListRow::new(&format!(
        "Your computer on the {}",
        network_words(snap.network)
    ))
    .avatar(Avatar::Icon(Icon::Node, KitTone::Info))
    .subtitle(&addr_list(computer))
    .chip(chip)
    .static_row()
    .show(ui, &theme);
    let words = if snap.home_node.reachable.is_some() {
        "This phone asks your computer first while you're on the same network, and other nodes when you're away. It still checks your computer's answers against another node."
    } else {
        "Your computer isn't answering right now, so this phone uses other nodes. It asks again about once a minute; open Credits Desktop on the same Wi-Fi and it's used again."
    };
    widgets::note(ui, pal, words);
    if st.confirm_remove {
        widgets::callout(
            ui,
            pal,
            Tone::Warning,
            "Remove your computer? This phone stops using it as a node. Your wallet, your money and your computer don't change, and you can add it again with its code.",
        );
        if widgets::destructive(ui, pal, "Remove").clicked() {
            st.confirm_remove = false;
            st.code.clear();
            ctrl.send(Command::HomeNode(HomeNodeCommand::Remove));
        }
        if widgets::tertiary(ui, pal, "Keep it").clicked() {
            st.confirm_remove = false;
        }
    } else {
        if !st.replacing && widgets::tertiary(ui, pal, "Use a new code").clicked() {
            st.replacing = true;
        }
        if widgets::tertiary(ui, pal, "Remove your computer").clicked() {
            st.confirm_remove = true;
        }
    }
}

/// Scan or paste a code, see what it names, then Add.
fn add_from_code(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    replacing: bool,
) {
    let _ = widgets::field(
        ui,
        pal,
        "Code from your computer",
        &mut st.code,
        "Starts with xcrhome1_",
    );
    ui.horizontal(|ui| {
        if st.can_scan && widgets::pill_icon(ui, pal, Icon::Scan, "Scan").clicked() {
            st.scan_requested = true;
        }
        if widgets::pill_icon(ui, pal, Icon::Copy, "Paste").clicked() {
            st.paste_requested = true;
        }
    });
    // What the code names, before anything is added. Only addresses parsed from the code are
    // shown, never the pasted text itself.
    let parsed = (!st.code.trim().is_empty()).then(|| core_home::parse(&st.code));
    let ready: Option<HomeCode> = match parsed {
        None => None,
        Some(Err(e)) => {
            widgets::error(ui, pal, e.words());
            None
        }
        Some(Ok(c)) if c.network != snap.network => {
            widgets::error(
                ui,
                pal,
                &format!(
                    "That code is for the {} and this phone is on the {}. Switch one of them so both use the same network.",
                    network_words(c.network),
                    network_words(snap.network)
                ),
            );
            None
        }
        Some(Ok(c)) => {
            widgets::kv(ui, pal, "Your computer", addr_list(&c.addrs));
            Some(c)
        }
    };
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Only on a network you trust. This phone talks to your computer unencrypted over your local network, so use it on your home Wi-Fi, not public Wi-Fi. Your computer can't control this phone and this phone can't control your computer: it only reads the network from it and sends payments you signed here.",
    );
    let label = match (&ready, st.code.trim().is_empty()) {
        (_, true) => "Scan or paste the code",
        (None, false) => "Check the code",
        (Some(_), false) if replacing => "Use this code",
        (Some(_), false) => "Add your computer",
    };
    let can = ready.is_some() && snap.busy.is_none();
    if widgets::primary(ui, pal, label, can).clicked() {
        ctrl.send(Command::HomeNode(HomeNodeCommand::Add {
            code: std::mem::take(&mut st.code),
        }));
        st.replacing = false;
    }
    if replacing && widgets::tertiary(ui, pal, "Cancel").clicked() {
        st.code.clear();
        st.replacing = false;
    }
}

/// The wallet's public key for a computer to earn into, as a QR code and text.
fn earn_key(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) {
    let theme = widgets::th(ui, pal);
    let key = snap.watch_key_hex.clone();
    let _ = Card::new()
        .title("Let your computer earn for this wallet")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Credits Desktop can send what it earns to this wallet instead of its own. Show it this key: on your computer open Node, Use this computer from your phone, then Send rewards to a phone. With it the computer can pay this wallet; it can't spend from it. This phone never earns or mines itself.",
            );
            widgets::kv(
                ui,
                pal,
                &format!("This wallet on the {}", network_words(snap.network)),
                core_home::compare_line(&snap.address),
            );
            if key.is_empty() {
                widgets::note(ui, pal, "Unlock your wallet to see its key.");
                return;
            }
            if st.key_qr.as_ref().is_none_or(|(k, _)| *k != key) {
                st.key_qr = xcr_sdk::QrCode::encode_str(&key)
                    .ok()
                    .map(|q| (key.clone(), q));
            }
            ui.vertical_centered(|ui| {
                widgets::qr(ui, st.key_qr.as_ref().map(|(_, q)| q), 180.0, pal.border);
            });
            ui.add(
                egui::Label::new(TextRole::Caption.text(&key).monospace().color(pal.text_muted))
                    .wrap(),
            );
            let copied = st
                .key_copied_at
                .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
            if widgets::pill_icon(ui, pal, Icon::Copy, if copied { "Copied" } else { "Copy key" })
                .clicked()
            {
                ui.ctx().copy_text(key.clone());
                st.key_copied_at = Some(Instant::now());
                ui.ctx().request_repaint_after(Duration::from_secs(2));
            }
            widgets::note(
                ui,
                pal,
                "Each network has its own key. Copy it while this phone is on the same network as your computer, and check that the computer shows the same address ending.",
            );
        });
}

#[cfg(test)]
mod tests {
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    use super::super::MobileApp;
    use crate::core::demo::demo_snapshot;
    use crate::core::{Appearance, Controller, Snapshot};
    use crate::runner::Insets;

    fn harness(snap: Snapshot, paste: Option<&str>) -> Harness<'static, MobileApp> {
        let ctx = egui::Context::default();
        let mut app = MobileApp::new(&ctx, Controller::offline(snap));
        app.open_home_node();
        if let Some(t) = paste {
            app.home_node.deliver_paste(t);
        }
        let mut h = Harness::builder()
            .with_size(egui::vec2(393.0, 2400.0))
            .build_state(
                |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
                app,
            );
        h.run_steps(2);
        h
    }

    fn has(h: &Harness<'static, MobileApp>, text: &str) -> bool {
        h.query_all_by_label_contains(text).next().is_some()
    }

    fn no_computer() -> Snapshot {
        Snapshot {
            home_node: Default::default(),
            ..demo_snapshot(Appearance::Light)
        }
    }

    #[test]
    fn an_added_computer_shows_whether_it_answers_and_how_to_remove_it() {
        let h = harness(demo_snapshot(Appearance::Light), None);
        assert!(has(&h, "192.168.1.20:9501"));
        assert!(has(&h, "Answering"));
        assert!(has(&h, "Remove your computer"));
        // The key to earn into, with the address to compare on the computer.
        let snap = demo_snapshot(Appearance::Light);
        assert!(has(&h, "Copy key"));
        assert!(has(&h, &crate::core::home_node::ending(&snap.address)));
    }

    #[test]
    fn a_code_shows_what_it_names_before_anything_is_added() {
        let h = harness(no_computer(), None);
        assert!(has(&h, "Scan or paste the code"));
        assert!(has(&h, "unencrypted"));
        let h = harness(no_computer(), Some("xcrhome1_testnet_192.168.1.20:9501"));
        assert!(has(&h, "Add your computer"));
        assert!(has(&h, "192.168.1.20:9501"));
    }

    #[test]
    fn a_bad_code_or_another_network_is_said_plainly_and_never_added() {
        let h = harness(no_computer(), Some("xcrhome1_testnet_8.8.8.8:9501"));
        assert!(has(&h, "outside your local network"));
        assert!(has(&h, "Check the code"));
        let h = harness(no_computer(), Some("xcrhome1_mainnet_192.168.1.20:9500"));
        assert!(has(&h, "That code is for the Mainnet"));
        assert!(!has(&h, "Add your computer"));
    }

    #[test]
    fn another_wallets_computer_is_never_shown() {
        // A record read for another wallet (the real one, while the decoy is open).
        let mut snap = demo_snapshot(Appearance::Light);
        snap.home_node.scope = Some((xcr_primitives::Address::from_bytes([9; 32]), snap.network));
        let h = harness(snap, None);
        assert!(!has(&h, "192.168.1.20"));
        assert!(has(&h, "Scan or paste the code"));
    }
}
