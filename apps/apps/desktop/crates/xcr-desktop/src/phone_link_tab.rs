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

//! "Use this computer from your phone" on Node (`backend::home_node`): the code that lets
//! Credits Mobile use this computer's node, the node's port, and sending what this computer
//! earns to a phone's wallet. It says and does what Credits Mobile's "Your computer" screen
//! expects; the two sides use the same code and show the same address to compare.
//!
//! Why it looks the way it does:
//!
//! - Two cards side by side, one job each (Hick's law): the left lets the phone use this
//!   computer, the right decides where rewards go. Neither asks for anything that signs.
//! - The warning is specific and sits next to the code it is about: the phone talks to this
//!   computer unencrypted over the local network, so only on a network you trust; and what the
//!   phone can't do (control this computer). Nothing here promises remote control.
//! - Sending rewards elsewhere is an explicit step (Nielsen 5, no pre-ticked choice): paste the
//!   key, read the sentence that says where rewards go and that this computer can't spend them,
//!   compare the address ending with the phone, then choose. The way back is one button, shown
//!   right where the choice is (loss aversion: the undo is in sight).
//! - The port is shown, not asked for; changing it is behind "Change port" (progressive
//!   disclosure) and only needed when another program took it, which the card then says.
//! - No payout times in seconds: rewards follow the network's epochs, so the words say "from
//!   now on" and nothing more precise.

use eframe::egui;
use xcr_sdk::QrCode;
use xcr_ui::{Button, Icon, TextField, Tone, space};

use crate::backend::home_node::{
    HomeNodeCommand, HomeNodeView, compare_line, parse_watch_key, watch_key_hex,
};
use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand};
use crate::kit;
use crate::shell::Cx;

/// The card's title, which search brings into view.
pub const TITLE: &str = "Use this computer from your phone";
/// The second card's title.
pub const REWARDS_TITLE: &str = "Send rewards to a phone";

/// What the cards remember between frames (kept in egui's memory: nothing here is secret).
#[derive(Clone, Default)]
pub struct PhoneLinkUi {
    pub key_text: String,
    /// The key was checked and the person is reading the consent sentence.
    pub consent: bool,
    pub port_text: String,
    pub changing_port: bool,
    qr: Option<(String, QrCode)>,
    /// The wallet and network the card last asked the backend to read.
    asked: Option<(xcr_primitives::Address, ActiveNetworkMode)>,
}

fn state_id() -> egui::Id {
    egui::Id::new("phone-link-tab")
}

fn network_words(mode: ActiveNetworkMode) -> &'static str {
    match mode {
        ActiveNetworkMode::PracticeTestnet => "practice network",
        ActiveNetworkMode::MainnetLiveOrStandby => "Mainnet",
    }
}

/// The view for the wallet and network open now; an empty one while another's is loaded.
fn view(snap: &UiSnapshot) -> HomeNodeView {
    if snap.home_node.scope == Some((snap.account_address, snap.active_mode)) {
        snap.home_node.clone()
    } else {
        HomeNodeView::default()
    }
}

/// Draws both cards on Node.
pub fn render(ui: &mut egui::Ui, cx: &mut Cx) {
    let id = state_id();
    let mut st: PhoneLinkUi = ui.data_mut(|d| d.get_temp(id).unwrap_or_default());
    // A wallet or network the card hasn't been read for yet: read it now rather than at the
    // poller's next round.
    let now = Some((cx.snap.account_address, cx.snap.active_mode));
    if cx.snap.home_node.scope != now && st.asked != now {
        st.asked = now;
        cx.send(UserCommand::HomeNode(HomeNodeCommand::Refresh));
    }
    let mut both = (cx, st);
    kit::split(
        ui,
        &mut both,
        |ui, (cx, st)| link_card(ui, cx, st),
        |ui, (cx, st)| rewards_card(ui, cx, st),
    );
    let st = both.1;
    ui.data_mut(|d| d.insert_temp(id, st));
}

fn link_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PhoneLinkUi) {
    let th = cx.th;
    let snap = cx.snap;
    let v = view(snap);
    kit::card(ui, &th, TITLE, |ui| {
        if v.scope.is_none() {
            kit::note(ui, &th, "Looking up this computer's addresses…");
            return;
        }
        kit::para(
            ui,
            &th,
            &format!(
                "Your phone can use this computer's node on the {} instead of someone else's. On the phone open You, Settings, Your computer, then scan this code or paste it.",
                network_words(snap.active_mode)
            ),
        );
        ui.add_space(space::SM);
        if !snap.earning_enabled || v.running_port.is_none() {
            kit::status_line(
                ui,
                &th,
                Tone::Warning,
                Icon::Info,
                "The node runs while this computer earns. Turn on Earn in the background under Mining and proving, and your phone can use it.",
            );
        }
        if v.port_busy {
            let now = v.running_port.map_or_else(String::new, |p| {
                format!(", so the node uses port {p} for now")
            });
            kit::status_line(
                ui,
                &th,
                Tone::Warning,
                Icon::Alert,
                &format!(
                    "Port {} is taken by another program{now}. Your phone looks for it on {}: choose another port below and show your phone the new code.",
                    v.port, v.port
                ),
            );
        }
        if v.code.is_empty() {
            kit::status_line(
                ui,
                &th,
                Tone::Neutral,
                Icon::Offline,
                "This computer isn't on a local network right now. Connect it to the same Wi-Fi or home network as your phone.",
            );
        } else {
            if st.qr.as_ref().is_none_or(|(c, _)| *c != v.code) {
                st.qr = QrCode::encode_str(&v.code)
                    .ok()
                    .map(|q| (v.code.clone(), q));
            }
            ui.horizontal_top(|ui| {
                crate::theme_qr::draw_qr_code(
                    ui,
                    st.qr.as_ref().map(|(_, q)| q),
                    168.0,
                    th.pal.border,
                );
                ui.vertical(|ui| {
                    let addrs: Vec<String> = v
                        .lan
                        .iter()
                        .map(|ip| std::net::SocketAddr::new(*ip, v.port).to_string())
                        .collect();
                    kit::kv(ui, &th, "This computer", &addrs.join(", "));
                    kit::kv(ui, &th, "Network", network_words(snap.active_mode));
                    kit::kv(ui, &th, "Port", &v.port.to_string());
                });
            });
            ui.add_space(space::XS);
            kit::copy_field(ui, &th, "Code for your phone", &v.code, true);
        }
        ui.add_space(space::SM);
        // Specific, and next to the code it is about.
        kit::status_line(
            ui,
            &th,
            Tone::Info,
            Icon::Security,
            "Only on a network you trust. Your phone talks to this computer unencrypted over your local network, so use it on your home Wi-Fi, not public Wi-Fi. The phone can't control this computer: it can't turn earning on or off, change a setting or see this wallet. It only reads the network from the node and passes on payments signed on the phone.",
        );
        kit::divider(ui, &th);
        port_row(ui, cx, st, &v);
    });
}

fn port_row(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PhoneLinkUi, v: &HomeNodeView) {
    let th = cx.th;
    if !st.changing_port {
        kit::note(
            ui,
            &th,
            &format!(
                "The node keeps port {} every time it starts, so your phone finds it again.",
                v.port
            ),
        );
        if kit::tertiary(ui, &th, "Change port").clicked() {
            st.changing_port = true;
            st.port_text = v.port.to_string();
        }
        return;
    }
    TextField::new("Port for this network's node", &mut st.port_text)
        .hint("1024 to 65535")
        .show(ui, &th);
    ui.add_space(space::XS);
    kit::button_row(ui, |ui| {
        let ok = st.port_text.trim().parse::<u16>().is_ok_and(|p| p >= 1024);
        let label = if ok {
            "Use this port"
        } else {
            "Enter a port from 1024 to 65535"
        };
        let r = Button::primary("Use this port")
            .compact()
            .blocked((!ok).then_some(label))
            .show(ui, &th);
        if r.clicked() && ok {
            cx.send(UserCommand::HomeNode(HomeNodeCommand::SetPort(
                st.port_text.trim().to_owned(),
            )));
            st.changing_port = false;
        }
        if kit::tertiary(ui, &th, "Cancel").clicked() {
            st.changing_port = false;
        }
    });
    kit::note(
        ui,
        &th,
        "The node starts again on the new port. Show your phone the new code afterwards.",
    );
}

fn rewards_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PhoneLinkUi) {
    let th = cx.th;
    let snap = cx.snap;
    let v = view(snap);
    kit::card(ui, &th, REWARDS_TITLE, |ui| {
        if v.scope.is_none() {
            kit::note(ui, &th, "Looking up where this computer's rewards go…");
            return;
        }
        if let Some(phone) = v.phone {
            st.consent = false;
            kit::status_line(
                ui,
                &th,
                Tone::Success,
                Icon::Confirmed,
                &format!(
                    "Rewards from this computer go to the phone wallet ending {}; this computer can't spend them.",
                    crate::backend::home_node::ending(&phone.to_address())
                ),
            );
            kit::kv(ui, &th, "Phone wallet", &compare_line(&phone.to_address()));
            kit::note(
                ui,
                &th,
                "Earnings on this screen and under Mining and proving count what this computer earned for its own wallet. Your phone shows what arrives there.",
            );
            ui.add_space(space::SM);
            if kit::secondary(ui, &th, Icon::Wallet, "Keep rewards on this computer").clicked() {
                cx.send(UserCommand::HomeNode(HomeNodeCommand::KeepRewardsHere));
            }
            return;
        }
        kit::para(
            ui,
            &th,
            &format!(
                "Phones don't earn by themselves. This computer can send what it earns on the {} to your phone's wallet instead of its own. On the phone open You, Settings, Your computer, and copy the key under Let your computer earn for this wallet.",
                network_words(snap.active_mode)
            ),
        );
        ui.add_space(space::SM);
        let r = TextField::new("Phone wallet key", &mut st.key_text)
            .hint("66 characters from your phone")
            .show(ui, &th);
        if r.changed() {
            st.consent = false;
        }
        let own = match snap.active_mode {
            ActiveNetworkMode::PracticeTestnet => snap.practice_pubkey,
            ActiveNetworkMode::MainnetLiveOrStandby => snap.mainnet_pubkey,
        };
        let checked =
            (!st.key_text.trim().is_empty()).then(|| parse_watch_key(&st.key_text, own.as_ref()));
        match checked {
            None => {
                kit::note(ui, &th, "Paste the key with Ctrl+V.");
            }
            Some(Err(why)) => {
                kit::status_line(ui, &th, Tone::Danger, Icon::Alert, why);
            }
            Some(Ok(phone)) if !st.consent => {
                kit::kv(ui, &th, "Phone wallet", &compare_line(&phone.to_address()));
                ui.add_space(space::XS);
                if kit::secondary(ui, &th, Icon::Forward, "Continue").clicked() {
                    st.consent = true;
                }
            }
            Some(Ok(phone)) => consent(ui, cx, st, &phone),
        }
    });
}

/// The explicit step: where rewards go, that this computer can't spend them, and the address to
/// compare with the phone.
fn consent(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PhoneLinkUi, phone: &xcr_crypto::PublicKey) {
    let th = cx.th;
    let addr = phone.to_address();
    kit::status_line(
        ui,
        &th,
        Tone::Warning,
        Icon::Info,
        &format!(
            "Rewards from this computer go to the phone wallet ending {}; this computer can't spend them.",
            crate::backend::home_node::ending(&addr)
        ),
    );
    kit::kv(ui, &th, "Phone wallet", &compare_line(&addr));
    kit::note(
        ui,
        &th,
        "Check that your phone shows the same address ending under Your computer, on the same network. What this computer already earned stays in its own wallet, and you can switch back at any time.",
    );
    ui.add_space(space::SM);
    kit::button_row(ui, |ui| {
        if Button::primary("Send rewards to this phone")
            .compact()
            .show(ui, &th)
            .clicked()
        {
            cx.send(UserCommand::HomeNode(HomeNodeCommand::SendRewardsTo {
                key_hex: watch_key_hex(phone),
            }));
            st.key_text.clear();
            st.consent = false;
        }
        if kit::tertiary(ui, &th, "Cancel").clicked() {
            st.consent = false;
        }
    });
}

/// One line for Mining and proving while rewards go to a phone.
pub fn mining_line(ui: &mut egui::Ui, th: &xcr_ui::Theme, snap: &UiSnapshot) {
    if let Some(phone) = view(snap).phone {
        kit::status_line(
            ui,
            th,
            Tone::Info,
            Icon::Wallet,
            &format!(
                "Rewards go to the phone wallet ending {}; this computer can't spend them. Change it in Node.",
                crate::backend::home_node::ending(&phone.to_address())
            ),
        );
    }
}
