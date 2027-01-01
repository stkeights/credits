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

//! Node: which network this app follows, how it's connected, and the network's own figures.

use eframe::egui;
use xcr_primitives::Amount;
use xcr_ui::{Button, Icon, StatTile, StatusChip, TextField, Tone, space};

use crate::backend::{ActiveNetworkMode, UserCommand, mainnet_opens_in, mainnet_opens_text};
use crate::kit;
use crate::nav::{self, NODE_SEGMENTS, Screen};
use crate::shell::Cx;

/// Combined Mining and Node screen (`["Mining and proving", "Node"]`).
pub fn show_combined(
    ui: &mut egui::Ui,
    cx: &mut Cx,
    segment: &mut usize,
    offline: &mut crate::offline_tab::OfflineUi,
) {
    let th = cx.th;
    let snap = cx.snap;
    kit::page_header(ui, &th, Screen::Node.label(), Screen::Node.blurb(), |ui| {
        if *segment == nav::node::MINING {
            let chip = if snap.earning_enabled {
                StatusChip::new(Tone::Success, Icon::Earn, "Earning")
            } else {
                StatusChip::new(Tone::Neutral, Icon::Held, "Paused")
            };
            chip.show(ui, &th);
        } else {
            let chip = if snap.node_online {
                StatusChip::new(Tone::Success, Icon::Online, "Connected")
            } else {
                StatusChip::new(Tone::Warning, Icon::Syncing, "Connecting")
            };
            chip.show(ui, &th);
        }
    });
    *segment = (*segment).min(NODE_SEGMENTS.len() - 1);
    kit::segments(ui, &th, segment, &NODE_SEGMENTS);
    ui.add_space(space::MD);
    if *segment == nav::node::MINING {
        super::mining::render_body(ui, cx);
    } else {
        render_node_body(ui, cx, offline);
    }
}

fn render_node_body(ui: &mut egui::Ui, cx: &mut Cx, offline: &mut crate::offline_tab::OfflineUi) {
    let th = cx.th;
    let snap = cx.snap;

    let epoch = kit::count(snap.epoch);
    let peers = kit::count(u64::from(snap.connected_peers));
    let miners = kit::count(u64::from(snap.active_miners.max(1)));
    // The network's figure, not the user's: shown even while balances are hidden.
    // Whole XCR: the decimals of a supply in the millions only make the tile overflow.
    let supply = kit::count(snap.circulating_supply.bits() / xcr_primitives::BITS_PER_CREDIT);
    let unit = "XCR";
    let cols = kit::stat_columns(ui);
    let tiles: [(&str, &str, Option<&str>, Icon, Tone); 4] = [
        // The network settles shared changes once a minute (its "epoch"); the tile counts
        // those minutes in plain words (DESIGN.md §1.5, GETTING_STARTED "What takes longer").
        ("Network minute", &epoch, None, Icon::Timer, Tone::Info),
        (
            "Connected peers",
            &peers,
            None,
            Icon::Network,
            Tone::Success,
        ),
        (
            "Computers earning",
            &miners,
            None,
            Icon::Earn,
            Tone::Warning,
        ),
        (
            "XCR in circulation",
            &supply,
            Some(unit),
            Icon::Coins,
            Tone::Neutral,
        ),
    ];
    for chunk in tiles.chunks(cols) {
        kit::columns(ui, cols, |c| {
            for (i, (label, value, unit, icon, tone)) in chunk.iter().enumerate() {
                let mut t = StatTile::new(label, value).icon(*icon, *tone);
                if let Some(u) = unit {
                    t = t.unit(u);
                }
                t.show(&mut c[i], &th);
            }
        });
        ui.add_space(space::CARD_GAP);
    }

    kit::split(
        ui,
        cx,
        |ui, cx| {
            kit::card(ui, &th, "Network", |ui| {
                kit::para(
                    ui,
                    &th,
                    &format!(
                        "The practice network runs today so you can earn and try everything. Mainnet uses real XCR. {}",
                        if snap.mainnet_open {
                            String::from("It is open now.")
                        } else {
                            mainnet_opens_text(snap.seconds_to_mainnet)
                        }
                    ),
                );
                ui.add_space(space::SM);
                let modes = [
                    ActiveNetworkMode::PracticeTestnet,
                    ActiveNetworkMode::MainnetLiveOrStandby,
                ];
                let mut sel = modes
                    .iter()
                    .position(|m| *m == snap.active_mode)
                    .unwrap_or(0);
                if kit::segments(ui, &th, &mut sel, &["Practice network", "Mainnet"]).changed() {
                    cx.send(UserCommand::SetActiveNetwork(modes[sel]));
                }
                ui.add_space(space::XS);
                // What happens next and when, in words, where the move is chosen (the
                // command palette's "Move to mainnet when it opens" lands here).
                if snap.active_mode == ActiveNetworkMode::PracticeTestnet && !snap.mainnet_open {
                    let (icon, words) = if snap.auto_mainnet_armed {
                        (
                            Icon::Timer,
                            "This app moves to mainnet by itself once mainnet is open. Nothing to do until then.",
                        )
                    } else {
                        (
                            Icon::Info,
                            "This app stays on the practice network until you choose Mainnet above.",
                        )
                    };
                    kit::status_line(ui, &th, Tone::Neutral, icon, words);
                }
                if snap.mainnet_open {
                    kit::kv(ui, &th, "Mainnet", "Open");
                } else if snap.seconds_to_mainnet > 0 {
                    // Coarse, with the exact date on hover: no ticking seconds.
                    ui.scope(|ui| {
                        kit::kv(
                            ui,
                            &th,
                            "Mainnet opens",
                            &mainnet_opens_in(snap.seconds_to_mainnet),
                        );
                    })
                    .response
                    .on_hover_text(mainnet_opens_text(snap.seconds_to_mainnet));
                } else {
                    kit::kv(ui, &th, "Mainnet", "Not open yet");
                }
                kit::kv(
                    ui,
                    &th,
                    "Burned so far",
                    &snap.display_amount(snap.total_burned),
                );
            });
            telemetry_card(ui, cx);
        },
        |ui, cx| {
            kit::card(ui, &th, "Nodes", |ui| {
                kit::para(
                    ui,
                    &th,
                    "While this computer earns, the app talks to its own node. Otherwise it uses its own list of nodes: it meets them through the few built into the app, nodes on the same network and nodes you add, and never depends on any one of them. Add a friend's node, or one of your own.",
                );
                ui.add_space(space::SM);
                let id = ui.id().with("add-node");
                let mut text: String = ui.data_mut(|d| d.get_temp(id).unwrap_or_default());
                TextField::new("Add a node", &mut text)
                    .hint("203.0.113.7 or 203.0.113.7:9501")
                    .show(ui, &th);
                ui.add_space(space::XS);
                let add = Button::secondary("Add").icon(Icon::Add).show(ui, &th);
                if add.clicked() && !text.trim().is_empty() {
                    cx.send(UserCommand::AddNode(std::mem::take(&mut text)));
                }
                ui.data_mut(|d| d.insert_temp(id, text));
            });
            ui.add_space(space::CARD_GAP);
            kit::card(ui, &th, "This computer", |ui| {
                kit::copy_field(
                    ui,
                    &th,
                    "Data folder",
                    &cx.host.app_dir.display().to_string(),
                    true,
                );
            });
        },
    );
    // Use this computer from your phone: the code for the phone, and rewards to a phone.
    crate::phone_link_tab::render(ui, cx);
    // Offline and connectivity: paying and receiving without a connection.
    crate::offline_tab::render(ui, cx.snap, &cx.th.pal, offline, cx.host.cmd_tx);
}

/// Live fee-room, relay reachability, and supply-line telemetry from the node.
fn telemetry_card(ui: &mut egui::Ui, cx: &Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let t = &snap.node_telemetry;
    kit::card(ui, &th, "Network telemetry", |ui| {
        kit::kv(
            ui,
            &th,
            "Peers reached (24h)",
            &kit::count(u64::from(t.peers_seen_24h)),
        );
        kit::kv(
            ui,
            &th,
            "Finalized transactions",
            &kit::count(t.finalized_tx_count),
        );
        if t.fee_market_loaded {
            kit::divider(ui, &th);
            kit::kv(
                ui,
                &th,
                "Elastic fee rooms",
                if t.elastic_fee_active {
                    "Active (busy)"
                } else {
                    "Normal (base floor)"
                },
            );
            kit::kv(
                ui,
                &th,
                "Fast-pay min fee",
                &Amount::from_bits(t.fast_pay_min_fee_bits).format_display(),
            );
            kit::kv(
                ui,
                &th,
                "Contract min fee",
                &Amount::from_bits(t.contract_min_fee_bits).format_display(),
            );
            kit::kv(
                ui,
                &th,
                "Private pool min fee",
                &Amount::from_bits(t.pool_min_fee_bits).format_display(),
            );
        }
        if t.work_rate_loaded {
            kit::divider(ui, &th);
            kit::kv(
                ui,
                &th,
                "Supply line work (last minute)",
                &kit::count(t.last_verified_work),
            );
            kit::kv(
                ui,
                &th,
                "Supply line distributed",
                &Amount::from_bits(t.last_distributed_bits).format_display(),
            );
        }
    });
}
