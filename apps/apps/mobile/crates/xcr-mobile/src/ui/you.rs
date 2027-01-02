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

//! You (`docs/DESIGN.md` §7): Together, Ownership, Family and recovery, Security (the checkup
//! and the safeguards), Offline and connectivity, Settings and Advanced, each one tap from here.
//! Each row's subtitle names what is inside in plain words, so a feature is found by what it
//! does (recognition over recall, Nielsen 6).

use egui::Ui;
use xcr_ui::{Avatar, Card, Icon, ListRow, Tone};

use super::theme::Palette;
use super::widgets::{self, Leading};
use super::{Go, Route};
use crate::core::{Command, Controller, Snapshot};

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, nav: &mut Option<Go>) {
    let theme = widgets::th(ui, pal);

    // Who this wallet is.
    let _ = Card::new().show(ui, &theme, |ui| {
        let name = if snap.handle.is_empty() {
            snap.short_address.clone()
        } else {
            snap.handle.clone()
        };
        let sub = format!("Your wallet on {}", snap.network.label());
        let r = ListRow::new(&name)
            .avatar(Avatar::Person(if snap.handle.is_empty() {
                String::from("You")
            } else {
                snap.handle.clone()
            }))
            .subtitle(&sub)
            .chevron()
            .show(ui, &theme);
        if r.clicked() {
            *nav = Some(Go::Push(Route::Handle));
        }
    });

    let rows = |ui: &mut Ui, nav: &mut Option<Go>, items: &[(Route, Icon, &str, &str)]| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for &(route, icon, title, sub) in items {
            if widgets::list_row(
                ui,
                pal,
                Leading::Icon(icon, Tone::Info),
                title,
                sub,
                "›",
                None,
            )
            .clicked()
            {
                *nav = Some(Go::Push(route));
            }
        }
    };

    let _ = Card::new().title("Community").show(ui, &theme, |ui| {
        rows(
            ui,
            nav,
            &[
                (
                    Route::Together,
                    Icon::Together,
                    "Together",
                    "Hold a payment, pledge together or in stages, split costs, burn",
                ),
                (
                    Route::Ownership,
                    Icon::Ownership,
                    "Ownership",
                    "Deeds, endorsements and the deposit filter",
                ),
                (
                    Route::Family,
                    Icon::Family,
                    "Family and recovery",
                    "Family pockets, people you look after, guardian key",
                ),
                (
                    Route::Warranties,
                    Icon::Deed,
                    "Warranties",
                    "Cards from shops: what's covered and until when",
                ),
            ],
        );
    });

    // The checkup's progress in words, then what else is there, so the row is findable by
    // what people look for (a scam, savings, inheritance), not only by "Security".
    let security_sub = format!(
        "Checkup: {} · scam shield, vault, inheritance",
        super::checkup::summary(snap).to_lowercase()
    );
    let link = if snap.online {
        "Online"
    } else {
        "Offline, retrying"
    };
    let link_sub = format!("{} · {link}", snap.network.label());
    let _ = Card::new().title("Account").show(ui, &theme, |ui| {
        rows(
            ui,
            nav,
            &[
                (Route::Security, Icon::Security, "Security", &security_sub),
                (
                    Route::Connectivity,
                    if snap.online {
                        Icon::Online
                    } else {
                        Icon::Offline
                    },
                    "Offline and connectivity",
                    &link_sub,
                ),
                (
                    Route::Settings,
                    Icon::Settings,
                    "Settings",
                    "Appearance, network, licences",
                ),
                (
                    Route::Advanced,
                    Icon::Advanced,
                    "Advanced",
                    "Prove ownership, tax records, your public address",
                ),
            ],
        );
    });

    ui.vertical_centered(|ui| {
        ui.label(
            xcr_ui::TextRole::Caption
                .text(format!("Credits Mobile {}", xcr_primitives::FULL_VERSION))
                .color(pal.text_faint),
        );
    });
}

/// Offline and connectivity: the network, the connection and when the wallet last synced.
pub fn connectivity(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller) {
    let theme = widgets::th(ui, pal);
    let _ = Card::new().title("Connection").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let chip = super::network_chip(snap);
        let status = if snap.online {
            "Talking to the network"
        } else {
            "Can't reach the network. Retrying."
        };
        let _ = ListRow::new(snap.network.label())
            .avatar(Avatar::Icon(Icon::Network, Tone::Info))
            .subtitle(status)
            .chip(chip)
            .static_row()
            .show(ui, &theme);
        let synced = match snap.last_sync {
            Some(t) => ago(t.elapsed().as_secs()),
            None => String::from("Not yet"),
        };
        // The network settles shared changes once a minute (its "epoch"); the row counts
        // those minutes in plain words, as desktop's Node screen does (DESIGN.md §1.5,
        // GETTING_STARTED "What takes longer").
        let minute = crate::core::group_thousands(u128::from(snap.epoch));
        for (title, value, icon) in [
            ("Last update", synced.as_str(), Icon::Refresh),
            ("Network minute", minute.as_str(), Icon::Timer),
        ] {
            let _ = ListRow::new(title)
                .avatar(Avatar::Icon(icon, Tone::Neutral))
                .value(value)
                .static_row()
                .show(ui, &theme);
        }
        if !snap.endpoint.is_empty() {
            let _ = ListRow::new("Node in use")
                .avatar(Avatar::Icon(Icon::Node, Tone::Neutral))
                .subtitle(&snap.endpoint)
                .static_row()
                .show(ui, &theme);
        }
    });
    let busy = snap.busy.is_some();
    let r = xcr_ui::Button::secondary("Refresh now")
        .icon(Icon::Refresh)
        .blocked(busy.then_some("Please wait…"))
        .full_width()
        .show(ui, &theme);
    if r.clicked() {
        ctrl.send(Command::Refresh);
    }
    widgets::note(
        ui,
        pal,
        "This app is a light wallet: it reads the network from nodes it has met, checks one \
         node's answers against another, and signs everything on this phone. While it's offline you can still look at your wallet; \
         sending and trading need a connection.",
    );
}

fn ago(secs: u64) -> String {
    match secs {
        0..=4 => String::from("Just now"),
        5..=59 => format!("{secs} s ago"),
        _ => format!("{} min ago", secs / 60),
    }
}
