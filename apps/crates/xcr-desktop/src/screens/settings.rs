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

//! Settings: appearance (System / Light / Dark), accessibility (High contrast, Reduce motion),
//! privacy of figures, updates, accurate keyboard shortcuts, licences, and Advanced wallet details.

use eframe::egui;
use xcr_ui::{Icon, StatusChip, TextRole, Tone, space};

use crate::backend::{ThemePreference, UserCommand};
use crate::kit;
use crate::nav::{self, SETTINGS_SEGMENTS, Screen};
use crate::shell::Cx;
use crate::updater::{APP_FULL_VERSION, APP_GIT_SHA, AutoUpdateStatus};

#[derive(Default)]
pub struct SettingsUi {
    pub segment: usize,
    open_licence: Option<usize>,
}

pub fn show(
    ui: &mut egui::Ui,
    cx: &mut Cx,
    st: &mut SettingsUi,
    advanced: &mut super::advanced::AdvancedUi,
) {
    let th = cx.th;
    kit::page_header(ui, &th, "Settings", Screen::Settings.blurb(), |_| {});
    st.segment = st.segment.min(SETTINGS_SEGMENTS.len() - 1);
    kit::segments(ui, &th, &mut st.segment, &SETTINGS_SEGMENTS);
    ui.add_space(space::MD);
    if st.segment == nav::settings::ADVANCED {
        super::advanced::render_details(ui, cx, advanced);
        return;
    }
    kit::split(
        ui,
        &mut (&mut *cx, &mut *st),
        |ui, (cx, _)| {
            appearance(ui, cx);
            updates(ui, cx);
        },
        |ui, (cx, st)| {
            shortcuts(ui, cx);
            licences(ui, cx, st);
        },
    );
}

fn appearance(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Appearance and privacy", |ui| {
        kit::subheading(ui, &th, "Theme");
        let prefs = [
            ThemePreference::System,
            ThemePreference::Light,
            ThemePreference::Dark,
        ];
        let mut sel = prefs
            .iter()
            .position(|p| *p == snap.theme_preference)
            .unwrap_or(0);
        if kit::segments(ui, &th, &mut sel, &["System", "Light", "Dark"]).changed() {
            cx.send(UserCommand::SetThemePreference(prefs[sel]));
        }
        kit::divider(ui, &th);
        let mut hc = snap.high_contrast;
        if kit::toggle_row(
            ui,
            &th,
            &mut hc,
            "High contrast",
            "Strengthens text and border contrast across light and dark themes.",
        )
        .changed()
        {
            cx.send(UserCommand::SetHighContrast(hc));
        }
        kit::divider(ui, &th);
        let mut rm = snap.reduce_motion;
        if kit::toggle_row(
            ui,
            &th,
            &mut rm,
            "Reduce motion",
            "Disables transition animations and spinning indicators (also follows your OS setting).",
        )
        .changed()
        {
            cx.send(UserCommand::SetReduceMotion(rm));
        }
        kit::divider(ui, &th);
        let mut hide = snap.hide_figures;
        let hide_detail = format!(
            "Shows dots instead of amounts everywhere, for when others can see your screen. {}.",
            nav::shift_shortcut_label("H")
        );
        if kit::toggle_row(ui, &th, &mut hide, "Hide balances", &hide_detail).changed() {
            cx.send(UserCommand::SetHideFigures(hide));
        }
    });
}

fn updates(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Updates", |ui| {
        ui.horizontal(|ui| {
            ui.label(kit::figure(
                format!("Credits {APP_FULL_VERSION}"),
                th.pal.text,
            ))
            .on_hover_text(format!("Build {APP_GIT_SHA}"));
            match &snap.update_status {
                AutoUpdateStatus::StagedReady { .. } => {
                    StatusChip::new(Tone::Info, Icon::Download, "Update ready").show(ui, &th);
                }
                AutoUpdateStatus::Available { .. } | AutoUpdateStatus::Downloading { .. } => {
                    StatusChip::new(Tone::Info, Icon::Download, "Update available").show(ui, &th);
                }
                AutoUpdateStatus::Checking => {
                    StatusChip::new(Tone::Neutral, Icon::Refresh, "Checking").show(ui, &th);
                }
                AutoUpdateStatus::Error(_) => {
                    StatusChip::new(Tone::Warning, Icon::Alert, "Not checked").show(ui, &th);
                }
                AutoUpdateStatus::UpToDate => {
                    StatusChip::new(Tone::Success, Icon::Check, "Up to date").show(ui, &th);
                }
            }
        });
        if let AutoUpdateStatus::Error(why) = &snap.update_status {
            kit::note(ui, &th, why);
        }
        ui.add_space(space::XS);
        let mut auto = snap.auto_update_enabled;
        if kit::toggle_row(
            ui,
            &th,
            &mut auto,
            "Download updates on their own",
            "Credits always asks before it installs an update, and only installs ones signed \
             with the Credits release key.",
        )
        .changed()
        {
            cx.send(UserCommand::SetAutoUpdateEnabled(auto));
        }
        ui.add_space(space::XS);
        kit::button_row(ui, |ui| {
            if matches!(snap.update_status, AutoUpdateStatus::StagedReady { .. }) {
                if xcr_ui::Button::primary("Restart to update")
                    .icon(Icon::Download)
                    .compact()
                    .show(ui, &th)
                    .clicked()
                {
                    cx.send(UserCommand::ApplyUpdateAndRestart);
                }
            } else if kit::secondary(ui, &th, Icon::Refresh, "Check for updates").clicked() {
                cx.send(UserCommand::CheckForUpdatesNow);
            }
            if kit::tertiary(ui, &th, "Copy version").clicked() {
                ui.ctx().copy_text(String::from(APP_FULL_VERSION));
            }
        });
    });
}

/// Every keyboard shortcut, accurately matching `Screen::ALL` and `nav::COMMANDS`.
fn shortcuts(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    kit::card(ui, &th, "Keyboard shortcuts", |ui| {
        kit::kv(ui, &th, "Search screens and actions", nav::search_keycap());
        for c in nav::COMMANDS.iter().filter(|c| c.shortcut.is_some()) {
            let formatted = c
                .shortcut
                .map(nav::format_command_shortcut)
                .unwrap_or_default();
            kit::kv(ui, &th, c.title, &formatted);
        }
        let first = Screen::ALL.first().map_or("Home", |s| s.label());
        let last = Screen::ALL.last().map_or("Settings", |s| s.label());
        let range_label = format!("Open {first} … {last}");
        let keys_label = format!(
            "{} … {}, {}",
            nav::shortcut_label("1"),
            nav::shortcut_label("9"),
            nav::shortcut_label("0")
        );
        kit::kv(ui, &th, &range_label, &keys_label);
        kit::kv(ui, &th, "Confirm or submit", "Enter");
        kit::kv(ui, &th, "Close a dialog", "Esc");
        kit::kv(ui, &th, "Move between controls", "Tab, Shift+Tab");
        kit::note(ui, &th, "On a Mac, use Cmd instead of Ctrl.");
    });
}

/// The fonts and icons the app embeds, with their licence texts (`xcr_ui::BUNDLED_ASSETS`).
fn licences(ui: &mut egui::Ui, cx: &mut Cx, st: &mut SettingsUi) {
    let th = cx.th;
    kit::card(ui, &th, "Open-source licences", |ui| {
        kit::para(
            ui,
            &th,
            "Credits is built with open-source software. These fonts and icons ship inside the app.",
        );
        ui.add_space(space::XS);
        for (i, a) in xcr_ui::BUNDLED_ASSETS.iter().enumerate() {
            let open = st.open_licence == Some(i);
            let r = xcr_ui::ListRow::new(a.name)
                .subtitle(&format!("Version {} \u{00b7} {}", a.version, a.licence))
                .chevron()
                .show(ui, &th);
            if r.clicked() {
                st.open_licence = if open { None } else { Some(i) };
            }
            if open {
                th.pal.well().show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt(("licence", i))
                        .max_height(220.0)
                        .show(ui, |ui| {
                            ui.label(
                                TextRole::Caption
                                    .text(a.notice)
                                    .font(xcr_ui::mono(11.5))
                                    .color(th.pal.text_muted),
                            );
                        });
                });
            }
        }
    });
}
