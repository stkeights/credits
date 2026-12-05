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

//! Advanced: the details behind the wallet (its full id, the pinned release key, where data
//! lives).

use eframe::egui;
use xcr_ui::space;

use crate::kit;
use crate::nav::Screen;
use crate::shell::Cx;
use crate::updater::pinned_release_authority;

#[derive(Default)]
pub struct AdvancedUi;

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, _st: &mut AdvancedUi) {
    let th = cx.th;
    kit::page_header(ui, &th, "Advanced", Screen::Advanced.blurb(), |_| {});
    details(ui, cx);
}

fn details(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Wallet details", |ui| {
        if !snap.full_address_hex.is_empty() {
            kit::copy_field(ui, &th, "Full wallet id", &snap.full_address_hex, true);
            ui.add_space(space::XS);
        }
        let authority = pinned_release_authority();
        kit::copy_field(
            ui,
            &th,
            "Pinned authentication key",
            &authority.classical_pubkey_hex(),
            true,
        );
        ui.add_space(space::XS);
        kit::copy_field(
            ui,
            &th,
            "Pinned release key",
            &authority.authority_key_hex(),
            true,
        );
        ui.add_space(space::XS);
        kit::copy_field(
            ui,
            &th,
            "Data folder",
            &cx.host.app_dir.display().to_string(),
            true,
        );
        ui.add_space(space::XS);
        kit::note(
            ui,
            &th,
            "An updated version is installed only when the pinned authentication key and the release key both approve it.",
        );
    });
}
