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

//! **Credits Mobile (`xcr-mobile`)** — the shared, platform-independent foundation of the Credits
//! mobile wallets (`xcr-ios` and `xcr-android`).
//!
//! The mobile app is a wallet, not a node. It doesn't prove on the GPU and it doesn't run a mesh
//! peer; it talks to network nodes over RPC and signs everything locally with the seed kept on the
//! phone.
//!
//! Everything shared between iOS and Android lives here:
//!
//! - [`core`]: wallet keystore, network light client, market maths and the background controller.
//! - [`ui`]: touch-first egui screens (Home, Pay, Trade, Grow, You), built from `xcr-ui`.
//! - [`links`]: [`open_link`], for a payment link the phone was asked to open (an NFC tag, the
//!   camera app, another app).
//! - [`runner`]: the `winit` + `wgpu` + `egui` event loop, including surface teardown and
//!   recreation across `Suspended` / `Resumed`.
//! - [`preview`] (feature `desktop-preview`): phone-sized host preview runner shared by `xcr-ios`
//!   and `xcr-android` so neither repository duplicates preview harness code.

#![forbid(unsafe_code)]

// Demo and biometric bypasses (`XCR_MOBILE_DEMO`, `XCR_MOBILE_FAKE_FACE_ID`,
// `XCR_MOBILE_FAKE_BIOMETRIC`, `XCR_MOBILE_FAKE_CAMERA`) are compiled only behind
// `debug_assertions` and `desktop-preview`. The preview module itself is desktop-only.
// A phone build that asks for the preview is refused here, so no environment variable can
// swap the wallet, the secure store or the camera on a real device.
#[cfg(all(
    feature = "desktop-preview",
    any(target_os = "android", target_os = "ios")
))]
compile_error!(
    "the `desktop-preview` feature is for Windows, macOS and Linux only: \
     an Android or iOS build must not contain the preview's debug overrides"
);

pub mod core;
pub mod licences;
pub mod links;
#[cfg(all(
    feature = "desktop-preview",
    any(windows, target_os = "macos", target_os = "linux")
))]
pub mod preview;
pub mod runner;
pub mod ui;

pub use links::open_link;
pub use runner::{Haptic, Insets, Platform, run};
