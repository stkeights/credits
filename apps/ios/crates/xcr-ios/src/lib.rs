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

//! **Credits for iPhone & iPad (`xcr-ios`).**
//!
//! Connects the shared [`xcr_mobile`] wallet engine and [`xcr_ui`] design system to Apple's iOS
//! platform APIs:
//!
//! - **UIKit & Metal (`ios.rs`):** `winit` UIKit lifecycle, `Backends::METAL`, sandboxed
//!   `~/Library/Application Support/Credits` storage, `UIView.safeAreaInsets`, and `UIPasteboard`.
//! - **Keychain & Face ID / Touch ID (`ios_keychain.rs`):** hardware-bound device key +
//!   `BiometryCurrentSet` Keychain item (`LAContext`).
//! - **AVFoundation QR Scanner (`ios_camera.rs`):** 4:2:0 luma frames streamed into `xcr-mobile`'s
//!   pure-Rust `rqrr` scanner.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]

#[cfg(target_os = "ios")]
mod ios;
#[cfg(target_os = "ios")]
mod ios_camera;
#[cfg(target_os = "ios")]
mod ios_keychain;
// Pure, safe frame copying: built for iOS, and for tests on any computer.
#[cfg(any(target_os = "ios", test))]
mod luma;

/// Canonical GitHub repository for Credits for iOS (lives in the mobile monorepo).
pub const SOURCE_URL: &str = "https://github.com/xcr-org/xcr-mobile";

/// Open-source licence notices for the exact third-party crates compiled into the iOS build.
pub const IOS_LICENCES_TXT: &str = include_str!("../assets/licences.txt");

/// Whether iOS is currently recording, mirroring (AirPlay), or sharing the display
/// (`UIScreen.mainScreen.isCaptured`); always `false` on desktop preview builds.
pub fn is_screen_captured() -> bool {
    #[cfg(target_os = "ios")]
    {
        ios::is_screen_captured()
    }
    #[cfg(not(target_os = "ios"))]
    {
        false
    }
}

/// Registers iOS-specific open-source notices and starts either the UIKit app (on iOS) or the
/// iPhone-sized desktop preview window (on macOS, Windows, and Linux).
pub fn start() {
    xcr_mobile::licences::install_platform_notices(SOURCE_URL, IOS_LICENCES_TXT);
    #[cfg(target_os = "ios")]
    ios::start();
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    xcr_mobile::preview::run_desktop_preview(
        "Credits for iPhone (preview)",
        "ios-preview",
        xcr_mobile::core::Biometric::FaceId,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ios_notices_exclude_android_crates() {
        let parsed = xcr_mobile::licences::parse(IOS_LICENCES_TXT).expect("valid licences.txt");
        assert!(parsed.components.len() > 40);
        assert!(
            !parsed
                .components
                .iter()
                .any(|c| c.name == "jni" || c.name == "ndk")
        );
    }

    #[test]
    fn host_preview_reports_not_screen_captured() {
        assert!(!is_screen_captured());
    }

    #[test]
    fn ios_plist_entitlements_and_launch_assets_declare_deep_links_and_colors() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let plist = std::fs::read_to_string(dir.join("ios/Info.plist")).expect("Info.plist");
        assert!(plist.contains("<string>LaunchBackground</string>"));
        assert!(plist.contains("<key>CFBundleURLTypes</key>"));
        assert!(plist.contains("<string>xcr</string>"));

        let ent = std::fs::read_to_string(dir.join("ios/Credits.entitlements"))
            .expect("Credits.entitlements");
        assert!(ent.contains("applinks:xcr-credits.com"));

        let colors = std::fs::read_to_string(
            dir.join("ios/Assets.xcassets/LaunchBackground.colorset/Contents.json"),
        )
        .expect("LaunchBackground colorset");
        assert!(colors.contains("0.902"), "Mist Pewter light color missing");
        assert!(
            colors.contains("0.047"),
            "Smoked Gunmetal dark color missing"
        );
        assert!(
            dir.join("ios/Assets.xcassets/AppIcon.appiconset/Contents.json")
                .exists()
        );
    }
}
