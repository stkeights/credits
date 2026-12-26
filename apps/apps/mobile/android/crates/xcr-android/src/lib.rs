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

//! **Credits for Android (`xcr-android`).**
//!
//! Connects the shared [`xcr_mobile`] wallet engine and [`xcr_ui`] design system to Android's
//! NativeActivity, JNI, and NDK APIs:
//!
//! - **NativeActivity & Vulkan/GLES (`android.rs`):** exported `android_main`, `Context.getFilesDir()`
//!   app-private storage, window content-rect insets, and `ClipboardManager` JNI.
//! - **Android Keystore (`android_keystore.rs`):** hardware-backed non-exportable AES-256-GCM key
//!   wrapping over JNI.
//! - **NDK Camera2 QR Scanner (`android_camera.rs`):** `libcamera2ndk` + `AImageReader` greyscale
//!   frames into `xcr-mobile`'s pure-Rust `rqrr` scanner, with JNI `CAMERA` permission polling.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
mod android_camera;
#[cfg(target_os = "android")]
mod android_keystore;
// Pure, safe frame copying and lifecycle/keystore invariants: built for Android, and for tests on any computer.
#[cfg(any(target_os = "android", test))]
mod luma;
#[cfg(any(target_os = "android", test))]
pub(crate) mod security_helpers {
    pub fn safe_keystore_name(name: &str) -> String {
        name.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    /// Domain-separated AES-GCM AAD binding each wrapped ciphertext to its logical slot name
    /// so `.v2.bin` / `.bin` blobs cannot be swapped across aliases.
    pub fn keystore_aad(name: &str) -> Vec<u8> {
        format!("xcr-android-ks-v2:{}", safe_keystore_name(name)).into_bytes()
    }

    /// Retires heap-allocated NDK Camera2 callback contexts after native session/device close:
    /// drops them when `ACameraCaptureSession_close` confirmed `onClosed`, or leaks them via
    /// `std::mem::forget` if a stalled HAL timed out so a late Binder callback cannot UAF.
    pub fn retire_callback_boxes<C, T>(
        graceful_close: bool,
        context: Option<Box<C>>,
        closed_tx: Option<Box<T>>,
    ) {
        if graceful_close {
            drop(context);
            drop(closed_tx);
        } else {
            std::mem::forget(context);
            std::mem::forget(closed_tx);
        }
    }
}

/// Canonical GitHub repository for Credits for Android.
pub const SOURCE_URL: &str = "https://github.com/xcr-org/xcr-mobile";

/// Open-source licence notices for the exact third-party crates compiled into the Android APK.
pub const ANDROID_LICENCES_TXT: &str = include_str!("../assets/licences.txt");

/// Registers Android-specific open-source notices and opens the Android-sized desktop preview
/// window on Windows, macOS, and Linux (`android_main` starts the app on Android devices).
#[cfg(not(target_os = "android"))]
pub fn start_preview() {
    xcr_mobile::licences::install_platform_notices(SOURCE_URL, ANDROID_LICENCES_TXT);
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    xcr_mobile::preview::run_desktop_preview(
        "Credits for Android (preview)",
        "android-preview",
        xcr_mobile::core::Biometric::Device,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_notices_exclude_ios_crates() {
        let parsed = xcr_mobile::licences::parse(ANDROID_LICENCES_TXT).expect("valid licences.txt");
        assert!(parsed.components.len() > 40);
        assert!(
            !parsed
                .components
                .iter()
                .any(|c| c.name.starts_with("objc2") || c.name == "security-framework")
        );
    }

    #[test]
    fn keystore_aad_binds_sanitized_slot_names_uniquely() {
        let a = security_helpers::keystore_aad("device-secret");
        let b = security_helpers::keystore_aad("biometric-seed");
        assert_eq!(a, b"xcr-android-ks-v2:device-secret");
        assert_ne!(a, b);
    }

    #[test]
    fn camera_callback_boxes_drop_on_clean_close_and_forget_on_hal_timeout() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountDrop(Arc<AtomicUsize>);
        impl Drop for CountDrop {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let drops = Arc::new(AtomicUsize::new(0));
        security_helpers::retire_callback_boxes(
            true,
            Some(Box::new(CountDrop(Arc::clone(&drops)))),
            Some(Box::new(CountDrop(Arc::clone(&drops)))),
        );
        assert_eq!(drops.load(Ordering::SeqCst), 2);

        let timeout_drops = Arc::new(AtomicUsize::new(0));
        security_helpers::retire_callback_boxes(
            false,
            Some(Box::new(CountDrop(Arc::clone(&timeout_drops)))),
            Some(Box::new(CountDrop(Arc::clone(&timeout_drops)))),
        );
        assert_eq!(timeout_drops.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn android_manifest_and_launch_resources_declare_deep_links_and_theme() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let toml = std::fs::read_to_string(dir.join("Cargo.toml")).expect("Cargo.toml");
        assert!(toml.contains("scheme = \"xcr\""));
        assert!(toml.contains("host = \"xcr-credits.com\""));
        assert!(toml.contains("path_prefix = \"/pay\""));
        assert!(toml.contains("Theme.Credits.Launch"));
        assert!(toml.contains("@mipmap/ic_launcher"));

        let light = std::fs::read_to_string(dir.join("res/values/colors.xml")).expect("light");
        let dark = std::fs::read_to_string(dir.join("res/values-night/colors.xml")).expect("dark");
        assert!(
            light.contains("#E6E9EF"),
            "Mist Pewter launch color missing"
        );
        assert!(
            dark.contains("#0C0E11"),
            "Smoked Gunmetal launch color missing"
        );
        assert!(dir.join("res/mipmap-anydpi-v26/ic_launcher.xml").exists());
    }
}
