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

//! Guards on what the Android app may contain, checked on every `cargo test`.
//!
//! The desktop preview has debug overrides (`XCR_MOBILE_DEMO`, `XCR_MOBILE_FAKE_BIOMETRIC`,
//! `XCR_MOBILE_FAKE_CAMERA`, `XCR_MOBILE_DATA_DIR`) and a demo wallet of made-up money. None
//! of that may reach a phone. `xcr-mobile` refuses to compile its preview for Android, and
//! CI's NDK job searches the built library for the override names; these tests keep this
//! crate from asking for the preview on Android or growing overrides of its own.

use std::fs;
use std::path::Path;

fn read(path: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The app's own sources, comments dropped.
fn code() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).expect("read src") {
        let path = entry.expect("dir entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        for line in fs::read_to_string(&path).expect("read source").lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with("//") {
                out.push((name.clone(), line.to_owned()));
            }
        }
    }
    assert!(out.len() > 200, "found only {} lines of source", out.len());
    out
}

#[test]
fn the_desktop_preview_is_requested_only_for_desktop_targets() {
    const DESKTOP: &str =
        r#"[target.'cfg(any(windows, target_os = "macos", target_os = "linux"))'.dependencies]"#;
    let manifest = read("Cargo.toml");
    let mut section = "";
    let mut requested = 0;
    for line in manifest.lines() {
        if line.starts_with('[') {
            section = line.trim();
        }
        if line.contains("desktop-preview") && !line.trim_start().starts_with('#') {
            assert_eq!(
                section, DESKTOP,
                "`desktop-preview` requested under {section}"
            );
            requested += 1;
        }
    }
    assert_eq!(
        requested, 1,
        "the desktop preview should be requested exactly once"
    );
}

#[test]
fn the_app_has_no_debug_overrides_or_demo_mode() {
    for (file, line) in code() {
        assert!(
            !line.contains("XCR_MOBILE_") && !line.contains("env::var"),
            "{file}: the Android app must not read overrides from the environment: {line}"
        );
        assert!(
            !line.contains("fn demo(") && !line.contains("demo_snapshot"),
            "{file}: the Android app must not offer a demo wallet: {line}"
        );
    }
}

#[test]
fn the_window_is_secure_and_copies_are_marked_sensitive() {
    // Whitespace removed, so the checks hold however rustfmt wraps the lines.
    let android: String = read("src/android.rs").split_whitespace().collect();
    // FLAG_SECURE: no screenshots, no screen recording, a blank card in Recents.
    assert!(
        android.contains(
            "app.set_window_flags(WindowManagerFlags::SECURE,WindowManagerFlags::empty());"
        ),
        "android_main no longer sets FLAG_SECURE"
    );
    // ClipDescription.EXTRA_IS_SENSITIVE on what the wallet copies.
    assert!(
        android.contains(r#"constEXTRA_IS_SENSITIVE:&str="android.content.extra.IS_SENSITIVE";"#)
    );
    assert!(android.contains("env.new_string(EXTRA_IS_SENSITIVE)"));
}

#[test]
fn copies_expire_from_the_clipboard() {
    let android: String = read("src/android.rs").split_whitespace().collect();
    assert!(android.contains("constCLIPBOARD_CLEAR_AFTER:Duration=Duration::from_secs(60);"));
    assert!(
        android.contains("Ok(())=>schedule_clipboard_clear(self.app.clone(),text.to_owned()),")
    );
    assert!(android.contains("\"clearPrimaryClip\""));
}

#[test]
fn the_keystore_key_needs_the_owner_and_old_installs_move_to_it() {
    let ks: String = read("src/android_keystore.rs").split_whitespace().collect();
    for call in [
        "\"setUserAuthenticationRequired\"",
        // API 30+, and the API 26-29 equivalent.
        "\"setUserAuthenticationParameters\"",
        "\"setUserAuthenticationValidityDurationSeconds\"",
        "AUTH_BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL:i32=1|2;",
        "\"setUnlockedDeviceRequired\"",
        "\"setInvalidatedByBiometricEnrollment\"",
        // StrongBox first, then the TEE.
        "\"setIsStrongBoxBacked\"",
        "forstrongboxin[true,false]",
        // Confirm-credential when the window has passed.
        "\"createConfirmDeviceCredentialIntent\"",
        "android/security/keystore/UserNotAuthenticatedException",
        // Secrets under the old key are wrapped again under the new one when read.
        "Ok(true)=>self.retire_legacy_key_if_unused(),",
    ] {
        assert!(ks.contains(call), "android_keystore.rs lost {call}");
    }
    let validity = ks
        .split("constAUTH_VALIDITY_SECS:i32=")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .and_then(|n| n.parse::<i32>().ok())
        .expect("AUTH_VALIDITY_SECS");
    assert!(
        (1..=60).contains(&validity),
        "validity window {validity}s is not short"
    );
}
