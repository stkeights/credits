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

//! Guards on what may be compiled into a phone build, checked on every `cargo test`.
//!
//! The desktop preview has debug overrides (`XCR_MOBILE_DEMO`, `XCR_MOBILE_FAKE_FACE_ID`,
//! `XCR_MOBILE_FAKE_BIOMETRIC`, `XCR_MOBILE_FAKE_CAMERA`, `XCR_MOBILE_DATA_DIR`) and a demo
//! wallet full of made-up money. None of it may exist in an Android or iOS build, where an
//! environment variable could otherwise swap the real wallet for a fake one. The compiler
//! enforces that (see the `cfg`s these tests look for, and CI's cross-checks of the phone
//! targets); these tests keep the `cfg`s from being removed or worked around.

use std::fs;
use std::path::{Path, PathBuf};

fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every source file with its code lines: comments and blank lines dropped.
fn code() -> Vec<(String, Vec<String>)> {
    let mut files = Vec::new();
    rust_files(&src(), &mut files);
    assert!(files.len() > 30, "found only {} source files", files.len());
    files
        .into_iter()
        .map(|path| {
            let name = path
                .strip_prefix(src())
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let lines = fs::read_to_string(&path)
                .expect("read source")
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with("//"))
                .map(str::to_owned)
                .collect();
            (name, lines)
        })
        .collect()
}

/// The source with all whitespace removed, so a `cfg` matches however it is wrapped.
fn squeezed(file: &str) -> String {
    fs::read_to_string(src().join(file))
        .unwrap_or_else(|e| panic!("{file}: {e}"))
        .split_whitespace()
        .collect()
}

const NOT_ON_PHONES: &str = r#"#[cfg(not(any(target_os="android",target_os="ios")))]"#;

#[test]
fn only_the_desktop_preview_reads_debug_overrides_from_the_environment() {
    for (file, lines) in code() {
        for line in lines {
            // The licence audit runs `cargo` on a developer's machine; it has no overrides.
            let reads_env = line.contains("env::var") || line.contains("env::vars");
            if line.contains("XCR_MOBILE_") || (reads_env && file != "licences.rs") {
                assert_eq!(
                    file, "preview.rs",
                    "only preview.rs may read the environment, found: {line}"
                );
            }
        }
    }
}

#[test]
fn the_preview_and_the_demo_wallet_are_compiled_out_of_phone_builds() {
    let lib = squeezed("lib.rs");
    // The preview module needs the feature and a desktop OS...
    assert!(
        lib.contains(
            r#"#[cfg(all(feature="desktop-preview",any(windows,target_os="macos",target_os="linux")))]pubmodpreview;"#
        ),
        "lib.rs no longer gates `preview` to desktop builds"
    );
    // ...and asking for the feature on a phone stops the build.
    assert!(
        lib.contains(
            r#"#[cfg(all(feature="desktop-preview",any(target_os="android",target_os="ios")))]compile_error!("#
        ),
        "lib.rs no longer refuses `desktop-preview` on Android and iOS"
    );
    // The demo wallet's data, the switch that selects it and the controller that shows it.
    for (file, item) in [
        ("core/mod.rs", "pubmoddemo;"),
        ("runner.rs", "fndemo(&self)->bool{"),
        (
            "runner.rs",
            "fndemo_controller(&self)->Option<Controller>{self.platform.demo()",
        ),
        ("core/controller.rs", "pubfnoffline("),
        ("core/controller.rs", "pubfnoffline_with_external("),
    ] {
        let text = squeezed(file);
        assert!(
            text.contains(&format!("{NOT_ON_PHONES}{item}")),
            "{file}: `{item}` must sit directly under {NOT_ON_PHONES}"
        );
    }
    // Nothing else reaches the demo wallet or the preview: every mention outside the gated
    // items above is in test code, which never ships.
    for (file, lines) in code() {
        let test_file = file.ends_with("tests.rs") || file.contains("/tests/");
        let mut in_tests = false;
        for line in lines {
            in_tests |= line.starts_with("#[cfg(test)]");
            let allowed = match file.as_str() {
                "preview.rs" | "core/demo.rs" => true,
                "runner.rs" => {
                    line.contains("self.platform.demo()") || line.contains("demo_snapshot(")
                }
                "core/mod.rs" => line == "pub mod demo;",
                _ => test_file || in_tests,
            };
            let mentions = line.contains("demo_snapshot")
                || line.contains("core::demo")
                || line.contains(".demo()")
                || line.contains("crate::preview");
            assert!(
                !mentions || allowed,
                "{file}: `{line}` reaches the demo wallet"
            );
        }
    }
}

#[test]
fn recovery_words_are_never_put_on_the_clipboard() {
    for (file, lines) in code() {
        for (i, line) in lines.iter().enumerate() {
            if !line.contains("copy_text(") {
                continue;
            }
            // The call's argument only, which rustfmt may wrap onto the next lines.
            let joined = lines[i..lines.len().min(i + 4)].join(" ");
            let from = joined.find("copy_text(").expect("checked above");
            let call = joined[from..]
                .split(");")
                .next()
                .expect("split yields at least one piece")
                .to_lowercase();
            for secret in ["words", "mnemonic", "phrase", "seed", "plate", "century"] {
                assert!(
                    !call.contains(secret),
                    "{file}: the recovery phrase must not be copyable, found: {line}"
                );
            }
        }
    }
}
