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

//! Resolves `xcr-desktop`'s monotonic `APP_BUILD_NUMBER`, `APP_GIT_SHA`, and `APP_FULL_VERSION`
//! directly from `xcr-desktop`'s own workspace root (`BUILD_NUMBER` + `.git/HEAD`), so Desktop's
//! self-updater version remains independent when `xcr-primitives` is linked from a pinned Git tag.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn is_valid_hex_prefix(s: &str, min_len: usize) -> bool {
    s.len() >= min_len && s.bytes().take(min_len).all(|b| b.is_ascii_hexdigit())
}

fn resolve_git_dir(repo_root: &Path) -> Option<PathBuf> {
    for dir in repo_root.ancestors() {
        let dot_git = dir.join(".git");
        if dot_git.is_dir() {
            return Some(dot_git);
        }
        if dot_git.is_file() {
            let raw = fs::read_to_string(&dot_git).ok()?;
            if let Some(rest) = raw.trim().strip_prefix("gitdir:") {
                let p = PathBuf::from(rest.trim());
                return Some(if p.is_absolute() { p } else { dir.join(p) });
            }
        }
    }
    None
}

fn resolve_short_git_sha(repo_root: &Path) -> String {
    println!("cargo:rerun-if-env-changed=XCR_GIT_SHA");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");

    for var in ["XCR_GIT_SHA", "GITHUB_SHA"] {
        if let Ok(val) = env::var(var) {
            let trimmed = val.trim();
            if is_valid_hex_prefix(trimmed, 7) {
                return trimmed[..7].to_ascii_lowercase();
            }
        }
    }

    if let Some(git_dir) = resolve_git_dir(repo_root) {
        let head_path = git_dir.join("HEAD");
        println!("cargo:rerun-if-changed={}", head_path.display());

        let packed_path = git_dir.join("packed-refs");
        if packed_path.exists() {
            println!("cargo:rerun-if-changed={}", packed_path.display());
        }

        if let Ok(head_raw) = fs::read_to_string(&head_path) {
            let head = head_raw.trim();
            if let Some(ref_rel) = head.strip_prefix("ref:") {
                let ref_name = ref_rel.trim();
                let loose_ref_path = git_dir.join(ref_name);
                println!("cargo:rerun-if-changed={}", loose_ref_path.display());

                if let Ok(sha_raw) = fs::read_to_string(&loose_ref_path) {
                    let sha = sha_raw.trim();
                    if is_valid_hex_prefix(sha, 7) {
                        return sha[..7].to_ascii_lowercase();
                    }
                }

                if let Ok(packed) = fs::read_to_string(&packed_path) {
                    for line in packed.lines() {
                        let line = line.trim();
                        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                            continue;
                        }
                        if let Some((sha, name)) = line.split_once(' ')
                            && name.trim() == ref_name
                            && is_valid_hex_prefix(sha, 7)
                        {
                            return sha[..7].to_ascii_lowercase();
                        }
                    }
                }
            } else if is_valid_hex_prefix(head, 7) {
                return head[..7].to_ascii_lowercase();
            }
        }
    }

    String::from("0000000")
}

fn resolve_build_number(repo_root: &Path) -> u64 {
    println!("cargo:rerun-if-env-changed=XCR_DESKTOP_BUILD_NUMBER");
    println!("cargo:rerun-if-env-changed=XCR_BUILD_NUMBER");
    let build_file = repo_root.join("BUILD_NUMBER");
    println!("cargo:rerun-if-changed={}", build_file.display());

    for var in ["XCR_DESKTOP_BUILD_NUMBER", "XCR_BUILD_NUMBER"] {
        if let Ok(override_val) = env::var(var)
            && let Ok(n) = override_val.trim().parse::<u64>()
        {
            return n;
        }
    }

    fs::read_to_string(&build_file)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(200)
}

/// Carries the command line tool `xcr-cli` inside the app when `XCR_DESKTOP_BUNDLED_CLI` names
/// a built `xcr-cli` executable (the release workflow builds it from this workspace's
/// `Cargo.lock`, so it is the same `xcr-core` the app links). The app then puts it beside itself
/// (`src/bundled_cli.rs`), and because it is part of the app's own bytes, the release authority's
/// signature on the app covers it and every app update brings the matching tool. Unset (an
/// everyday build), the app carries none.
fn write_bundled_cli(out_dir: &Path) {
    println!("cargo:rerun-if-env-changed=XCR_DESKTOP_BUNDLED_CLI");
    let code = match env::var_os("XCR_DESKTOP_BUNDLED_CLI").filter(|v| !v.is_empty()) {
        Some(path) => {
            let path = fs::canonicalize(PathBuf::from(&path)).unwrap_or_else(|e| {
                panic!(
                    "XCR_DESKTOP_BUNDLED_CLI={}: {e}",
                    PathBuf::from(&path).display()
                )
            });
            let len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            assert!(
                len >= 100_000,
                "XCR_DESKTOP_BUNDLED_CLI={} is not an xcr-cli build ({len} bytes)",
                path.display()
            );
            println!("cargo:rerun-if-changed={}", path.display());
            let literal = path
                .to_str()
                .expect("XCR_DESKTOP_BUNDLED_CLI must be a UTF-8 path");
            format!("pub const BUNDLED_CLI: Option<&[u8]> = Some(include_bytes!({literal:?}));\n")
        }
        None => String::from("pub const BUNDLED_CLI: Option<&[u8]> = None;\n"),
    };
    fs::write(out_dir.join("bundled_cli.rs"), code).expect("write bundled_cli.rs");
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or(&manifest_dir);

    let build_num = resolve_build_number(repo_root);
    let short_sha = resolve_short_git_sha(repo_root);
    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| String::from("0.4.0"));
    let core_ver = pkg_ver.split(['+', '-']).next().unwrap_or(&pkg_ver);
    let mut parts = core_ver.split('.');
    let major = parts.next().unwrap_or("0");
    let minor = parts.next().unwrap_or("4");
    let series_semver = format!("{major}.{minor}");
    let full_version = format!("{series_semver}.{build_num}.{short_sha}");

    println!("cargo:rustc-env=XCR_DESKTOP_COMPUTED_GIT_SHA={short_sha}");
    println!("cargo:rustc-env=XCR_DESKTOP_FULL_VERSION={full_version}");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    write_bundled_cli(&out_dir);
    let generated = format!(
        "/// Monotonic sequential build counter embedded from `xcr-desktop`'s workspace `BUILD_NUMBER`.\npub const APP_BUILD_NUMBER: u64 = {build_num};\n"
    );
    fs::write(out_dir.join("desktop_version_meta.rs"), generated)
        .expect("write desktop_version_meta.rs");
}
