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

//! Claims about the workspace itself: no third-party crates, how many crates there are, and which
//! of them may use `unsafe` code, and how its files and crates are named.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A text file with `\n` line ends, whatever the checkout wrote: on Windows, git may convert
/// line ends to `\r\n` (`core.autocrlf`), which must not change what the claims below see.
fn read_text(path: impl AsRef<Path>) -> String {
    fs::read_to_string(path).unwrap().replace("\r\n", "\n")
}

fn member_paths() -> Vec<String> {
    let manifest = read_text(root().join("Cargo.toml"));
    let start = manifest.find("members = [").expect("workspace members");
    let end = start + manifest[start..].find(']').unwrap();
    manifest[start..end]
        .lines()
        .filter_map(|l| l.trim().strip_prefix('"'))
        .map(|l| l.trim_end_matches("\",").trim_end_matches('"').to_owned())
        .filter(|l| l.starts_with("crates/"))
        .collect()
}

fn members() -> Vec<String> {
    member_paths()
        .into_iter()
        .map(|p| p.rsplit('/').next().unwrap_or(&p).to_owned())
        .collect()
}

/// Proves the Folded Monorepo Protocol Invariant at the dependency boundary: `core/protocol/crates/`
/// holds all 14 protocol crates locally, zero `Cargo.toml` or `Cargo.lock` files across `core/`,
/// `services/`, and `apps/` reference external `credits-protocol.git` / `xcr-protocol.git` URLs,
/// and the zero-dependency workspaces (`core/protocol`, `core`, `services`) have zero `source =` entries.
#[test]
fn folded_protocol_crates_are_local_and_zero_external_deps() {
    const PROTOCOL_CRATES: &[(&str, &str)] = &[
        ("primitives", "xcr-primitives"),
        ("messages", "xcr-codec"),
        ("sys", "xcr-csprng"),
        ("crypto", "xcr-crypto"),
        ("proofs", "xcr-bulletproofs"),
        ("proofs", "xcr-stark"),
        ("proofs", "xcr-stark-circuits"),
        ("consensus", "xcr-ponc"),
        ("consensus", "xcr-consensus"),
        ("consensus", "xcr-epoch-kernel"),
        ("ledger", "xcr-state"),
        ("messages", "xcr-wire-protocol"),
        ("contracts", "xcr-contracts"),
        ("contracts", "xcr-state-transition"),
    ];

    let repo_root = root().join("..");
    let proto_crates_dir = root().join("protocol").join("crates");
    assert!(
        proto_crates_dir.is_dir(),
        "folded core/protocol/crates directory must exist at {}",
        proto_crates_dir.display()
    );
    for (group, name) in PROTOCOL_CRATES {
        let manifest = proto_crates_dir.join(group).join(name).join("Cargo.toml");
        assert!(
            manifest.is_file(),
            "missing folded protocol crate manifest: {}",
            manifest.display()
        );
    }

    for zero_dep_lock in [
        root().join("protocol/Cargo.lock"),
        root().join("Cargo.lock"),
        repo_root.join("services/Cargo.lock"),
    ] {
        assert!(
            zero_dep_lock.is_file(),
            "expected zero-dependency lockfile at {}",
            zero_dep_lock.display()
        );
        let text = read_text(&zero_dep_lock);
        for (idx, line) in text.lines().enumerate() {
            assert!(
                !line.trim_start().starts_with("source ="),
                "{}:{} zero-dependency lockfile must not list external sources: {}",
                zero_dep_lock.display(),
                idx + 1,
                line.trim()
            );
        }
    }

    for lock_path in [
        root().join("protocol/Cargo.lock"),
        root().join("Cargo.lock"),
        repo_root.join("services/Cargo.lock"),
        repo_root.join("apps/Cargo.lock"),
        repo_root.join("apps/apps/wallet-wasm/Cargo.lock"),
        repo_root.join("apps/apps/mobile/android/Cargo.lock"),
        repo_root.join("apps/apps/mobile/ios/Cargo.lock"),
    ] {
        if !lock_path.exists() {
            continue;
        }
        let text = read_text(&lock_path);
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            assert!(
                !(trimmed.starts_with("source = \"git+") && trimmed.contains("protocol")),
                "{}:{} must resolve protocol crates locally, not via git: {trimmed}",
                lock_path.display(),
                idx + 1
            );
        }
    }

    fn scan_manifests(dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if path.is_dir() {
                if matches!(
                    name.to_str(),
                    Some("target" | ".git" | "node_modules")
                ) {
                    continue;
                }
                scan_manifests(&path);
            } else if name == "Cargo.toml" {
                let text = read_text(&path);
                for (idx, line) in text.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.starts_with('#') {
                        continue;
                    }
                    assert!(
                        !trimmed.contains("credits-protocol.git")
                            && !trimmed.contains("xcr-protocol.git"),
                        "{}:{} must not depend on external git protocol repo: {trimmed}",
                        path.display(),
                        idx + 1
                    );
                }
            }
        }
    }

    for sub in ["core", "services", "apps"] {
        let dir = repo_root.join(sub);
        if dir.is_dir() {
            scan_manifests(&dir);
        }
    }

    let core_manifest = read_text(root().join("Cargo.toml"));
    let local_proto_paths = core_manifest
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.contains("path = \"protocol/crates/")
        })
        .count();
    assert!(
        local_proto_paths >= 14,
        "expected >= 14 local protocol/crates/ path entries in core/Cargo.toml, found {local_proto_paths}"
    );
}

/// Proves CLAIM-INV-05: `Cargo.lock` lists no third-party crate, and every document that counts
/// the workspace's crates gives the true number.
#[test]
fn the_workspace_has_no_third_party_crates_and_the_documents_count_it_right() {
    let lock = fs::read_to_string(root().join("Cargo.lock")).unwrap();
    let external: Vec<&str> = lock
        .lines()
        .filter(|l| l.starts_with("source ="))
        .collect();
    assert!(
        external.is_empty(),
        "third-party or external crates in Cargo.lock: {external:?}"
    );
    let local_names: Vec<&str> = lock
        .split("[[package]]")
        .skip(1)
        .filter(|pkg| !pkg.lines().any(|l| l.starts_with("source =")))
        .filter_map(|pkg| {
            pkg.lines()
                .find_map(|l| l.strip_prefix("name = \"")?.strip_suffix('"'))
        })
        .collect();
    let members = members();
    const IMMUTABLE_CRATES: &[&str] = &[
        "xcr-primitives",
        "xcr-codec",
        "xcr-csprng",
        "xcr-crypto",
        "xcr-bulletproofs",
        "xcr-stark",
        "xcr-stark-circuits",
        "xcr-ponc",
        "xcr-consensus",
        "xcr-epoch-kernel",
        "xcr-state",
        "xcr-wire-protocol",
        "xcr-contracts",
        "xcr-state-transition",
    ];
    // Whether protocol crates are resolved via `.cargo/local-patch.toml` path overrides or a
    // sibling checkout, every sourceless package in `Cargo.lock` must be either a workspace member
    // or one of the pinned protocol crates, and every workspace member must be present.
    for &pkg in &local_names {
        assert!(
            members.iter().any(|m| m == pkg) || IMMUTABLE_CRATES.contains(&pkg),
            "unexpected local package in Cargo.lock: {pkg}"
        );
    }
    assert!(
        members.iter().all(|m| local_names.contains(&m.as_str())),
        "missing workspace member in Cargo.lock"
    );
    for dir in fs::read_dir(root().join("crates")).unwrap().flatten() {
        let name = dir.file_name().to_string_lossy().into_owned();
        if dir.path().join("Cargo.toml").exists() {
            assert!(members.contains(&name), "{name} is not a workspace member");
        }
    }
    let n = members.len();
    let docs_root = xcr_claims::document_root(&root());
    for (doc, phrase) in [
        (
            "README.md",
            format!("**{n} crates in this core repository**"),
        ),
        ("docs/SECURITY.md", format!("All {n} crates in `xcr-core`")),
        (
            "docs/LONG_TERM_SUSTAINABILITY.md",
            format!("All {n} crates in `xcr-core`"),
        ),
        (
            "docs/RELEASE_AND_OPERATIONS.md",
            format!("{n} crates, no external"),
        ),
        ("docs/BLUEPRINT.md", format!("{n} Rust crates with")),
        // A line break may fall inside the phrase.
        ("LICENSING.md", format!("only the {n} workspace crates")),
    ] {
        let path = if doc.starts_with("docs/") {
            docs_root.join(doc)
        } else {
            root().join(doc)
        };
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("reading {} ({}): {e}", path.display(), doc))
            .replace("\r\n", "\n")
            .replace('\n', " ");
        assert!(text.contains(&phrase), "{doc} must say \"{phrase}\"");
    }
}

/// Proves CLAIM-INV-06: every crate forbids `unsafe` code except `xcr-gpu-sys` and the crates
/// that deny it and scope it to explicit modules (`xcr-secrets` for Windows ACLs,
/// `xcr-net-socket` for dual-stack UDP FFI, and `xcr-crypto-simd` for `core::arch` SIMD
/// intrinsics); and the README counts them right.
#[test]
fn only_the_two_operating_system_crates_may_use_unsafe_code() {
    let manifest = read_text(root().join("Cargo.toml"));
    assert!(manifest.contains("unsafe_code = \"forbid\""));
    let mut allowed = Vec::new();
    let mut denied = Vec::new();
    for path in member_paths() {
        let name = path.rsplit('/').next().unwrap_or(&path).to_owned();
        let toml = read_text(root().join(&path).join("Cargo.toml"));
        if toml.contains("unsafe_code = \"allow\"") {
            allowed.push(name);
        } else if toml.contains("unsafe_code = \"deny\"") {
            denied.push(name);
        } else {
            assert!(
                toml.contains("[lints]\nworkspace = true"),
                "{name} must take the workspace lints"
            );
        }
    }
    allowed.sort();
    denied.sort();
    assert_eq!(allowed, ["xcr-console-sys", "xcr-gpu-sys"]);
    assert_eq!(denied, ["xcr-crypto-simd", "xcr-net-socket", "xcr-secrets"]);
    // In `xcr-secrets` exactly one item allows it (`owner_only::windows_acl`), in `xcr-net-socket`
    // only the Windows, Unix, and test dual-stack UDP FFI modules allow it (3 items), and in
    // `xcr-crypto-simd` only the `x86_64` and `aarch64` `core::arch` modules allow it (2 items).
    let owner_only = read_text(root().join("crates/xcr-secrets/src/owner_only.rs"));
    assert!(owner_only.contains("#[cfg(windows)]\n#[allow(unsafe_code)]\nmod windows_acl;"));
    for (crate_name, expected_allows) in [
        ("xcr-crypto-simd", 2usize),
        ("xcr-secrets", 1usize),
        ("xcr-net-socket", 3usize),
    ] {
        let mut dirs = vec![root().join("crates").join(crate_name).join("src")];
        let mut allows = 0;
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    let text = read_text(&path);
                    allows += text.matches("#[allow(unsafe_code)]").count();
                    assert!(
                        !text.contains("#![allow(unsafe_code)]"),
                        "{}",
                        path.display()
                    );
                }
            }
        }
        assert_eq!(
            allows, expected_allows,
            "{crate_name} must allow unsafe code on {expected_allows} scoped module(s) only"
        );
    }
    let allowed = [allowed, denied].concat();
    let n = members().len();
    let readme = fs::read_to_string(root().join("README.md")).unwrap();
    let phrase = format!("forbidden in {} of the {n} crates", n - allowed.len());
    assert!(readme.contains(&phrase), "README must say \"{phrase}\"");
}

/// Every `.rs` file under `dir`, recursively.
fn rust_files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files_under(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Every directory under `dir`, `dir` included, recursively.
fn dirs_under(dir: &Path, out: &mut Vec<PathBuf>) {
    out.push(dir.to_path_buf());
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            dirs_under(&path, out);
        }
    }
}

/// The `[package] name` a `Cargo.toml` gives, if it has a `[package]` section.
fn package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
        } else if in_package
            && let Some(rest) = line.strip_prefix("name")
            && let Some(value) = rest.trim_start().strip_prefix('=')
        {
            return Some(value.trim().trim_matches('"').to_owned());
        }
    }
    None
}

/// The member directories a workspace `Cargo.toml` lists in `members = [...]`, relative to it.
fn workspace_member_dirs(manifest: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    let mut inside = false;
    for line in manifest.lines() {
        let line = line.trim();
        if !inside {
            if line.starts_with("members") && line.contains('[') {
                inside = true;
            } else {
                continue;
            }
        }
        for dir in line.split('"').skip(1).step_by(2) {
            dirs.push(dir.to_owned());
        }
        if line.contains(']') {
            break;
        }
    }
    dirs
}

/// Proves Convention 7 (naming): no `mod.rs` files, no re-export stubs in `xcr-sdk`, no retired
/// file names, and no Cargo package name used twice across `xcr-core` and its sibling
/// repositories.
#[test]
fn naming_conventions_hold_across_the_workspace() {
    let crates_dir = root().join("crates");
    let mut crate_dirs: Vec<PathBuf> = fs::read_dir(&crates_dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.join("Cargo.toml").is_file())
        .collect();
    crate_dirs.sort();

    // 1. A module is `name.rs` next to its `name/` directory, never `name/mod.rs`.
    let mut mod_rs = Vec::new();
    for crate_dir in &crate_dirs {
        for sub in ["src", "tests"] {
            let mut files = Vec::new();
            rust_files_under(&crate_dir.join(sub), &mut files);
            mod_rs.extend(
                files
                    .into_iter()
                    .filter(|path| path.file_name().is_some_and(|name| name == "mod.rs"))
                    .map(|path| path.display().to_string()),
            );
        }
    }
    assert!(mod_rs.is_empty(), "mod.rs files: {mod_rs:?}");

    // 2. Every short file in `xcr-sdk/src` defines something rather than only re-exporting.
    const DEFINITIONS: [&str; 7] = [
        "fn ",
        "struct ",
        "enum ",
        "trait ",
        "const ",
        "type ",
        "macro_rules!",
    ];
    let mut sdk_files = Vec::new();
    rust_files_under(&crates_dir.join("xcr-sdk/src"), &mut sdk_files);
    assert!(!sdk_files.is_empty(), "xcr-sdk/src has no Rust files");
    let mut stubs = Vec::new();
    for path in sdk_files {
        let text = read_text(&path);
        let code: Vec<&str> = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect();
        let defines = code
            .iter()
            .any(|line| DEFINITIONS.iter().any(|d| line.contains(d)));
        if text.lines().count() < 45 && !defines {
            stubs.push(path.display().to_string());
        }
    }
    assert!(
        stubs.is_empty(),
        "re-export stub files in xcr-sdk: {stubs:?}"
    );

    // 3. Retired names do not come back.
    const BANNED_FILES: [&str; 5] = [
        "checks.rs",
        "metered_checks.rs",
        "onchain_names.rs",
        "cancel_copilot.rs",
        "cancel_copilots.rs",
    ];
    let mut banned = Vec::new();
    for crate_dir in &crate_dirs {
        let mut dirs = Vec::new();
        dirs_under(&crate_dir.join("src"), &mut dirs);
        for dir in dirs {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            let names: Vec<String> = entries
                .flatten()
                .filter(|entry| entry.path().is_file())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            for name in &names {
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".rs")
                    && (lower.contains("pocket")
                        || lower.contains("sig65")
                        || BANNED_FILES.contains(&lower.as_str()))
                {
                    banned.push(dir.join(name).display().to_string());
                }
            }
            if names.iter().any(|n| n == "vote.rs") && names.iter().any(|n| n == "votes.rs") {
                banned.push(format!("{} (both vote.rs and votes.rs)", dir.display()));
            }
        }
    }
    assert!(banned.is_empty(), "retired file names: {banned:?}");

    // 4. No two crates share a Cargo package name, here or in a sibling `xcr-*` repository.
    let mut seen: Vec<(String, String)> = Vec::new();
    for crate_dir in &crate_dirs {
        let manifest = read_text(crate_dir.join("Cargo.toml"));
        let name = package_name(&manifest)
            .unwrap_or_else(|| panic!("{} has no package name", crate_dir.display()));
        seen.push((name, crate_dir.display().to_string()));
    }
    // Repositories retired by the Wave-2 consolidation, and legacy names a renamed checkout
    // replaces when both are on disk.
    const RETIRED: [&str; 4] = [
        "xcr-tui",
        "xcr-tui-linux",
        "xcr-tui-windows",
        "xcr-chain-review",
    ];
    const RENAMED: [(&str, &str); 10] = [
        ("xcr-immutable", "xcr-protocol"),
        ("xcr-console", "xcr-core"),
        ("xcr-keys", "xcr-core"),
        ("xcr-ui", "xcr-apps"),
        ("xcr-desktop", "xcr-apps"),
        ("xcr-mobile", "xcr-apps"),
        ("xcr-web-wallet", "xcr-apps"),
        ("xcr-explorer", "xcr-services"),
        ("xcr-gateway", "xcr-services"),
        ("xcr-evm-swaps", "xcr-services"),
    ];
    let parent = root().join("..");
    let mut siblings: Vec<PathBuf> = fs::read_dir(&parent)
        .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
        .unwrap_or_default();
    siblings.sort();
    for repo in siblings {
        let repo_name = repo
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if !repo_name.starts_with("xcr-")
            || repo_name == "xcr-core"
            || RETIRED.contains(&repo_name.as_str())
            || RENAMED
                .iter()
                .any(|(old, new)| repo_name == *old && parent.join(new).is_dir())
        {
            continue;
        }
        let Ok(manifest) = fs::read_to_string(repo.join("Cargo.toml")) else {
            continue;
        };
        let manifest = manifest.replace("\r\n", "\n");
        if let Some(name) = package_name(&manifest) {
            seen.push((name, repo_name.clone()));
        }
        for member in workspace_member_dirs(&manifest) {
            let Ok(member_manifest) = fs::read_to_string(repo.join(&member).join("Cargo.toml"))
            else {
                continue;
            };
            if let Some(name) = package_name(&member_manifest.replace("\r\n", "\n")) {
                seen.push((name, format!("{repo_name}/{member}")));
            }
        }
    }
    seen.sort();
    let duplicates: Vec<String> = seen
        .windows(2)
        .filter(|pair| pair[0].0 == pair[1].0)
        .map(|pair| format!("{} ({} and {})", pair[0].0, pair[0].1, pair[1].1))
        .collect();
    assert!(
        duplicates.is_empty(),
        "duplicate Cargo package names: {duplicates:?}"
    );
}

fn is_allowed_non_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_private()
        || ip.is_link_local()
        // RFC 5737 documentation/test ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        // RFC 6598 CGNAT (100.64.0.0/10)
        || (a == 100 && (64..=127).contains(&b))
}

fn collect_rs_src_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "target" | ".git" | "tests" | "benches" | "examples") {
                continue;
            }
            collect_rs_src_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if fname.ends_with("_tests.rs")
                || fname == "tests.rs"
                || fname == "release_probe.rs"
                || fname == "mesh_component_lines.rs"
            {
                continue;
            }
            out.push(p);
        }
    }
}

fn find_public_ipv4_literals(src: &str) -> Vec<(usize, String)> {
    let mut hits = Vec::new();
    // Use brace-balanced `production_code_lines` so an inline `#[cfg(test)]` helper early in a
    // file never blinds the scanner to production code appearing later in the same file (`17 H-09`).
    for (line_no, raw_line) in production_code_lines(src) {
        // Scan quoted string literals for IPv4 addresses (optionally followed by :port).
        let bytes = raw_line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'"' {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'"' {
                    if bytes[end] == b'\\' {
                        end += 1;
                    }
                    end += 1;
                }
                if end <= bytes.len() {
                    let lit = &raw_line[start..end.min(bytes.len())];
                    let host = lit.split(':').next().unwrap_or(lit);
                    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>()
                        && !is_allowed_non_public_ipv4(ip)
                    {
                        hits.push((line_no, lit.to_owned()));
                    }
                }
                i = end + 1;
            } else {
                i += 1;
            }
        }
    }
    hits
}

/// Enforces the zero-seed-server architecture: no production Rust source file across `xcr-core`
/// or any sibling `xcr-*` repository may hardcode a routable public IPv4 address.
#[test]
fn no_hardcoded_public_ipv4_addresses_in_production_code() {
    let mut files = Vec::new();
    collect_rs_src_files(&root().join("crates"), &mut files);
    let proto_root =
        xcr_claims::pinned_protocol_root(&root()).expect("pinned xcr-protocol root must exist");
    let proto_crates = proto_root.join("crates");
    assert!(
        proto_crates.is_dir(),
        "pinned xcr-protocol crates/ directory must exist at {}",
        proto_crates.display()
    );
    collect_rs_src_files(&proto_crates, &mut files);
    if let Some(parent) = root().parent() {
        for repo in [
            "xcr-protocol",
            "xcr-console",
            "xcr-desktop",
            "xcr-mobile",
            "xcr-gateway",
            "xcr-explorer",
            "xcr-web-wallet",
            "xcr-keys",
            "xcr-operator-keys",
            "xcr-ui",
        ] {
            let repo_root = parent.join(repo);
            if repo_root == proto_root {
                continue;
            }
            let crates_dir = repo_root.join("crates");
            if crates_dir.is_dir() {
                collect_rs_src_files(&crates_dir, &mut files);
            }
            let src_dir = repo_root.join("src");
            if src_dir.is_dir() {
                collect_rs_src_files(&src_dir, &mut files);
            }
        }
    }

    let mut violations = Vec::new();
    for path in files {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for (line_no, lit) in find_public_ipv4_literals(&text) {
            violations.push(format!("{}:{line_no}: \"{lit}\"", path.display()));
        }
    }
    assert!(
        violations.is_empty(),
        "hardcoded public IPv4 addresses found in production code (use LAN broadcast + Mainline DHT instead):\n{}",
        violations.join("\n")
    );
}

/// Strips a trailing `// ...` line comment outside double-quoted string literals.
fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut i = 0;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
        } else if bytes[i] == b'"' {
            in_str = true;
            i += 1;
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            return line[..i].trim_end();
        } else {
            i += 1;
        }
    }
    line.trim_end()
}

/// Counts net `{` / `}` brace balance on a single line of comment-stripped Rust code, ignoring
/// braces inside double-quoted strings and single-quoted char literals.
fn brace_delta(code: &str) -> (isize, bool) {
    let bytes = code.as_bytes();
    let mut i = 0;
    let mut delta = 0isize;
    let mut saw_open = false;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => {
                in_str = true;
                i += 1;
            }
            b'\'' => {
                // Skip simple char literals like `'{'`, `'}'`, `'\''`, `'\\'`, without
                // misinterpreting lifetimes like `'a`.
                if i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                    i += 3;
                } else if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                    i += 4;
                } else {
                    i += 1;
                }
            }
            b'{' => {
                delta += 1;
                saw_open = true;
                i += 1;
            }
            b'}' => {
                delta -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    (delta, saw_open)
}

/// Returns `(1-based line number, trimmed non-comment code)` for production lines, skipping any
/// `#[cfg(test)]`-annotated item (whether a `mod tests { ... }` block or a single `#[cfg(test)]`
/// helper method inside an `impl`).
fn production_code_lines(src: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut skipping_test_item = false;
    let mut skip_depth = 0isize;
    let mut skip_saw_brace = false;
    for (idx, raw) in src.lines().enumerate() {
        let trimmed = raw.trim();
        let code = strip_line_comment(trimmed);
        if code.is_empty() {
            continue;
        }
        if !skipping_test_item && code.starts_with("#[cfg(test)]") {
            skipping_test_item = true;
            skip_depth = 0;
            skip_saw_brace = false;
            // Handle inline `#[cfg(test)] fn ... { ... }` on the same line if present.
            let rest = code["#[cfg(test)]".len()..].trim();
            if !rest.is_empty() {
                let (d, opened) = brace_delta(rest);
                skip_depth += d;
                if opened {
                    skip_saw_brace = true;
                }
                if (skip_saw_brace && skip_depth <= 0) || (!skip_saw_brace && rest.ends_with(';')) {
                    skipping_test_item = false;
                }
            }
            continue;
        }
        if skipping_test_item {
            let (d, opened) = brace_delta(code);
            skip_depth += d;
            if opened {
                skip_saw_brace = true;
            }
            if (skip_saw_brace && skip_depth <= 0) || (!skip_saw_brace && code.ends_with(';')) {
                skipping_test_item = false;
            }
            continue;
        }
        out.push((idx + 1, code));
    }
    out
}

/// Strips all ASCII whitespace from `s` so formatting variations cannot bypass token checks.
fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

/// Extracts the brace-delimited body of a function starting at the first production line
/// containing `signature_needle`.
fn extract_fn_body(src: &str, signature_needle: &str) -> String {
    let lines = production_code_lines(src);
    let start_idx = lines
        .iter()
        .position(|(_, line)| line.contains(signature_needle))
        .unwrap_or_else(|| panic!("expected function matching `{signature_needle}`"));
    let mut depth = 0isize;
    let mut started = false;
    let mut out = Vec::new();
    for (_, line) in &lines[start_idx..] {
        out.push(*line);
        let (d, opened) = brace_delta(line);
        depth += d;
        if opened {
            started = true;
        }
        if started && depth == 0 {
            break;
        }
    }
    assert!(
        started && depth == 0,
        "unbalanced braces while extracting `{signature_needle}`"
    );
    out.join("\n")
}

/// Permanent regression guard #1: `xcr-node/src/` must never manually override
/// `min_base_fee_bits = 1`; sealed execution must delegate to
/// `xcr_state_transition::sealed_execution_rules` / `Ctx::for_sealed_execution`.
#[test]
fn regression_guard_no_manual_min_base_fee_bits_one_override_in_xcr_node() {
    let node_src = root().join("crates/xcr-node/src");
    let mut files = Vec::new();
    collect_rs_src_files(&node_src, &mut files);
    assert!(!files.is_empty(), "xcr-node/src has no production files");

    let mut violations = Vec::new();
    let mut delegates_to_sealed_rules = false;
    for path in files {
        let text = read_text(&path);
        for (line_no, code) in production_code_lines(&text) {
            if code.contains("xcr_state_transition::sealed_execution_rules")
                || code.contains("Ctx::for_sealed_execution")
            {
                delegates_to_sealed_rules = true;
            }
            let compact = compact_ws(code);
            let mut rest = compact.as_str();
            while let Some(pos) = rest.find("min_base_fee_bits=1") {
                let after = &rest[pos + "min_base_fee_bits=1".len()..];
                let next_is_digit = after
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_digit() || *b == b'_');
                if !next_is_digit {
                    violations.push(format!("{}:{line_no}: {code}", path.display()));
                }
                rest = after;
            }
        }
    }
    assert!(
        violations.is_empty(),
        "forbidden manual `min_base_fee_bits = 1` override(s) in xcr-node/src (delegate to `xcr_state_transition::sealed_execution_rules` / `Ctx::for_sealed_execution`):\n{}",
        violations.join("\n")
    );
    assert!(
        delegates_to_sealed_rules,
        "xcr-node/src must delegate sealed execution rules to `xcr_state_transition::sealed_execution_rules` or `Ctx::for_sealed_execution`"
    );
}

/// Permanent regression guard #2: privileged loopback checks in `xcr-node/src/` must use
/// `admin_received_on_loopback`, never raw `src.ip().is_loopback()` or `peer.ip().is_loopback()`.
#[test]
fn regression_guard_no_privileged_raw_src_loopback_checks_in_xcr_node() {
    let node_src = root().join("crates/xcr-node/src");
    let mut files = Vec::new();
    collect_rs_src_files(&node_src, &mut files);
    assert!(!files.is_empty(), "xcr-node/src has no production files");

    let mut violations = Vec::new();
    for path in &files {
        let text = read_text(path);
        let is_peer_handlers = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "peer_handlers.rs");
        for (line_no, code) in production_code_lines(&text) {
            let compact = compact_ws(code);
            let has_raw_loopback = compact.contains("src.ip().is_loopback()")
                || compact.contains("peer.ip().is_loopback()");
            if !has_raw_loopback {
                continue;
            }
            // The only permitted non-privileged occurrences are peer-gossip SSRF address-family
            // filters in `peer_handlers.rs` (rejecting loopback peer suggestions from non-loopback
            // peers). Every privilege, admin, or rate-limit exemption must use
            // `admin_received_on_loopback`.
            let is_ssrf_filter = is_peer_handlers
                && (compact.contains("(!canon.ip().is_loopback()||src.ip().is_loopback())")
                    || compact
                        .contains("(!canon_target.ip().is_loopback()||src.ip().is_loopback())")
                    || compact.contains("(!addr.ip().is_loopback()||src.ip().is_loopback())"));
            if !is_ssrf_filter {
                violations.push(format!("{}:{line_no}: {code}", path.display()));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "forbidden raw `src.ip().is_loopback()` / `peer.ip().is_loopback()` check(s) in xcr-node/src (must use `admin_received_on_loopback`):\n{}",
        violations.join("\n")
    );

    for rel in [
        "crates/xcr-node/src/mesh_node/client_rpc.rs",
        "crates/xcr-node/src/mesh_node/contract_ops.rs",
        "crates/xcr-node/src/mesh_node/genesis.rs",
        "crates/xcr-node/src/mesh_node/peer_handlers.rs",
        "crates/xcr-node/src/mesh_node/pool_spend_handlers.rs",
        "crates/xcr-node/src/mesh_node/stealth_handlers.rs",
    ] {
        let text = read_text(root().join(rel));
        let uses_strict = production_code_lines(&text)
            .iter()
            .any(|(_, code)| code.contains("admin_received_on_loopback("));
        assert!(
            uses_strict,
            "{rel} must enforce strict loopback checks via `admin_received_on_loopback`"
        );
    }
}

/// Permanent regression guard #3: DHT/LAN-discovered peers must stay in
/// `DiscoveredCandidatePool` and never mutate `self.cfg.seed_peers` in `peers.rs`.
#[test]
fn regression_guard_dht_and_lan_peers_never_mutate_seed_peers() {
    let peers_path = root().join("crates/xcr-node/src/mesh_node/peers.rs");
    let text = read_text(&peers_path);
    let prod = production_code_lines(&text);

    let mut violations = Vec::new();
    for (line_no, code) in &prod {
        let compact = compact_ws(code);
        if compact.contains("cfg.seed_peers.push")
            || compact.contains("cfg.seed_peers.extend")
            || compact.contains("cfg.seed_peers.append")
            || compact.contains("cfg.seed_peers.insert")
        {
            violations.push(format!("{}:{line_no}: {code}", peers_path.display()));
        }
    }
    assert!(
        violations.is_empty(),
        "forbidden mutation of `cfg.seed_peers` in peers.rs (DHT/LAN peers must stay in `EclipseSafeCandidatePool`):\n{}",
        violations.join("\n")
    );
    assert!(
        !prod
            .iter()
            .any(|(_, code)| code.contains("struct DiscoveredCandidatePool")),
        "S4-12: legacy `DiscoveredCandidatePool` must not gate `EclipseSafeCandidatePool` in peers.rs"
    );
    let absorb = extract_fn_body(&text, "fn absorb_resolved_seeds(");
    let absorb_compact = compact_ws(&absorb);
    assert!(
        (absorb_compact.contains("self.peers.eclipse_pool.insert_discovered(")
            || absorb_compact.contains("self.eclipse_pool.insert_discovered("))
            && (absorb_compact.contains("self.peers.eclipse_pool.sample_dial_targets(")
                || absorb_compact.contains("self.eclipse_pool.sample_dial_targets(")),
        "`absorb_resolved_seeds` must route discovered peers directly through `EclipseSafeCandidatePool`"
    );
    let mesh_node = read_text(root().join("crates/xcr-node/src/mesh_node.rs"));
    let peer_fabric_path = root().join("crates/xcr-node/src/mesh_node/peer_fabric.rs");
    let peer_fabric = if peer_fabric_path.exists() {
        read_text(&peer_fabric_path)
    } else {
        String::new()
    };
    assert!(
        production_code_lines(&mesh_node)
            .iter()
            .chain(production_code_lines(&peer_fabric).iter())
            .any(|(_, code)| code.contains("xcr_p2p::EclipseSafeCandidatePool")),
        "xcr-node (`mesh_node.rs` / `peer_fabric.rs`) must hold `xcr_p2p::EclipseSafeCandidatePool`"
    );
}

/// Permanent regression guard #4: non-test `xcr-wal-store/src/{ledger,ledger_ops,ledger_sync}.rs`
/// must never perform a full `self.state.clone()` (must use `O(k)` `WalEngine` / `LedgerUndoLog`).
#[test]
fn regression_guard_no_full_state_clone_in_wal_ledger() {
    let mut violations = Vec::new();
    let mut uses_wal_engine = false;
    let mut uses_local_undo = false;
    let mut checked = 0usize;

    for rel in [
        "crates/xcr-wal-store/src/ledger.rs",
        "crates/xcr-wal-store/src/ledger_ops.rs",
        "crates/xcr-wal-store/src/ledger_sync.rs",
    ] {
        let path = root().join(rel);
        if !path.is_file() {
            assert!(
                rel != "crates/xcr-wal-store/src/ledger.rs",
                "missing required WAL ledger file {rel}"
            );
            continue;
        }
        checked += 1;
        let text = read_text(&path);
        let prod = production_code_lines(&text);
        for (line_no, code) in &prod {
            let compact = compact_ws(code);
            if compact.contains("self.state.clone()")
                || compact.contains("self.engine.state().clone()")
            {
                violations.push(format!("{}:{line_no}: {code}", path.display()));
            }
        }
        if prod.iter().any(|(_, code)| code.contains("WalEngine"))
            && prod.iter().any(|(_, code)| code.contains("self.engine."))
        {
            uses_wal_engine = true;
        }
        if prod.iter().any(|(_, code)| code.contains("LedgerUndoLog"))
            && prod
                .iter()
                .any(|(_, code)| code.contains("self.state.begin_undo_log()"))
        {
            uses_local_undo = true;
        }
    }
    assert!(
        checked >= 1,
        "expected at least xcr-wal-store/src/ledger.rs to be scanned"
    );
    assert!(
        violations.is_empty(),
        "forbidden full `LedgerState` clone in non-test xcr-wal-store ledger modules (use `WalEngine` / `LedgerUndoLog`):\n{}",
        violations.join("\n")
    );
    assert!(
        uses_wal_engine || uses_local_undo,
        "xcr-wal-store/src/ledger*.rs must delegate to `xcr_state::WalEngine` (backed by `LedgerUndoLog`) or use `LedgerUndoLog` directly"
    );
}

/// Permanent regression guard #5: `xcr-self-update/src/rollout.rs` must never allow
/// unauthenticated `peers_ahead * 3` (or any `peers_ahead` check in `ready_to_apply`) to bypass
/// `AutoUpdateMode::LockedIn`.
#[test]
fn regression_guard_no_unauthenticated_peers_ahead_rollout_bypass() {
    let rollout_path = root().join("crates/xcr-self-update/src/rollout.rs");
    let text = read_text(&rollout_path);
    let prod = production_code_lines(&text);

    let mut violations = Vec::new();
    for (line_no, code) in &prod {
        let compact = compact_ws(code);
        if compact.contains("peers_ahead*3") || compact.contains("3*peers_ahead") {
            violations.push(format!("{}:{line_no}: {code}", rollout_path.display()));
        }
    }
    assert!(
        violations.is_empty(),
        "forbidden unauthenticated `peers_ahead * 3` rollout bypass in rollout.rs:\n{}",
        violations.join("\n")
    );

    let ready_body = extract_fn_body(&text, "pub fn ready_to_apply(");
    assert!(
        !ready_body.contains("peers_ahead"),
        "`ready_to_apply` must not use unauthenticated `peers_ahead` counts:\n{ready_body}"
    );
    assert!(
        ready_body.contains("AutoUpdateMode::LockedIn"),
        "`ready_to_apply` must still enforce `AutoUpdateMode::LockedIn`"
    );
}

/// Permanent regression guard #6: Linux ARM/ARM64/PowerPC `O_NOFOLLOW` must be `0x8000`
/// (octal `0100000`), never `0x10000` (`O_DIRECT` on ARM/ARM64) or `0x100000` (`__O_SYNC` on
/// PowerPC), in both `xcr-durable-fs/src/lib.rs` and `xcr-secrets/src/owner_only.rs`.
#[test]
fn regression_guard_linux_arm_powerpc_o_nofollow_is_0x8000() {
    const FORBIDDEN_HEX: [&str; 6] = [
        "0x10000",
        "0x10_000",
        "0x0001_0000",
        "0x100000",
        "0x100_000",
        "0x0010_0000",
    ];

    let durable = read_text(root().join("crates/xcr-durable-fs/src/lib.rs"));
    let durable_body = extract_fn_body(&durable, "const fn unix_o_nofollow(");
    let durable_compact = compact_ws(&durable_body);
    for bad in FORBIDDEN_HEX {
        assert!(
            !durable_compact.contains(bad),
            "crates/xcr-durable-fs/src/lib.rs `unix_o_nofollow` contains wrong Linux O_NOFOLLOW constant `{bad}`:\n{durable_body}"
        );
    }
    for arch in ["arm", "aarch64", "powerpc", "powerpc64"] {
        let needle = format!("target_arch=\"{arch}\"");
        assert!(
            durable_compact.contains(&needle),
            "crates/xcr-durable-fs/src/lib.rs `unix_o_nofollow` is missing `{needle}`:\n{durable_body}"
        );
    }
    let arm_start = durable_compact
        .find("target_arch=\"arm\"")
        .expect("arm branch in unix_o_nofollow");
    let after_arm = &durable_compact[arm_start..];
    let block_start = after_arm
        .find('{')
        .expect("opening brace for arm/aarch64/powerpc cfg block");
    let block_end = after_arm[block_start..]
        .find('}')
        .expect("closing brace for arm/aarch64/powerpc cfg block");
    let arm_block = &after_arm[block_start..=block_start + block_end];
    assert!(
        arm_block == "{Some(0x8000)}"
            || arm_block == "{Some(0o100000)}"
            || arm_block == "{Some(0o100_000)}",
        "crates/xcr-durable-fs/src/lib.rs Linux ARM/ARM64/PowerPC `unix_o_nofollow` arm must return `Some(0x8000)`, got `{arm_block}`"
    );

    // `xcr-secrets/src/owner_only.rs` must re-export `xcr_durable_fs::unix_o_nofollow` (single
    // source of truth) and delegate `linux_o_nofollow_for_arch` with zero duplicated definitions.
    let owner_only = read_text(root().join("crates/xcr-secrets/src/owner_only.rs"));
    let owner_only_prod = production_code_lines(&owner_only);
    assert!(
        owner_only_prod
            .iter()
            .any(|(_, code)| compact_ws(code).contains("pubusexcr_durable_fs::unix_o_nofollow;")),
        "crates/xcr-secrets/src/owner_only.rs must re-export canonical `xcr_durable_fs::unix_o_nofollow`"
    );
    assert!(
        !owner_only_prod
            .iter()
            .any(|(_, code)| compact_ws(code).contains("fnunix_o_nofollow(")),
        "crates/xcr-secrets/src/owner_only.rs must not duplicate `fn unix_o_nofollow()`"
    );

    // Also verify `xcr-durable-fs`'s architecture lookup table returns `Some(0x8000)` and never
    // `0x10000` / `0x100000`.
    let table_body = extract_fn_body(&durable, "fn linux_o_nofollow_for_arch(");
    let table_compact = compact_ws(&table_body);
    for bad in FORBIDDEN_HEX {
        assert!(
            !table_compact.contains(bad),
            "xcr-durable-fs `linux_o_nofollow_for_arch` contains wrong constant `{bad}`:\n{table_body}"
        );
    }
    assert!(
        table_compact.contains("\"arm\"|\"aarch64\"|\"powerpc\"|\"powerpc64\"")
            && table_compact.contains("=>Some(0x8000)"),
        "xcr-durable-fs `linux_o_nofollow_for_arch` must map arm/aarch64/powerpc/powerpc64 to `Some(0x8000)`:\n{table_body}"
    );

    // Enforce canonical single-source-of-truth for `unix_o_nofollow()`: ZERO duplicated definitions
    // anywhere else in `xcr-core` (`xcr-ledger-executor`, `xcr-cli`, etc.) or `xcr-console` (`17 M-08`).
    let mut scan_files = Vec::new();
    collect_rs_src_files(&root().join("crates"), &mut scan_files);
    if let Some(parent) = root().parent() {
        let console_crates = parent.join("xcr-console").join("crates");
        if console_crates.is_dir() {
            collect_rs_src_files(&console_crates, &mut scan_files);
        }
    }
    let mut extra_defs = Vec::new();
    for path in scan_files {
        let norm = path.to_string_lossy().replace('\\', "/");
        if norm.ends_with("crates/xcr-durable-fs/src/lib.rs")
            || norm.ends_with("crates/xcr-secrets/src/owner_only.rs")
        {
            continue;
        }
        let Ok(src) = fs::read_to_string(&path) else {
            continue;
        };
        for (line_no, code) in production_code_lines(&src) {
            if compact_ws(code).contains("fnunix_o_nofollow(") {
                extra_defs.push(format!("{}:{line_no}: {code}", path.display()));
            }
        }
    }
    assert!(
        extra_defs.is_empty(),
        "duplicated `unix_o_nofollow()` definition(s) outside canonical `xcr-secrets` / `xcr-durable-fs`:\n{}",
        extra_defs.join("\n")
    );
}

/// Extracts the RHS expression of a `const <const_name>: usize = <rhs>;` item from production
/// lines (collapsing multi-line definitions into one whitespace-stripped expression).
fn extract_const_usize_rhs(src: &str, const_name: &str) -> String {
    let lines = production_code_lines(src);
    let needle = format!("const{const_name}:usize=");
    let start_idx = lines
        .iter()
        .position(|(_, line)| compact_ws(line).contains(&needle))
        .unwrap_or_else(|| panic!("expected `const {const_name}: usize = ...;`"));
    let mut combined = String::new();
    for (_, line) in &lines[start_idx..] {
        combined.push_str(&compact_ws(line));
        if combined.contains(';') {
            break;
        }
    }
    let after_eq = combined
        .split_once(&needle)
        .unwrap_or_else(|| panic!("missing `{needle}` in `{combined}`"))
        .1;
    after_eq
        .split_once(';')
        .unwrap_or_else(|| panic!("unterminated `const {const_name}` in `{combined}`"))
        .0
        .to_owned()
}

/// Evaluates a simple constant `usize` literal or `*`-product (e.g. `36_864`, `16*1024*1024`).
fn eval_const_usize(expr: &str) -> Option<usize> {
    let mut acc = 1usize;
    for part in expr.split('*') {
        let cleaned = part.replace('_', "");
        let cleaned = cleaned.strip_suffix("usize").unwrap_or(&cleaned);
        let factor = if let Some(hex) = cleaned.strip_prefix("0x") {
            usize::from_str_radix(hex, 16).ok()?
        } else {
            cleaned.parse::<usize>().ok()?
        };
        acc = acc.checked_mul(factor)?;
    }
    Some(acc)
}

/// Whether `ident` occurs in `code` as a standalone Rust identifier (neither preceded nor followed
/// by ASCII alphanumeric or `_`).
fn contains_exact_ident(code: &str, ident: &str) -> bool {
    let bytes = code.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = code[from..].find(ident) {
        let start = from + rel;
        let end = start + ident.len();
        let before_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let after_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// Removes the first brace-delimited block starting at `header_needle` from `body`, returning
/// `(extracted_block, remainder)`.
fn split_out_brace_block(body: &str, header_needle: &str) -> (String, String) {
    let lines: Vec<&str> = body.lines().collect();
    let start_idx = lines
        .iter()
        .position(|line| compact_ws(line).contains(&compact_ws(header_needle)))
        .unwrap_or_else(|| panic!("expected block matching `{header_needle}` in:\n{body}"));
    let mut depth = 0isize;
    let mut started = false;
    let mut end_idx = start_idx;
    for (idx, line) in lines.iter().enumerate().skip(start_idx) {
        let (d, opened) = brace_delta(line);
        depth += d;
        if opened {
            started = true;
        }
        end_idx = idx;
        if started && depth == 0 {
            break;
        }
    }
    assert!(
        started && depth == 0,
        "unbalanced braces while splitting `{header_needle}`"
    );
    let block = lines[start_idx..=end_idx].join("\n");
    let mut remainder = Vec::with_capacity(lines.len());
    remainder.extend_from_slice(&lines[..start_idx]);
    remainder.extend_from_slice(&lines[end_idx + 1..]);
    (block, remainder.join("\n"))
}

/// Permanent 1,000-year / 1B-node regression guard #7: pinned `xcr-protocol` ships Mainnet
/// `recursive_zk_fold_enabled == true` at Genesis WITH mandatory `CanonicalZkFoldVerifier`
/// verification (rejecting forged/unverified shares and capping ZK share weight at 30%), enables
/// all launch Genesis features, sizes `MAX_AGILE_SIG_BYTES` and `MAX_ACCOUNT_SIG_BYTES` to
/// `>= 36_864` (fitting NIST Level-5 `SLH-DSA-SHAKE-256s`), and defaults `ArchiveMode` to
/// `ArchiveMode::RootOnly`.
#[test]
fn regression_guard_mainnet_zk_fold_enabled_and_verified() {
    let proto = xcr_claims::pinned_protocol_root(&root())
        .expect("pinned xcr-protocol checkout must be available");

    // 1. `MAINNET_TABLE` Genesis rules enable `recursive_zk_fold_enabled: true` alongside all
    //    Mainnet launch features while keeping the 30% (`3_000` bps) ZK work share ceiling.
    let rules_text = read_text(proto.join("crates/consensus/xcr-consensus/src/rules.rs"));
    let mainnet_genesis = compact_ws(&extract_fn_body(&rules_text, "static MAINNET_TABLE:"));
    assert!(
        mainnet_genesis.contains("activation:Activation::Genesis"),
        "`MAINNET_TABLE` first entry must be `Activation::Genesis`"
    );
    for required in [
        "recursive_zk_fold_enabled:true",
        "shielded_pool_deposits:true",
        "fast_pool_spends:true",
        "key_rotation:KeyRotationRules::DEPLOYMENT",
        "edge_relay_rewards:true",
        "elastic_fee_rooms:true",
        "certified_bft_dag_ordering:true",
        "supply_line:true",
        "demo_fiat_mediator_enabled:false",
    ] {
        assert!(
            mainnet_genesis.contains(required),
            "`MAINNET_TABLE` Genesis rules must contain `{required}`:\n{mainnet_genesis}"
        );
    }
    assert!(
        mainnet_genesis.contains("max_zk_work_share_bps:3_000")
            || mainnet_genesis.contains("max_zk_work_share_bps:3000"),
        "`MAINNET_TABLE` must preserve the 30% (`3_000` bps) ZK work share ceiling"
    );

    // 1b. `EpochShareDag` in `xcr-ponc` MUST install `CanonicalZkFoldVerifier::new()` by default
    //     and reject forged/unverified `RecursiveZkState` shares (`C-01`).
    let epoch_dag_text = read_text(proto.join("crates/consensus/xcr-ponc/src/epoch_dag.rs"));
    let epoch_dag_prod = production_code_lines(&epoch_dag_text);
    assert!(
        epoch_dag_prod
            .iter()
            .any(|(_, code)| compact_ws(code).contains("CanonicalZkFoldVerifier::new()")),
        "xcr-ponc `EpochShareDag` must install `CanonicalZkFoldVerifier::new()` by default"
    );
    assert!(
        epoch_dag_prod
            .iter()
            .any(|(_, code)| code.contains("ShareError::InvalidZkProof")),
        "xcr-ponc `EpochShareDag` must reject unverified/forged ZK fold shares with `ShareError::InvalidZkProof`"
    );
    let zk_fold_text = read_text(proto.join("crates/consensus/xcr-ponc/src/zk_fold_vm.rs"));
    let zk_fold_prod = production_code_lines(&zk_fold_text);
    assert!(
        zk_fold_prod
            .iter()
            .any(|(_, code)| code.contains("pub struct CanonicalZkFoldVerifier")),
        "xcr-ponc `zk_fold_vm.rs` must define `CanonicalZkFoldVerifier`"
    );
    // 1c. Real full-trace Suite-0x02 STARK `ZkFoldBatchProof` (`ZkFoldBatchAir`, zero legacy
    //     16-step spot-check!).
    let zk_step_rhs = extract_const_usize_rhs(&zk_fold_text, "MAX_ZK_STEP_COMMITMENTS");
    assert_eq!(
        eval_const_usize(&zk_step_rhs),
        Some(2),
        "xcr-ponc `MAX_ZK_STEP_COMMITMENTS` must be exact endpoint pair `2` (`[tx_batch_root, new_state_root]`, zero 16-step spot-check), got `{zk_step_rhs}`"
    );
    let zk_prove_body = compact_ws(&extract_fn_body(&zk_fold_text, "pub fn prove("));
    let zk_verify_body = compact_ws(&extract_fn_body(&zk_fold_text, "pub fn verify("));
    assert!(
        zk_prove_body.contains("prove_zk_fold_batch_bound(")
            && zk_verify_body.contains("verify_zk_fold_batch_bound("),
        "xcr-ponc `ZkFoldBatchProof::prove` / `verify` must delegate to share-bound Suite-0x02 STARK `prove_zk_fold_batch_bound` / `verify_zk_fold_batch_bound`"
    );
    assert!(
        !zk_verify_body.contains("spot_check") && !zk_verify_body.contains("16"),
        "xcr-ponc `ZkFoldBatchProof::verify` must not regress to legacy 16-step spot-checking:\n{zk_verify_body}"
    );
    let zk_air_text = read_text(proto.join("crates/proofs/xcr-stark-circuits/src/zk_fold_air.rs"));
    let zk_air_prod = production_code_lines(&zk_air_text);
    assert!(
        zk_air_prod
            .iter()
            .any(|(_, code)| code.contains("pub struct ZkFoldBatchAir"))
            && zk_air_prod
                .iter()
                .any(|(_, code)| code.contains("pub fn prove_zk_fold_batch_bound("))
            && zk_air_prod
                .iter()
                .any(|(_, code)| code.contains("pub fn verify_zk_fold_batch_bound("))
            && zk_air_prod
                .iter()
                .any(|(_, code)| code.contains("PROOF_SUITE_GOLDILOCKS_SHA3_384_V1")),
        "xcr-stark-circuits `zk_fold_air.rs` must define Suite-0x02 `ZkFoldBatchAir` + `prove_zk_fold_batch_bound` / `verify_zk_fold_batch_bound`"
    );

    // 2. `MAX_AGILE_SIG_BYTES >= 36_864` in `xcr-primitives` and `xcr-crypto`.
    let primitives_text = read_text(proto.join("crates/primitives/xcr-primitives/src/lib.rs"));
    let agile_rhs = extract_const_usize_rhs(&primitives_text, "MAX_AGILE_SIG_BYTES");
    let agile_bytes = eval_const_usize(&agile_rhs)
        .unwrap_or_else(|| panic!("could not parse `MAX_AGILE_SIG_BYTES = {agile_rhs}`"));
    assert!(
        agile_bytes >= 36_864,
        "xcr-primitives `MAX_AGILE_SIG_BYTES` must be >= 36_864 to fit SLH-DSA-256s (got {agile_bytes})"
    );

    let signing_keys_text = read_text(proto.join("crates/crypto/xcr-crypto/src/signing_keys.rs"));
    let crypto_agile_rhs = extract_const_usize_rhs(&signing_keys_text, "MAX_AGILE_SIG_BYTES");
    let crypto_agile_ok = crypto_agile_rhs == "xcr_primitives::MAX_AGILE_SIG_BYTES"
        || eval_const_usize(&crypto_agile_rhs).is_some_and(|v| v >= 36_864);
    assert!(
        crypto_agile_ok,
        "xcr-crypto `MAX_AGILE_SIG_BYTES` must stay >= 36_864 (got `{crypto_agile_rhs}`)"
    );

    // 3. `MAX_ACCOUNT_SIG_BYTES >= 36_864` in `xcr-contracts` and wired into `Sig` codec.
    let contracts_wire_text = read_text(proto.join("crates/contracts/xcr-contracts/src/wire.rs"));
    let account_sig_rhs = extract_const_usize_rhs(&contracts_wire_text, "MAX_ACCOUNT_SIG_BYTES");
    let account_sig_ok = account_sig_rhs == "xcr_primitives::MAX_AGILE_SIG_BYTES"
        || account_sig_rhs == "xcr_crypto::MAX_AGILE_SIG_BYTES"
        || eval_const_usize(&account_sig_rhs).is_some_and(|v| v >= 36_864);
    assert!(
        account_sig_ok,
        "xcr-contracts `MAX_ACCOUNT_SIG_BYTES` must stay >= 36_864 for SLH-DSA-256s (got `{account_sig_rhs}`)"
    );
    let sig_codec = compact_ws(&extract_fn_body(
        &contracts_wire_text,
        "impl Codec<Vec<u8>> for Sig",
    ));
    assert!(
        sig_codec.contains("Bytes(MAX_ACCOUNT_SIG_BYTES)"),
        "xcr-contracts `Sig` codec must bound signatures by `MAX_ACCOUNT_SIG_BYTES`"
    );

    // 4. `ArchiveMode::default() == ArchiveMode::RootOnly` in `xcr-state` + wired in hygiene.
    let archival_text = read_text(proto.join("crates/ledger/xcr-state/src/archival.rs"));
    let prod_archival = production_code_lines(&archival_text);
    let enum_idx = prod_archival
        .iter()
        .position(|(_, code)| compact_ws(code).starts_with("pubenumArchiveMode{"))
        .expect("expected `pub enum ArchiveMode` in xcr-state/src/archival.rs");
    let derive_above = enum_idx > 0
        && compact_ws(prod_archival[enum_idx - 1].1).contains("#[derive(")
        && compact_ws(prod_archival[enum_idx - 1].1).contains("Default");
    let enum_body = compact_ws(&extract_fn_body(&archival_text, "pub enum ArchiveMode"));
    let derived_root_only = derive_above
        && enum_body.contains("#[default]RootOnly")
        && !enum_body.contains("#[default]WithStub");
    let manual_root_only = archival_text.contains("impl Default for ArchiveMode")
        && compact_ws(&extract_fn_body(
            &archival_text,
            "impl Default for ArchiveMode",
        ))
        .contains("RootOnly");
    assert!(
        derived_root_only || manual_root_only,
        "`ArchiveMode::default()` must be `ArchiveMode::RootOnly` in xcr-state/src/archival.rs:\n{enum_body}"
    );
    let hygiene_text = read_text(root().join("crates/xcr-ledger-executor/src/hygiene.rs"));
    let hygiene_prod = production_code_lines(&hygiene_text);
    assert!(
        hygiene_prod
            .iter()
            .any(|(_, code)| code.contains("pub struct ConsensusExcludedAccounts"))
            && hygiene_prod
                .iter()
                .any(|(_, code)| code.contains("pub fn run_post_seal_hygiene_consensus("))
            && hygiene_prod
                .iter()
                .any(|(_, code)| code.contains("pub fn tidy_ledger_after_seal_consensus_only(")),
        "xcr-ledger-executor/src/hygiene.rs must define consensus-only hygiene entrypoints (`ConsensusExcludedAccounts`, `run_post_seal_hygiene_consensus`, `tidy_ledger_after_seal_consensus_only`)"
    );
    let batch_arch_body = compact_ws(&extract_fn_body(
        &hygiene_text,
        "pub fn archive_dormant_root_only_batches(",
    ));
    assert!(
        batch_arch_body.contains("execute_atomic_operation_synced(")
            && batch_arch_body.contains("archive_root_only_plan(")
            && batch_arch_body.contains("append_batch("),
        "xcr-ledger-executor `archive_dormant_root_only_batches` must persist `ArchiveRootOnly` atomically through WAL (`execute_atomic_operation_synced` + `archive_root_only_plan` + `append_batch`)"
    );
}

/// Permanent 1,000-year / 1B-node regression guard #8: `xcr-node` production code wires
/// `PersistentLedger::open_with_disk_state`, `SegmentedSealChainLog`, `DiskSnapshotHandle`,
/// `run_post_seal_hygiene`, and SST staging (`write_verified_sync_chunk_to_staging_sst` /
/// `stage_verified_sync_records`).
#[test]
fn regression_guard_disk_state_store_and_segmented_seal_chain_are_wired_in_node() {
    let node_src = root().join("crates/xcr-node/src");
    let mut files = Vec::new();
    collect_rs_src_files(&node_src, &mut files);
    assert!(!files.is_empty(), "xcr-node/src has no production files");

    let startup = read_text(node_src.join("mesh_node/startup.rs"));
    let startup_prod = production_code_lines(&startup);
    assert!(
        startup_prod
            .iter()
            .any(|(_, code)| code.contains("PersistentLedger::open_with_disk_state(")),
        "xcr-node startup must open the ledger with `PersistentLedger::open_with_disk_state`"
    );
    assert!(
        !startup_prod
            .iter()
            .any(|(_, code)| compact_ws(code).contains("PersistentLedger::open(")),
        "xcr-node startup must not regress to legacy RAM-only `PersistentLedger::open(...)`"
    );

    let seal_chain_store = read_text(node_src.join("mesh_node/seal_chain_store.rs"));
    let seal_chain_prod = production_code_lines(&seal_chain_store);
    assert!(
        seal_chain_prod
            .iter()
            .any(|(_, code)| code.contains("SegmentedSealChainLog::open("))
            && seal_chain_prod
                .iter()
                .any(|(_, code)| code.contains("Mutex<SegmentedSealChainLog>"))
            && seal_chain_prod
                .iter()
                .any(|(_, code)| code.contains(".append_record(")),
        "xcr-node `seal_chain_store.rs` must back the seal chain with `SegmentedSealChainLog`"
    );

    let seal_snap = read_text(node_src.join("mesh_node/seal_snapshot_store.rs"));
    let snap_server = read_text(node_src.join("mesh_node/snapshot_server.rs"));
    let sync_client = read_text(node_src.join("mesh_node/state_sync_client.rs"));
    assert!(
        production_code_lines(&seal_snap)
            .iter()
            .any(|(_, code)| code.contains("DiskSnapshotHandle::open(")),
        "xcr-node `seal_snapshot_store.rs` must open persisted snapshots via `DiskSnapshotHandle::open`"
    );
    assert!(
        production_code_lines(&snap_server)
            .iter()
            .any(|(_, code)| code.contains("Option<DiskSnapshotHandle>")),
        "xcr-node `snapshot_server.rs` must serve `O(1)`-RAM `DiskSnapshotHandle` snapshots"
    );
    assert!(
        production_code_lines(&sync_client)
            .iter()
            .any(|(_, code)| code.contains("DiskSnapshotHandle"))
            && production_code_lines(&sync_client).iter().any(|(_, code)| {
                code.contains("from_disk_handle(")
                    || code.contains("from_disk_handle_with_manifest(")
            }),
        "xcr-node `state_sync_client.rs` must stream sync snapshots through `DiskSnapshotHandle`"
    );

    let seal_apply = read_text(node_src.join("mesh_node/seal_apply.rs"));
    let driving = read_text(node_src.join("mesh_node/seal_agreement/driving.rs"));
    assert!(
        production_code_lines(&seal_apply)
            .iter()
            .any(|(_, code)| code.contains("tidy_ledger_after_seal_consensus_only(")),
        "xcr-node `seal_apply.rs` must execute `xcr_ledger_executor::hygiene::tidy_ledger_after_seal_consensus_only`"
    );
    let apply_seal_compact = compact_ws(&extract_fn_body(&driving, "fn apply_seal("));
    assert!(
        apply_seal_compact.contains("ConsensusExcludedAccounts::from_consensus_inputs(")
            && apply_seal_compact.contains("tidy_ledger_after_seal_consensus("),
        "xcr-node `driving.rs::apply_seal` must construct `ConsensusExcludedAccounts::from_consensus_inputs` and invoke `tidy_ledger_after_seal_consensus`"
    );
    let excl_start = apply_seal_compact
        .find("ConsensusExcludedAccounts::from_consensus_inputs(")
        .expect("ConsensusExcludedAccounts::from_consensus_inputs call in apply_seal");
    let excl_end = apply_seal_compact[excl_start..]
        .find("tidy_ledger_after_seal_consensus(")
        .expect("tidy_ledger_after_seal_consensus call after ConsensusExcludedAccounts");
    let excl_slice = &apply_seal_compact[excl_start..excl_start + excl_end];
    assert!(
        !excl_slice.contains("local_address") && !excl_slice.contains("local_reward_pk"),
        "C-C02: `driving.rs::apply_seal` must NEVER insert node-local addresses into `ConsensusExcludedAccounts`:\n{excl_slice}"
    );

    let sync_client_prod = production_code_lines(&sync_client);
    assert!(
        sync_client_prod.iter().any(|(_, code)| {
            code.contains("write_verified_sync_chunk_to_staging_sst(")
                || code.contains("stage_verified_sync_records(")
        }),
        "xcr-node `state_sync_client.rs` must flush verified sync chunks to staging SSTs via `write_verified_sync_chunk_to_staging_sst` or `stage_verified_sync_records`"
    );
    let wal_ledger = read_text(root().join("crates/xcr-wal-store/src/ledger.rs"));
    let stage_fn = compact_ws(&extract_fn_body(
        &wal_ledger,
        "pub fn stage_verified_sync_records",
    ));
    assert!(
        stage_fn.contains("write_verified_sync_chunk_to_staging_sst("),
        "xcr-wal-store `stage_verified_sync_records` must delegate to `DiskStateStore::write_verified_sync_chunk_to_staging_sst`"
    );
}

/// Permanent 1,000-year / 1B-node regression guard #9: `driving.rs::apply_seal` MUST append the
/// certified seal link to `seal_chain` BEFORE `ledger.commit_group()` (via the RAII `SealCommitTx`
/// transactional guard or directly), roll back on WAL commit error, persist `seal_chain_root.bin`
/// and `epoch_state.bin` BEFORE WAL compaction, and NEVER zero `last_commitment` on append.
#[test]
fn regression_guard_seal_chain_appends_before_wal_commit_group() {
    let driving_path = root().join("crates/xcr-node/src/mesh_node/seal_agreement/driving.rs");
    let driving_text = read_text(&driving_path);
    let apply_body = extract_fn_body(&driving_text, "fn apply_seal(");
    let apply_compact = compact_ws(&apply_body);

    let pin_pos = apply_compact
        .find("self.pin_seal_snapshot(")
        .expect("`apply_seal` must call `self.pin_seal_snapshot(`");

    if apply_compact.contains("tx.append_seal_link(") {
        // RAII `SealCommitTx` path (`DM-B2`, `CRIT-3`): verify `SealCommitTx` delegates
        // `append_seal_link` -> `seal_chain.append`, `commit` -> `ledger.commit_group`, and
        // `Drop` -> `rollback_group` + `seal_chain.truncate_from_epoch`, and that `apply_seal`
        // invokes `tx.append_seal_link` strictly before `tx.commit` and `pin_seal_snapshot`.
        let append_fn = compact_ws(&extract_fn_body(&driving_text, "fn append_seal_link("));
        let commit_fn = compact_ws(&extract_fn_body(&driving_text, "fn commit("));
        let drop_impl = compact_ws(&extract_fn_body(
            &driving_text,
            "impl Drop for SealCommitTx",
        ));
        assert!(
            append_fn.contains("seal_chain.append("),
            "`SealCommitTx::append_seal_link` must call `seal_chain.append(`"
        );
        assert!(
            commit_fn.contains("ledger.commit_group()"),
            "`SealCommitTx::commit` must call `ledger.commit_group()`"
        );
        assert!(
            drop_impl.contains("ledger.rollback_group()")
                && drop_impl.contains("seal_chain.truncate_from_epoch("),
            "`Drop for SealCommitTx` must roll back both WAL (`rollback_group`) and `seal_chain` (`truncate_from_epoch`)"
        );
        let append_pos = apply_compact
            .find("tx.append_seal_link(")
            .expect("`apply_seal` must call `tx.append_seal_link(`");
        let commit_pos = apply_compact
            .find("tx.commit(")
            .expect("`apply_seal` must call `tx.commit(`");
        assert!(
            append_pos < commit_pos && commit_pos < pin_pos,
            "`driving.rs::apply_seal` MUST call `tx.append_seal_link(...)` BEFORE `tx.commit(...)` and BEFORE `pin_seal_snapshot(...)`"
        );
    } else {
        let append_pos = apply_compact
            .find("self.durability.seal_chain.append(")
            .or_else(|| apply_compact.find("self.seal_chain.append("))
            .expect("`apply_seal` must call `seal_chain.append(`");
        let commit_pos = apply_compact
            .find("self.durability.ledger.commit_group()")
            .or_else(|| apply_compact.find("self.ledger.commit_group()"))
            .expect("`apply_seal` must call `ledger.commit_group()`");
        let truncate_pos = apply_compact
            .find("self.durability.seal_chain.truncate_from_epoch(")
            .or_else(|| apply_compact.find("self.seal_chain.truncate_from_epoch("))
            .expect("`apply_seal` must roll back `seal_chain` via `truncate_from_epoch` if `commit_group()` fails");
        assert!(
            append_pos < commit_pos,
            "`driving.rs::apply_seal` MUST call `seal_chain.append(...)` BEFORE `ledger.commit_group()`"
        );
        assert!(
            commit_pos < truncate_pos && truncate_pos < pin_pos,
            "`driving.rs::apply_seal` must roll back `seal_chain` immediately on `commit_group()` failure before snapshot pinning"
        );
    }

    let note_pos = apply_compact
        .find("self.durability.seal_chain.note_commitment(")
        .or_else(|| apply_compact.find("self.seal_chain.note_commitment("))
        .expect(
            "`apply_seal` must persist `seal_chain_root.bin` via `seal_chain.note_commitment(`",
        );
    let epoch_state_pos = apply_compact
        .find("save_epoch_state_sync(")
        .or_else(|| apply_compact.find("save_epoch_state("))
        .expect(
            "`apply_seal` must synchronously persist `epoch_state.bin` via `save_epoch_state_sync(` or `save_epoch_state(`",
        );
    let compact_pos = apply_compact
        .find("self.durability.ledger.compact_checkpoint_streaming(")
        .or_else(|| apply_compact.find("self.ledger.compact_checkpoint_streaming("))
        .expect("`apply_seal` must run deferred `compact_checkpoint_streaming()` after durable persistence");

    assert!(
        pin_pos < note_pos && note_pos < compact_pos,
        "`driving.rs::apply_seal` must pin the snapshot and persist `seal_chain_root.bin` (`note_commitment`) BEFORE `compact_checkpoint_streaming()`"
    );
    assert!(
        epoch_state_pos < compact_pos,
        "`driving.rs::apply_seal` must persist `epoch_state.bin` (`save_epoch_state_sync`/`save_epoch_state`) BEFORE `compact_checkpoint_streaming()`"
    );
    let hygiene_call_start = apply_compact
        .find("tidy_ledger_after_seal_consensus(")
        .expect("`apply_seal` must invoke `tidy_ledger_after_seal_consensus(`");
    let hygiene_call_tail = &apply_compact[hygiene_call_start..];
    let hygiene_call_end = [hygiene_call_tail.find(")?;"), hygiene_call_tail.find(");")]
        .into_iter()
        .flatten()
        .min()
        .expect("unterminated `tidy_ledger_after_seal_consensus` call");
    let hygiene_call = &hygiene_call_tail[..hygiene_call_end];
    assert!(
        hygiene_call.ends_with(",false") || hygiene_call.ends_with(",false,"),
        "`driving.rs::apply_seal` must defer WAL compaction (`persist_wal_compaction = false`) until after `seal_chain_root.bin` and `epoch_state.bin` are persisted:\n{hygiene_call}"
    );

    for forbidden in [
        "last_commitment=StateCommitment::v1(Hash32::ZERO)",
        "last_commitment=xcr_primitives::StateCommitment::v1(Hash32::ZERO)",
        "last_commitment=Hash32::ZERO",
    ] {
        assert!(
            !apply_compact.contains(forbidden),
            "`driving.rs::apply_seal` must never zero `last_commitment` (`{forbidden}`)"
        );
    }

    let store_path = root().join("crates/xcr-node/src/mesh_node/seal_chain_store.rs");
    let store_text = read_text(&store_path);
    let append_body = compact_ws(&extract_fn_body(&store_text, "pub(super) fn append("));
    assert!(
        !append_body.contains("last_commitment="),
        "`seal_chain_store.rs::append` must preserve `self.last_commitment` (never zero it before `note_commitment` persists `seal_chain_root.bin`):\n{append_body}"
    );
    let note_body = compact_ws(&extract_fn_body(
        &store_text,
        "pub(super) fn note_commitment(",
    ));
    let save_body = compact_ws(&extract_fn_body(&store_text, "fn save_last_commitment("));
    assert!(
        note_body.contains("save_last_commitment(")
            && save_body.contains("SEAL_CHAIN_ROOT_FILE")
            && save_body.contains("replace_file_durably("),
        "`seal_chain_store.rs::note_commitment` must durably persist `SEAL_CHAIN_ROOT_FILE`"
    );
}

/// Permanent 1,000-year / 1B-node regression guard #10: `ReceiptBook`, `.poolcache`, `.history`,
/// and `.handlepins` all use rolling `SegmentedOwnerOnlyStore` / `EncryptedSegmentedLog` storage
/// (eliminating the `16 MiB` monolithic wallet cliffs), and production `pq_wallet.rs` has zero
/// `u32::try_from(*pos)` / `u32::try_from(pos)` note-position truncations.
#[test]
fn regression_guard_segmented_owner_only_stores_replace_16mib_wallet_cliffs() {
    // Canonical segmented owner-only store + AEAD log wrapper in `xcr-secrets`.
    let seg_store_src = read_text(root().join("crates/xcr-secrets/src/segmented_store.rs"));
    let seg_prod = production_code_lines(&seg_store_src);
    assert!(
        seg_prod
            .iter()
            .any(|(_, code)| code.contains("pub struct SegmentedOwnerOnlyStore"))
            && seg_prod
                .iter()
                .any(|(_, code)| code.contains("pub struct EncryptedSegmentedLog")),
        "xcr-secrets/src/segmented_store.rs must define `SegmentedOwnerOnlyStore` and `EncryptedSegmentedLog`"
    );

    // 1. `ReceiptBook` (`xcr-wallet/src/merchant/files.rs`)
    let receipt_src = read_text(root().join("crates/xcr-wallet/src/merchant/files.rs"));
    let receipt_prod = production_code_lines(&receipt_src);
    assert!(
        receipt_prod
            .iter()
            .any(|(_, code)| code.contains("EncryptedSegmentedLog::open("))
            && receipt_prod
                .iter()
                .any(|(_, code)| code.contains("EncryptedSegmentedLog::has_segments(")),
        "`ReceiptBook` in xcr-wallet/src/merchant/files.rs must use `EncryptedSegmentedLog`"
    );

    // 2. `.poolcache` (`xcr-wallet/src/pq_wallet.rs`) + zero `u32::try_from(*pos)` / `u32::try_from(pos)`
    let pq_wallet_path = root().join("crates/xcr-wallet/src/pq_wallet.rs");
    let pq_wallet_src = read_text(&pq_wallet_path);
    let pq_prod = production_code_lines(&pq_wallet_src);
    assert!(
        pq_prod
            .iter()
            .any(|(_, code)| code.contains("EncryptedSegmentedLog::open("))
            && pq_prod
                .iter()
                .any(|(_, code)| code.contains("EncryptedSegmentedLog::has_segments(")),
        "`.poolcache` in xcr-wallet/src/pq_wallet.rs must use `EncryptedSegmentedLog`"
    );
    let mut pos_truncations = Vec::new();
    for (line_no, code) in &pq_prod {
        let compact = compact_ws(code);
        if compact.contains("u32::try_from(*pos)") || compact.contains("u32::try_from(pos)") {
            pos_truncations.push(format!("{}:{line_no}: {code}", pq_wallet_path.display()));
        }
    }
    assert!(
        pos_truncations.is_empty(),
        "forbidden 32-bit note position truncation in production xcr-wallet/src/pq_wallet.rs:\n{}",
        pos_truncations.join("\n")
    );

    // 3. `.history` (`xcr-sdk/src/history.rs`)
    let history_src = read_text(root().join("crates/xcr-sdk/src/history.rs"));
    let history_prod = production_code_lines(&history_src);
    assert!(
        history_prod
            .iter()
            .any(|(_, code)| code.contains("EncryptedSegmentedLog::open("))
            && history_prod
                .iter()
                .any(|(_, code)| code.contains("EncryptedSegmentedLog::has_segments(")),
        "`.history` in xcr-sdk/src/history.rs must use `EncryptedSegmentedLog`"
    );

    // 4. `.handlepins` (`xcr-wallet/src/handles.rs`)
    let handles_src = read_text(root().join("crates/xcr-wallet/src/handles.rs"));
    let handles_prod = production_code_lines(&handles_src);
    assert!(
        handles_prod.iter().any(|(_, code)| {
            code.contains("SegmentedOwnerOnlyStore::open_with_config(")
                || code.contains("SegmentedOwnerOnlyStore::open(")
        }) && handles_prod
            .iter()
            .any(|(_, code)| code.contains("EncryptedSegmentedLog::has_segments(")),
        "`.handlepins` in xcr-wallet/src/handles.rs must use `SegmentedOwnerOnlyStore`"
    );
}

/// Permanent 1,000-year / 1B-node regression guard #11: all 7 1B-scale RPC tags are dispatched in
/// `xcr-node`, DHT anti-meltdown (`DhtDiscoveryConfig`, `should_announce_to_dht`,
/// `active_dht_utc_days`) is wired in `xcr-p2p` and `xcr-node`, and `CompactSealedComputeWindow` +
/// `SwarmBitfieldWire` are wired in `xcr-self-update`.
#[test]
fn regression_guard_1b_rpc_tags_and_dht_anti_meltdown_wired() {
    // 1. All 7 1B-scale RPC tags wired in `xcr-node/src/mesh_node/client_rpc.rs`.
    let client_rpc = read_text(root().join("crates/xcr-node/src/mesh_node/client_rpc.rs"));
    let client_rpc_prod = production_code_lines(&client_rpc);
    for tag in [
        "NodeRpcRequest::GetPoolWitnesses",
        "NodeRpcRequest::GetStealthHeadersSince",
        "NodeRpcRequest::GetStealthAnnouncementsBySeq",
        "NodeRpcRequest::GetFinalizedLegacyByOwner",
        "NodeRpcRequest::GetRecursiveCheckpoint",
        "NodeRpcRequest::SubmitEraMigrationRevival",
        "NodeRpcRequest::SubmitEmergencyPoolExit",
    ] {
        assert!(
            client_rpc_prod.iter().any(|(_, code)| code.contains(tag)),
            "xcr-node `client_rpc.rs` must dispatch `{tag}` in production code"
        );
    }

    // 2. DHT anti-meltdown wired in `xcr-p2p` and called from `xcr-node/src/mesh_node/peers.rs`.
    let p2p_lib = read_text(root().join("crates/xcr-p2p/src/lib.rs"));
    let p2p_lib_prod = production_code_lines(&p2p_lib);
    for sym in [
        "DhtDiscoveryConfig",
        "should_announce_to_dht",
        "active_dht_utc_days",
    ] {
        assert!(
            p2p_lib_prod.iter().any(|(_, code)| code.contains(sym)),
            "xcr-p2p/src/lib.rs must re-export `{sym}`"
        );
    }
    let dht_src = read_text(root().join("crates/xcr-p2p/src/mainline_dht.rs"));
    let dht_prod = production_code_lines(&dht_src);
    assert!(
        dht_prod
            .iter()
            .any(|(_, code)| code.contains("pub struct DhtDiscoveryConfig")),
        "xcr-p2p/src/mainline_dht.rs must define `DhtDiscoveryConfig`"
    );
    assert!(
        dht_prod
            .iter()
            .any(|(_, code)| code.contains("xcr_wire_protocol::discovery_wire"))
            && dht_prod
                .iter()
                .any(|(_, code)| code.contains("select_adaptive_bootstrap_shard_plan")),
        "xcr-p2p/src/mainline_dht.rs must delegate/re-export `select_adaptive_bootstrap_shard_plan` from `xcr_wire_protocol::discovery_wire`"
    );
    // Canonical DHT bootstrap shard plan & UTC rollover live 100% in `xcr-protocol` (`C-32`, `BI-H03`).
    let proto = xcr_claims::pinned_protocol_root(&root())
        .expect("pinned xcr-protocol checkout must be available");
    let discovery_wire =
        read_text(proto.join("crates/messages/xcr-wire-protocol/src/discovery_wire.rs"));
    let discovery_prod = production_code_lines(&discovery_wire);
    assert!(
        discovery_prod
            .iter()
            .any(|(_, code)| compact_ws(code).contains("pubconstMANDATORY_BOOTSTRAP_SHARD:u16=0;")),
        "xcr-wire-protocol/src/discovery_wire.rs must define `MANDATORY_BOOTSTRAP_SHARD: u16 = 0`"
    );
    let plan_body = compact_ws(&extract_fn_body(
        &discovery_wire,
        "pub fn select_adaptive_bootstrap_shard_plan(",
    ));
    assert!(
        plan_body.contains("active_dht_utc_days("),
        "`select_adaptive_bootstrap_shard_plan` must compute rollover days via `active_dht_utc_days`"
    );
    assert!(
        plan_body.contains("MANDATORY_BOOTSTRAP_SHARD"),
        "`select_adaptive_bootstrap_shard_plan` must include `MANDATORY_BOOTSTRAP_SHARD` (shard 0) for zero cold-start miss rate"
    );
    let days_body = compact_ws(&extract_fn_body(
        &discovery_wire,
        "pub fn active_dht_utc_days(",
    ));
    assert!(
        days_body.contains("days.push(utc_day)") && days_body.contains("utc_day.saturating_sub(1)"),
        "`active_dht_utc_days` must always cover `[utc_day, utc_day - 1]` across UTC midnight boundaries"
    );
    assert!(
        dht_prod
            .iter()
            .filter(|(_, code)| !code.contains("pub fn should_announce_to_dht"))
            .any(|(_, code)| code.contains("should_announce_to_dht(")),
        "xcr-p2p/src/mainline_dht.rs must gate DHT announcements via `should_announce_to_dht(...)` in production code"
    );
    let node_peers = read_text(root().join("crates/xcr-node/src/mesh_node/peers.rs"));
    let node_peers_prod = production_code_lines(&node_peers);
    assert!(
        node_peers_prod
            .iter()
            .any(|(_, code)| code.contains("DhtDiscoveryConfig::new("))
            && node_peers_prod
                .iter()
                .any(|(_, code)| code.contains("find_and_announce_dyadic_dht_peers(")),
        "S4-01: xcr-node/src/mesh_node/peers.rs must wire `DhtDiscoveryConfig` into `find_and_announce_dyadic_dht_peers`"
    );

    // 3. `CompactSealedComputeWindow` + `SwarmBitfieldWire` wired in `xcr-self-update`.
    let update_lib = read_text(root().join("crates/xcr-self-update/src/lib.rs"));
    let update_handover = read_text(root().join("crates/xcr-self-update/src/handover.rs"));
    let update_swarm = read_text(root().join("crates/xcr-self-update/src/swarm.rs"));
    let update_chunks = read_text(root().join("crates/xcr-self-update/src/swarm_chunks.rs"));
    assert!(
        production_code_lines(&update_lib)
            .iter()
            .any(|(_, code)| code.contains("CompactSealedComputeWindow"))
            && production_code_lines(&update_lib)
                .iter()
                .any(|(_, code)| code.contains("SwarmBitfieldWire")),
        "xcr-self-update/src/lib.rs must re-export `CompactSealedComputeWindow` and `SwarmBitfieldWire`"
    );
    assert!(
        production_code_lines(&update_handover)
            .iter()
            .any(|(_, code)| code.contains("CompactSealedComputeWindow::from_bytes("))
            && production_code_lines(&update_swarm).iter().any(
                |(_, code)| code.contains("compact_compute_window: CompactSealedComputeWindow")
            ),
        "xcr-self-update must wire `CompactSealedComputeWindow` across `handover.rs` and `swarm.rs`"
    );
    assert!(
        production_code_lines(&update_swarm)
            .iter()
            .any(|(_, code)| code
                .contains("peer_bitfields: BTreeMap<SocketAddr, SwarmBitfieldWire>"))
            && production_code_lines(&update_chunks)
                .iter()
                .any(|(_, code)| code.contains("SwarmBitfieldWire::new("))
            && production_code_lines(&update_chunks)
                .iter()
                .any(|(_, code)| code.contains("local_swarm_bitfields(")),
        "xcr-self-update must wire `SwarmBitfieldWire` across `swarm.rs` and `swarm_chunks.rs`"
    );
}

/// Permanent 1,000-year / 1B-node regression guard #12: `xcr-cli/src/main.rs` dispatches onto a
/// `>= 16 MiB` worker stack (`run_on_large_stack`), `balance` is strictly read-only unless
/// explicitly opted in (`--auto-shield` / `--shield` / `--consolidate`), and zero raw non-zeroizing
/// `load_wallet_seed` / `load_master_seed` calls remain anywhere in `xcr-cli/src/`.
#[test]
fn regression_guard_cli_large_stack_and_readonly_balance() {
    // 1. `main()` dispatches via `run_on_large_stack` with `>= 16 * 1024 * 1024` stack bytes.
    let cli_main = read_text(root().join("crates/xcr-cli/src/main.rs"));
    let main_body = compact_ws(&extract_fn_body(&cli_main, "fn main()"));
    assert!(
        main_body.contains("run_on_large_stack(run_cli_main)"),
        "xcr-cli/src/main.rs `main()` must dispatch via `session::run_on_large_stack(run_cli_main)`:\n{main_body}"
    );
    let cli_session = read_text(root().join("crates/xcr-cli/src/session.rs"));
    let stack_rhs = extract_const_usize_rhs(&cli_session, "CLI_WORKER_STACK_BYTES");
    let stack_bytes = eval_const_usize(&stack_rhs)
        .unwrap_or_else(|| panic!("could not parse `CLI_WORKER_STACK_BYTES = {stack_rhs}`"));
    assert!(
        stack_bytes >= 16 * 1024 * 1024,
        "xcr-cli `CLI_WORKER_STACK_BYTES` must be >= 16 MiB (`16 * 1024 * 1024`), got {stack_bytes}"
    );
    let run_stack_body = compact_ws(&extract_fn_body(&cli_session, "fn run_on_large_stack<"));
    assert!(
        run_stack_body.contains(".stack_size(CLI_WORKER_STACK_BYTES)"),
        "xcr-cli `run_on_large_stack` must configure `.stack_size(CLI_WORKER_STACK_BYTES)`"
    );

    // 2. `balance` is read-only unless explicitly opted in.
    let cli_main_prod = production_code_lines(&cli_main);
    assert!(
        cli_main_prod
            .iter()
            .any(|(_, code)| compact_ws(code) == "letmutauto_shield=false;")
            && cli_main_prod
                .iter()
                .any(|(_, code)| compact_ws(code) == "letmutconsolidate=false;"),
        "xcr-cli/src/main.rs must default both `auto_shield` and `consolidate` to `false`"
    );
    let pay_src = read_text(root().join("crates/xcr-cli/src/commands/pay.rs"));
    let balance_body = extract_fn_body(&pay_src, "fn cmd_balance(");
    let (auto_shield_block, after_auto) =
        split_out_brace_block(&balance_body, "if opts.auto_shield");
    let (consolidate_block, default_balance_body) =
        split_out_brace_block(&after_auto, "if opts.consolidate");
    assert!(
        compact_ws(&auto_shield_block).contains("cli_auto_shield("),
        "`cmd_balance` must invoke `cli_auto_shield` only inside `if opts.auto_shield`"
    );
    assert!(
        compact_ws(&consolidate_block).contains("consolidate_notes_batched("),
        "`cmd_balance` must invoke `consolidate_notes_batched` only inside `if opts.consolidate`"
    );
    let default_compact = compact_ws(&default_balance_body);
    assert!(
        default_compact.contains("fetch_balance_read_only(opts)"),
        "`cmd_balance` default path must call `fetch_balance_read_only(opts)`"
    );
    assert!(
        !default_compact.contains("cli_auto_shield(")
            && !default_compact.contains("consolidate_notes_batched("),
        "`cmd_balance` must NOT execute mutating pool operations outside explicit opt-in flags:\n{default_balance_body}"
    );

    // 3. Zero raw `load_wallet_seed` / `load_wallet_seed_with_role` / `load_master_seed` leaks in `xcr-cli/src/`.
    let cli_src = root().join("crates/xcr-cli/src");
    let mut cli_files = Vec::new();
    collect_rs_src_files(&cli_src, &mut cli_files);
    assert!(!cli_files.is_empty(), "xcr-cli/src has no production files");

    let mut raw_leaks = Vec::new();
    let mut uses_zeroizing_loader = false;
    for path in cli_files {
        let text = read_text(&path);
        for (line_no, code) in production_code_lines(&text) {
            if code.contains("load_wallet_seed_zeroizing")
                || code.contains("load_master_seed_zeroizing")
            {
                uses_zeroizing_loader = true;
            }
            for forbidden in [
                "load_wallet_seed",
                "load_wallet_seed_with_role",
                "load_master_seed",
            ] {
                if contains_exact_ident(code, forbidden) {
                    raw_leaks.push(format!("{}:{line_no}: {code}", path.display()));
                }
            }
        }
    }
    assert!(
        raw_leaks.is_empty(),
        "forbidden raw non-zeroizing seed loader call(s) in xcr-cli/src (use `*_zeroizing` / `CliWalletSession`):\n{}",
        raw_leaks.join("\n")
    );
    assert!(
        uses_zeroizing_loader,
        "xcr-cli/src must load wallet seeds through `*_zeroizing` loaders"
    );
}

/// Permanent Cross-Repo Iron Boundary Guard (`BI-H01..H06`, `SC-CRIT-01`, `CR-19`):
/// verifies that `xcr-core` production code NEVER duplicates consensus fee formulas,
/// protocol wire/discovery/custody/WAL/sync/release magic/domain literals, or unsealed binary
/// swap bypasses, while explicitly allowlisting documented local non-interop disk caches.
#[test]
fn regression_guard_iron_protocol_boundary_in_xcr_core() {
    // Documented local non-interop disk-cache magics allowed strictly in their owning files:
    // - `XCRPNCM1` / `XCRPMMR1`: local rebuildable pool note & MMR caches (`pool_merkle_index.rs`)
    // - `XCRSSR01`: local rebuildable sealed-state-root index (`seal_chain_store.rs`)
    // - `XCRTRR01`: local rebuildable trusted RPO-256 committee roots cache (`durability_engine.rs`)
    // - `XCRPGSL1`: local anti-equivocation slot-hash sidecar (`payment_guards.rs`)
    // - `XCRADM01`: local non-interop epoch admission floor sidecar (`compute.rs`)
    // - `XCRSST01` / `XCRSST02`: local LSM SSTable format (`disk_state_store.rs`, imported from
    //   `xcr_state::disk_formats`)
    const ALLOWED_LOCAL_CACHE_MAGICS: &[(&str, &str)] = &[
        ("XCRPNCM1", "crates/xcr-wal-store/src/pool_merkle_index.rs"),
        ("XCRPMMR1", "crates/xcr-wal-store/src/pool_merkle_index.rs"),
        (
            "XCRSSR01",
            "crates/xcr-node/src/mesh_node/seal_chain_store.rs",
        ),
        (
            "XCRTRR01",
            "crates/xcr-node/src/mesh_node/durability_engine.rs",
        ),
        (
            "XCRPGSL1",
            "crates/xcr-node/src/mesh_node/payment_guards.rs",
        ),
        ("XCRADM01", "crates/xcr-node/src/mesh_node/compute.rs"),
        ("XCRSST01", "crates/xcr-wal-store/src/disk_state_store.rs"),
        ("XCRSST02", "crates/xcr-wal-store/src/disk_state_store.rs"),
    ];

    // Canonical frozen interop/wire/custody/WAL/sync/release magics owned 100% by `xcr-protocol`
    // (`CR-19`): NEVER redefined or written as raw byte-string literals (`b"..."`) in `xcr-core`!
    const FROZEN_PROTOCOL_BYTE_MAGICS: &[&str] = &[
        "XCRRAA01",
        "XCRCWW01",
        "XPP1",
        "XCSD1",
        "XCRPOL01",
        "XCRENC01",
        "XCRENC02",
        "XCRENC03",
        "XCRENC04",
        "XCRENC05",
        "XCRENC06",
        "XCRSEED1",
        "XCRWAL02",
        "XCRSIG01",
        "XCRCW02",
        "XCRPOP01",
        "XCRNOTE1",
        "XCRHTLC1",
        "XCRVCH01",
        "XCRMPAS1",
        "XCRWCH01",
        "XCREXTA1",
        "XCRRPIN1",
        "XCRHIST1",
        "XCRHIST2",
        "XCRSUBS1",
        "XCRSUBS2",
        "XCRCOPL1",
        "XCRCOPL2",
        "XCRGTAB1",
        "XCRSCUR1",
        "XCRSC02\\0",
        "XCRHBS01",
        "XCRABND1",
        "XCRSPND1",
        "XCRSEG01",
        "XCRSIX01",
        "XCRSOUT1",
        "XCRXHST1",
        "XCRXSTA1",
        "XCRPSC01",
        "XCRNKEY1",
        "XCRSCH01",
        "XCRSCR02",
        "XCRSSN01",
        "XCRSSN02",
        "XCRSSN03",
        "XCREPST1",
        "XCREPST2",
        "XCRLSS02",
        "XCRLSS03",
        "XCRPGRD1",
        "XCRPGRD2",
        "XCRPSV01",
        "XCRCMT01",
        "XCRRCP01",
        "XCRSCI01",
        "XCRRCA01",
        "XCRPROP1",
        "XCRSCB01",
        "XCRSCRB1",
        "XCRSCRB2",
        "XCRSCRB3",
        "XCRPND02",
        "XCRKWL01",
        "XCRMNF01",
        "XCRSNP01",
        "XCROMR01",
        "XCL1",
        "XCL2",
        "XCHP",
        "XCPP",
        "XQF2",
        "XQF3",
        "XQC1",
        "XQR1",
        "XAL1",
        "XRF1",
        "XDTN",
        "XLB1",
        "XCZK",
        "XCOA",
        "XLSW",
        "XSP2",
        "XRC2",
        "XRP3",
        "XPSBT",
        "XOMI",
        "XOMRK2",
        "XBN1",
        "XBN2",
        "XCRP",
        "XCRC",
        "XCRR",
        "XDR1",
        "XSCL",
    ];

    let mut files = Vec::new();
    collect_rs_src_files(&root().join("crates"), &mut files);
    assert!(!files.is_empty(), "xcr-core/crates has no production files");

    let mut violations = Vec::new();
    for path in files {
        let norm_path = path.to_string_lossy().replace('\\', "/");
        let text = read_text(&path);
        let prod = production_code_lines(&text);
        for (line_no, code) in &prod {
            let compact = compact_ws(code);
            // 1. Zero raw `"XCR.MAINLINE_DHT.SHARD.V1"` literals (must use `xcr_wire_protocol::discovery_wire::DHT_SHARD_DOMAIN`).
            if code.contains("\"XCR.MAINLINE_DHT.SHARD.V1\"") {
                violations.push(format!(
                    "{}:{line_no}: forbidden raw DHT shard domain literal -> {code}",
                    path.display()
                ));
            }
            // 2. Zero raw `b"\xfeXCRSL"` literals (must use `xcr_wire_protocol::p2p::ENCRYPTED_STEALTH_LOOKUP_PREFIX`).
            if code.contains("b\"\\xfeXCRSL\"") || code.contains("b\"\\xFEXCRSL\"") {
                violations.push(format!(
                    "{}:{line_no}: forbidden raw stealth-lookup prefix literal -> {code}",
                    path.display()
                ));
            }
            // 3. Zero raw `"XCRSCUR1"` / `b"XCRSCUR1"` literals (must delegate to `xcr_crypto::custody_codecs`).
            if code.contains("\"XCRSCUR1\"") || code.contains("b\"XCRSCUR1\"") {
                violations.push(format!(
                    "{}:{line_no}: forbidden raw XCRSCUR1 stealth-cursor magic literal -> {code}",
                    path.display()
                ));
            }
            // 4. Zero unsealed `stage_atomic_binary_swap` bypass calls (must use `MaySwapBinary` + `install_authorized_executable`).
            if contains_exact_ident(code, "stage_atomic_binary_swap") {
                violations.push(format!(
                    "{}:{line_no}: forbidden unsealed `stage_atomic_binary_swap` call -> {code}",
                    path.display()
                ));
            }
            // 5. Zero local `SIGNED_LAN_BEACON_MAGIC` definitions or raw `b"XCL2"` / `"XCL2"` literals
            //    (must import from `xcr_wire_protocol::discovery_wire`).
            if compact.contains("constSIGNED_LAN_BEACON_MAGIC")
                || code.contains("b\"XCL2\"")
                || code.contains("\"XCL2\"")
            {
                violations.push(format!(
                    "{}:{line_no}: forbidden local SIGNED_LAN_BEACON_MAGIC / XCL2 definition -> {code}",
                    path.display()
                ));
            }
            // 6. Zero raw `b"XCROMR01"` / `"XCROMR01"` literals or local `OMR_DIGEST_REPLY_MAGIC`
            //    definitions (must delegate to `xcr_wire_protocol::rpc`).
            if compact.contains("constOMR_DIGEST_REPLY_MAGIC")
                || code.contains("b\"XCROMR01\"")
                || code.contains("\"XCROMR01\"")
            {
                violations.push(format!(
                    "{}:{line_no}: forbidden local XCROMR01 OMR digest magic literal -> {code}",
                    path.display()
                ));
            }
            // 7. Zero raw `b"XCRABND1"` / `"XCRABND1"` literals or local `ACCOUNT_BINDING_MAGIC`
            //    definitions (must delegate to `xcr_crypto::custody_codecs`).
            if compact.contains("constACCOUNT_BINDING_MAGIC")
                || code.contains("b\"XCRABND1\"")
                || code.contains("\"XCRABND1\"")
            {
                violations.push(format!(
                    "{}:{line_no}: forbidden local XCRABND1 account-binding magic literal -> {code}",
                    path.display()
                ));
            }
            // 8. Zero raw `b"XCRSPND1"` / `"XCRSPND1"` literals or local `STEALTH_PENDING_MAGIC`
            //    definitions (must delegate to `xcr_crypto::custody_codecs`).
            if compact.contains("constSTEALTH_PENDING_MAGIC")
                || code.contains("b\"XCRSPND1\"")
                || code.contains("\"XCRSPND1\"")
            {
                violations.push(format!(
                    "{}:{line_no}: forbidden local XCRSPND1 stealth-pending magic literal -> {code}",
                    path.display()
                ));
            }
            // 9. Zero local `SPONSOR_VOUCHER_PREFIX` definitions or raw `"xcrsponsor1:"` literals
            //    (must delegate to `xcr_wire_protocol::cold_sign_wire`).
            if compact.contains("constSPONSOR_VOUCHER_PREFIX")
                || code.contains("\"xcrsponsor1:\"")
                || code.contains("b\"xcrsponsor1:\"")
            {
                violations.push(format!(
                    "{}:{line_no}: forbidden local SPONSOR_VOUCHER_PREFIX / xcrsponsor1: definition -> {code}",
                    path.display()
                ));
            }
            // 10. Zero local `STATELESS_GUARDIAN_KEY_MAGIC` definitions or raw
            //     `"XCR_STATELESS_GUARDIAN_V1"` literals (must import from `xcr_crypto`).
            if compact.contains("constSTATELESS_GUARDIAN_KEY_MAGIC")
                || code.contains("\"XCR_STATELESS_GUARDIAN_V1\"")
                || code.contains("b\"XCR_STATELESS_GUARDIAN_V1\"")
            {
                violations.push(format!(
                    "{}:{line_no}: forbidden local STATELESS_GUARDIAN_KEY_MAGIC definition -> {code}",
                    path.display()
                ));
            }
            // 11. Zero raw `"XCRNKEY1"` / `b"XCRNKEY1"` magic literals (must delegate to
            //     `xcr_state::disk_formats` / `xcr_crypto::keystore_codec`).
            if code.contains("\"XCRNKEY1\"") || code.contains("b\"XCRNKEY1\"") {
                violations.push(format!(
                    "{}:{line_no}: forbidden raw XCRNKEY1 node-identity magic literal -> {code}",
                    path.display()
                ));
            }
            // 12. Zero duplicated `operator_keys` KDF salt/domain literals in production code
            //     (must delegate 100% to `xcr_crypto::operator_keys`).
            for op_lit in [
                "\"XCR.KEYS.V1\"",
                "b\"XCR.KEYS.V1\"",
                "\"XCR.KEYS.CLASSICAL.V1\"",
                "\"XCR.KEYS.CANDIDATE.V1\"",
            ] {
                if code.contains(op_lit) {
                    violations.push(format!(
                        "{}:{line_no}: forbidden duplicated operator_keys KDF literal `{op_lit}` -> {code}",
                        path.display()
                    ));
                }
            }
            // 13. Generalized CR-19 frozen magic guard: zero raw `b"<MAGIC>"` or exact
            //     `"<MAGIC>"` redefinitions of frozen `xcr-protocol` interop/wire/custody/WAL
            //     magics anywhere in `xcr-core` production code.
            for &magic in FROZEN_PROTOCOL_BYTE_MAGICS {
                let byte_pat = format!("b\"{magic}\"");
                let exact_str_assign = format!("=\"{magic}\"");
                if code.contains(&byte_pat) || compact.contains(&exact_str_assign) {
                    violations.push(format!(
                        "{}:{line_no}: CR-19 forbidden frozen protocol magic `{magic}` outside `xcr-protocol` -> {code}",
                        path.display()
                    ));
                }
            }
            // 14. Generic `const ... = *b"X..."` / `b"X..."` magic-constant scanner (`CR-19`):
            //     forbid redefining ANY `X*` protocol magic constant outside `xcr-protocol`
            //     except explicitly documented local non-interop disk caches in their owning file.
            if code.contains("const ")
                && let Some(eq_pos) = code.find('=')
            {
                let rhs = &code[eq_pos + 1..];
                let mut rest = rhs;
                while let Some(b_pos) = rest.find("b\"X") {
                    let after_open = &rest[b_pos + 2..];
                    let Some(close_pos) = after_open.find('"') else {
                        break;
                    };
                    let lit = &after_open[..close_pos];
                    rest = &after_open[close_pos + 1..];
                    let looks_like_magic = (4..=12).contains(&lit.len())
                        && !lit.contains('.')
                        && !lit.contains('-')
                        && !lit.contains(' ')
                        && lit
                            .bytes()
                            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
                    if looks_like_magic {
                        let is_allowed_local_cache = ALLOWED_LOCAL_CACHE_MAGICS
                            .iter()
                            .any(|(m, owner)| *m == lit && norm_path.ends_with(owner));
                        if !is_allowed_local_cache {
                            violations.push(format!(
                                "{}:{line_no}: CR-19 forbidden local magic constant `b\"{lit}\"` outside `xcr-protocol` (move to `xcr-protocol` or document local cache) -> {code}",
                                path.display()
                            ));
                        }
                    }
                }
            }
        }

        // 5. Any `fn weight_scaled_fee(` in `xcr-core` production code must strictly be a thin
        //    delegator calling `xcr_state_transition::consensus_dispatch::weight_scaled_fee(`
        //    with ZERO local weight-unit formula re-implementation.
        if prod
            .iter()
            .any(|(_, code)| compact_ws(code).contains("fnweight_scaled_fee("))
        {
            let body = compact_ws(&extract_fn_body(&text, "fn weight_scaled_fee("));
            if !body.contains("xcr_state_transition::consensus_dispatch::weight_scaled_fee(")
                || body.contains("512")
            {
                violations.push(format!(
                    "{}: duplicated `weight_scaled_fee` consensus formula (must delegate 100% to `xcr_state_transition::consensus_dispatch::weight_scaled_fee`)",
                    path.display()
                ));
            }
        }
    }

    // Verify `xcr-cli/src/release_phrase.rs` delegates launch-key KDF 100% to `xcr_crypto::operator_keys`.
    let release_phrase = read_text(root().join("crates/xcr-cli/src/release_phrase.rs"));
    let derive_body = compact_ws(&extract_fn_body(
        &release_phrase,
        "pub fn derive_launch_signing_seed(",
    ));
    let derive_with_body = compact_ws(&extract_fn_body(
        &release_phrase,
        "pub fn derive_launch_signing_seed_with(",
    ));
    assert!(
        derive_body.contains("xcr_crypto::operator_keys::derive_classical(")
            && derive_with_body.contains("xcr_crypto::operator_keys::derive_classical_with("),
        "xcr-cli/src/release_phrase.rs must delegate launch KDF strictly to `xcr_crypto::operator_keys`"
    );

    assert!(
        violations.is_empty(),
        "Cross-Repo Iron Protocol Boundary violation(s) detected in xcr-core production code:\n{}",
        violations.join("\n")
    );
}

/// Permanent §3.4 Sealed Driver Guard: verifies `xcr_p2p::Session` never exposes unsealed
/// `cipher()` / `cipher_mut()` / `into_cipher()` accessors outside `SessionNonceGuard`, and
/// `xcr-sdk` never exposes or re-exports unsealed in-memory FORS signers outside `&mut FileForsLeafStore`.
#[test]
fn regression_guard_sealed_session_and_sdk_fors_signers() {
    // 1. `xcr-p2p/src/transport/session.rs`: zero unsealed `cipher()` / `into_cipher()` bypasses.
    let session_path = root().join("crates/xcr-p2p/src/transport/session.rs");
    let session_text = read_text(&session_path);
    let session_prod = production_code_lines(&session_text);
    for (line_no, code) in &session_prod {
        let compact = compact_ws(code);
        for forbidden in ["fncipher(", "fncipher_mut(", "fninto_cipher("] {
            assert!(
                !compact.contains(forbidden),
                "{}:{line_no}: forbidden unsealed `Session` cipher escape `{forbidden}` -> {code}",
                session_path.display()
            );
        }
    }
    for required in [
        "pub fn seal(",
        "pub fn open(",
        "pub fn complete_rekey(",
        "pub fn complete_rekey_from_session(",
    ] {
        assert!(
            session_prod.iter().any(|(_, code)| code.contains(required)),
            "xcr-p2p `Session` must expose sealed method `{required}`"
        );
    }

    // 2. `xcr-sdk/src/`: zero unsealed in-memory FORS signers (must require `&mut FileForsLeafStore`).
    let sdk_src = root().join("crates/xcr-sdk/src");
    let mut sdk_files = Vec::new();
    collect_rs_src_files(&sdk_src, &mut sdk_files);
    assert!(!sdk_files.is_empty(), "xcr-sdk/src has no production files");
    let mut fors_bypasses = Vec::new();
    for path in &sdk_files {
        let text = read_text(path);
        for (line_no, code) in production_code_lines(&text) {
            for forbidden in [
                "sign_escape_root_pop",
                "sign_key_rotation_with_escape",
                "sign_key_rotation_with_escape_to_keypair",
                "sign_escape_root_replace",
            ] {
                if contains_exact_ident(code, forbidden) {
                    fors_bypasses.push(format!(
                        "{}:{line_no}: forbidden unsealed FORS signer `{forbidden}` -> {code}",
                        path.display()
                    ));
                }
            }
        }
    }
    assert!(
        fors_bypasses.is_empty(),
        "unsealed in-memory FORS signer(s) found in xcr-sdk/src (must route through `&mut FileForsLeafStore`):\n{}",
        fors_bypasses.join("\n")
    );
    let kr_text = read_text(sdk_src.join("key_rotation.rs"));
    let kr_prod = production_code_lines(&kr_text);
    assert!(
        kr_prod
            .iter()
            .any(|(_, code)| code.contains("pub fn plan_escape_key_change_durable("))
            && kr_prod
                .iter()
                .any(|(_, code)| code.contains("fors_store: &mut FileForsLeafStore"))
            && kr_prod
                .iter()
                .any(|(_, code)| code.contains("sign_escape_root_pop_durable"))
            && kr_prod
                .iter()
                .any(|(_, code)| code.contains("sign_escape_root_replace_durable")),
        "xcr-sdk/src/key_rotation.rs must seal FORS signing behind `plan_escape_key_change_durable` + `&mut FileForsLeafStore`"
    );
}

/// Permanent Consensus Safety Guards (`C-C01`, `C-C03`, `C-C06`):
/// - `C-C01`: `cold_eviction_enabled` defaults strictly to `false` in `xcr-wal-store` and is
///   never enabled in `xcr-node` production code (including startup and staged WAL adoption).
/// - `C-C03`: `NodeState.consensus.active_shard_id` stays deterministically pinned to `0u16` in
///   `xcr-node` production code (reconciled with mandatory DHT bootstrap shard `0`).
/// - `C-C06`: `SubmitEraMigrationRevival` (`tag 254`) and `SubmitEmergencyPoolExit` (`tag 228`)
///   flow strictly through `rpc_contract_request` + `is_contract_request` (sealed consensus
///   ordering), never mutating the local ledger directly on RPC arrival.
#[test]
fn regression_guard_c_c01_c_c03_c_c06_consensus_invariants() {
    // 1. `C-C01`: Cold eviction disabled by default in `xcr-wal-store` and enforced in `xcr-node`.
    let wal_ledger = read_text(root().join("crates/xcr-wal-store/src/ledger.rs"));
    let open_disk_body = compact_ws(&extract_fn_body(
        &wal_ledger,
        "pub fn open_with_disk_state(",
    ));
    let attach_disk_body = compact_ws(&extract_fn_body(&wal_ledger, "pub fn attach_disk_state("));
    assert!(
        open_disk_body.contains("cold_eviction_enabled=false;")
            && attach_disk_body.contains("cold_eviction_enabled=false;"),
        "C-C01: `xcr-wal-store` must default `cold_eviction_enabled = false` in `open_with_disk_state` and `attach_disk_state`"
    );
    let node_src = root().join("crates/xcr-node/src");
    let startup_text = read_text(node_src.join("mesh_node/startup.rs"));
    let durability_text = read_text(node_src.join("mesh_node/durability_engine.rs"));
    assert!(
        production_code_lines(&startup_text)
            .iter()
            .any(|(_, code)| compact_ws(code).contains("set_cold_eviction_enabled(false)")),
        "C-C01: `xcr-node/src/mesh_node/startup.rs` must enforce `set_cold_eviction_enabled(false)`"
    );
    assert!(
        production_code_lines(&durability_text)
            .iter()
            .any(|(_, code)| compact_ws(code).contains("set_cold_eviction_enabled(false)")),
        "C-C01: `xcr-node/src/mesh_node/durability_engine.rs` must enforce `set_cold_eviction_enabled(false)` across WAL adoption"
    );

    let mut node_files = Vec::new();
    collect_rs_src_files(&node_src, &mut node_files);
    assert!(
        !node_files.is_empty(),
        "xcr-node/src has no production files"
    );
    let mut cold_enable_violations = Vec::new();
    let mut shard_assign_violations = Vec::new();
    for path in &node_files {
        let text = read_text(path);
        for (line_no, code) in production_code_lines(&text) {
            let compact = compact_ws(code);
            if compact.contains("set_cold_eviction_enabled(true)")
                || compact.contains("cold_eviction_enabled=true")
                || compact.contains("cold_eviction_enabled:true")
            {
                cold_enable_violations.push(format!("{}:{line_no}: {code}", path.display()));
            }
            if let Some(pos) = compact.find("active_shard_id=") {
                let rhs = &compact[pos + "active_shard_id=".len()..];
                if !rhs.starts_with('=')
                    && !rhs.starts_with("0u16;")
                    && !rhs.starts_with("0;")
                    && !rhs.starts_with("0u16,")
                    && !rhs.starts_with("0,")
                {
                    shard_assign_violations.push(format!("{}:{line_no}: {code}", path.display()));
                }
            }
        }
    }
    assert!(
        cold_enable_violations.is_empty(),
        "C-C01: forbidden enabling of `cold_eviction_enabled` in xcr-node production code:\n{}",
        cold_enable_violations.join("\n")
    );

    // 2. `C-C03`: `active_shard_id` deterministically pinned to `0u16` in `startup.rs`.
    assert!(
        production_code_lines(&startup_text)
            .iter()
            .any(|(_, code)| {
                let c = compact_ws(code);
                c == "letactive_shard_id=0u16;" || c == "letactive_shard_id=0;"
            }),
        "C-C03: `xcr-node/src/mesh_node/startup.rs` must pin `let active_shard_id = 0u16;`"
    );
    assert!(
        shard_assign_violations.is_empty(),
        "C-C03: forbidden non-zero `active_shard_id` assignment in xcr-node production code:\n{}",
        shard_assign_violations.join("\n")
    );

    // 3. `C-C06`: `SubmitEraMigrationRevival` (`254`) and `SubmitEmergencyPoolExit` (`228`) must
    //    route strictly through `rpc_contract_request` + `is_contract_request` (never mutating
    //    local ledger directly on RPC arrival).
    let client_rpc = read_text(node_src.join("mesh_node/client_rpc.rs"));
    let client_rpc_prod_compact: String = production_code_lines(&client_rpc)
        .into_iter()
        .map(|(_, code)| compact_ws(code))
        .collect();
    assert!(
        client_rpc_prod_compact.contains(
            "req@(NodeRpcRequest::SubmitEraMigrationRevival{..}|NodeRpcRequest::SubmitEmergencyPoolExit{..})=>{returnself.rpc_contract_request(src,req);}"
        ),
        "C-C06: `client_rpc.rs` must route `SubmitEraMigrationRevival` and `SubmitEmergencyPoolExit` strictly into `self.rpc_contract_request(src, req)`"
    );
    let routing = read_text(node_src.join("mesh_node/contract_routing.rs"));
    let is_req_body = compact_ws(&extract_fn_body(&routing, "fn is_contract_request("));
    let is_query_body = compact_ws(&extract_fn_body(&routing, "fn is_contract_query("));
    assert!(
        is_req_body.contains("xcr_state_transition::epoch_ordering::is_contract_request(req)"),
        "C-C06 / S7: `contract_routing.rs::is_contract_request` must delegate directly to `xcr_state_transition::epoch_ordering::is_contract_request(req)`"
    );
    assert!(
        is_query_body.contains("xcr_state_transition::epoch_ordering::is_contract_query(req)")
            && !is_query_body.contains("SubmitEraMigrationRevival")
            && !is_query_body.contains("SubmitEmergencyPoolExit"),
        "C-C06 / S7: `contract_routing.rs::is_contract_query` must delegate directly to `xcr_state_transition::epoch_ordering::is_contract_query(req)` and never classify `SubmitEraMigrationRevival` or `SubmitEmergencyPoolExit` as read-only queries"
    );
    let proto_root =
        xcr_claims::pinned_protocol_root(&root()).expect("pinned xcr-protocol root must exist");
    let epoch_ordering_path =
        proto_root.join("crates/contracts/xcr-state-transition/src/epoch_ordering.rs");
    let epoch_ordering = read_text(&epoch_ordering_path);
    let proto_req = compact_ws(&extract_fn_body(
        &epoch_ordering,
        "pub fn is_contract_request(",
    ));
    let proto_query = compact_ws(&extract_fn_body(
        &epoch_ordering,
        "pub fn is_contract_query(",
    ));
    assert!(
        proto_req.contains("NodeRpcRequest::SubmitEraMigrationRevival")
            && proto_req.contains("NodeRpcRequest::SubmitEmergencyPoolExit"),
        "C-C06: `xcr_state_transition::epoch_ordering::is_contract_request` must classify both `SubmitEraMigrationRevival` and `SubmitEmergencyPoolExit` as consensus contract requests"
    );
    assert!(
        !proto_query.contains("SubmitEraMigrationRevival")
            && !proto_query.contains("SubmitEmergencyPoolExit"),
        "C-C06: `xcr_state_transition::epoch_ordering::is_contract_query` must NOT classify `SubmitEraMigrationRevival` or `SubmitEmergencyPoolExit` as read-only queries"
    );
}

/// Permanent §3.4 Driver #5 Production-Wiring Guard (`CR-18`):
/// verifies that `xcr_state_transition::tx_driver::apply_certified_fast_pay_into_wal` is wired
/// and invoked in non-test production code in `xcr-node`, and that its buffered entrypoint
/// (`apply_finalized_tx_to_wal_buffered`) has live non-test production caller(s) in `xcr-node`.
#[test]
fn regression_guard_driver5_apply_certified_fast_pay_into_wal_wired_in_node() {
    let node_src = root().join("crates/xcr-node/src");
    let fast_pay_path = node_src.join("mesh_node/fast_pay.rs");
    let fast_pay_text = read_text(&fast_pay_path);
    let fast_pay_prod = production_code_lines(&fast_pay_text);

    assert!(
        fast_pay_prod
            .iter()
            .any(|(_, code)| code.contains("apply_certified_fast_pay_into_wal(")),
        "CR-18: `crates/xcr-node/src/mesh_node/fast_pay.rs` must invoke `apply_certified_fast_pay_into_wal(` in non-test production code"
    );

    let buffered_body = compact_ws(&extract_fn_body(
        &fast_pay_text,
        "fn apply_finalized_tx_to_wal_buffered(",
    ));
    assert!(
        buffered_body.contains("apply_certified_fast_pay_into_wal("),
        "CR-18: `apply_finalized_tx_to_wal_buffered` must delegate directly to §3.4 Driver #5 `apply_certified_fast_pay_into_wal`"
    );

    let mut node_files = Vec::new();
    collect_rs_src_files(&node_src, &mut node_files);
    assert!(
        !node_files.is_empty(),
        "xcr-node/src has no production files"
    );
    let mut production_callers = 0usize;
    for path in &node_files {
        if path == &fast_pay_path {
            continue;
        }
        let text = read_text(path);
        for (_, code) in production_code_lines(&text) {
            if code.contains("apply_finalized_tx_to_wal_buffered(")
                || code.contains("apply_certified_fast_pay_into_wal(")
            {
                production_callers += 1;
            }
        }
    }
    assert!(
        production_callers >= 1,
        "CR-18: `xcr-node/src/` must have >= 1 non-test production caller routing certified fast-pay commits through `apply_certified_fast_pay_into_wal` / `apply_finalized_tx_to_wal_buffered`"
    );
}
