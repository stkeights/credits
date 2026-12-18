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

//! Claims about the workspace itself: no third-party crates, how many crates there are, and which
//! of them may use `unsafe` code, and how its files and crates are named.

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

fn members() -> Vec<String> {
    let manifest = read_text(root().join("Cargo.toml"));
    let start = manifest.find("members = [").expect("workspace members");
    let end = start + manifest[start..].find(']').unwrap();
    manifest[start..end]
        .lines()
        .filter_map(|l| l.trim().strip_prefix("\"crates/"))
        .map(|l| l.trim_end_matches("\",").trim_end_matches('"').to_owned())
        .collect()
}

/// Proves CLAIM-INV-05: `Cargo.lock` lists no third-party crate, and every document that counts
/// the workspace's crates gives the true number.
#[test]
fn the_workspace_has_no_third_party_crates_and_the_documents_count_it_right() {
    let lock = fs::read_to_string(root().join("Cargo.lock")).unwrap();
    let external: Vec<&str> = lock
        .lines()
        .filter(|l| l.starts_with("source ="))
        .filter(|l| {
            !l.starts_with("source = \"git+https://github.com/xcr-org/xcr-protocol.git")
                && !l.starts_with("source = \"git+https://github.com/xcr-org/xcr-immutable.git")
        })
        .collect();
    assert!(
        external.is_empty(),
        "third-party crates in Cargo.lock: {external:?}"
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

/// Proves CLAIM-INV-06: every crate forbids `unsafe` code except the two that call the operating
/// system and `xcr-secrets`, which denies it and allows it on its Windows access-control module
/// only; and the README counts them right.
#[test]
fn only_the_two_operating_system_crates_may_use_unsafe_code() {
    let manifest = read_text(root().join("Cargo.toml"));
    assert!(manifest.contains("unsafe_code = \"forbid\""));
    let mut allowed = Vec::new();
    let mut denied = Vec::new();
    for name in members() {
        let toml = read_text(root().join("crates").join(&name).join("Cargo.toml"));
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
    assert_eq!(allowed, ["xcr-gpu-sys"]);
    assert_eq!(denied, ["xcr-net-socket", "xcr-secrets"]);
    // In `xcr-secrets` exactly one item allows it (`owner_only::windows_acl`), and in
    // `xcr-net-socket` only the Windows, Unix, and test dual-stack UDP FFI modules allow it (3 items).
    let owner_only = read_text(root().join("crates/xcr-secrets/src/owner_only.rs"));
    assert!(owner_only.contains("#[cfg(windows)]\n#[allow(unsafe_code)]\nmod windows_acl;"));
    for (crate_name, expected_allows) in [("xcr-secrets", 1usize), ("xcr-net-socket", 3usize)] {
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
    const RENAMED: [(&str, &str); 3] = [
        ("xcr-immutable", "xcr-protocol"),
        ("xcr-ui", "xcr-client-shared"),
        ("xcr-keys", "xcr-operator-keys"),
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
    for (idx, raw_line) in src.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("#[cfg(test)]") {
            // Stop scanning at the unit-test module at the bottom of a source file.
            break;
        }
        if trimmed.starts_with("//") {
            continue;
        }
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
                        hits.push((idx + 1, lit.to_owned()));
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
        ] {
            let crates_dir = parent.join(repo).join("crates");
            if crates_dir.is_dir() {
                collect_rs_src_files(&crates_dir, &mut files);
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
