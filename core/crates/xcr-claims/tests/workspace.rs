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
        if compact.contains("self.cfg.seed_peers.push")
            || compact.contains("self.cfg.seed_peers.extend")
            || compact.contains("self.cfg.seed_peers.append")
            || compact.contains("self.cfg.seed_peers.insert")
        {
            violations.push(format!("{}:{line_no}: {code}", peers_path.display()));
        }
    }
    assert!(
        violations.is_empty(),
        "forbidden mutation of `self.cfg.seed_peers` in peers.rs (DHT/LAN peers must stay in `DiscoveredCandidatePool`):\n{}",
        violations.join("\n")
    );
    assert!(
        prod.iter()
            .any(|(_, code)| code.contains("struct DiscoveredCandidatePool")),
        "peers.rs must define `DiscoveredCandidatePool`"
    );
    let absorb = extract_fn_body(&text, "fn absorb_resolved_seeds(");
    let absorb_compact = compact_ws(&absorb);
    assert!(
        absorb_compact.contains("self.discovered_candidates.insert("),
        "`absorb_resolved_seeds` must route discovered peers into `self.discovered_candidates`"
    );
    assert!(
        absorb_compact.contains("self.eclipse_pool.insert_discovered(")
            && absorb_compact.contains("self.eclipse_pool.sample_dial_targets("),
        "`absorb_resolved_seeds` must route discovered peers through `EclipseSafeCandidatePool`"
    );
    let mesh_node = read_text(root().join("crates/xcr-node/src/mesh_node.rs"));
    assert!(
        production_code_lines(&mesh_node)
            .iter()
            .any(|(_, code)| code.contains("xcr_p2p::EclipseSafeCandidatePool")),
        "xcr-node/src/mesh_node.rs must hold `xcr_p2p::EclipseSafeCandidatePool`"
    );
}

/// Permanent regression guard #4: non-test `xcr-wal-store/src/ledger.rs` must never perform a
/// full `self.state.clone()` (must use `O(k)` `LedgerUndoLog`).
#[test]
fn regression_guard_no_full_state_clone_in_wal_ledger() {
    let ledger_path = root().join("crates/xcr-wal-store/src/ledger.rs");
    let text = read_text(&ledger_path);
    let prod = production_code_lines(&text);

    let mut violations = Vec::new();
    for (line_no, code) in &prod {
        let compact = compact_ws(code);
        if compact.contains("self.state.clone()") || compact.contains("self.engine.state().clone()")
        {
            violations.push(format!("{}:{line_no}: {code}", ledger_path.display()));
        }
    }
    assert!(
        violations.is_empty(),
        "forbidden full `LedgerState` clone in non-test xcr-wal-store/src/ledger.rs (use `WalEngine` / `LedgerUndoLog`):\n{}",
        violations.join("\n")
    );
    let uses_wal_engine = prod.iter().any(|(_, code)| code.contains("WalEngine"))
        && prod.iter().any(|(_, code)| code.contains("self.engine."));
    let uses_local_undo = prod.iter().any(|(_, code)| code.contains("LedgerUndoLog"))
        && prod
            .iter()
            .any(|(_, code)| code.contains("self.state.begin_undo_log()"));
    assert!(
        uses_wal_engine || uses_local_undo,
        "xcr-wal-store/src/ledger.rs must delegate to `xcr_state::WalEngine` (backed by `LedgerUndoLog`) or use `LedgerUndoLog` directly"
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

    for rel in [
        "crates/xcr-durable-fs/src/lib.rs",
        "crates/xcr-secrets/src/owner_only.rs",
    ] {
        let text = read_text(root().join(rel));
        let body = extract_fn_body(&text, "const fn unix_o_nofollow(");
        let compact = compact_ws(&body);
        for bad in FORBIDDEN_HEX {
            assert!(
                !compact.contains(bad),
                "{rel} `unix_o_nofollow` contains wrong Linux O_NOFOLLOW constant `{bad}`:\n{body}"
            );
        }
        // Verify the Linux/Android ARM/ARM64/PowerPC cfg arm directly returns `Some(0x8000)`.
        for arch in ["arm", "aarch64", "powerpc", "powerpc64"] {
            let needle = format!("target_arch=\"{arch}\"");
            assert!(
                compact.contains(&needle),
                "{rel} `unix_o_nofollow` is missing `{needle}`:\n{body}"
            );
        }
        let arm_start = compact
            .find("target_arch=\"arm\"")
            .expect("arm branch in unix_o_nofollow");
        let after_arm = &compact[arm_start..];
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
            "{rel} Linux ARM/ARM64/PowerPC `unix_o_nofollow` arm must return `Some(0x8000)`, got `{arm_block}`"
        );
    }

    // Also verify `xcr-durable-fs`'s architecture lookup table returns `Some(0x8000)` and never
    // `0x10000` / `0x100000`.
    let durable = read_text(root().join("crates/xcr-durable-fs/src/lib.rs"));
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

/// Permanent 1,000-year / 1B-node regression guard #7: pinned `xcr-protocol` keeps Mainnet
/// `recursive_zk_fold_enabled == false` at Genesis, sizes `MAX_AGILE_SIG_BYTES` and
/// `MAX_ACCOUNT_SIG_BYTES` to `>= 36_864` (fitting NIST Level-5 `SLH-DSA-SHAKE-256s`), and
/// defaults `ArchiveMode` to `ArchiveMode::RootOnly`.
#[test]
fn regression_guard_mainnet_zk_fold_disabled_and_account_sig_fits_slh_dsa_256s() {
    let proto = xcr_claims::pinned_protocol_root(&root())
        .expect("pinned xcr-protocol checkout must be available");

    // 1. `!Rules::mainnet().recursive_zk_fold_enabled` (both `V1_BASE` and `MAINNET_TABLE` Genesis).
    let rules_text = read_text(proto.join("crates/consensus/xcr-consensus/src/rules.rs"));
    let v1_base = compact_ws(&extract_fn_body(&rules_text, "const V1_BASE:"));
    assert!(
        v1_base.contains("recursive_zk_fold_enabled:false")
            && !v1_base.contains("recursive_zk_fold_enabled:true"),
        "`V1_BASE` in xcr-consensus/src/rules.rs must keep `recursive_zk_fold_enabled: false`:\n{v1_base}"
    );
    let mainnet_genesis = compact_ws(&extract_fn_body(&rules_text, "static MAINNET_TABLE:"));
    assert!(
        mainnet_genesis.contains("activation:Activation::Genesis"),
        "`MAINNET_TABLE` first entry must be `Activation::Genesis`"
    );
    assert!(
        !mainnet_genesis.contains("recursive_zk_fold_enabled:true"),
        "`MAINNET_TABLE` Genesis rules must NEVER enable `recursive_zk_fold_enabled: true`:\n{mainnet_genesis}"
    );
    assert!(
        mainnet_genesis.contains("recursive_zk_fold_enabled:false")
            || mainnet_genesis.contains("..V1_BASE"),
        "`MAINNET_TABLE` Genesis rules must keep `recursive_zk_fold_enabled: false`"
    );
    assert!(
        mainnet_genesis.contains("max_zk_work_share_bps:3_000")
            || mainnet_genesis.contains("max_zk_work_share_bps:3000"),
        "`MAINNET_TABLE` must preserve the 30% (`3_000` bps) ZK work share ceiling"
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
    assert!(
        production_code_lines(&hygiene_text)
            .iter()
            .any(|(_, code)| code.contains("archive_dormant_root_only_batches(")),
        "xcr-ledger-executor/src/hygiene.rs must archive dormant accounts via `archive_dormant_root_only_batches`"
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
            && production_code_lines(&sync_client)
                .iter()
                .any(|(_, code)| code.contains("from_disk_handle(")),
        "xcr-node `state_sync_client.rs` must stream sync snapshots through `DiskSnapshotHandle`"
    );

    let seal_apply = read_text(node_src.join("mesh_node/seal_apply.rs"));
    let driving = read_text(node_src.join("mesh_node/seal_agreement/driving.rs"));
    assert!(
        production_code_lines(&seal_apply)
            .iter()
            .any(|(_, code)| code.contains("run_post_seal_hygiene(")),
        "xcr-node `seal_apply.rs` must execute `xcr_ledger_executor::hygiene::run_post_seal_hygiene`"
    );
    assert!(
        compact_ws(&extract_fn_body(&driving, "fn apply_seal("))
            .contains("tidy_ledger_after_seal_with_hygiene("),
        "xcr-node `driving.rs::apply_seal` must invoke `tidy_ledger_after_seal_with_hygiene`"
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
/// certified seal link to `seal_chain` BEFORE `ledger.commit_group()`, roll back on WAL commit
/// error, persist `seal_chain_root.bin` and `epoch_state.bin` BEFORE WAL compaction, and NEVER
/// zero `last_commitment` on append.
#[test]
fn regression_guard_seal_chain_appends_before_wal_commit_group() {
    let driving_path = root().join("crates/xcr-node/src/mesh_node/seal_agreement/driving.rs");
    let driving_text = read_text(&driving_path);
    let apply_body = extract_fn_body(&driving_text, "fn apply_seal(");
    let apply_compact = compact_ws(&apply_body);

    let append_pos = apply_compact
        .find("self.seal_chain.append(")
        .expect("`apply_seal` must call `self.seal_chain.append(`");
    let commit_pos = apply_compact
        .find("self.ledger.commit_group()")
        .expect("`apply_seal` must call `self.ledger.commit_group()`");
    let truncate_pos = apply_compact
        .find("self.seal_chain.truncate_from_epoch(")
        .expect("`apply_seal` must roll back `seal_chain` via `truncate_from_epoch` if `commit_group()` fails");
    let pin_pos = apply_compact
        .find("self.pin_seal_snapshot(")
        .expect("`apply_seal` must call `self.pin_seal_snapshot(`");
    let note_pos = apply_compact
        .find("self.seal_chain.note_commitment(")
        .expect("`apply_seal` must persist `seal_chain_root.bin` via `self.seal_chain.note_commitment(`");
    let epoch_state_pos = apply_compact.find("save_epoch_state(").expect(
        "`apply_seal` must synchronously persist `epoch_state.bin` via `save_epoch_state(`",
    );
    let compact_pos = apply_compact
        .find("self.ledger.compact_checkpoint_streaming(")
        .expect("`apply_seal` must run deferred `compact_checkpoint_streaming()` after durable persistence");

    assert!(
        append_pos < commit_pos,
        "`driving.rs::apply_seal` MUST call `self.seal_chain.append(...)` BEFORE `self.ledger.commit_group()`"
    );
    assert!(
        commit_pos < truncate_pos && truncate_pos < pin_pos,
        "`driving.rs::apply_seal` must roll back `seal_chain` immediately on `commit_group()` failure before snapshot pinning"
    );
    assert!(
        pin_pos < note_pos && note_pos < compact_pos,
        "`driving.rs::apply_seal` must pin the snapshot and persist `seal_chain_root.bin` (`note_commitment`) BEFORE `compact_checkpoint_streaming()`"
    );
    assert!(
        epoch_state_pos < compact_pos,
        "`driving.rs::apply_seal` must persist `epoch_state.bin` (`save_epoch_state`) BEFORE `compact_checkpoint_streaming()`"
    );
    let hygiene_call_start = apply_compact
        .find("tidy_ledger_after_seal_with_hygiene(")
        .expect("`apply_seal` must invoke `tidy_ledger_after_seal_with_hygiene(`");
    let hygiene_call_tail = &apply_compact[hygiene_call_start..];
    let hygiene_call_end = hygiene_call_tail
        .find(");")
        .expect("unterminated `tidy_ledger_after_seal_with_hygiene` call");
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
    let plan_body = compact_ws(&extract_fn_body(
        &dht_src,
        "pub fn select_adaptive_bootstrap_shard_plan(",
    ));
    assert!(
        plan_body.contains("active_dht_utc_days("),
        "`select_adaptive_bootstrap_shard_plan` must compute rollover days via `active_dht_utc_days`"
    );
    assert!(
        !plan_body.contains("chosen.push(0)"),
        "`select_adaptive_bootstrap_shard_plan` must never unconditionally query bucket 0"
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
                .any(|(_, code)| code.contains("find_and_announce_mainline_dht_peers_with_config(")),
        "xcr-node/src/mesh_node/peers.rs must wire `DhtDiscoveryConfig` into Mainline DHT discovery"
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
