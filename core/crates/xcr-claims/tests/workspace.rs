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
    assert!(
        compact_ws(&absorb).contains("self.discovered_candidates.insert("),
        "`absorb_resolved_seeds` must route discovered peers into `self.discovered_candidates`"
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
