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

//! Keeps the contract rules sealed off from the operating system.
//!
//! A rule that read a file, a socket, the clock or the random generator could give two honest
//! nodes two different answers. This test reads every source file of the sealed crates
//! (`xcr-codec`, `xcr-contracts`, `xcr-bulletproofs`, `xcr-wire-protocol`, `xcr-epoch-kernel`,
//! `xcr-state` and `xcr-state-transition`) and fails if one names such an API outside its
//! tests, and checks that none depends on a crate that could reach one on its behalf. The
//! rules-layer crates a sealed crate may use without them being sealed, `xcr-stark` and
//! `xcr-stark-circuits`, may name such an API only on the lines listed in
//! `UNSEALED_RULE_DEPS`, each of which gives every node the same answer.

use std::fs;
use std::path::{Path, PathBuf};

/// Paths that reach outside the process, or make a result depend on when or where it runs.
const FORBIDDEN: &[&str] = &[
    "std::fs",
    "std::net",
    "std::process",
    "std::thread",
    "std::env",
    "std::io",
    "std::time",
    "std::path",
    "SystemTime",
    "Instant",
    "TcpStream",
    "UdpSocket",
    "os_random",
    "xcr_csprng",
    "xcr_os_rng",
    "unsafe ",
    "unsafe{",
    "extern \"C\"",
    "HashMap",
    "HashSet",
    "RandomState",
    "f32",
    "f64",
    "OnceLock",
    "lazy_static",
];

/// Precise per-file allowlist for sealed crates where a single-init deterministic cache is safe.
/// Each entry is `(crate_name, file_name, forbidden_token)`.
const SEALED_FILE_ALLOWLIST: &[(&str, &str, &str)] = &[
    // Deterministic generator table cache.
    ("xcr-bulletproofs", "bulletproof.rs", "OnceLock"),
    // Wallet-only convenience helper `encrypt_with_os_rng`; never called on-chain.
    ("xcr-bulletproofs", "iso20022_receipt.rs", "os_random"),
    // Temporary: static P2P field descriptor table; review in Wave 4/5.
    ("xcr-wire-protocol", "fields.rs", "OnceLock"),
];

/// Precise per-file allowlist for unsealed rule dependencies (`xcr-stark`, `xcr-stark-circuits`).
const UNSEALED_FILE_ALLOWLIST: &[(&str, &str, &str)] = &[
    // Analytic soundness-bit reporting helpers (never used inside consensus verification).
    ("xcr-stark", "soundness.rs", "f64"),
    ("xcr-stark", "lib.rs", "f64"),
    // Deterministic empty-node Merkle hash cache.
    ("xcr-stark-circuits", "note_tree.rs", "OnceLock"),
    // Ephemeral committee keygen convenience helper `RpoXmssKeypair::generate`; never called during verification.
    ("xcr-stark", "rpo_xmss.rs", "os_random"),
];

/// Plain values from `std::net` that a message may carry: an address is data, like a number.
/// Everything else under `std::net` opens a socket and stays forbidden.
const NET_VALUE_TYPES: &[&str] = &[
    "IpAddr",
    "Ipv4Addr",
    "Ipv6Addr",
    "SocketAddr",
    "SocketAddrV4",
    "SocketAddrV6",
];

/// Workspace crates a sealed crate may depend on.
const ALLOWED_DEPS: &[(&str, &[&str])] = &[
    ("xcr-codec", &[]),
    (
        "xcr-contracts",
        &["xcr-primitives", "xcr-crypto", "xcr-codec"],
    ),
    ("xcr-bulletproofs", &["xcr-primitives", "xcr-crypto"]),
    (
        "xcr-wire-protocol",
        &[
            "xcr-primitives",
            "xcr-crypto",
            "xcr-codec",
            "xcr-contracts",
            "xcr-ponc",
            "xcr-consensus",
        ],
    ),
    (
        "xcr-epoch-kernel",
        &[
            "xcr-primitives",
            "xcr-crypto",
            "xcr-ponc",
            "xcr-consensus",
            "xcr-state",
            "xcr-wire-protocol",
        ],
    ),
    (
        "xcr-state",
        &[
            "xcr-primitives",
            "xcr-crypto",
            "xcr-codec",
            "xcr-contracts",
            "xcr-bulletproofs",
            // Not sealed (see `UNSEALED_RULE_DEPS`): light-client suite 0x04 verifies recursive STARKs.
            "xcr-stark",
        ],
    ),
    (
        "xcr-state-transition",
        &[
            "xcr-primitives",
            "xcr-crypto",
            "xcr-contracts",
            "xcr-consensus",
            "xcr-wire-protocol",
            "xcr-state",
            // Not sealed (see `UNSEALED_RULE_DEPS`): the pool's STARK proofs are a consensus
            // rule; `xcr-stark-circuits` defines them and the `xcr-stark` engine verifies them.
            "xcr-stark",
            "xcr-stark-circuits",
        ],
    ),
];

/// Rules-layer crates a sealed crate may depend on although they are not sealed themselves,
/// each with every line outside its tests that names a forbidden API, and why that line gives
/// every node the same answer. `unsealed_rule_deps_reach_outside_only_where_listed` fails if
/// such a crate names a forbidden API anywhere else, so the exception covers these lines and
/// nothing a later change adds.
///
/// `xcr-stark` (the STARK engine under `xcr-stark-circuits`, which verifies the shielded pool's
/// proofs for `xcr-state-transition`):
/// - `par.rs` spreads independent work over `std::thread` scoped threads and joins it in
///   order, so every helper returns exactly what the serial loop would. The number of threads
///   (`available_parallelism`) changes only how fast a result comes, never the result.
///
/// `xcr-stark-circuits` (a dependency of `xcr-state-transition`):
/// - `pq_reserves.rs` seeds the solvency *prover* with `xcr_crypto::os_random_32`, which
///   `xcr-crypto` (already allowed) exposes anyway. A proof's randomness is the prover's
///   secret; verifying it reads none, and `xcr-state-transition` only verifies.
const UNSEALED_RULE_DEPS: &[(&str, &[(&str, &str)])] = &[
    (
        "xcr-stark",
        &[
            ("par.rs", "std::thread::available_parallelism()"),
            ("par.rs", "std::thread::scope(|s| {"),
            ("par.rs", "let found = std::thread::scope(|s| {"),
        ],
    ),
    (
        "xcr-stark-circuits",
        &[("pq_reserves.rs", "xcr_crypto::os_random_32(),")],
    ),
];

fn workspace_crates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.join("Cargo.toml").is_file() && dir.join("crates").is_dir())
        .expect("workspace root")
        .join("crates")
}

fn crate_dir(name: &str) -> PathBuf {
    let root = workspace_crates();
    for entry in fs::read_dir(&root).expect("read crates directory") {
        let path = entry.expect("directory entry").path();
        if !path.is_dir() {
            continue;
        }
        if path.file_name().and_then(|s| s.to_str()) == Some(name)
            && path.join("Cargo.toml").is_file()
        {
            return path;
        }
        let nested = path.join(name);
        if nested.join("Cargo.toml").is_file() {
            return nested;
        }
    }
    panic!("crate {name} is not in {}", root.display());
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The directory that holds the files of the modules `file` declares with `mod x;`.
fn module_dir(file: &Path) -> PathBuf {
    let parent = file.parent().expect("file has a directory");
    match file.file_stem().and_then(|s| s.to_str()) {
        Some("lib" | "main" | "mod") => parent.to_path_buf(),
        Some(stem) => parent.join(stem),
        None => parent.to_path_buf(),
    }
}

/// Files that are only compiled for tests, or for the release probe: those declared as
/// `#[cfg(test)] mod x;` or `#[cfg(any(test, feature = "release-suite"))] mod x;`, and the
/// modules inside them. The probe reads pinned vectors from disk. A rule does not.
fn test_only_files(files: &[PathBuf]) -> Vec<PathBuf> {
    let mut test_only = Vec::new();
    for file in files {
        let text = fs::read_to_string(file).expect("read source file");
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        for pair in lines.windows(2) {
            let Some(name) = pair[1]
                .strip_prefix("mod ")
                .and_then(|rest| rest.strip_suffix(';'))
            else {
                continue;
            };
            if pair[0] == "#[cfg(test)]"
                || pair[0] == "#[cfg(any(test, feature = \"release-suite\"))]"
            {
                let dir = module_dir(file);
                test_only.push(dir.join(format!("{name}.rs")));
                test_only.push(dir.join(name));
            }
        }
    }
    test_only
}

/// The lines of `text` outside items marked `#[cfg(test)]`, with their line numbers.
fn rule_lines(text: &str) -> Vec<(usize, &str)> {
    let mut kept = Vec::new();
    let mut skipping = false;
    let mut depth = 0i64;
    let mut opened = false;
    for (number, line) in text.lines().enumerate() {
        if !skipping && line.trim() == "#[cfg(test)]" {
            (skipping, depth, opened) = (true, 0, false);
            continue;
        }
        if skipping {
            if line.trim_start().starts_with("#[") || line.trim_start().starts_with("//") {
                continue;
            }
            depth += line.matches('{').count() as i64 - line.matches('}').count() as i64;
            opened |= line.contains('{');
            if (opened && depth <= 0) || (!opened && line.trim_end().ends_with(';')) {
                skipping = false;
            }
            continue;
        }
        kept.push((number + 1, line));
    }
    kept
}

/// Matches `word` inside `line`, requiring identifier boundaries for short primitive type names
/// (`f32`, `f64`) so hex literals like `0x0f32` or identifiers like `buf64` do not false-positive.
fn line_contains_forbidden(line: &str, word: &str) -> bool {
    if !matches!(word, "f32" | "f64") {
        return line.contains(word);
    }
    let bytes = line.as_bytes();
    let wlen = word.len();
    let mut start = 0usize;
    while let Some(rel) = line[start..].find(word) {
        let idx = start + rel;
        let before_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        let after = idx + wlen;
        let after_ok =
            after == bytes.len() || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
        if before_ok && after_ok {
            return true;
        }
        start = idx + wlen;
    }
    false
}

/// Whether every name `line` takes from `std::net` is a plain value type.
fn names_only_net_values(line: &str) -> bool {
    line.split("std::net::").skip(1).all(|rest| {
        let names = match rest.strip_prefix('{') {
            Some(list) => list.split('}').next().unwrap_or(""),
            None => rest
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap_or(""),
        };
        names
            .split(',')
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .all(|n| NET_VALUE_TYPES.contains(&n))
    }) && line.matches("std::net").count() == line.matches("std::net::").count()
}

#[test]
fn sealed_crates_name_no_operating_system_api() {
    let mut problems = Vec::new();
    let mut seen = Vec::new();
    for (name, _) in ALLOWED_DEPS {
        let mut files = Vec::new();
        rust_files(&crate_dir(name).join("src"), &mut files);
        assert!(!files.is_empty(), "{name} has no source files");
        let test_only = test_only_files(&files);
        for file in &files {
            // Tests may use the standard library freely; the rules they test may not.
            if test_only.iter().any(|t| file.starts_with(t)) {
                continue;
            }
            let file_name = file.file_name().and_then(|f| f.to_str()).unwrap_or("");
            let text = fs::read_to_string(file).expect("read source file");
            for (number, line) in rule_lines(&text) {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                for word in FORBIDDEN {
                    if !line_contains_forbidden(line, word)
                        || (*word == "std::net" && names_only_net_values(line))
                    {
                        continue;
                    }
                    if let Some(index) = SEALED_FILE_ALLOWLIST
                        .iter()
                        .position(|e| e == &(*name, file_name, *word))
                    {
                        seen.push(index);
                    } else {
                        problems.push(format!("{}:{number}: {word}", file.display()));
                    }
                }
            }
        }
    }
    for (index, entry) in SEALED_FILE_ALLOWLIST.iter().enumerate() {
        if !seen.contains(&index) {
            problems.push(format!("stale SEALED_FILE_ALLOWLIST entry: {entry:?}"));
        }
    }
    assert!(
        problems.is_empty(),
        "sealed crates reach outside:\n{}",
        problems.join("\n")
    );
}

#[test]
fn the_net_value_exception_admits_addresses_only() {
    assert!(names_only_net_values("use std::net::SocketAddr;"));
    assert!(names_only_net_values(
        "use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};"
    ));
    assert!(!names_only_net_values(
        "use std::net::{SocketAddr, UdpSocket};"
    ));
    assert!(!names_only_net_values("use std::net::TcpListener;"));
    assert!(!names_only_net_values("use std::net;"));
    assert!(!names_only_net_values(
        "let s = std::net::UdpSocket::bind(a);"
    ));
}

#[test]
fn test_items_are_skipped_and_nothing_else() {
    let text = "use a;\n#[cfg(test)]\nmod tests {\n    use std::fs;\n}\npub use b;\n\
                #[cfg(test)]\nmod kit;\nuse std::fs;\n";
    let kept: Vec<&str> = rule_lines(text).into_iter().map(|(_, l)| l).collect();
    assert_eq!(kept, ["use a;", "pub use b;", "use std::fs;"]);
}

#[test]
fn unsealed_rule_deps_reach_outside_only_where_listed() {
    let mut problems = Vec::new();
    let mut seen_unsealed_allowlist = Vec::new();
    for (name, allowed) in UNSEALED_RULE_DEPS {
        assert!(
            ALLOWED_DEPS.iter().any(|(_, deps)| deps.contains(name)),
            "{name} is listed as an unsealed rule dependency but no sealed crate uses it"
        );
        let mut files = Vec::new();
        rust_files(&crate_dir(name).join("src"), &mut files);
        assert!(!files.is_empty(), "{name} has no source files");
        let test_only = test_only_files(&files);
        let mut seen = Vec::new();
        for file in &files {
            if test_only.iter().any(|t| file.starts_with(t)) {
                continue;
            }
            let file_name = file.file_name().and_then(|f| f.to_str()).unwrap_or("");
            let text = fs::read_to_string(file).expect("read source file");
            for (number, line) in rule_lines(&text) {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                for word in FORBIDDEN {
                    if !line_contains_forbidden(line, word)
                        || (*word == "std::net" && names_only_net_values(line))
                    {
                        continue;
                    }
                    if let Some(index) = UNSEALED_FILE_ALLOWLIST
                        .iter()
                        .position(|e| e == &(*name, file_name, *word))
                    {
                        seen_unsealed_allowlist.push(index);
                        continue;
                    }
                    let listed = allowed
                        .iter()
                        .position(|&(f, l)| f == file_name && l == line.trim());
                    if let Some(index) = listed {
                        seen.push(index);
                    } else {
                        problems.push(format!("{}:{number}: {word}", file.display()));
                    }
                }
            }
        }
        for (index, entry) in allowed.iter().enumerate() {
            if !seen.contains(&index) {
                problems.push(format!("{name}: listed line no longer found: {entry:?}"));
            }
        }
    }
    for (index, entry) in UNSEALED_FILE_ALLOWLIST.iter().enumerate() {
        if !seen_unsealed_allowlist.contains(&index) {
            problems.push(format!("stale UNSEALED_FILE_ALLOWLIST entry: {entry:?}"));
        }
    }
    assert!(
        problems.is_empty(),
        "unsealed rule dependencies reach outside where not listed:\n{}",
        problems.join("\n")
    );
}

#[test]
fn sealed_crates_depend_only_on_sealed_or_pure_crates() {
    for (name, allowed) in ALLOWED_DEPS {
        let manifest =
            fs::read_to_string(crate_dir(name).join("Cargo.toml")).expect("read manifest");
        let deps = manifest
            .split("[dependencies]")
            .nth(1)
            .expect("dependencies table")
            .split("\n[")
            .next()
            .unwrap_or("");
        for line in deps.lines() {
            let Some((dep, _)) = line.split_once('=') else {
                continue;
            };
            let dep = dep.trim();
            assert!(allowed.contains(&dep), "{name} may not depend on {dep}");
        }
    }
}

/// Non-sealed workspace crates and their per-file allowlist for forbidden determinism/OS tokens.
const OTHER_CRATE_ALLOWLIST: &[(&str, &str, &str)] = &[
    // `xcr-csprng` is the sole crate allowed to call OS entropy FFI and volatile zeroize.
    ("xcr-csprng", "csprng.rs", "unsafe "),
    ("xcr-csprng", "csprng.rs", "extern \"C\""),
    ("xcr-csprng", "csprng.rs", "OnceLock"),
    ("xcr-csprng", "csprng.rs", "std::fs"),
    ("xcr-csprng", "csprng.rs", "std::io"),
    ("xcr-csprng", "csprng.rs", "xcr_csprng"),
    ("xcr-csprng", "zeroize.rs", "unsafe "),
    // `xcr-crypto` wraps `xcr-csprng` for prover/wallet keygen & zeroize, precomputed curve
    // tables, and parallel stealth scanning (verification paths are strictly deterministic).
    ("xcr-crypto", "lib.rs", "os_random"),
    ("xcr-crypto", "os_random.rs", "os_random"),
    ("xcr-crypto", "os_random.rs", "xcr_csprng"),
    ("xcr-crypto", "edwards25519.rs", "OnceLock"),
    ("xcr-crypto", "hd_derivation.rs", "xcr_csprng"),
    ("xcr-crypto", "hybrid.rs", "os_random"),
    ("xcr-crypto", "hybrid_handshake.rs", "os_random"),
    ("xcr-crypto", "ml_kem.rs", "os_random"),
    ("xcr-crypto", "omr.rs", "os_random"),
    ("xcr-crypto", "signing_keys.rs", "os_random"),
    ("xcr-crypto", "slh_dsa.rs", "xcr_csprng"),
    ("xcr-crypto", "stealth.rs", "std::thread"),
    ("xcr-crypto", "stealth.rs", "os_random"),
    ("xcr-crypto", "stealth.rs", "xcr_csprng"),
    ("xcr-crypto", "zeroize.rs", "xcr_csprng"),
    // Deterministic genesis beacon cache.
    ("xcr-consensus", "genesis_beacon.rs", "OnceLock"),
];

#[test]
fn remaining_workspace_crates_respect_determinism_firewall() {
    let others = [
        "xcr-primitives",
        "xcr-csprng",
        "xcr-crypto",
        "xcr-ponc",
        "xcr-consensus",
    ];
    let mut problems = Vec::new();
    let mut seen = Vec::new();
    for name in others {
        let mut files = Vec::new();
        rust_files(&crate_dir(name).join("src"), &mut files);
        let test_only = test_only_files(&files);
        for file in &files {
            if test_only.iter().any(|t| file.starts_with(t)) {
                continue;
            }
            let file_name = file.file_name().and_then(|f| f.to_str()).unwrap_or("");
            let text = fs::read_to_string(file).expect("read source file");
            for (number, line) in rule_lines(&text) {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                for word in FORBIDDEN {
                    if !line_contains_forbidden(line, word)
                        || (*word == "std::net" && names_only_net_values(line))
                    {
                        continue;
                    }
                    if let Some(index) = OTHER_CRATE_ALLOWLIST
                        .iter()
                        .position(|e| e == &(name, file_name, *word))
                    {
                        seen.push(index);
                    } else {
                        problems.push(format!("{}:{number}: {word}", file.display()));
                    }
                }
            }
        }
    }
    for (index, entry) in OTHER_CRATE_ALLOWLIST.iter().enumerate() {
        if !seen.contains(&index) {
            problems.push(format!("stale OTHER_CRATE_ALLOWLIST entry: {entry:?}"));
        }
    }
    assert!(
        problems.is_empty(),
        "remaining workspace crates have unlisted firewall tokens:\n{}",
        problems.join("\n")
    );
}
