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

//! `xcr-release-verify`: checks a signed manifest for an updated version and, optionally, a downloaded file
//! against it, before an install script unpacks or installs anything. Two kinds of manifest:
//!
//! - an archive manifest (`XCR_ARCHIVES_V1`), for the node and CLI archives of an updated version of xcr-core;
//! - with `--desktop-update`, a Credits Desktop update manifest (`XCR_UPDATE_V1`), for the
//!   desktop installers.
//!
//! ```text
//! xcr-release-verify <manifest> --target <target> [--channel <channel>] [--tag <tag>]
//!                    [--archive <file>] [--mainnet] [--pubkey <64-hex> --authority <66-hex>]
//! xcr-release-verify --desktop-update <manifest> --os <os> --arch <arch> [--tag desktop-X.Y.N]
//!                    [--file <file>] [--mainnet] [--pubkey <64-hex> --authority <66-hex>]
//! xcr-release-verify --build-sums <file>...
//! xcr-release-verify --print-authority
//! ```
//!
//! `--build-sums` prints each file's build hash, its SHA-256 before any Authenticode signature,
//! in the form of `sha256sum`, to compare with the `SHA256SUMS` that independent builders sign
//! (`docs/REPRODUCIBLE_BUILDS.md`).
//!
//! The release authority compiled into this program is the official one
//! (`OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`). An install script passes the keys it pins itself with
//! `--pubkey` and `--authority`; both must be given, or neither. `--mainnet` refuses unless that
//! authority is a pinned launch key (`ReleaseAuthority::is_mainnet_ready`). One launch key is
//! enough. The all-zero placeholder is not. A `k`-of-`n` policy accepts only that policy.
//!
//! On success it prints `key=value` lines and exits 0: `tag=`, `file=` and `sha256=` for an
//! archive; `version=`, `build=`, `url=` and `sha256=` for a desktop build. A refused manifest or
//! file exits 1, a usage error 2. It is small on purpose: the install scripts download it and
//! check it against a SHA-256 they pin, so it has no other dependencies than the crates that do
//! the checking.

use std::process::ExitCode;

use xcr_codec::hex::hex_encode;
use xcr_release::{
    ArchiveExpectation, DesktopUpdateManifest, ReleaseArchiveManifest, ReleaseAuthority,
    is_valid_version_tag,
};

/// Bigger than any archive or desktop manifest a release will have (accommodating 32 archives and
/// up to 8-of-8 `SLH-DSA-256s` threshold signatures, matching `MAX_ARCHIVE_MANIFEST_BYTES` = 640 KiB).
const MAX_MANIFEST_BYTES: u64 = 640 * 1024;

/// Bigger than any desktop build (`MAX_UPDATE_DOWNLOAD_BYTES` in the desktop updater).
const MAX_DESKTOP_FILE_BYTES: u64 = 512 * 1024 * 1024;

const USAGE: &str = "usage: xcr-release-verify <manifest> --target <target> [--channel <channel>] [--tag <tag>] [--min-tag <tag>] [--archive <file>] [--mainnet] [--pubkey <64-hex> --authority <66-hex>]\n       xcr-release-verify --desktop-update <manifest> --os <os> --arch <arch> [--tag desktop-X.Y.N] [--file <file>] [--mainnet] [--pubkey <64-hex> --authority <66-hex>]\n       xcr-release-verify --build-sums <file>...\n       xcr-release-verify --print-authority";

/// Options that take a value.
const VALUE_OPTIONS: [&str; 10] = [
    "--target",
    "--channel",
    "--tag",
    "--min-tag",
    "--archive",
    "--pubkey",
    "--authority",
    "--os",
    "--arch",
    "--file",
];

#[derive(Default)]
struct Args {
    manifest: String,
    desktop: bool,
    mainnet: bool,
    values: [Option<String>; VALUE_OPTIONS.len()],
}

impl Args {
    fn get(&self, name: &str) -> Option<&str> {
        let i = VALUE_OPTIONS.iter().position(|o| *o == name)?;
        self.values[i].as_deref()
    }
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Option<Args>, String> {
    let mut parsed = Args::default();
    let mut manifest = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--print-authority" => return Ok(None),
            "-h" | "--help" => return Err(String::new()),
            "--desktop-update" => parsed.desktop = true,
            "--mainnet" => parsed.mainnet = true,
            a if !a.starts_with('-') => {
                if manifest.replace(arg).is_some() {
                    return Err("give one manifest file".to_owned());
                }
            }
            a => {
                let Some(i) = VALUE_OPTIONS.iter().position(|o| *o == a) else {
                    return Err(format!("unknown option `{a}`"));
                };
                if parsed.values[i].is_some() {
                    return Err(format!("`{a}` given twice"));
                }
                parsed.values[i] = Some(args.next().ok_or_else(|| format!("`{a}` needs a value"))?);
            }
        }
    }
    parsed.manifest = manifest.ok_or("no manifest file given")?;
    let (needed, not_here): (&[&str], &[&str]) = if parsed.desktop {
        (
            &["--os", "--arch"],
            &["--target", "--channel", "--archive", "--min-tag"],
        )
    } else {
        (&["--target"], &["--os", "--arch", "--file"])
    };
    if let Some(missing) = needed.iter().find(|o| parsed.get(o).is_none()) {
        return Err(format!("{missing} is required"));
    }
    if let Some(wrong) = not_here.iter().find(|o| parsed.get(o).is_some()) {
        let kind = if parsed.desktop {
            "a desktop update manifest"
        } else {
            "an archive manifest"
        };
        return Err(format!("{wrong} is not used with {kind}"));
    }
    if let Some(min_tag) = parsed.get("--min-tag")
        && !is_valid_version_tag(min_tag)
    {
        return Err(format!(
            "--min-tag `{min_tag}` must be a version tag like v0.5.7"
        ));
    }
    Ok(Some(parsed))
}

fn authority(args: &Args) -> Result<ReleaseAuthority, String> {
    match (args.get("--pubkey"), args.get("--authority")) {
        (None, None) => Ok(ReleaseAuthority::official()),
        (Some(p), Some(a)) => ReleaseAuthority::from_hex(p, a).ok_or_else(|| {
            "--pubkey must be 64 hex and --authority 66 hex (04/05/06/07 scheme byte, then the key commitment)"
                .to_owned()
        }),
        _ => Err("give both --pubkey and --authority, or neither".to_owned()),
    }
}

fn read_capped(path: &str, cap: u64, what: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(cap + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("can't read {path}: {e}"))?;
    if bytes.len() as u64 > cap {
        return Err(format!("{path} is too big to be {what}"));
    }
    Ok(bytes)
}

fn read_manifest_text(path: &str, what: &str) -> Result<String, String> {
    String::from_utf8(read_capped(path, MAX_MANIFEST_BYTES, what)?)
        .map_err(|_| format!("{path} is not {what}"))
}

fn run_archives(args: &Args, authority: &ReleaseAuthority) -> Result<String, (u8, String)> {
    let text =
        read_manifest_text(&args.manifest, "a release archive manifest").map_err(|e| (1, e))?;
    let manifest = ReleaseArchiveManifest::from_manifest_text(&text).ok_or_else(|| {
        (
            1,
            format!(
                "{} is not a release archive manifest (XCR_ARCHIVES_V1)",
                args.manifest
            ),
        )
    })?;
    let expect = ArchiveExpectation {
        target: args.get("--target").unwrap_or_default(),
        channel: args.get("--channel"),
        tag: args.get("--tag"),
        min_tag: args.get("--min-tag"),
    };
    let refused = |e: xcr_release::ArchiveCheckError| (1, format!("refused: {e}"));
    let archive = match args.get("--archive") {
        None => manifest
            .check_listing(authority, &expect)
            .map_err(refused)?,
        Some(path) => {
            let bytes = read_capped(path, MAX_DESKTOP_FILE_BYTES, "a release archive")
                .map_err(|e| (1, e))?;
            manifest
                .check_archive(authority, &expect, &bytes)
                .map_err(refused)?
        }
    };
    Ok(format!(
        "tag={}\nfile={}\nsha256={}\n",
        manifest.tag(),
        archive.file_name,
        hex_encode(&archive.sha256)
    ))
}

/// `desktop-X.Y.N` strictly matches `^desktop-[0-9]+\.[0-9]+\.[0-9]+$` (pure ASCII digits,
/// rejecting signs such as `desktop-+0.6.42` that Rust's `str::parse::<u64>()` otherwise accepts)
/// and names version `X.Y.N` (the manifest's version may add `.<commit>`) and build `N` (`SC-MED-05`).
fn desktop_tag_matches(tag: &str, manifest: &DesktopUpdateManifest) -> bool {
    let Some(numbers) = tag.strip_prefix("desktop-") else {
        return false;
    };
    let parts: Vec<&str> = numbers.split('.').collect();
    if parts.len() != 3
        || parts.iter().any(|p| {
            p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u64>().is_err()
        })
    {
        return false;
    }
    let build_matches = parts[2].parse::<u64>().ok() == Some(manifest.build_number);
    let version = manifest.version.as_str();
    let version_matches = version == numbers
        || version.strip_prefix(numbers).is_some_and(|rest| {
            rest.strip_prefix('.').is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        });
    build_matches && version_matches
}

fn run_desktop(args: &Args, authority: &ReleaseAuthority) -> Result<String, (u8, String)> {
    let text =
        read_manifest_text(&args.manifest, "a desktop update manifest").map_err(|e| (1, e))?;
    let manifest = DesktopUpdateManifest::from_manifest_text(&text).ok_or_else(|| {
        (
            1,
            format!(
                "{} is not a desktop update manifest (XCR_UPDATE_V1)",
                args.manifest
            ),
        )
    })?;
    if !manifest.verify(authority) {
        return Err((
            1,
            "refused: the manifest's signatures don't verify under the release authority"
                .to_owned(),
        ));
    }
    let (os, arch) = (
        args.get("--os").unwrap_or_default(),
        args.get("--arch").unwrap_or_default(),
    );
    let Some((url, sha256)) = manifest.artifact_for_os_arch(os, arch) else {
        return Err((
            1,
            format!("refused: the manifest signs no build for {os}-{arch}"),
        ));
    };
    if let Some(tag) = args.get("--tag")
        && !desktop_tag_matches(tag, &manifest)
    {
        return Err((
            1,
            format!(
                "refused: the manifest is for version {} (build {}), not release {tag}",
                manifest.version, manifest.build_number
            ),
        ));
    }
    if let Some(path) = args.get("--file") {
        let bytes =
            read_capped(path, MAX_DESKTOP_FILE_BYTES, "a desktop build").map_err(|e| (1, e))?;
        if !manifest.verify_downloaded_binary_for_os_arch(os, arch, authority, &bytes) {
            return Err((
                1,
                format!(
                    "refused: {path} doesn't have the SHA-256 the manifest signs for {os}-{arch}"
                ),
            ));
        }
    }
    Ok(format!(
        "version={}\nbuild={}\nurl={url}\nsha256={}\n",
        manifest.version,
        manifest.build_number,
        hex_encode(sha256)
    ))
}

fn run(args: &Args) -> Result<String, (u8, String)> {
    let authority = authority(args).map_err(|e| (2, e))?;
    if args.mainnet && !authority.is_mainnet_ready() {
        return Err((
            1,
            format!(
                "refused: Mainnet takes a release only under a pinned launch key, and this one is {}",
                authority.authority_key_hex()
            ),
        ));
    }
    if args.desktop {
        run_desktop(args, &authority)
    } else {
        run_archives(args, &authority)
    }
}

/// `--build-sums FILE...`: each file's build hash (`xcr_release::build_sha256`, the SHA-256
/// before any Authenticode signature), one `sha256sum`-style line each, to compare with the
/// `SHA256SUMS` that independent builders signed (`docs/REPRODUCIBLE_BUILDS.md`).
fn run_build_sums(files: &[String]) -> Result<String, (u8, String)> {
    if files.is_empty() {
        return Err((2, "--build-sums needs at least one file".to_owned()));
    }
    let mut out = String::new();
    for file in files {
        let bytes =
            read_capped(file, MAX_BUILD_SUMS_FILE_BYTES, "a release file").map_err(|e| (1, e))?;
        let hash = xcr_release::build_sha256(&bytes).map_err(|e| (1, format!("{file}: {e}")))?;
        out.push_str(&format!("{}  {file}\n", hex_encode(&hash)));
    }
    Ok(out)
}

/// Bigger than any binary or archive a release has.
const MAX_BUILD_SUMS_FILE_BYTES: u64 = 1 << 30;

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) == Some("--build-sums") {
        return match run_build_sums(&argv[1..]) {
            Ok(out) => {
                print!("{out}");
                ExitCode::SUCCESS
            }
            Err((code, e)) => {
                eprintln!("xcr-release-verify: {e}");
                ExitCode::from(code)
            }
        };
    }
    let args = match parse_args(argv.into_iter()) {
        Ok(Some(args)) => args,
        Ok(None) => {
            let official = ReleaseAuthority::official();
            println!(
                "pubkey={}\nauthority={}",
                official.classical_pubkey_hex(),
                official.authority_key_hex()
            );
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            if !e.is_empty() {
                eprintln!("xcr-release-verify: {e}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err((code, e)) => {
            eprintln!("xcr-release-verify: {e}");
            ExitCode::from(code)
        }
    }
}
