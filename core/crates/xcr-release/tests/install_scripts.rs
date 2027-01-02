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

//! The install scripts pin the same release authority as the Rust code, so pinning the key in
//! one place and not the other fails here.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::path::Path;

use xcr_release::{
    OFFICIAL_RELEASE_AUTHORITY_KEY_HEX, OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX, ReleaseAuthority,
};

fn repo_file(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The value of `NAME="..."` (shell) or `$Name = "..."` (PowerShell) in `script`.
fn pinned(script: &str, name: &str) -> String {
    let line = script
        .lines()
        .find(|l| {
            let l = l.trim_start_matches('$');
            l.starts_with(name) && l[name.len()..].trim_start().starts_with('=')
        })
        .unwrap_or_else(|| panic!("no {name} in the script"));
    let value = line.split_once('=').unwrap().1.trim();
    value.trim_matches('"').to_owned()
}

/// Every script pins exactly the authority compiled into the code, so pinning the key in
/// `release_authority.rs` without the scripts (or the other way round) fails here. Once the key
/// is pinned, a script must also pin the verifier: it refuses to install without one.
#[test]
fn the_install_scripts_pin_the_official_release_authority() {
    let official_is_pinned = ReleaseAuthority::official().commitment() != &[0u8; 32];
    for (path, classical, authority, verifier) in [
        (
            "scripts/install.sh",
            "RELEASE_CLASSICAL_KEY",
            "RELEASE_AUTHORITY_KEY",
            &["VERIFIER_TAG", "VERIFIER_SHA256"][..],
        ),
        (
            "scripts/redeploy-testnet-node.sh",
            "RELEASE_CLASSICAL_KEY",
            "RELEASE_AUTHORITY_KEY",
            &[
                "VERIFIER_TAG",
                "VERIFIER_SHA256_X86_64",
                "VERIFIER_SHA256_AARCH64",
            ][..],
        ),
        (
            "scripts/install.ps1",
            "ReleaseClassicalKey",
            "ReleaseAuthorityKey",
            &["VerifierTag", "VerifierSha256"][..],
        ),
    ] {
        let script = repo_file(path);
        assert_eq!(
            pinned(&script, classical),
            OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX,
            "{path}: {classical}"
        );
        assert_eq!(
            pinned(&script, authority),
            OFFICIAL_RELEASE_AUTHORITY_KEY_HEX,
            "{path}: {authority}"
        );
        for name in verifier {
            let value = pinned(&script, name);
            if name.contains("ha256") && !value.is_empty() {
                assert!(
                    value.len() == 64
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                    "{path}: {name} must be 64 lower-case hex"
                );
            }
            // `VERIFIER_SHA256_AARCH64` stays empty until a linux-aarch64 verifier asset is
            // published (the script fails closed on ARM64 when unset).
            if official_is_pinned && *name != "VERIFIER_SHA256_AARCH64" {
                assert!(
                    !value.is_empty(),
                    "{path}: the release authority is pinned, so {name} must be too (docs/RELEASE_AND_OPERATIONS.md, \"Signed release archives\")"
                );
            }
        }
    }
}

#[test]
fn install_and_redeploy_scripts_enforce_https_tls_root_proc_ownership_and_clean_path() {
    let redeploy = repo_file("scripts/redeploy-testnet-node.sh");
    assert!(redeploy.contains("--proto '=https' --proto-redir '=https' --tlsv1.2 --globoff"));
    let uid_check = redeploy
        .find("stat -c '%u' \"/proc/$PID\"")
        .expect("redeploy checks /proc/$PID owner");
    let exec_ver = redeploy
        .find("version_of \"/proc/$PID/exe\"")
        .expect("redeploy reads version_of");
    assert!(
        uid_check < exec_ver,
        "/proc/$PID uid check must precede version_of /proc/$PID/exe"
    );
    assert!(redeploy.contains("validate_systemd_path \"working directory\" \"$work_dir\""));
    assert!(redeploy.contains("if [ -z \"$p\" ] || has_control_chars \"$p\"; then"));
    assert!(redeploy.contains("has_control_chars \"$run_args\""));
    assert!(redeploy.contains("require_xcr_owned_dir_if_root \"working directory\" \"$work_dir\""));
    assert!(redeploy.contains("run_as_xcr()"));
    assert!(
        redeploy.contains("su -s /bin/sh xcr -c 'timeout 10 \"$1\" --version' -- _ \"$bin\""),
        "redeploy su invocation must include '_' $0 placeholder before \"$bin\" (LO-08)"
    );
    assert!(redeploy.contains("NoNewPrivileges=true"));
    assert!(redeploy.contains("stat -L -c '%u' \"/proc/$PID/exe\""));
    assert!(redeploy.contains("User=xcr"));
    assert!(redeploy.contains("Group=xcr"));
    assert!(redeploy.contains("ProtectSystem=strict"));
    assert!(redeploy.contains("is_testnet_tag()"));
    assert!(!redeploy.contains("*testnet*"));

    let install_sh = repo_file("scripts/install.sh");
    assert!(install_sh.contains("--proto '=https' --proto-redir '=https' --tlsv1.2 --globoff"));
    assert!(install_sh.contains("is_testnet_tag()"));
    assert!(!install_sh.contains("*testnet*"));

    let publish_sh = repo_file("scripts/publish-node-release.sh");
    assert!(publish_sh.contains("is_testnet_tag()"));
    assert!(
        publish_sh.contains("if [ \"$CHANNEL\" = \"testnet\" ] && ! is_testnet_tag \"$TAG\"; then"),
        "publish-node-release.sh must reject --channel testnet for Mainnet tags (LO-08)"
    );
    assert!(!publish_sh.contains("*testnet*"));

    let watcher_py = repo_file("scripts/mainnet-genesis-watcher.py");
    assert!(
        watcher_py.contains("class _PinnedHTTPSConnection(http.client.HTTPSConnection):"),
        "mainnet-genesis-watcher.py must pin resolved IPs to prevent DNS rebinding TOCTOU (LO-08)"
    );
    assert!(watcher_py.contains("server_hostname=self._sni_hostname"));
    assert!(watcher_py.contains("socket.create_connection((self._pinned_ip, self.port)"));

    let install_ps1 = repo_file("scripts/install.ps1");
    assert!(install_ps1.contains(
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12"
    ));
    assert!(install_ps1.contains("function Test-TestnetTag"));
    assert!(!install_ps1.contains("*testnet*"));
    assert!(install_ps1.contains("$Parts = @($UserPath -split ';' | Where-Object { $_ -ne '' })"));
    assert!(install_ps1.contains("(($Parts + $InstallDir) -join ';')"));

    let imm_rev = repo_file("contrib/repro/xcr-immutable.rev");
    let rev = imm_rev
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .find(|l| !l.is_empty())
        .expect("xcr-immutable.rev has a revision");
    assert!(
        rev == "HEAD"
            || (rev.len() == 40
                && rev
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())),
        "invalid xcr-immutable.rev: {rev}"
    );
    let build_inside = repo_file("contrib/repro/build-inside.sh");
    assert!(build_inside.contains("IMMUTABLE_SRC=\"${XCR_IMMUTABLE_SRC:-/xcr-immutable}\""));
    assert!(build_inside.contains("--remap-path-prefix=/build/xcr-immutable=/xcr-immutable"));

    // Toolchain parity (`09 M-3`): repro Dockerfile and (when enabled) release workflow align to Rust 1.100.0.
    let dockerfile = repo_file("contrib/repro/Dockerfile");
    assert!(dockerfile.contains("ARG RUST_VERSION=1.100.0"));
    assert!(dockerfile.contains("multirust-channel-manifest.toml"));
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if repo_root.join(".github/workflows/release.yml").exists() {
        let release_yml = repo_file(".github/workflows/release.yml");
        assert!(release_yml.contains("toolchain: 1.100.0"));
        assert!(release_yml.contains("^v[0-9]+\\.[0-9]+\\.[0-9]+-testnet([.-][0-9A-Za-z]+)?$"));
        assert!(!release_yml.contains("contains(github.ref_name, 'testnet')"));
        assert!(!release_yml.contains("*testnet*"));
    }

    // CI workflows (when enabled) never persist `XCR_ORG_CHECKOUT_TOKEN` to `~/.gitconfig` (`SC-HIGH-06`).
    for wf in [
        ".github/workflows/ci.yml",
        ".github/workflows/codeql.yml",
        ".github/workflows/reproducible.yml",
        ".github/workflows/release.yml",
    ] {
        if repo_root.join(wf).exists() {
            let body = repo_file(wf);
            assert!(
                !body.contains("git config --global"),
                "{wf} must not write checkout tokens into global ~/.gitconfig"
            );
        }
    }
}

/// Runs `script` with `sh` and `settings`, in a fresh home folder, against an empty release
/// folder (no manifest, no archive, nothing to verify a signature with). Returns the exit
/// status, what it printed, and whether it installed anything.
#[cfg(target_os = "linux")]
fn run_unpinned(script: &str, settings: &[(&str, &str)]) -> (Option<i32>, String, bool) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = std::env::temp_dir().join(format!(
        "xcr-unsigned-mainnet-{}-{}",
        std::process::id(),
        settings
            .iter()
            .map(|(k, v)| format!("{k}{v}"))
            .collect::<String>()
            .replace(|c: char| !c.is_ascii_alphanumeric(), "")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let (home, release, installed) = (dir.join("home"), dir.join("release"), dir.join("bin"));
    for d in [&home, &release] {
        std::fs::create_dir_all(d).unwrap();
    }
    let out = std::process::Command::new("sh")
        .arg(root.join(script))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &home)
        .env("XCR_RELEASE_URL", format!("file://{}", release.display()))
        .env("XCR_INSTALL_DIR", &installed)
        .env("XCR_RELEASES_DIR", dir.join("releases"))
        .env("XCR_PORT", "1")
        .envs(settings.iter().copied())
        .output()
        .expect("run sh");
    let anything = installed.exists()
        || dir.join("releases").read_dir().is_ok_and(|mut d| {
            d.any(|e| e.is_ok_and(|e| !e.file_name().to_string_lossy().starts_with('.')))
        });
    let _ = std::fs::remove_dir_all(&dir);
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code(), text, anything)
}

/// Proves CLAIM-REL-04: until the release authority is pinned in an install script, it has no
/// signature to verify, and then it refuses a Mainnet install outright (exit status 1, nothing
/// installed): asked for the mainnet channel, for a tag without "testnet" in it (the rule
/// release.yml uses for a Mainnet release), or, for the validator script, a node that starts on
/// Mainnet. Testnet installs go ahead with a warning and the `.sha256` check
/// (scripts/test-install-scripts.sh tests those end to end).
#[cfg(target_os = "linux")]
#[test]
fn unsigned_mainnet_installs_are_refused() {
    let official_is_pinned = ReleaseAuthority::official().commitment() != &[0u8; 32];
    if official_is_pinned {
        // Pinned, every install needs a verified signature; test-install-scripts.sh covers it.
        return;
    }
    let refusal =
        "is a Mainnet updated version, and Mainnet installs one only when the authentication";
    for settings in [
        &[("XCR_CHANNEL", "mainnet")][..],
        &[("XCR_CHANNEL", "Mainnet")][..],
        &[("XCR_VERSION", "v1.0.0")][..],
        &[("XCR_VERSION", "v1.0.0-not-testnet")][..],
    ] {
        let (code, text, installed) = run_unpinned("scripts/install.sh", settings);
        assert_eq!(code, Some(1), "install.sh {settings:?}: {text}");
        assert!(text.contains(refusal), "install.sh {settings:?}: {text}");
        assert!(!installed, "install.sh {settings:?} installed something");
    }
    let refusal = "a Mainnet node is installed or updated only when the authentication";
    for settings in [
        &[("XCR_CHANNEL", "mainnet")][..],
        &[("XCR_CHANNEL", "Mainnet")][..],
        &[("XCR_RELEASE", "v1.0.0")][..],
        &[("XCR_RELEASE", "v1.0.0-not-testnet")][..],
        &[("XCR_NODE_ARGS", "peer --mainnet --bind 127.0.0.1:1")][..],
        &[("XCR_NODE_ARGS", "peer --network mainnet --bind 127.0.0.1:1")][..],
        &[(
            "XCR_NODE_ARGS",
            "peer --network  Mainnet --bind 127.0.0.1:1",
        )][..],
    ] {
        let (code, text, installed) = run_unpinned("scripts/redeploy-testnet-node.sh", settings);
        assert_eq!(code, Some(1), "redeploy {settings:?}: {text}");
        assert!(text.contains(refusal), "redeploy {settings:?}: {text}");
        assert!(!installed, "redeploy {settings:?} installed something");
    }
    // The PowerShell installer has the same strict rule (it can't run here; Windows CI has no test
    // release to run it against).
    let ps1 = repo_file("scripts/install.ps1");
    for rule in [
        "if ($Channel -eq \"mainnet\") { Stop-UnsignedMainnet",
        "if ($Tag -and -not (Test-TestnetTag $Tag)) { Stop-UnsignedMainnet",
        "if (-not (Test-TestnetTag $ResolvedTag)) { Stop-UnsignedMainnet",
    ] {
        assert!(ps1.contains(rule), "install.ps1 must keep: {rule}");
    }
}
