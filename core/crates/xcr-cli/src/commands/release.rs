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

//! Release signing, verification and node update commands.

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(test)]
use xcr_cli::node_update_cli::cli_node_release_sign_verified_with_seed;
use xcr_cli::node_update_cli::{
    VerifiedReleaseBinary, cli_node_release_sign_verified_with_scheme,
    cli_node_release_sign_verified_with_seed_and_scheme, snapshot_release_binaries,
};
use xcr_cli::{
    ReleaseArtifact, ReleaseDetails, cli_release_archives_sign_with_scheme,
    cli_release_archives_sign_with_seed_and_scheme, cli_release_sign_manifest_with_scheme,
    cli_release_sign_manifest_with_seed_and_scheme,
};

use crate::session;
use crate::{CliOpts, clean_term, clean_term_multiline, fail};

fn resolve_release_scheme(opts: &CliOpts) -> xcr_crypto::SignatureScheme {
    match opts.scheme_arg.as_deref().map(str::trim) {
        None | Some("") => xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
        Some(raw) => session::parse_pq_scheme(raw)
            .unwrap_or_else(|e| fail(&format!("invalid --scheme: {e}"))),
    }
}

fn prompt_launch_signing_seed(opts: &CliOpts) -> xcr_sdk::ZeroizingSeed {
    let phrase = opts
        .passphrases
        .next("Launch key phrase: ")
        .unwrap_or_else(|e| fail(&format!("--from-phrase failed: {e}")));
    xcr_cli::release_phrase::derive_launch_signing_seed(phrase.as_str())
        .unwrap_or_else(|e| fail(&format!("--from-phrase failed: {e}")))
}

/// `xcr-cli release-sign`.
pub(crate) fn cmd_release_sign(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        from_phrase,
        bundle_path,
        memo,
        query_arg,
        param_key_override,
        param_value_override,
        multisig_policy_uri,
        protocol_version_arg,
        required_by_epoch_arg,
        release_artifacts,
        ..
    } = opts.clone();
    let artifacts: Vec<ReleaseArtifact<'_>> = release_artifacts
        .iter()
        .map(|(target, url, path)| ReleaseArtifact {
            target,
            download_url: url,
            file_path: path,
        })
        .collect();
    {
        let ver = param_key_override
            .as_deref()
            .unwrap_or(xcr_primitives::FULL_VERSION);
        let bnum = param_value_override.unwrap_or(xcr_primitives::BUILD_NUMBER);
        let details = ReleaseDetails {
            version: ver,
            build_number: bnum,
            download_url: &query_arg,
            notes: &memo,
            protocol: xcr_sdk::ReleaseProtocol {
                protocol_version: protocol_version_arg.max(1),
                required_by_epoch: required_by_epoch_arg,
            },
            artifacts: &artifacts,
        };
        let scheme = resolve_release_scheme(opts);
        let res = if from_phrase {
            let seed = prompt_launch_signing_seed(opts);
            cli_release_sign_manifest_with_seed_and_scheme(
                seed.as_bytes(),
                &bundle_path,
                &details,
                Some(&multisig_policy_uri),
                scheme,
            )
        } else {
            cli_release_sign_manifest_with_scheme(
                &wallet_path,
                &bundle_path,
                &details,
                Some(&multisig_policy_uri),
                scheme,
            )
        };
        match res {
            Ok((_pk_hex, manifest_txt)) => {
                print!("{manifest_txt}");
            }
            Err(e) => fail(&format!("release-sign failed: {e}")),
        }
    }
}

/// `xcr-cli release-archives-sign --wallet <file> | --from-phrase --tag <tag> --channel <channel>
/// --archive <target> <file> [--archive ...] [--policy <xcrmsig1_...>] [--out <file>]`.
pub(crate) fn cmd_release_archives_sign(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        from_phrase,
        release_tag,
        release_channel,
        release_archives,
        multisig_policy_uri,
        out_path,
        ..
    } = opts;
    let archives: Vec<(&str, &std::path::Path)> = release_archives
        .iter()
        .map(|(target, path)| (target.as_str(), path.as_path()))
        .collect();
    let scheme = resolve_release_scheme(opts);
    let res = if *from_phrase {
        let seed = prompt_launch_signing_seed(opts);
        cli_release_archives_sign_with_seed_and_scheme(
            seed.as_bytes(),
            release_tag,
            release_channel,
            &archives,
            Some(multisig_policy_uri),
            scheme,
        )
    } else {
        cli_release_archives_sign_with_scheme(
            wallet_path,
            release_tag,
            release_channel,
            &archives,
            Some(multisig_policy_uri),
            scheme,
        )
    };
    match res {
        Ok(text) => match out_path {
            Some(path) => {
                std::fs::write(path, &text)
                    .unwrap_or_else(|e| fail(&format!("failed writing {}: {e}", path.display())));
                println!("Signed Archive Manifest Saved : {}", path.display());
            }
            None => print!("{text}"),
        },
        Err(e) => fail(&format!("release-archives-sign failed: {e}")),
    }
}

/// `xcr-cli release-key-create|release-key-update|release-key-remove`.
///
/// Writes the one-seat change. Key custodians then run `release-cosign` and send back one
/// authorisation key each. `release-combine` puts those keys on the new release key. The
/// founder's key, spot 0, is copied from `--replaces` and is not replaced.
pub(crate) fn cmd_release_key_change(
    opts: &CliOpts,
    action: xcr_cli::release_cli::CustodianKeyAction,
) {
    let members = match xcr_cli::release_cli::custodian_member_list(
        action,
        &opts.multisig_members_csv,
        &opts.custodian_key,
        &opts.new_custodian_key,
    ) {
        Ok(members) => members,
        Err(e) => fail(&format!("release key change failed: {e}")),
    };
    let count = members.split(',').filter(|s| !s.is_empty()).count();
    let threshold = xcr_sdk::release_approval_threshold(count)
        .unwrap_or_else(|| fail("release key change failed: the list needs between 2 and 8 keys"));
    let classical = opts
        .replaces_authority
        .split_once(':')
        .map(|(c, _)| c.trim().to_owned())
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| opts.pubkey_hex.clone());
    let memo = if opts.memo.trim().is_empty() {
        match action {
            xcr_cli::release_cli::CustodianKeyAction::Create => "create key",
            xcr_cli::release_cli::CustodianKeyAction::Update => "update key",
            xcr_cli::release_cli::CustodianKeyAction::Remove => "remove key",
        }
        .to_owned()
    } else {
        opts.memo.clone()
    };
    let current = opts
        .multisig_members_csv
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .count();
    let need = xcr_sdk::release_group_change_threshold(current).unwrap_or(threshold);
    let res = if opts.from_phrase {
        let seed = prompt_launch_signing_seed(opts);
        xcr_cli::release_cli::cli_release_policy_rotation_with_seed(
            &opts.replaces_authority,
            threshold,
            &members,
            Some(&classical),
            &memo,
            Some(seed.as_bytes()),
        )
    } else {
        xcr_cli::release_cli::cli_release_policy_rotation(
            &opts.replaces_authority,
            threshold,
            &members,
            Some(&classical),
            &memo,
            &opts.wallet_path,
        )
    };
    match res {
        Ok(text) => match &opts.out_path {
            Some(path) => {
                std::fs::write(path, &text)
                    .unwrap_or_else(|e| fail(&format!("failed writing {}: {e}", path.display())));
                println!("Key change saved : {}", path.display());
                println!("Authorisation keys required : {need}");
                println!(
                    "Each key custodian runs release-cosign and sends back one authorisation key. release-combine puts those keys on this create, update, or remove."
                );
            }
            None => print!("{text}"),
        },
        Err(e) => fail(&format!("release key change failed: {e}")),
    }
}

/// `xcr-cli release-policy --threshold <k> --members <key,key,...> [--pubkey <64-hex>]
/// [--replaces <64-hex>:<66-hex> --memo <reason> --out <file> [--wallet <file>]]`.
pub(crate) fn cmd_release_policy(opts: &CliOpts) {
    let CliOpts {
        threshold,
        multisig_members_csv,
        pubkey_hex,
        replaces_authority,
        memo,
        out_path,
        wallet_path,
        ..
    } = opts.clone();
    if !replaces_authority.trim().is_empty() {
        let res = if opts.from_phrase {
            let seed = prompt_launch_signing_seed(opts);
            xcr_cli::release_cli::cli_release_policy_rotation_with_seed(
                &replaces_authority,
                threshold,
                &multisig_members_csv,
                Some(&pubkey_hex),
                &memo,
                Some(seed.as_bytes()),
            )
        } else {
            xcr_cli::release_cli::cli_release_policy_rotation(
                &replaces_authority,
                threshold,
                &multisig_members_csv,
                Some(&pubkey_hex),
                &memo,
                &wallet_path,
            )
        };
        match res {
            Ok(text) => match out_path {
                Some(path) => {
                    std::fs::write(&path, &text).unwrap_or_else(|e| {
                        fail(&format!("failed writing {}: {e}", path.display()))
                    });
                    println!("Replacement release policy saved : {}", path.display());
                    if !text.contains("authority_sig=") {
                        println!(
                            "Each key custodian runs release-cosign and sends back one authorisation key. release-combine puts those keys on this add, remove, or update."
                        );
                    }
                }
                None => print!("{text}"),
            },
            Err(e) => fail(&format!("release-policy --replaces failed: {e}")),
        }
        return;
    }
    match xcr_cli::release_cli::cli_release_policy(
        threshold,
        &multisig_members_csv,
        Some(&pubkey_hex),
    ) {
        Ok((policy_uri, authority)) => {
            println!("Release policy (share with every member): {policy_uri}");
            println!("Authentication key : {}", authority.classical_pubkey_hex());
            println!("Release key : {}", authority.authority_key_hex());
            println!(
                "Every updated version needs {threshold} members to run `release-cosign` on its manifest."
            );
        }
        Err(e) => fail(&format!("release-policy failed: {e}")),
    }
}

/// The manifest file of `release-cosign` and `release-combine`: `--manifest`, else `--out`.
pub(crate) fn release_manifest_arg(opts: &CliOpts, cmd: &str) -> PathBuf {
    opts.manifest_path
        .clone()
        .or_else(|| opts.out_path.clone())
        .unwrap_or_else(|| fail(&format!("{cmd} needs --manifest <file>")))
}

/// `xcr-cli release-cosign --wallet <file> | --from-phrase --policy <xcrmsig1_...> --manifest <file>`.
pub(crate) fn cmd_release_cosign(opts: &CliOpts) {
    let manifest = release_manifest_arg(opts, "release-cosign");
    let res = if opts.from_phrase {
        let seed = prompt_launch_signing_seed(opts);
        xcr_cli::release_cli::cli_release_cosign_with_seed(
            seed.as_bytes(),
            &opts.multisig_policy_uri,
            &manifest,
            Some(&opts.pubkey_hex),
        )
    } else {
        xcr_cli::release_cli::cli_release_cosign(
            &opts.wallet_path,
            &opts.multisig_policy_uri,
            &manifest,
            Some(&opts.pubkey_hex),
        )
    };
    match res {
        Ok((description, share_uri)) => {
            println!("Signed as a member of the release policy:");
            println!("{}", clean_term_multiline(&description));
            println!("Authorisation key (send to the combiner): {share_uri}");
        }
        Err(e) => fail(&format!("release-cosign failed: {e}")),
    }
}

/// `xcr-cli release-combine --policy <xcrmsig1_...> --signatures <share,share,...> --manifest <file>`.
/// Rewrites the manifest file with the policy's signature attached.
pub(crate) fn cmd_release_combine(opts: &CliOpts) {
    let manifest = release_manifest_arg(opts, "release-combine");
    match xcr_cli::release_cli::cli_release_combine(
        &opts.multisig_policy_uri,
        &opts.multisig_signatures_csv,
        &manifest,
        Some(&opts.pubkey_hex),
    ) {
        Ok(text) => {
            std::fs::write(&manifest, &text)
                .unwrap_or_else(|e| fail(&format!("failed writing {}: {e}", manifest.display())));
            println!("Signed Manifest Saved : {}", manifest.display());
        }
        Err(e) => fail(&format!("release-combine failed: {e}")),
    }
}

/// Disposable owner-only temp sandbox for executing `--release-suite` on a verified binary
/// snapshot (`H9`). Cleans up automatically on drop.
struct TempReleaseSandbox {
    root: PathBuf,
    home_dir: PathBuf,
    tmp_dir: PathBuf,
    bin_dir: PathBuf,
    exec_path: Option<PathBuf>,
}

impl TempReleaseSandbox {
    fn create() -> Result<Self, String> {
        let mut nonce = [0u8; 16];
        xcr_crypto::os_random_fill(&mut nonce);
        let hi = u64::from_le_bytes([
            nonce[0], nonce[1], nonce[2], nonce[3], nonce[4], nonce[5], nonce[6], nonce[7],
        ]);
        let lo = u64::from_le_bytes([
            nonce[8], nonce[9], nonce[10], nonce[11], nonce[12], nonce[13], nonce[14], nonce[15],
        ]);
        let root = std::env::temp_dir().join(format!(
            "xcr-release-suite-{}-{hi:016x}{lo:016x}",
            std::process::id()
        ));
        let home_dir = root.join("home");
        let tmp_dir = root.join("tmp");
        let bin_dir = root.join("bin");
        for dir in [&root, &home_dir, &tmp_dir, &bin_dir] {
            xcr_secrets::create_owner_only_dir(dir).map_err(|e| {
                format!(
                    "failed to create isolated release-suite sandbox {}: {e}",
                    dir.display()
                )
            })?;
        }
        Ok(Self {
            root,
            home_dir,
            tmp_dir,
            bin_dir,
            exec_path: None,
        })
    }

    fn write_snapshot_executable(
        &mut self,
        snap: &VerifiedReleaseBinary,
    ) -> Result<PathBuf, String> {
        if xcr_crypto::sha256(&snap.bytes) != snap.sha256 {
            return Err(format!(
                "pre-hashed binary snapshot digest mismatch for {}",
                snap.source_path.display()
            ));
        }
        let file_name = snapshot_exec_filename(&snap.source_path);
        let exec_path = self.bin_dir.join(file_name);
        {
            let mut file = xcr_secrets::create_new_owner_only_file(&exec_path).map_err(|e| {
                format!(
                    "failed to create isolated snapshot executable {}: {e}",
                    exec_path.display()
                )
            })?;
            file.write_all(&snap.bytes).map_err(|e| {
                format!(
                    "failed to write verified binary bytes to {}: {e}",
                    exec_path.display()
                )
            })?;
            file.sync_all().map_err(|e| {
                format!(
                    "failed to sync isolated snapshot executable {}: {e}",
                    exec_path.display()
                )
            })?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exec_path, std::fs::Permissions::from_mode(0o500)).map_err(
                |e| format!("failed to mark isolated snapshot executable read+execute only: {e}"),
            )?;
        }
        #[cfg(not(unix))]
        {
            if let Ok(meta) = std::fs::metadata(&exec_path) {
                let mut perms = meta.permissions();
                perms.set_readonly(true);
                let _ = std::fs::set_permissions(&exec_path, perms);
            }
        }
        self.exec_path = Some(exec_path.clone());
        Ok(exec_path)
    }
}

impl Drop for TempReleaseSandbox {
    fn drop(&mut self) {
        if let Some(ref exec_path) = self.exec_path {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(exec_path, std::fs::Permissions::from_mode(0o700));
            }
            #[cfg(not(unix))]
            #[allow(clippy::permissions_set_readonly_false)]
            {
                if let Ok(meta) = std::fs::metadata(exec_path) {
                    let mut perms = meta.permissions();
                    perms.set_readonly(false);
                    let _ = std::fs::set_permissions(exec_path, perms);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn snapshot_exec_filename(source_path: &Path) -> String {
    #[cfg(windows)]
    {
        if let Some(ext) = source_path.extension().and_then(|e| e.to_str()) {
            let lower = ext.to_ascii_lowercase();
            if matches!(lower.as_str(), "exe" | "cmd" | "bat") {
                return format!("candidate.{lower}");
            }
        }
        "candidate.exe".to_owned()
    }
    #[cfg(not(windows))]
    {
        let _ = source_path;
        "candidate".to_owned()
    }
}

/// Builds the isolated `--release-suite` invocation command with `env_clear()`, minimal safe
/// system variables, and ALL home/profile/config/data/temp directories pointed at an empty
/// disposable sandbox (`H9`).
fn build_isolated_release_suite_command(exec_path: &Path, sandbox: &TempReleaseSandbox) -> Command {
    let mut command = Command::new(exec_path);
    command.env_clear();
    command.current_dir(&sandbox.home_dir);
    for key in ["PATH", "LANG", "LC_ALL"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    #[cfg(windows)]
    for key in ["PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    for key in [
        "HOME",
        "USERPROFILE",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        command.env(key, &sandbox.home_dir);
    }
    for key in ["TEMP", "TMP", "TMPDIR"] {
        command.env(key, &sandbox.tmp_dir);
    }
    command
        .arg("--release-suite")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Executes `--release-suite` on a read-only temporary copy of the already-hashed binary snapshot
/// inside an isolated empty `HOME` sandbox so a compromised binary can neither exfiltrate signer
/// keys nor overwrite itself between verification and signing (`H9`).
pub(crate) fn release_suite_must_pass_snapshot(snap: &VerifiedReleaseBinary) -> Result<(), String> {
    let mut sandbox = TempReleaseSandbox::create()?;
    let exec_path = sandbox.write_snapshot_executable(snap)?;
    let mut command = build_isolated_release_suite_command(&exec_path, &sandbox);
    let output = command.output().map_err(|e| {
        format!(
            "the release suite must pass before this binary is signed, and {} did not start: {e}",
            snap.source_path.display()
        )
    })?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success() && stdout.lines().any(|line| line == "RELEASE_SUITE_OK") {
        return Ok(());
    }
    Err(format!(
        "the release suite failed for {}:\n{}{}",
        snap.source_path.display(),
        clean_term_multiline(&stdout),
        clean_term_multiline(&stderr)
    ))
}

/// Decides whether `--release-suite` should be executed locally for `snap` (`17 M-04`).
///
/// - When `snap.target` matches `host`, local execution is ALWAYS mandatory (`Ok(true)`).
/// - When `snap.target` is a cross-OS/cross-arch target (`Some(h) != Some(snap.target)`):
///   - If `cross_target_attested` (`--cross-target-attested`) is set, skips local execution
///     (`Ok(false)`) so a multi-platform release signer does not crash with `ENOEXEC`.
///   - Otherwise refuses with a clear error requiring explicit `--cross-target-attested`
///     confirmation that the foreign target's `--release-suite` passed on its native runner.
pub(crate) fn should_execute_release_suite_for_target(
    target: xcr_sdk::PlatformTarget,
    host: Option<xcr_sdk::PlatformTarget>,
    cross_target_attested: bool,
) -> Result<bool, String> {
    if host == Some(target) {
        return Ok(true);
    }
    if cross_target_attested {
        return Ok(false);
    }
    Err(format!(
        "cannot execute `--release-suite` for cross-OS target `{}` on host `{}`; run `--release-suite` on the native target runner and pass `--cross-target-attested` to sign cross-target binaries",
        target.as_str(),
        host.map_or("unknown", |h| h.as_str())
    ))
}

pub(crate) fn cmd_node_release_sign(opts: &CliOpts) {
    // H9: Read & SHA-256 hash every candidate binary FIRST (regular files only, never symlinks),
    // execute `--release-suite` against an isolated read-only temp snapshot with empty `HOME`, and
    // sign those exact in-memory pre-hashed bytes without ever re-reading disk.
    let snapshots = snapshot_release_binaries(&opts.target_arg, &opts.bundle_path, &opts.query_arg)
        .unwrap_or_else(|e| fail(&format!("node-release-sign failed reading binary: {e}")));
    let host_target = xcr_sdk::PlatformTarget::current();
    for snap in &snapshots {
        match should_execute_release_suite_for_target(
            snap.target,
            host_target,
            opts.cross_target_attested,
        ) {
            Ok(true) => {
                if let Err(err) = release_suite_must_pass_snapshot(snap) {
                    fail(&err);
                }
            }
            Ok(false) => {
                eprintln!(
                    "Note: skipping local `--release-suite` for cross-OS target `{}` (--cross-target-attested).",
                    snap.target.as_str()
                );
            }
            Err(err) => fail(&err),
        }
    }
    let CliOpts {
        wallet_path,
        from_phrase,
        param_key_override,
        param_value_override,
        protocol_version_arg,
        required_by_epoch_arg,
        grace_epochs_override,
        memo,
        out_path,
        manifest_path,
        ..
    } = opts.clone();
    let ver = param_key_override
        .as_deref()
        .unwrap_or(xcr_primitives::FULL_VERSION);
    let bnum = param_value_override.unwrap_or(xcr_primitives::BUILD_NUMBER);
    let window = grace_epochs_override.unwrap_or(1_440);
    let scheme = resolve_release_scheme(opts);
    let res = if from_phrase {
        let seed = prompt_launch_signing_seed(opts);
        cli_node_release_sign_verified_with_seed_and_scheme(
            seed.as_bytes(),
            scheme,
            &snapshots,
            ver,
            bnum,
            protocol_version_arg,
            required_by_epoch_arg,
            window,
            &memo,
        )
    } else {
        cli_node_release_sign_verified_with_scheme(
            &wallet_path,
            scheme,
            &snapshots,
            ver,
            bnum,
            protocol_version_arg,
            required_by_epoch_arg,
            window,
            &memo,
        )
    };
    match res {
        Ok(summary) => {
            let dest = manifest_path.or(out_path);
            if let Some(path) = dest {
                std::fs::write(&path, &summary.manifest_text)
                    .unwrap_or_else(|e| fail(&format!("failed writing {}: {e}", path.display())));
                println!("Signed Manifest Saved : {}", path.display());
                println!("Authentication key : {}", summary.classical_pubkey_hex);
                println!("Release key : {}", summary.authority_key_hex);
                println!(
                    "Version / Build       : {} (build {}, protocol v{})",
                    summary.manifest.version,
                    summary.manifest.build_number,
                    summary.manifest.protocol_version
                );
                for (tgt, art) in &summary.manifest.artifacts {
                    println!(
                        "Artifact [{}] : {} bytes ({} chunks, root={})",
                        tgt.as_str(),
                        art.byte_len,
                        art.total_chunks(),
                        art.chunk_merkle_root
                    );
                }
            } else {
                print!("{}", summary.manifest_text);
            }
        }
        Err(e) => fail(&format!("node-release-sign failed: {e}")),
    }
}

pub(crate) fn cmd_node_release_seed(opts: &CliOpts) {
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let CliOpts {
        node_addr,
        node_list,
        manifest_path,
        bundle_path,
        target_arg,
        ..
    } = opts.clone();
    let Some(mpath) = manifest_path else {
        fail(
            "pass `--manifest <XCR_NODE_RELEASE_V1 file>` and `--bundle <xcr-console binary>`, or `--manifest` with a build signal or a replacement release policy alone",
        );
    };
    let targets: Vec<SocketAddr> = if node_list.is_empty() {
        vec![node_addr]
    } else {
        node_list.to_vec()
    };
    // A build signal or a replacement release policy goes on its own, without a binary.
    if let Ok(text) = std::fs::read_to_string(&mpath)
        && let first = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
        && (first == Some(&format!("format={}", xcr_sdk::RELEASE_SIGNAL_FORMAT))
            || first
                == Some(&format!(
                    "format={}",
                    xcr_sdk::RELEASE_POLICY_ROTATION_FORMAT
                )))
    {
        for peer in targets {
            match xcr_cli::node_update_cli::cli_release_document_seed(&text, peer) {
                Ok(msg) => println!("Handed {} to {peer}: {}", mpath.display(), clean_term(&msg)),
                Err(e) => fail(&format!("node-release-seed to {peer} failed: {e}")),
            }
        }
        return;
    }
    for peer in targets {
        match xcr_cli::node_update_cli::cli_node_release_seed(
            &mpath,
            &bundle_path,
            &target_arg,
            peer,
        ) {
            Ok((build, tgt, chunks, msg)) => {
                println!(
                    "Seeded Node Release -> {peer} : build {build} [{}] ({chunks} x 32 KiB chunks) — {}",
                    clean_term(&tgt),
                    clean_term(&msg)
                );
            }
            Err(e) => fail(&format!("node-release-seed to {peer} failed: {e}")),
        }
    }
}

/// `node-release-signal --data-dir <node folder> --manifest <XCR_NODE_RELEASE_V1 file>
/// --source-tree-root <hex> --toolchain-digest <hex> [--built-binary <path>] [--out <file>]`:
/// a miner's signal that it rebuilt this release from that source with that toolchain, signed
/// with the key its node's shares are authored with. `--built-binary` is checked against the
/// manifest before the signal is signed. A node counts the signal only when the source and the
/// toolchain are named. The keys decide when an update can be sent. On a wide window, a node
/// installs it only when miners holding 85% of the window's compute have signalled for that
/// same rebuild (`docs/UPGRADES.md` §11). Hand the signal to your node with `node-release-seed
/// --manifest <signal file>`; it passes it on to its peers.
pub(crate) fn cmd_node_release_signal(opts: &CliOpts) {
    let (Some(data_dir), Some(mpath)) = (&opts.node_data_dir, &opts.manifest_path) else {
        fail(
            "pass `--data-dir <node data folder>`, `--manifest <XCR_NODE_RELEASE_V1 file>`, `--source-tree-root <64 hex>` and `--toolchain-digest <64 hex>`",
        );
    };
    match xcr_cli::node_update_cli::cli_node_release_signal(
        data_dir,
        mpath,
        &opts.source_tree_root_hex,
        &opts.toolchain_digest_hex,
        opts.built_binary.as_deref(),
    ) {
        Ok((signal, author)) => {
            let text = signal.to_text();
            match &opts.out_path {
                Some(out) => {
                    if let Err(e) = std::fs::write(out, &text) {
                        fail(&format!("could not write {}: {e}", out.display()));
                    }
                    println!(
                        "Signalled build {} for share author {author}: written to {}",
                        signal.build_hash.to_hex(),
                        out.display()
                    );
                }
                None => print!("{text}"),
            }
        }
        Err(e) => fail(&format!("node-release-signal failed: {e}")),
    }
}

pub(crate) fn cmd_node_update_status(opts: &CliOpts) {
    match opts.call_rpc(xcr_cli::node_update_cli::cli_node_update_status) {
        Ok(st) => {
            println!(
                "Running Version / Build : {} (build {}, protocol v{}, max known v{})",
                clean_term(&st.current_version),
                st.current_build,
                st.protocol_version,
                st.max_known_version
            );
            println!("Active Epoch            : {}", st.active_epoch);
            println!(
                "Auto-Update Mode        : {}",
                clean_term(&st.auto_update_mode)
            );
            if st.latest_seen_build > 0 {
                println!("Latest Seen Release     : build {}", st.latest_seen_build);
                println!(
                    "Canary Wave / Unlock    : {} (unlocks at epoch {})",
                    clean_term(&st.canary_wave),
                    st.rollout_unlock_epoch
                );
            } else {
                println!("Latest Seen Release     : none announced on mesh");
            }
            if st.staged_ready_build > 0 {
                println!(
                    "Staged & Pre-Flight OK  : build {} (--self-check passed)",
                    st.staged_ready_build
                );
            }
            println!(
                "Peers On Newer Build    : {}/{} connected peers",
                st.peers_ahead_count, st.total_peers
            );
            if st.latest_seen_build > st.current_build || st.peers_ahead_count > 0 {
                let newest = st.latest_seen_build.max(st.current_build);
                println!(
                    "OUT OF DATE             : this build is {}; newest seen is build {newest}. Update this miner and wallet.",
                    st.current_build
                );
            }
            if !st.signalled_summary.is_empty() {
                println!(
                    "Phase B Compute Signals : {}",
                    clean_term(&st.signalled_summary)
                );
            }
        }
        Err(e) => fail(&format!("node-update-status failed: {e}")),
    }
}

pub(crate) fn run_release_verify_cli(cmd: &str, rest: &[String]) -> i32 {
    let mut manifest_path: Option<PathBuf> = None;
    let mut binary_path: Option<PathBuf> = None;
    let mut pubkey_hex: Option<String> = None;
    let mut authority_hex: Option<String> = None;
    let mut target_arg: Option<String> = None;
    let mut require_mainnet_ready = false;

    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--help" | "-h" => {
                eprintln!(
                    "Usage: xcr-cli {cmd} <manifest-file> [binary-file] [--pubkey <64-hex> --authority <66-hex>] [--target <platform>]"
                );
                return 0;
            }
            "--manifest" if i + 1 < rest.len() => {
                manifest_path = Some(PathBuf::from(&rest[i + 1]));
                i += 2;
            }
            "--bundle" | "--binary" if i + 1 < rest.len() => {
                binary_path = Some(PathBuf::from(&rest[i + 1]));
                i += 2;
            }
            "--pubkey" if i + 1 < rest.len() => {
                pubkey_hex = Some(rest[i + 1].clone());
                i += 2;
            }
            "--authority" if i + 1 < rest.len() => {
                authority_hex = Some(rest[i + 1].clone());
                i += 2;
            }
            "--target" if i + 1 < rest.len() => {
                target_arg = Some(rest[i + 1].clone());
                i += 2;
            }
            "--mainnet" => {
                require_mainnet_ready = true;
                i += 1;
            }
            "--testnet" | "--practice" | "--devnet" => {
                i += 1;
            }
            "--network" if i + 1 < rest.len() => {
                if crate::session::parse_network_name(&rest[i + 1])
                    == Ok(xcr_consensus::NetworkProfile::Mainnet)
                {
                    require_mainnet_ready = true;
                }
                i += 2;
            }
            arg if !arg.starts_with('-') => {
                if manifest_path.is_none() {
                    manifest_path = Some(PathBuf::from(arg));
                } else if binary_path.is_none() {
                    binary_path = Some(PathBuf::from(arg));
                } else {
                    eprintln!("unexpected positional argument `{arg}`");
                    return 2;
                }
                i += 1;
            }
            other => {
                eprintln!("unknown option `{}` for {cmd}", clean_term(other));
                return 2;
            }
        }
    }

    let Some(mpath) = manifest_path else {
        eprintln!(
            "Usage: xcr-cli {cmd} <manifest-file> [binary-file] [--pubkey <64-hex> --authority <66-hex>] [--target <platform>]"
        );
        return 2;
    };

    if require_mainnet_ready {
        match xcr_cli::release_cli::release_authority_from_args(
            pubkey_hex.as_deref(),
            authority_hex.as_deref(),
        ) {
            Ok(auth) if auth.is_mainnet_ready() => {}
            Ok(_) => {
                eprintln!(
                    "error: release authority is not mainnet-ready (OFFICIAL_RELEASE_AUTHORITY_KEY_HEX is not pinned and no complete mainnet-ready --pubkey/--authority was provided)"
                );
                return 1;
            }
            Err(e) => {
                eprintln!("error: {}", clean_term_multiline(&e.to_string()));
                return 1;
            }
        }
    }

    let res = if cmd == "release-verify" {
        xcr_cli::cli_release_verify_manifest(
            &mpath,
            binary_path.as_deref(),
            pubkey_hex.as_deref(),
            authority_hex.as_deref(),
            target_arg.as_deref(),
        )
    } else {
        xcr_cli::cli_node_release_verify_manifest(
            &mpath,
            binary_path.as_deref(),
            target_arg.as_deref(),
            pubkey_hex.as_deref(),
            authority_hex.as_deref(),
        )
    };
    match res {
        Ok(msg) => {
            println!("{}", clean_term_multiline(&msg));
            0
        }
        Err(e) => {
            eprintln!("error: {}", clean_term_multiline(&e.to_string()));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_suite_sandbox_isolates_home_env_and_prevents_toctou_before_signing() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_release_h9_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Build a >= 4 KiB candidate script that verifies:
        // 1. `--release-suite` was passed;
        // 2. HOME, USERPROFILE, XDG_DATA_HOME, XDG_CONFIG_HOME, APPDATA, LOCALAPPDATA are set to
        //    an isolated empty directory (NOT the parent's real HOME / USERPROFILE).
        #[cfg(windows)]
        let (candidate_path, script_body) = {
            let real_home = std::env::var("USERPROFILE")
                .or_else(|_| std::env::var("HOME"))
                .unwrap_or_default();
            let mut body = format!(
                "@echo off\r\n\
                 if not \"%1\"==\"--release-suite\" exit /b 2\r\n\
                 if \"%HOME%\"==\"\" exit /b 3\r\n\
                 if \"%USERPROFILE%\"==\"\" exit /b 4\r\n\
                 if \"%XDG_DATA_HOME%\"==\"\" exit /b 5\r\n\
                 if \"%XDG_CONFIG_HOME%\"==\"\" exit /b 6\r\n\
                 if \"%APPDATA%\"==\"\" exit /b 7\r\n\
                 if \"%LOCALAPPDATA%\"==\"\" exit /b 8\r\n\
                 if /I \"%HOME%\"==\"{real_home}\" exit /b 9\r\n\
                 if /I \"%USERPROFILE%\"==\"{real_home}\" exit /b 10\r\n\
                 if not \"%HOME%\"==\"%USERPROFILE%\" exit /b 11\r\n\
                 echo RELEASE_SUITE_OK\r\n"
            );
            while body.len() < 4_200 {
                body.push_str(":: padding for release binary minimum size check\r\n");
            }
            (dir.join("candidate.cmd"), body)
        };
        #[cfg(not(windows))]
        let (candidate_path, script_body) = {
            let real_home = std::env::var("HOME").unwrap_or_default();
            let mut body = format!(
                "#!/bin/sh\n\
                 [ \"$1\" = \"--release-suite\" ] || exit 2\n\
                 [ -n \"$HOME\" ] || exit 3\n\
                 [ -n \"$USERPROFILE\" ] || exit 4\n\
                 [ -n \"$XDG_DATA_HOME\" ] || exit 5\n\
                 [ -n \"$XDG_CONFIG_HOME\" ] || exit 6\n\
                 [ -n \"$APPDATA\" ] || exit 7\n\
                 [ -n \"$LOCALAPPDATA\" ] || exit 8\n\
                 [ \"$HOME\" != \"{real_home}\" ] || exit 9\n\
                 [ \"$HOME\" = \"$USERPROFILE\" ] || exit 10\n\
                 [ -z \"$(ls -A \"$HOME\")\" ] || exit 11\n\
                 echo RELEASE_SUITE_OK\n"
            );
            while body.len() < 4_200 {
                body.push_str("# padding for release binary minimum size check\n");
            }
            (dir.join("candidate.sh"), body)
        };

        std::fs::write(&candidate_path, script_body.as_bytes()).unwrap();
        let expected_sha = xcr_crypto::sha256(script_body.as_bytes());

        // Step 1: Read & hash BEFORE executing `--release-suite`.
        let snapshots = snapshot_release_binaries("windows-x86_64", &candidate_path, "").unwrap();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].sha256, expected_sha);

        // Step 2: Execute `--release-suite` in isolated empty-HOME sandbox.
        release_suite_must_pass_snapshot(&snapshots[0]).expect("isolated release suite must pass");

        // Step 3: Simulate TOCTOU mutation on disk AFTER execution, BEFORE signing!
        let tampered = vec![0xDEu8; 8_192];
        std::fs::write(&candidate_path, &tampered).unwrap();

        // Step 4: Sign the pre-verified snapshot -> MUST commit to original bytes, NOT disk bytes!
        let seed = xcr_sdk::new_master_seed();
        let summary = cli_node_release_sign_verified_with_seed(
            &seed,
            &snapshots,
            "0.7.0.test",
            701,
            2,
            None,
            60,
            "toctou-proof",
        )
        .unwrap();
        let art = summary
            .manifest
            .artifacts
            .get(&xcr_sdk::PlatformTarget::WindowsX86_64)
            .unwrap();
        assert_eq!(art.sha256, expected_sha);
        assert!(art.verify_complete_binary(script_body.as_bytes()));
        assert!(!art.verify_complete_binary(&tampered));
        // HI-29: Manifest stamps mutable `xcr-release` operational practice-network run pin.
        assert_eq!(
            summary.manifest.practice_network_run,
            xcr_release::MainnetOperationalPins::compiled().practice_network_run()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_os_release_suite_gate_requires_attestation_for_foreign_targets_only() {
        let win = xcr_sdk::PlatformTarget::WindowsX86_64;
        let linux = xcr_sdk::PlatformTarget::LinuxX86_64;
        // Native host target always executes locally, even if --cross-target-attested is passed.
        assert_eq!(
            should_execute_release_suite_for_target(win, Some(win), false),
            Ok(true)
        );
        assert_eq!(
            should_execute_release_suite_for_target(win, Some(win), true),
            Ok(true)
        );
        // Cross-OS target is refused without explicit --cross-target-attested.
        let err = should_execute_release_suite_for_target(linux, Some(win), false).unwrap_err();
        assert!(err.contains("--cross-target-attested"));
        // With --cross-target-attested, local execution is skipped cleanly (no ENOEXEC crash).
        assert_eq!(
            should_execute_release_suite_for_target(linux, Some(win), true),
            Ok(false)
        );
    }
}
