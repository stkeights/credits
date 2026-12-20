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

//! CLI helpers for post-quantum `XCR_NODE_RELEASE_V1` signing, P2P Merkle-swarm chunk seeding,
//! and live `GetNodeUpdateStatus` inspection (`node-release-sign`, `node-release-seed`,
//! `node-update-status`).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use xcr_wallet::WalletFile;

use xcr_p2p::{
    NodeRpcRequest, NodeRpcResponse, NodeUpdateStatusWire, SeedNodeReleaseChunkWire, rpc_call,
};
use xcr_sdk::{
    BinaryChunkTree, MAX_NODE_RELEASE_BINARY_BYTES, MAX_NODE_RELEASE_MANIFEST_BYTES,
    NODE_RELEASE_CHUNK_BYTES, NodeBinaryArtifact, NodeReleaseManifest, PlatformTarget,
};
use xcr_secrets::read_owner_only_file_capped;

const SEED_RPC_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_NODE_IDENTITY_FILE_BYTES: usize = 4_096;

#[cfg(unix)]
const fn unix_o_nofollow() -> Option<i32> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0100)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        Some(0x8000)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        Some(0x20000)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        None
    }
}

#[cfg(unix)]
const fn unix_o_nonblock() -> Option<i32> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0004)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        Some(0x0080)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        Some(0x4000)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        Some(0x0800)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        None
    }
}

#[cfg(unix)]
fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let seen = fs::symlink_metadata(path)?;
    if seen.file_type().is_symlink() || !seen.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    let flags = match (unix_o_nofollow(), unix_o_nonblock()) {
        (Some(nf), Some(nb)) => Some(nf | nb),
        (Some(nf), None) => Some(nf),
        (None, Some(nb)) => Some(nb),
        (None, None) => None,
    };
    if let Some(f) = flags {
        opts.custom_flags(f);
    }
    let f = opts.open(path)?;
    let opened = f.metadata()?;
    if !opened.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular file", path.display()),
        ));
    }
    if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} changed while it was being opened", path.display()),
        ));
    }
    Ok(f)
}

#[cfg(windows)]
fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let seen = fs::symlink_metadata(path)?;
    if seen.file_type().is_symlink() || !seen.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let opened = f.metadata()?;
    if opened.file_type().is_symlink() || !opened.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(f)
}

#[cfg(not(any(unix, windows)))]
fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let seen = fs::symlink_metadata(path)?;
    if seen.file_type().is_symlink() || !seen.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let f = File::open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(f)
}

/// Reads a regular file without following symbolic links, capped at `max_bytes` (`H7`, `H9`).
///
/// Unlike [`xcr_secrets::read_owner_only_file`], this permits standard world-readable (`0644`)
/// release binaries and manifests larger than 16 MiB while still defending against symlink swaps,
/// FIFOs, and unbounded memory exhaustion.
pub fn read_regular_file_capped(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let f = open_regular_nofollow(path)?;
    let limit = (max_bytes as u64).saturating_add(1);
    let mut out = Vec::new();
    f.take(limit).read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} exceeds maximum size of {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    Ok(out)
}

fn read_regular_text_capped(path: &Path, max_bytes: usize) -> io::Result<String> {
    let bytes = read_regular_file_capped(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not valid UTF-8", path.display()),
        )
    })
}

/// Summary returned after signing a `NodeReleaseManifest`.
#[derive(Clone, Debug)]
pub struct SignedNodeReleaseSummary {
    pub classical_pubkey_hex: String,
    /// The signing wallet's quantum-safe key (66 hex), as pinned for a single release signer.
    pub authority_key_hex: String,
    pub manifest: NodeReleaseManifest,
    pub manifest_text: String,
}

/// Verified in-memory snapshot of a candidate release binary read and SHA-256 hashed BEFORE
/// executing `--release-suite` (`H9`).
///
/// Holding the immutable bytes and precomputed SHA-256 digest guarantees that signing commits to
/// the exact bytes that passed verification without ever re-reading the source path from disk.
#[derive(Clone, Debug)]
pub struct VerifiedReleaseBinary {
    pub target: PlatformTarget,
    pub source_path: PathBuf,
    pub bytes: Vec<u8>,
    pub sha256: [u8; 32],
    pub https_url: Option<String>,
}

/// Reads and SHA-256 hashes all candidate binaries named by `target_spec` / `default_binary_path`
/// once into memory, refusing symlinks and non-regular files (`H9`).
pub fn snapshot_release_binaries(
    target_spec: &str,
    default_binary_path: &Path,
    https_url_hint: &str,
) -> io::Result<Vec<VerifiedReleaseBinary>> {
    let trimmed = target_spec.trim();
    let url_opt = (!https_url_hint.trim().is_empty()).then(|| https_url_hint.trim().to_owned());

    if trimmed.contains('=') {
        let mut out = Vec::new();
        for item in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let Some((t_str, path_str)) = item.split_once('=') else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("expected <platform>=<binary_path> in --target, got '{item}'"),
                ));
            };
            let target = PlatformTarget::parse(t_str).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "unknown platform '{}' (expected linux-x86_64, linux-aarch64, windows-x86_64, macos-arm64, or macos-x86_64)",
                        t_str.trim()
                    ),
                )
            })?;
            let path = PathBuf::from(path_str.trim());
            let bytes = read_regular_file_capped(&path, MAX_NODE_RELEASE_BINARY_BYTES)?;
            if bytes.len() < 4096 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "binary '{}' is unexpectedly small (< 4 KiB)",
                        path.display()
                    ),
                ));
            }
            let sha256 = xcr_crypto::sha256(&bytes);
            let per_target_url = url_opt.as_ref().map(|base| {
                if base.ends_with('/') {
                    format!("{base}xcr-console-{}", target.as_str())
                } else {
                    base.clone()
                }
            });
            out.push(VerifiedReleaseBinary {
                target,
                source_path: path,
                bytes,
                sha256,
                https_url: per_target_url,
            });
        }
        if out.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no platform artifacts provided",
            ));
        }
        return Ok(out);
    }

    let target = if trimmed.is_empty() {
        PlatformTarget::current().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "pass --target <linux-x86_64|linux-aarch64|windows-x86_64|macos-arm64|macos-x86_64>",
            )
        })?
    } else {
        PlatformTarget::parse(trimmed).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown platform '{trimmed}'"),
            )
        })?
    };

    let bytes = read_regular_file_capped(default_binary_path, MAX_NODE_RELEASE_BINARY_BYTES)?;
    if bytes.len() < 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "binary '{}' is unexpectedly small (< 4 KiB)",
                default_binary_path.display()
            ),
        ));
    }
    let sha256 = xcr_crypto::sha256(&bytes);
    Ok(vec![VerifiedReleaseBinary {
        target,
        source_path: default_binary_path.to_path_buf(),
        bytes,
        sha256,
        https_url: url_opt,
    }])
}

/// Builds `NodeBinaryArtifact` entries directly from pre-hashed [`VerifiedReleaseBinary`]
/// snapshots without touching disk again (`H9`).
pub fn build_artifacts_from_snapshots(
    snapshots: &[VerifiedReleaseBinary],
) -> io::Result<Vec<NodeBinaryArtifact>> {
    if snapshots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no platform artifacts provided",
        ));
    }
    let mut out = Vec::with_capacity(snapshots.len());
    for snap in snapshots {
        if snap.bytes.len() < 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "binary '{}' is unexpectedly small (< 4 KiB)",
                    snap.source_path.display()
                ),
            ));
        }
        if xcr_crypto::sha256(&snap.bytes) != snap.sha256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "in-memory snapshot digest mismatch for {}",
                    snap.source_path.display()
                ),
            ));
        }
        let art = NodeBinaryArtifact::from_binary(snap.target, &snap.bytes, snap.https_url.clone())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "failed to build Merkle chunk tree for binary",
                )
            })?;
        if art.sha256 != snap.sha256 {
            return Err(io::Error::other(
                "artifact SHA-256 does not match pre-hashed snapshot digest",
            ));
        }
        out.push(art);
    }
    Ok(out)
}

/// Parses either a single platform + binary path (`target_spec` empty or `"linux-x86_64"` paired
/// with `default_binary_path`) OR comma-separated `<target>=<path>` pairs in `target_spec`.
pub fn build_release_artifacts(
    target_spec: &str,
    default_binary_path: &Path,
    https_url_hint: &str,
) -> io::Result<Vec<NodeBinaryArtifact>> {
    let snapshots = snapshot_release_binaries(target_spec, default_binary_path, https_url_hint)?;
    build_artifacts_from_snapshots(&snapshots)
}

/// Signs an `XCR_NODE_RELEASE_V1` manifest directly from pre-verified [`VerifiedReleaseBinary`]
/// snapshots without re-reading binaries from disk (`H9`).
#[allow(clippy::too_many_arguments)]
pub fn cli_node_release_sign_verified(
    wallet_path: &WalletFile,
    snapshots: &[VerifiedReleaseBinary],
    version: &str,
    build_number: u64,
    protocol_version: u16,
    required_by_epoch: Option<u64>,
    rollout_window_epochs: u64,
    notes: &str,
) -> io::Result<SignedNodeReleaseSummary> {
    cli_node_release_sign_verified_with_scheme(
        wallet_path,
        xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
        snapshots,
        version,
        build_number,
        protocol_version,
        required_by_epoch,
        rollout_window_epochs,
        notes,
    )
}

/// Agile post-quantum variant of [`cli_node_release_sign_verified`] supporting `SLH-DSA-256s`
/// (`0x07`), `HybridMlDsa87`, `SlhDsa`, and `HybridSchnorr25519MlDsa65`.
#[allow(clippy::too_many_arguments)]
pub fn cli_node_release_sign_verified_with_scheme(
    wallet_path: &WalletFile,
    scheme: xcr_crypto::SignatureScheme,
    snapshots: &[VerifiedReleaseBinary],
    version: &str,
    build_number: u64,
    protocol_version: u16,
    required_by_epoch: Option<u64>,
    rollout_window_epochs: u64,
    notes: &str,
) -> io::Result<SignedNodeReleaseSummary> {
    let mut seed = crate::release_cli::load_release_seed(wallet_path)?;
    let res = cli_node_release_sign_verified_with_seed_and_scheme(
        &seed,
        scheme,
        snapshots,
        version,
        build_number,
        protocol_version,
        required_by_epoch,
        rollout_window_epochs,
        notes,
    );
    xcr_sdk::wipe_bytes(&mut seed);
    res
}

/// In-memory seed variant of [`cli_node_release_sign_verified`] (`H9`).
#[allow(clippy::too_many_arguments)]
pub fn cli_node_release_sign_verified_with_seed(
    seed: &[u8; 32],
    snapshots: &[VerifiedReleaseBinary],
    version: &str,
    build_number: u64,
    protocol_version: u16,
    required_by_epoch: Option<u64>,
    rollout_window_epochs: u64,
    notes: &str,
) -> io::Result<SignedNodeReleaseSummary> {
    cli_node_release_sign_verified_with_seed_and_scheme(
        seed,
        xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
        snapshots,
        version,
        build_number,
        protocol_version,
        required_by_epoch,
        rollout_window_epochs,
        notes,
    )
}

/// In-memory seed + agile scheme variant of [`cli_node_release_sign_verified`].
#[allow(clippy::too_many_arguments)]
pub fn cli_node_release_sign_verified_with_seed_and_scheme(
    seed: &[u8; 32],
    scheme: xcr_crypto::SignatureScheme,
    snapshots: &[VerifiedReleaseBinary],
    version: &str,
    build_number: u64,
    protocol_version: u16,
    required_by_epoch: Option<u64>,
    rollout_window_epochs: u64,
    notes: &str,
) -> io::Result<SignedNodeReleaseSummary> {
    if !xcr_sdk::is_current_seed(seed) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "release signing seed was made by an earlier build and its key can be guessed",
        ));
    }
    let artifacts = build_artifacts_from_snapshots(snapshots)?;
    let proto_ver = if protocol_version == 0 {
        xcr_sdk::desktop_update::DEFAULT_PROTOCOL_VERSION
    } else {
        protocol_version
    };
    let (manifest, authority) = match scheme {
        xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65 => NodeReleaseManifest::sign(
            seed,
            version,
            build_number,
            proto_ver,
            xcr_consensus::PRACTICE_NETWORK_RUN,
            required_by_epoch,
            rollout_window_epochs,
            notes,
            artifacts,
        ),
        xcr_crypto::SignatureScheme::SlhDsa256s => NodeReleaseManifest::sign_slh_dsa_256s(
            seed,
            version,
            build_number,
            proto_ver,
            xcr_consensus::PRACTICE_NETWORK_RUN,
            required_by_epoch,
            rollout_window_epochs,
            notes,
            artifacts,
        ),
        other => NodeReleaseManifest::sign_with_scheme(
            seed,
            other,
            version,
            build_number,
            proto_ver,
            xcr_consensus::PRACTICE_NETWORK_RUN,
            required_by_epoch,
            rollout_window_epochs,
            notes,
            artifacts,
        ),
    }
    .ok_or_else(|| io::Error::other("failed signing NodeReleaseManifest"))?;

    if !manifest.verify_signatures(&authority) {
        return Err(io::Error::other(
            "internal error: signed NodeReleaseManifest failed immediate signature self-check",
        ));
    }

    let manifest_text = manifest.to_manifest_text();
    Ok(SignedNodeReleaseSummary {
        classical_pubkey_hex: authority.classical_pubkey_hex(),
        authority_key_hex: authority.authority_key_hex(),
        manifest,
        manifest_text,
    })
}

/// Signs an `XCR_NODE_RELEASE_V1` manifest with both Curve25519 Schnorr and post-quantum
/// `HybridSchnorr25519MlDsa65` derived from `wallet_path`.
#[allow(clippy::too_many_arguments)]
pub fn cli_node_release_sign(
    wallet_path: &WalletFile,
    default_binary_path: &Path,
    target_spec: &str,
    version: &str,
    build_number: u64,
    protocol_version: u16,
    required_by_epoch: Option<u64>,
    rollout_window_epochs: u64,
    https_url_hint: &str,
    notes: &str,
) -> io::Result<SignedNodeReleaseSummary> {
    let snapshots = snapshot_release_binaries(target_spec, default_binary_path, https_url_hint)?;
    cli_node_release_sign_verified(
        wallet_path,
        &snapshots,
        version,
        build_number,
        protocol_version,
        required_by_epoch,
        rollout_window_epochs,
        notes,
    )
}

/// In-memory seed variant of [`cli_node_release_sign`] (used by `--from-phrase` without writing
/// any wallet file).
#[allow(clippy::too_many_arguments)]
pub fn cli_node_release_sign_with_seed(
    seed: &[u8; 32],
    default_binary_path: &Path,
    target_spec: &str,
    version: &str,
    build_number: u64,
    protocol_version: u16,
    required_by_epoch: Option<u64>,
    rollout_window_epochs: u64,
    https_url_hint: &str,
    notes: &str,
) -> io::Result<SignedNodeReleaseSummary> {
    let snapshots = snapshot_release_binaries(target_spec, default_binary_path, https_url_hint)?;
    cli_node_release_sign_verified_with_seed(
        seed,
        &snapshots,
        version,
        build_number,
        protocol_version,
        required_by_epoch,
        rollout_window_epochs,
        notes,
    )
}

/// Verifies `binary_path` against `manifest_path` and streams all `32 KiB` chunks + Merkle proofs
/// into `node_addr` so the P2P mesh immediately gossips and seeds the release.
pub fn cli_node_release_seed(
    manifest_path: &Path,
    binary_path: &Path,
    target_override: &str,
    node_addr: SocketAddr,
) -> io::Result<(u64, String, u32, String)> {
    let manifest_text = read_regular_text_capped(manifest_path, MAX_NODE_RELEASE_MANIFEST_BYTES)?;
    let manifest = NodeReleaseManifest::from_manifest_text(&manifest_text).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid XCR_NODE_RELEASE_V1 manifest at {}",
                manifest_path.display()
            ),
        )
    })?;
    let target = if !target_override.trim().is_empty() {
        PlatformTarget::parse(target_override.trim()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown --target '{}'", target_override.trim()),
            )
        })?
    } else if manifest.artifacts.len() == 1 {
        *manifest.artifacts.keys().next().unwrap()
    } else {
        PlatformTarget::current().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "manifest has multiple platforms; specify --target <platform>",
            )
        })?
    };

    let artifact = manifest.artifacts.get(&target).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "manifest build {} has no artifact for {}",
                manifest.build_number,
                target.as_str()
            ),
        )
    })?;

    let bin_bytes = read_regular_file_capped(binary_path, MAX_NODE_RELEASE_BINARY_BYTES)?;
    if !artifact.verify_complete_binary(&bin_bytes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "binary '{}' does not match SHA-256 / Merkle root in manifest for {}",
                binary_path.display(),
                target.as_str()
            ),
        ));
    }

    let tree = BinaryChunkTree::build(&bin_bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "failed building chunk Merkle tree",
        )
    })?;
    let total_chunks = tree.total_chunks();
    let mut last_msg = String::new();

    for idx in 0..total_chunks {
        let start = (idx as usize) * NODE_RELEASE_CHUNK_BYTES;
        let end = (start + NODE_RELEASE_CHUNK_BYTES).min(bin_bytes.len());
        let proof = tree
            .prove(idx)
            .ok_or_else(|| io::Error::other("missing chunk Merkle proof"))?;
        let wire = SeedNodeReleaseChunkWire {
            manifest_text: if idx == 0 {
                manifest_text.clone()
            } else {
                String::new()
            },
            target: target.as_str().to_owned(),
            chunk_index: idx,
            total_chunks,
            chunk_bytes: bin_bytes[start..end].to_vec(),
            merkle_proof: proof,
        };
        let req =
            xcr_wallet::wrap_admin_rpc(node_addr, NodeRpcRequest::SeedNodeReleaseChunk(wire))?;
        match rpc_call(node_addr, &req, SEED_RPC_TIMEOUT)? {
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            } => {
                last_msg = message;
            }
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            } => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("node rejected chunk {idx}/{total_chunks}: {message}"),
                ));
            }
            other => {
                return Err(io::Error::other(format!(
                    "unexpected RPC response on chunk {idx}: {other:?}"
                )));
            }
        }
    }

    Ok((
        manifest.build_number,
        target.as_str().to_owned(),
        total_chunks,
        last_msg,
    ))
}

/// The node identity file a node keeps in its data folder: `XCRNKEY1` and a 32-byte seed.
const NODE_IDENTITY_FILE: &str = "node_identity.bin";
const NODE_KEY_MAGIC: &[u8; 8] = b"XCRNKEY1";

/// Signs a build signal for the release at `manifest_path` with the key this node's shares are
/// authored with: the validator key of the node whose data folder is `node_data_dir`. The
/// miner states that it rebuilt the release from `source_tree_root` with `toolchain_digest`
/// and got exactly the manifest's binaries. Once the release keys retire, an updated version installs
/// only when miners holding 85% of the last 30 days' compute have signalled for it
/// (`docs/UPGRADES.md` §11). Returns the signal and the share author it speaks for.
pub fn cli_node_release_signal(
    node_data_dir: &Path,
    manifest_path: &Path,
    source_tree_root_hex: &str,
    toolchain_digest_hex: &str,
    built_binary: Option<&Path>,
) -> io::Result<(xcr_sdk::ReleaseBuildSignal, xcr_primitives::Address)> {
    let invalid = |m: String| io::Error::new(io::ErrorKind::InvalidInput, m);
    let manifest_text = read_regular_text_capped(manifest_path, MAX_NODE_RELEASE_MANIFEST_BYTES)?;
    let manifest = NodeReleaseManifest::from_manifest_text(&manifest_text).ok_or_else(|| {
        invalid(format!(
            "invalid XCR_NODE_RELEASE_V1 manifest at {}",
            manifest_path.display()
        ))
    })?;
    let hash = |name: &str, hex: &str| {
        xcr_sdk::decode_hex_32(hex.trim())
            .map(xcr_primitives::Hash32)
            .ok_or_else(|| invalid(format!("{name} must be 64 hex characters")))
    };
    let source_tree_root = hash("--source-tree-root", source_tree_root_hex)?;
    let toolchain_digest = hash("--toolchain-digest", toolchain_digest_hex)?;
    if source_tree_root == xcr_primitives::Hash32::ZERO
        || toolchain_digest == xcr_primitives::Hash32::ZERO
    {
        return Err(invalid(
            "a signal has to name the source tree and the toolchain that produced the binary"
                .to_owned(),
        ));
    }
    if let Some(path) = built_binary {
        let bytes = read_regular_file_capped(path, MAX_NODE_RELEASE_BINARY_BYTES)?;
        let target = xcr_sdk::PlatformTarget::current().ok_or_else(|| {
            invalid("this machine has no release target to compare the binary with".to_owned())
        })?;
        let art = manifest.artifacts.get(&target).ok_or_else(|| {
            invalid(format!(
                "the manifest has no binary for {}",
                target.as_str()
            ))
        })?;
        if !art.verify_complete_binary(&bytes) {
            return Err(invalid(format!(
                "{} is not the binary the manifest names for {}",
                path.display(),
                target.as_str()
            )));
        }
    }
    let key_path = node_data_dir.join(NODE_IDENTITY_FILE);
    let mut raw = read_owner_only_file_capped(&key_path, MAX_NODE_IDENTITY_FILE_BYTES)?;
    if raw.len() != 40 || &raw[..8] != NODE_KEY_MAGIC {
        xcr_sdk::wipe_vec(&mut raw);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a node identity file", key_path.display()),
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw[8..40]);
    xcr_sdk::wipe_vec(&mut raw);
    let identity = xcr_crypto::PeerIdentity::from_seed(seed);
    xcr_sdk::wipe_bytes(&mut seed);
    let mut key = identity.validator_keypair_clone();
    let signal = xcr_sdk::ReleaseBuildSignal::sign(
        &mut key,
        manifest.reproducible_build_hash(),
        source_tree_root,
        toolchain_digest,
    )
    .ok_or_else(|| io::Error::other("the node key is not a hybrid key"))?;
    Ok((signal, identity.address()))
}

/// Hands a replacement release policy or a build signal to the node at `node_addr`, which
/// checks it and passes it on to its peers. Returns the node's answer.
pub fn cli_release_document_seed(document_text: &str, node_addr: SocketAddr) -> io::Result<String> {
    let first = document_text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or_default();
    let format = first.strip_prefix("format=").unwrap_or_default();
    if format != xcr_sdk::RELEASE_SIGNAL_FORMAT && format != xcr_sdk::RELEASE_POLICY_ROTATION_FORMAT
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a build signal or a replacement release policy",
        ));
    }
    let wire = SeedNodeReleaseChunkWire {
        manifest_text: document_text.to_owned(),
        target: String::new(),
        chunk_index: 0,
        total_chunks: 0,
        chunk_bytes: Vec::new(),
        merkle_proof: Vec::new(),
    };
    let req = xcr_wallet::wrap_admin_rpc(node_addr, NodeRpcRequest::SeedNodeReleaseChunk(wire))?;
    match rpc_call(node_addr, &req, SEED_RPC_TIMEOUT)? {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => Ok(message),
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        } => Err(io::Error::new(io::ErrorKind::PermissionDenied, message)),
        other => Err(io::Error::other(format!(
            "unexpected RPC response: {other:?}"
        ))),
    }
}

/// Queries `GetNodeUpdateStatus` on `node_addr`.
pub fn cli_node_update_status(node_addr: SocketAddr) -> io::Result<NodeUpdateStatusWire> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetNodeUpdateStatus,
        SEED_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::NodeUpdateStatus(status) => Ok(status),
        other => Err(io::Error::other(format!(
            "unexpected reply to GetNodeUpdateStatus: {other:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_file_capped_enforces_limit_and_allows_normal_binaries() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_node_update_h7_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bin = dir.join("release.bin");
        let payload = vec![0x5Au8; 8_192];
        fs::write(&bin, &payload).unwrap();
        assert_eq!(read_regular_file_capped(&bin, 16_384).unwrap(), payload);

        let err = read_regular_file_capped(&bin, 4_096).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Directories must be refused as non-regular files.
        let dir_err = read_regular_file_capped(&dir, 16_384).unwrap_err();
        assert_eq!(dir_err.kind(), io::ErrorKind::PermissionDenied);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_release_binaries_commits_to_pre_hashed_bytes_even_if_disk_changes() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_node_update_h9_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bin = dir.join("xcr-console");
        let original = vec![0x33u8; 6_000];
        fs::write(&bin, &original).unwrap();
        let expected_sha = xcr_crypto::sha256(&original);

        let snapshots = snapshot_release_binaries("linux-x86_64", &bin, "").unwrap();
        assert_eq!(snapshots[0].sha256, expected_sha);

        // Overwrite and remove original file on disk before signing.
        fs::write(&bin, vec![0x99u8; 6_000]).unwrap();
        fs::remove_file(&bin).unwrap();

        let seed = xcr_sdk::new_master_seed();
        let summary = cli_node_release_sign_verified_with_seed(
            &seed,
            &snapshots,
            "0.7.0.test",
            702,
            2,
            None,
            60,
            "immutable-snapshot",
        )
        .unwrap();
        let art = summary
            .manifest
            .artifacts
            .get(&PlatformTarget::LinuxX86_64)
            .unwrap();
        assert_eq!(art.sha256, expected_sha);
        assert!(art.verify_complete_binary(&original));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_release_signal_rejects_non_owner_only_node_identity_file() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_node_signal_h7_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bin = dir.join("xcr-console");
        fs::write(&bin, vec![0x77u8; 8_192]).unwrap();
        let seed = xcr_sdk::new_master_seed();
        let summary = cli_node_release_sign_with_seed(
            &seed,
            &bin,
            "linux-x86_64",
            "0.7.0.test",
            703,
            2,
            None,
            60,
            "",
            "notes",
        )
        .unwrap();
        let manifest = dir.join("manifest.txt");
        fs::write(&manifest, &summary.manifest_text).unwrap();

        let node_dir = dir.join("node");
        xcr_secrets::create_owner_only_dir(&node_dir).unwrap();
        let mut key_bytes = b"XCRNKEY1".to_vec();
        key_bytes.extend_from_slice(&[0x22u8; 32]);
        let key_path = node_dir.join(NODE_IDENTITY_FILE);
        // Plain fs::write leaves world-readable / inherited permissions -> MUST be refused!
        fs::write(&key_path, &key_bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let root = "11".repeat(32);
        let toolchain = "22".repeat(32);
        let err =
            cli_node_release_signal(&node_dir, &manifest, &root, &toolchain, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Once rewritten owner-only, signing succeeds.
        xcr_secrets::write_owner_only_file(&key_path, &key_bytes).unwrap();
        assert!(cli_node_release_signal(&node_dir, &manifest, &root, &toolchain, None).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}
