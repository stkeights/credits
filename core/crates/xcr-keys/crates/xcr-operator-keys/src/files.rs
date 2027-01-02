// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Sam Keightley and Credits (XCR) Contributors

//! Seed files in the formats `xcr-node` and `xcr-cli` already open.
//!
//! # Post-Launch Change Impact: `[UPGRADE-ABI-FROZEN]` `[CUSTODY-STORAGE-FROZEN]`
//!
//! Changing `XCRSEED1` / `XCRNKEY1` seed-file magics or byte layout breaks custodian key recovery
//! and interoperability with `xcr-node`, `xcr-cli`, and pinned release/rotation tooling.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use xcr_crypto::operator_keys::{SEED_FILE_LEN, encode_node_key_bytes, encode_wallet_seed_bytes};

/// Writes a plain wallet (`XCRSEED1`) or refuses because `path` is already there.
#[cfg_attr(not(test), allow(dead_code))]
pub fn write_wallet(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    write_new(path, encode_wallet_seed_bytes(seed))
}

/// Writes a node identity (`XCRNKEY1`) or refuses because `path` is already there.
/// Later commands use this. `launch-key` does not.
#[cfg_attr(not(test), allow(dead_code))]
pub fn write_node_identity(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    write_new(path, encode_node_key_bytes(seed))
}

/// Flushes parent directory metadata on Unix so a newly published `hard_link` or `create_new`
/// entry survives sudden power loss.
#[cfg(unix)]
fn sync_parent_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Atomically creates `path` with owner-only permissions and never overwrites an existing file
/// or follows a symlink (eliminating the check-then-write TOCTOU window).
fn write_new(path: &Path, mut buf: [u8; SEED_FILE_LEN]) -> io::Result<()> {
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    xcr_secrets::create_owner_only_dir(dir)?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;

    let mut nonce = [0u8; 8];
    xcr_crypto::os_random_fill(&mut nonce);
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{:016x}.tmp", u64::from_le_bytes(nonce)));
    let tmp = dir.join(tmp_name);

    let res = (|| -> io::Result<()> {
        let mut f = xcr_secrets::create_new_owner_only_file(&tmp)?;
        let stage = (|| -> io::Result<()> {
            f.write_all(&buf)?;
            f.sync_all()
        })();
        drop(f);
        if let Err(e) = stage {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }

        // `hard_link` atomically refuses to overwrite an existing file or symlink (EEXIST /
        // ERROR_ALREADY_EXISTS) while publishing a fully synced file in one step.
        match fs::hard_link(&tmp, path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
                sync_parent_dir(dir)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp);
                Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} already exists and was left as it is", path.display()),
                ))
            }
            Err(_) => {
                // Filesystems without hard links (e.g., FAT32 USB media) still fall back to
                // `create_new` (`O_CREAT | O_EXCL` / `CREATE_NEW`), which atomically rejects
                // existing files and symlinks without following them.
                let _ = fs::remove_file(&tmp);
                let mut direct = xcr_secrets::create_new_owner_only_file(path).map_err(|err| {
                    if err.kind() == io::ErrorKind::AlreadyExists {
                        io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!("{} already exists and was left as it is", path.display()),
                        )
                    } else {
                        err
                    }
                })?;
                if let Err(err) = direct.write_all(&buf).and_then(|()| direct.sync_all()) {
                    drop(direct);
                    let _ = fs::remove_file(path);
                    return Err(err);
                }
                drop(direct);
                sync_parent_dir(dir)
            }
        }
    })();

    xcr_secrets::wipe_bytes(&mut buf);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn a_new_file_holds_the_seed_and_a_second_write_is_refused() {
        let dir = std::env::temp_dir().join(format!("xcr-keys-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wallet = dir.join("account.wallet");
        let seed = [7u8; 32];
        write_wallet(&wallet, &seed).unwrap();
        assert!(xcr_secrets::is_owner_only(&dir));
        assert!(xcr_secrets::is_owner_only(&wallet));
        let raw = fs::read(&wallet).unwrap();
        assert_eq!(&raw[..8], b"XCRSEED1");
        assert_eq!(&raw[8..], &seed);
        let err = write_wallet(&wallet, &[9u8; 32]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            &fs::read(&wallet).unwrap()[8..],
            &seed,
            "existing wallet must remain untouched"
        );
        let node = dir.join("node_identity.bin");
        write_node_identity(&node, &seed).unwrap();
        assert_eq!(&fs::read(&node).unwrap()[..8], b"XCRNKEY1");
        let _ = fs::remove_dir_all(&dir);
    }
}
