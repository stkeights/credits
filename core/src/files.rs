//! Seed files in the formats `xcr-node` and `xcr-cli` already open.

use std::io;
use std::path::Path;

const WALLET_MAGIC: [u8; 8] = *b"XCRSEED1";
const NODE_MAGIC: [u8; 8] = *b"XCRNKEY1";

/// Writes a plain wallet (`XCRSEED1`) or refuses because `path` is already there.
pub fn write_wallet(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    write_new(path, &WALLET_MAGIC, seed)
}

/// Writes a node identity (`XCRNKEY1`) or refuses because `path` is already there.
/// Later commands use this. `launch-key` does not.
#[cfg_attr(not(test), allow(dead_code))]
pub fn write_node_identity(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    write_new(path, &NODE_MAGIC, seed)
}

fn write_new(path: &Path, magic: &[u8; 8], seed: &[u8; 32]) -> io::Result<()> {
    if path.symlink_metadata().is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists and was left as it is", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(40);
    buf.extend_from_slice(magic);
    buf.extend_from_slice(seed);
    let res = xcr_secrets::write_owner_only_file(path, &buf);
    xcr_secrets::wipe_vec(&mut buf);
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
        fs::create_dir_all(&dir).unwrap();
        let wallet = dir.join("account.wallet");
        let seed = [7u8; 32];
        write_wallet(&wallet, &seed).unwrap();
        let raw = fs::read(&wallet).unwrap();
        assert_eq!(&raw[..8], b"XCRSEED1");
        assert_eq!(&raw[8..], &seed);
        assert!(write_wallet(&wallet, &seed).is_err());
        let node = dir.join("node_identity.bin");
        write_node_identity(&node, &seed).unwrap();
        assert_eq!(&fs::read(&node).unwrap()[..8], b"XCRNKEY1");
        let _ = fs::remove_dir_all(&dir);
    }
}
