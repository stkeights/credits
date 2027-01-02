// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Sam Keightley and Credits (XCR) Contributors

//! An OpenSSH Ed25519 public key from a 32-byte seed (RFC 8032).
//!
//! The private seed is never written. The public key is the value that can be copied onto a
//! public record or into `authorized_keys`.
//!
//! # Post-Launch Change Impact: `[UPGRADE-ABI-FROZEN]` `[CUSTODY-STORAGE-FROZEN]`
//!
//! Changing RFC 8032 Ed25519 scalar clamping, `wire_blob` encoding, or OpenSSH line/fingerprint
//! formatting prevents custodians from regenerating pinned release and rotation keys.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

#[cfg_attr(not(test), allow(unused_imports))]
pub use xcr_crypto::operator_keys::{
    ed25519_public_key_from_seed as public_key, ssh_ed25519_fingerprint as fingerprint,
    ssh_ed25519_public_line as public_line,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8032 §7.1 test 1. The public key is what OpenSSH derives from this seed.
    #[test]
    fn rfc8032_test_1_public_key() {
        let seed: [u8; 32] =
            unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        let expect: [u8; 32] =
            unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .try_into()
                .unwrap();
        assert_eq!(public_key(&seed), expect);
        let line = public_line(&expect);
        assert!(line.starts_with("ssh-ed25519 "));
        assert!(!line.contains('\n'));
        assert!(fingerprint(&expect).starts_with("SHA256:"));
    }
}
