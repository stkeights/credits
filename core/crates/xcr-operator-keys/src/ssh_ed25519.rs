// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Sam Keightley and Credits (XCR) Contributors

//! An OpenSSH Ed25519 public key from a 32-byte seed (RFC 8032).
//!
//! The private seed is never written. The public key is the value that can be copied onto a
//! public record or into `authorized_keys`.

use xcr_crypto::{EdwardsPoint, Scalar};

use crate::sha512::sha512;

/// The 32-byte Ed25519 public key for `seed`.
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    let mut digest = sha512(seed);
    let mut scalar_bytes = [0u8; 32];
    scalar_bytes.copy_from_slice(&digest[..32]);
    xcr_secrets::wipe_bytes(&mut digest);
    scalar_bytes[0] &= 248;
    scalar_bytes[31] &= 63;
    scalar_bytes[31] |= 64;
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&scalar_bytes);
    xcr_secrets::wipe_bytes(&mut scalar_bytes);
    let scalar = Scalar::from_bytes_mod_order_wide(&wide);
    xcr_secrets::wipe_bytes(&mut wide);
    EdwardsPoint::mul_basepoint_ct(&scalar).to_bytes()
}

/// `ssh-ed25519 AAAA...` for `public_key`.
pub fn public_line(public_key: &[u8; 32]) -> String {
    let blob = wire_blob(public_key);
    format!("ssh-ed25519 {}", base64(&blob))
}

/// OpenSSH's `SHA256:` fingerprint of the public key.
pub fn fingerprint(public_key: &[u8; 32]) -> String {
    let digest = xcr_crypto::sha256(&wire_blob(public_key));
    format!("SHA256:{}", base64_unpadded(&digest))
}

fn wire_blob(public_key: &[u8; 32]) -> Vec<u8> {
    let kind = b"ssh-ed25519";
    let mut blob = Vec::with_capacity(4 + kind.len() + 4 + 32);
    blob.extend_from_slice(&(kind.len() as u32).to_be_bytes());
    blob.extend_from_slice(kind);
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(public_key);
    blob
}

fn base64(bytes: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n =
            (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8) | u32::from(bytes[i + 2]);
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push(ALPHA[((n >> 6) & 63) as usize] as char);
        out.push(ALPHA[(n & 63) as usize] as char);
        i += 3;
    }
    let rest = bytes.len() - i;
    if rest == 1 {
        let n = u32::from(bytes[i]) << 16;
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rest == 2 {
        let n = (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8);
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push(ALPHA[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

fn base64_unpadded(bytes: &[u8]) -> String {
    let mut s = base64(bytes);
    while s.ends_with('=') {
        s.pop();
    }
    s
}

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
