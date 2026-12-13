// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Sam Keightley and Credits (XCR) Contributors

//! One remembered phrase becomes the operator's keys.
//!
//! The phrase is hashed with SHA-512. Those 64 bytes, not the phrase and not the hex of the
//! hash, are the Argon2id password (RFC 9106's second recommendation: 64 MiB, 3 passes).
//! Hashing does not add secrecy: a guessable phrase is still guessable, because a guess is
//! hashed the same way.
//! `launch-key` derives both public halves of the launch key from that root.
//! `enroll-key` derives the public key Sam gives someone while they make their own key.
//! `authentication-key` derives that person's key from their phrase and that public key.
//! The other domains (release member, SSH, node identity, node wallet, account) stay here
//! for later commands.
//!
//! Each master seed is searched until it carries the version mark Credits uses to tell a current
//! seed from a guessable one made by an earlier build. The mark lets `xcr-node` and `xcr-cli`
//! accept the file. It does not mean the seed was drawn from the operating system: anyone who
//! knows the phrase can rebuild it. The phrase is the secret.

use xcr_crypto::{Argon2Params, argon2id, domain_hash};
use xcr_secrets::{ZeroizingSeed, is_current_seed, wipe_bytes};

use crate::phrase::accepted_phrase;
use crate::sha512::sha512;
use crate::ssh_ed25519;

/// Argon2id cost for a real phrase. Tests use a smaller cost through [`derive_with`].
pub const PHRASE_KDF: Argon2Params = Argon2Params {
    m_kib: 64 * 1024,
    t: 3,
    p: 1,
};

const ROOT_SALT: &[u8] = b"XCR.KEYS.V1";
const SSH_SEED: &str = "XCR.KEYS.SSH_SEED.V1";
const CANDIDATE: &str = "XCR.KEYS.CANDIDATE.V1";

/// The public SSH key, and the master seeds the node and `xcr-cli` already know how to use.
/// Later commands use this. `launch-key` does not.
#[cfg_attr(not(test), allow(dead_code))]
pub struct OperatorKeys {
    /// The raw public key. Tests compare it; the command prints `ssh_line` instead.
    #[cfg_attr(not(test), allow(dead_code))]
    pub ssh_public: [u8; 32],
    pub ssh_line: String,
    pub ssh_fingerprint: String,
    release: ZeroizingSeed,
    classical: ZeroizingSeed,
    node: ZeroizingSeed,
    node_wallet: ZeroizingSeed,
    account: ZeroizingSeed,
}

#[cfg_attr(not(test), allow(dead_code))]
impl OperatorKeys {
    pub fn release(&self) -> &[u8; 32] {
        self.release.as_bytes()
    }
    pub fn classical(&self) -> &[u8; 32] {
        self.classical.as_bytes()
    }
    pub fn node(&self) -> &[u8; 32] {
        self.node.as_bytes()
    }
    pub fn node_wallet(&self) -> &[u8; 32] {
        self.node_wallet.as_bytes()
    }
    pub fn account(&self) -> &[u8; 32] {
        self.account.as_bytes()
    }
}

/// Keys for `phrase` at the production cost. Later commands use this. `launch-key` does not.
#[allow(dead_code)]
pub fn derive(phrase: &str) -> Result<OperatorKeys, &'static str> {
    derive_with(phrase, PHRASE_KDF)
}

/// The pinned authentication key for `phrase` at the production cost.
pub fn derive_classical(phrase: &str) -> Result<ZeroizingSeed, &'static str> {
    derive_classical_with(phrase, PHRASE_KDF)
}

/// The pinned authentication key for `phrase` at `cost`. `cost` is the production parameters
/// except in tests.
pub fn derive_classical_with(raw: &str, cost: Argon2Params) -> Result<ZeroizingSeed, &'static str> {
    let mut root = stretch(raw, cost)?;
    let seed = marked(&root, "XCR.KEYS.CLASSICAL.V1");
    wipe_bytes(&mut root);
    Ok(seed)
}

/// The public key Sam gives a keyholder, from the same phrase as the launch key.
pub fn derive_enroll(phrase: &str) -> Result<ZeroizingSeed, &'static str> {
    derive_enroll_with(phrase, PHRASE_KDF)
}

/// The enrollment seed for `phrase` at `cost`. `cost` is the production parameters except in tests.
pub fn derive_enroll_with(raw: &str, cost: Argon2Params) -> Result<ZeroizingSeed, &'static str> {
    let mut root = stretch(raw, cost)?;
    let seed = marked(&root, "XCR.KEYS.ENROLL.V1");
    wipe_bytes(&mut root);
    Ok(seed)
}

/// A keyholder's authentication key. `public_key` is the 33-byte key from `enroll-key`.
pub fn derive_authentication(
    phrase: &str,
    public_key: &[u8],
) -> Result<ZeroizingSeed, &'static str> {
    derive_authentication_with(phrase, public_key, PHRASE_KDF)
}

/// A keyholder's seed at `cost`. The public key is part of the derivation, so a different
/// public key makes a different authentication key.
pub fn derive_authentication_with(
    raw: &str,
    public_key: &[u8],
    cost: Argon2Params,
) -> Result<ZeroizingSeed, &'static str> {
    let mut root = stretch(raw, cost)?;
    let seed = marked_with(&root, "XCR.KEYS.AUTHENTICATION.V1", public_key);
    wipe_bytes(&mut root);
    Ok(seed)
}

/// SHA-512 of the phrase the operator typed. These 64 bytes are the Argon2id password.
pub fn phrase_digest(phrase: &str) -> [u8; 64] {
    sha512(phrase.as_bytes())
}

/// Keys for `phrase` at `cost`. `cost` is the production parameters except in tests.
#[cfg_attr(not(test), allow(dead_code))]
pub fn derive_with(raw: &str, cost: Argon2Params) -> Result<OperatorKeys, &'static str> {
    let mut root = stretch(raw, cost)?;
    let mut ssh_seed = domain_hash(SSH_SEED, &[&root]).0;
    let ssh_public = ssh_ed25519::public_key(&ssh_seed);
    wipe_bytes(&mut ssh_seed);
    let keys = OperatorKeys {
        ssh_line: ssh_ed25519::public_line(&ssh_public),
        ssh_fingerprint: ssh_ed25519::fingerprint(&ssh_public),
        ssh_public,
        release: marked(&root, "XCR.KEYS.RELEASE.V1"),
        classical: marked(&root, "XCR.KEYS.CLASSICAL.V1"),
        node: marked(&root, "XCR.KEYS.NODE.V1"),
        // The domain tags stay fixed. Renaming them would derive different seeds from the same phrase.
        node_wallet: marked(&root, "XCR.KEYS.MINER.V1"),
        account: marked(&root, "XCR.KEYS.WALLET.V1"),
    };
    wipe_bytes(&mut root);
    Ok(keys)
}

fn stretch(raw: &str, cost: Argon2Params) -> Result<[u8; 64], &'static str> {
    let phrase = accepted_phrase(raw)?;
    let mut password = phrase_digest(phrase.as_str());
    let root = argon2id::<64>(cost, &password, ROOT_SALT).unwrap_or_else(|e| {
        panic!("the phrase KDF is called with fixed parameters: {e}");
    });
    wipe_bytes(&mut password);
    Ok(root)
}

fn marked(root: &[u8], domain: &str) -> ZeroizingSeed {
    let base = domain_hash(domain, &[root]).0;
    search_mark(base)
}

fn marked_with(root: &[u8], domain: &str, extra: &[u8]) -> ZeroizingSeed {
    let base = domain_hash(domain, &[root, extra]).0;
    search_mark(base)
}

fn search_mark(mut base: [u8; 32]) -> ZeroizingSeed {
    for counter in 0u64..(1 << 20) {
        let mut candidate = domain_hash(CANDIDATE, &[&base, &counter.to_le_bytes()]).0;
        if is_current_seed(&candidate) {
            let seed = ZeroizingSeed::new(candidate);
            wipe_bytes(&mut candidate);
            wipe_bytes(&mut base);
            return seed;
        }
        wipe_bytes(&mut candidate);
    }
    wipe_bytes(&mut base);
    panic!("no version mark in 2^20 candidates");
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Argon2Params = Argon2Params {
        m_kib: 32,
        t: 1,
        p: 1,
    };

    #[test]
    fn the_same_phrase_rebuilds_the_same_keys_and_a_different_phrase_does_not() {
        let phrase = "correct horse battery staple";
        let a = derive_with(phrase, FAST).unwrap();
        let b = derive_with(phrase, FAST).unwrap();
        assert_eq!(a.ssh_line, b.ssh_line);
        assert_eq!(a.ssh_fingerprint, b.ssh_fingerprint);
        assert_eq!(a.release(), b.release());
        assert_eq!(a.node(), b.node());
        let other = derive_with("correct horse battery saddles", FAST).unwrap();
        assert_ne!(a.ssh_public, other.ssh_public);
        assert_ne!(a.release(), other.release());
    }

    #[test]
    fn the_launch_seed_is_the_classical_seed_and_not_the_member_seed() {
        let phrase = "correct horse battery staple";
        let keys = derive_with(phrase, FAST).unwrap();
        let launch = derive_classical_with(phrase, FAST).unwrap();
        assert_eq!(launch.as_bytes(), keys.classical());
        assert_ne!(launch.as_bytes(), keys.release());
    }

    #[test]
    fn the_enroll_seed_is_a_different_key_from_the_launch_seed() {
        let phrase = "correct horse battery staple";
        let enroll = derive_enroll_with(phrase, FAST).unwrap();
        let launch = derive_classical_with(phrase, FAST).unwrap();
        assert_ne!(enroll.as_bytes(), launch.as_bytes());
        assert_eq!(
            enroll.as_bytes(),
            derive_enroll_with(phrase, FAST).unwrap().as_bytes()
        );
    }

    #[test]
    fn the_authentication_seed_follows_the_public_key() {
        let phrase = "correct horse battery staple";
        let left = derive_authentication_with(phrase, &[0x04; 33], FAST).unwrap();
        let right = derive_authentication_with(phrase, &[0x14; 33], FAST).unwrap();
        let again = derive_authentication_with(phrase, &[0x04; 33], FAST).unwrap();
        assert_eq!(left.as_bytes(), again.as_bytes());
        assert_ne!(left.as_bytes(), right.as_bytes());
        assert_ne!(
            left.as_bytes(),
            derive_classical_with(phrase, FAST).unwrap().as_bytes()
        );
        assert_ne!(
            left.as_bytes(),
            derive_enroll_with(phrase, FAST).unwrap().as_bytes()
        );
    }

    #[test]
    fn each_job_has_its_own_marked_seed() {
        let keys = derive_with("correct horse battery staple", FAST).unwrap();
        let seeds = [
            keys.release(),
            keys.classical(),
            keys.node(),
            keys.node_wallet(),
            keys.account(),
        ];
        for seed in seeds {
            assert!(is_current_seed(seed));
        }
        for (i, left) in seeds.iter().enumerate() {
            for right in seeds.iter().skip(i + 1) {
                assert_ne!(left, right);
            }
        }
        assert!(keys.ssh_line.starts_with("ssh-ed25519 "));
    }

    #[test]
    fn the_argon2_password_is_the_sha512_of_the_phrase() {
        // FIPS 180-4 SHA-512("abc"). The hash is of the phrase itself, not of its hex.
        let digest = phrase_digest("abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn internal_whitespace_runs_derive_identical_keys() {
        let a = derive_classical_with("correct horse battery staple", FAST).unwrap();
        let b = derive_classical_with("  correct   horse\u{00a0}battery  staple  ", FAST).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn production_cost_is_the_rfc9106_second_recommendation() {
        assert_eq!(PHRASE_KDF.m_kib, 64 * 1024);
        assert_eq!(PHRASE_KDF.t, 3);
        assert_eq!(PHRASE_KDF.p, 1);
    }
}
