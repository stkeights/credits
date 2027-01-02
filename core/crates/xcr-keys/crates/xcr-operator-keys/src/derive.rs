// SPDX-License-Identifier: AGPL-3.0-only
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
//!
//! # Post-Launch Change Impact: `[UPGRADE-ABI-FROZEN]` `[CUSTODY-STORAGE-FROZEN]`
//!
//! Changing Argon2id parameters (`PHRASE_KDF`), `ROOT_SALT`, domain tags, SHA-512 pre-hash, or
//! `search_mark` prevents custodians from regenerating pinned release, rotation, and operator keys.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

pub use xcr_crypto::operator_keys::{derive_authentication, derive_classical, derive_enroll};

#[allow(unused_imports)]
pub use xcr_crypto::operator_keys::{
    OperatorKeys, PHRASE_KDF, derive_authentication_with, derive_classical_with,
    derive_enroll_with, derive_operator_keys as derive, derive_operator_keys_with as derive_with,
    phrase_digest,
};

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::Argon2Params;
    use xcr_secrets::is_current_seed;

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
