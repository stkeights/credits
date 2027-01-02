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

//! In-memory launch-key derivation from the operator's remembered passphrase (`--from-phrase`),
//! delegating 100% to `xcr-protocol`'s canonical [`xcr_crypto::operator_keys`] (`BI-H04`) without
//! writing any wallet file to disk.
//!
//! Derivation (single source of truth in `xcr_crypto::operator_keys`):
//! 1. Canonicalize & validate the phrase (`xcr_crypto::operator_keys::accepted_phrase`).
//! 2. Hash UTF-8 bytes with FIPS 180-4 SHA-512 (`xcr_crypto::sha512`).
//! 3. Stretch with Argon2id (`64 MiB`, `t = 3`, `p = 1`) and `OPERATOR_ROOT_SALT = b"XCR.KEYS.V1"`.
//! 4. Derive `base = domain_hash(OPERATOR_CLASSICAL_DOMAIN, &[&root]).0` and search for the first
//!    version-marked candidate satisfying `is_current_seed`.

use xcr_crypto::Argon2Params;
pub use xcr_crypto::operator_keys::accepted_phrase;
pub use xcr_crypto::sha512;
use xcr_sdk::ZeroizingSeed;

/// Production Argon2id parameters delegated to [`xcr_crypto::operator_keys::PHRASE_KDF`].
pub const OPERATOR_PHRASE_KDF: Argon2Params = xcr_crypto::operator_keys::PHRASE_KDF;

/// Derives the launch release-signing seed in memory from the operator's phrase at the
/// production KDF cost (`64 MiB`, `t = 3`, `p = 1`, `ROOT_SALT = b"XCR.KEYS.V1"`),
/// delegating directly to [`xcr_crypto::operator_keys::derive_classical`].
pub fn derive_launch_signing_seed(raw: &str) -> Result<ZeroizingSeed, &'static str> {
    xcr_crypto::operator_keys::derive_classical(raw)
}

/// Same as [`derive_launch_signing_seed`] with an explicit Argon2id cost (for tests),
/// delegating directly to [`xcr_crypto::operator_keys::derive_classical_with`].
pub fn derive_launch_signing_seed_with(
    raw: &str,
    cost: Argon2Params,
) -> Result<ZeroizingSeed, &'static str> {
    xcr_crypto::operator_keys::derive_classical_with(raw, cost)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{argon2id, domain_hash};
    use xcr_sdk::{ReleaseAuthority, is_current_seed};

    const FAST: Argon2Params = Argon2Params {
        m_kib: 32,
        t: 1,
        p: 1,
    };

    #[test]
    fn sha512_matches_fips_180_4_vector() {
        let digest = sha512(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn launch_phrase_derives_identical_classical_and_quantum_safe_keys_to_xcr_operator_keys() {
        // Exact reference derivation from `xcr-operator-keys/src/derive.rs` (`derive_classical_with`)
        // followed by `ReleaseAuthority::single_signer(seed.as_bytes())` (`xcr-operator-keys/src/lib.rs`).
        let phrase = "correct horse battery staple";
        let seed = derive_launch_signing_seed_with(phrase, FAST).unwrap();
        assert!(is_current_seed(seed.as_bytes()));
        assert_eq!(OPERATOR_PHRASE_KDF, xcr_crypto::operator_keys::PHRASE_KDF);
        assert_eq!(
            seed.as_bytes(),
            xcr_crypto::operator_keys::derive_classical_with(phrase, FAST)
                .unwrap()
                .as_bytes()
        );

        // Whitespace normalization matches `xcr-operator-keys/src/phrase.rs`.
        let seed_ws =
            derive_launch_signing_seed_with("  correct   horse\u{00a0}battery  staple  ", FAST)
                .unwrap();
        assert_eq!(seed.as_bytes(), seed_ws.as_bytes());

        // Independently recompute `xcr-operator-keys` launch-key reference step-by-step:
        let pw = sha512(phrase.as_bytes());
        let root = argon2id::<64>(FAST, &pw, b"XCR.KEYS.V1").unwrap();
        let base = domain_hash("XCR.KEYS.CLASSICAL.V1", &[&root]).0;
        let expected_seed = (0u64..(1 << 20))
            .map(|c| domain_hash("XCR.KEYS.CANDIDATE.V1", &[&base, &c.to_le_bytes()]).0)
            .find(is_current_seed)
            .unwrap();
        assert_eq!(seed.as_bytes(), &expected_seed);

        let derived_auth = ReleaseAuthority::single_signer(seed.as_bytes());
        let expected_auth = ReleaseAuthority::single_signer(&expected_seed);
        assert_eq!(
            derived_auth.classical_pubkey_hex(),
            expected_auth.classical_pubkey_hex()
        );
        assert_eq!(
            derived_auth.authority_key_hex(),
            expected_auth.authority_key_hex()
        );
        assert_eq!(derived_auth, expected_auth);

        // Verify that in-memory signing with the derived seed produces manifests that verify under
        // `expected_auth` without writing any wallet file to disk.
        let dir = std::env::temp_dir().join(format!("xcr_phrase_sign_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bin_path = dir.join("app.bin");
        let bin_bytes = vec![0x42u8; 8192];
        std::fs::write(&bin_path, &bin_bytes).unwrap();

        let (pk_hex, desktop_txt) = crate::cli_release_sign_manifest_with_seed(
            seed.as_bytes(),
            &bin_path,
            &crate::ReleaseDetails {
                version: "0.5.9.test",
                build_number: 500,
                download_url: "https://releases.example/app.bin",
                notes: "from-phrase test",
                protocol: xcr_sdk::ReleaseProtocol {
                    protocol_version: 1,
                    required_by_epoch: None,
                },
                artifacts: &[],
            },
            None,
        )
        .unwrap();
        assert_eq!(pk_hex, expected_auth.classical_pubkey_hex());
        let parsed_desktop =
            xcr_sdk::DesktopUpdateManifest::from_manifest_text(&desktop_txt).unwrap();
        assert!(parsed_desktop.verify_downloaded_binary(&expected_auth, &bin_bytes));

        let node_summary = crate::node_update_cli::cli_node_release_sign_with_seed(
            seed.as_bytes(),
            &bin_path,
            "linux-x86_64",
            "0.5.9.test",
            500,
            1,
            None,
            1_440,
            "https://releases.example/node",
            "node from-phrase test",
        )
        .unwrap();
        assert_eq!(
            node_summary.classical_pubkey_hex,
            expected_auth.classical_pubkey_hex()
        );
        assert_eq!(
            node_summary.authority_key_hex,
            expected_auth.authority_key_hex()
        );
        assert!(node_summary.manifest.verify_signatures(&expected_auth));

        let archive_txt = crate::cli_release_archives_sign_with_seed(
            seed.as_bytes(),
            "v0.5.9",
            "beta",
            &[("linux-x86_64", bin_path.as_path())],
            None,
        )
        .unwrap();
        let parsed_arch =
            xcr_sdk::ReleaseArchiveManifest::from_manifest_text(&archive_txt).unwrap();
        assert!(parsed_arch.verify(&expected_auth));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
