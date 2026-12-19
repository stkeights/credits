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

//! The signed list of a release's download archives (`XCR_ARCHIVES_V1`).
//!
//! Frozen pure logic lives in `xcr_wire_protocol::release_wire`; this module re-exports it for
//! `xcr-core` callers.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Canonical `XCR_ARCHIVES_V1` text format and dual-signature fields
//!   are checked by `xcr-release-verify` and install scripts; altering serialization breaks installer verification.

pub use xcr_wire_protocol::release_wire::{
    ARCHIVE_MANIFEST_FORMAT, ArchiveCheckError, ArchiveExpectation, MAX_ARCHIVE_NAME_BYTES,
    MAX_RELEASE_ARCHIVES, ReleaseArchive, ReleaseArchiveManifest, is_valid_version_tag,
    release_tag_at_least,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop_update::derive_release_signing_keypair;
    use crate::release_authority::ReleaseAuthority;
    use xcr_codec::hex::hex_encode;
    use xcr_crypto::{Keypair, MultisigPolicy, SignatureScheme, sha256};

    const SEED: [u8; 32] = [7; 32];

    fn archive_bytes(target: &str) -> Vec<u8> {
        format!("archive bytes for {target}").into_bytes()
    }

    fn unsigned() -> ReleaseArchiveManifest {
        let archives = ["windows-x86_64", "linux-x86_64", "node-linux-aarch64"]
            .into_iter()
            .map(|t| ReleaseArchive {
                target: t.to_owned(),
                file_name: format!("credits-v0.5.6-testnet-{t}.tar.gz"),
                sha256: sha256(&archive_bytes(t)),
            })
            .collect();
        ReleaseArchiveManifest::new("v0.5.6-testnet", "testnet", archives).unwrap()
    }

    fn signed() -> (ReleaseArchiveManifest, ReleaseAuthority) {
        let mut m = unsigned();
        let authority = m.sign_single(&SEED);
        (m, authority)
    }

    fn expect<'a>(target: &'a str) -> ArchiveExpectation<'a> {
        ArchiveExpectation {
            target,
            channel: Some("testnet"),
            tag: None,
            min_tag: None,
        }
    }

    /// Flips one bit in the Schnorr half (`schnorr = true`) or the ML-DSA-65 half of an encoded
    /// single-signer hybrid signature (`[scheme][Schnorr 64][ML-DSA-65 3,309][flag][bundle]`).
    fn break_half(sig: &mut [u8], schnorr: bool) {
        sig[if schnorr { 1 + 33 } else { 1 + 64 + 7 }] ^= 1;
    }

    /// The archive manifest needs the classical signature AND both halves of the quantum-safe
    /// hybrid signature.
    #[test]
    fn an_archive_manifest_needs_the_classical_signature_and_both_hybrid_halves() {
        let (m, authority) = signed();
        assert!(m.verify(&authority));
        for schnorr in [true, false] {
            let mut broken = m.clone();
            break_half(broken.authority_sig.as_mut().unwrap(), schnorr);
            assert!(
                !broken.verify(&authority),
                "hybrid schnorr broken: {schnorr}"
            );
        }
        let mut broken = m.clone();
        broken.classical_sig.as_mut().unwrap()[33] ^= 1;
        assert!(!broken.verify(&authority), "classical broken");
    }

    #[test]
    fn a_signed_manifest_round_trips_and_lets_each_archive_through() {
        let (m, authority) = signed();
        let text = m.to_manifest_text();
        let parsed = ReleaseArchiveManifest::from_manifest_text(&text).unwrap();
        assert_eq!(parsed, m);
        assert!(parsed.verify(&authority));
        for t in ["windows-x86_64", "linux-x86_64", "node-linux-aarch64"] {
            let a = parsed
                .check_archive(&authority, &expect(t), &archive_bytes(t))
                .unwrap();
            assert_eq!(a.file_name, format!("credits-v0.5.6-testnet-{t}.tar.gz"));
        }
        // Sorted by target, whatever order they were given in.
        let targets: Vec<&str> = m.archives().iter().map(|a| a.target.as_str()).collect();
        assert_eq!(
            targets,
            ["linux-x86_64", "node-linux-aarch64", "windows-x86_64"]
        );
    }

    #[test]
    fn a_tampered_archive_is_refused() {
        let (m, authority) = signed();
        let mut bytes = archive_bytes("linux-x86_64");
        bytes.push(0);
        assert_eq!(
            m.check_archive(&authority, &expect("linux-x86_64"), &bytes),
            Err(ArchiveCheckError::DigestMismatch)
        );
        // Another target's archive is not this one.
        assert_eq!(
            m.check_archive(
                &authority,
                &expect("linux-x86_64"),
                &archive_bytes("windows-x86_64")
            ),
            Err(ArchiveCheckError::DigestMismatch)
        );
    }

    #[test]
    fn every_tampered_field_breaks_the_signatures() {
        let (m, authority) = signed();
        let text = m.to_manifest_text();
        let linux_sha = hex_encode(&sha256(&archive_bytes("linux-x86_64")));
        let edits = [
            ("tag=v0.5.6-testnet", "tag=v0.5.7-testnet"),
            ("channel=testnet", "channel=mainnet"),
            (
                "credits-v0.5.6-testnet-linux-x86_64.tar.gz",
                "credits-v0.5.6-testnet-linux-x86_64.tar.gzz",
            ),
            ("archive=linux-x86_64 ", "archive=linux-aarch64 "),
            (linux_sha.as_str(), &"ab".repeat(32)),
        ];
        for (from, to) in edits {
            let tampered = text.replacen(from, to, 1);
            assert_ne!(tampered, text, "{from}");
            let parsed = ReleaseArchiveManifest::from_manifest_text(&tampered).unwrap();
            assert!(!parsed.verify(&authority), "{from} -> {to}");
            assert_eq!(
                parsed.check_listing(
                    &authority,
                    &ArchiveExpectation {
                        target: "windows-x86_64",
                        channel: None,
                        tag: None,
                        min_tag: None,
                    }
                ),
                Err(ArchiveCheckError::BadSignature)
            );
        }
        // Adding an archive the authority never signed.
        let added = text.replacen(
            "classical_sig=",
            &format!("archive=zz-evil evil.tar.gz {linux_sha}\nclassical_sig="),
            1,
        );
        let parsed = ReleaseArchiveManifest::from_manifest_text(&added).unwrap();
        assert!(!parsed.verify(&authority));
        // Dropping one.
        let dropped: String = text
            .lines()
            .filter(|l| !l.starts_with("archive=node-linux-aarch64"))
            .map(|l| format!("{l}\n"))
            .collect();
        let parsed = ReleaseArchiveManifest::from_manifest_text(&dropped).unwrap();
        assert!(!parsed.verify(&authority));
    }

    #[test]
    fn a_wrong_authority_is_refused() {
        let (m, _) = signed();
        let other = ReleaseAuthority::single_signer(&[8; 32]);
        assert_eq!(
            m.check_archive(
                &other,
                &expect("linux-x86_64"),
                &archive_bytes("linux-x86_64")
            ),
            Err(ArchiveCheckError::BadSignature)
        );
        // Re-signed by another key: refused under the real one.
        let mut forged = unsigned();
        forged.sign_single(&[8; 32]);
        let (_, authority) = signed();
        assert!(!forged.verify(&authority));
        // The classical half of the real key with someone else's quantum-safe half.
        let mut mixed = unsigned();
        mixed.sign_single(&[8; 32]);
        mixed.classical_sig = signed().0.classical_sig;
        assert!(!mixed.verify(&authority));
        // The quantum-safe half alone, or the classical half alone, is not enough.
        let (mut no_classical, _) = signed();
        no_classical.classical_sig = None;
        assert!(!no_classical.verify(&authority));
        let mut classical_only = unsigned();
        classical_only.sign_classical(&SEED);
        assert!(!classical_only.verify(&authority));
        // The official authority (a placeholder until it is pinned) did not sign this.
        assert!(!signed().0.verify(&ReleaseAuthority::official()));
    }

    #[test]
    fn a_wrong_target_channel_or_tag_is_refused() {
        let (m, authority) = signed();
        let bytes = archive_bytes("linux-x86_64");
        let refused = |e: ArchiveExpectation<'_>| m.check_archive(&authority, &e, &bytes);
        assert_eq!(
            refused(expect("linux-aarch64")),
            Err(ArchiveCheckError::NoSuchTarget)
        );
        assert_eq!(
            refused(ArchiveExpectation {
                target: "linux-x86_64",
                channel: Some("mainnet"),
                tag: None,
                min_tag: None,
            }),
            Err(ArchiveCheckError::WrongChannel)
        );
        assert_eq!(
            refused(ArchiveExpectation {
                target: "linux-x86_64",
                channel: None,
                tag: Some("v0.5.5-testnet"),
                min_tag: None,
            }),
            Err(ArchiveCheckError::WrongTag)
        );
        assert_eq!(
            refused(ArchiveExpectation {
                target: "linux-x86_64",
                channel: Some("testnet"),
                tag: None,
                min_tag: Some("v0.5.7-testnet"),
            }),
            Err(ArchiveCheckError::TagTooOld)
        );
        assert_eq!(
            refused(ArchiveExpectation {
                target: "linux-x86_64",
                channel: Some("testnet"),
                tag: None,
                min_tag: Some("v0.5.10-testnet"),
            }),
            Err(ArchiveCheckError::TagTooOld)
        );
        assert!(
            refused(ArchiveExpectation {
                target: "linux-x86_64",
                channel: Some("testnet"),
                tag: Some("v0.5.6-testnet"),
                min_tag: Some("v0.5.6-testnet"),
            })
            .is_ok()
        );
        assert!(release_tag_at_least("v0.5.10-testnet", "v0.5.6-testnet"));
        assert!(!release_tag_at_least("v0.5.6-testnet", "v0.5.10-testnet"));
        assert!(!release_tag_at_least("v1.0.0-testnet", "v1.0.0"));
        assert!(release_tag_at_least("v1.0.0", "v1.0.0-testnet"));
    }

    #[test]
    fn only_the_canonical_text_parses() {
        let (m, _) = signed();
        let text = m.to_manifest_text();
        assert!(ReleaseArchiveManifest::from_manifest_text(&text).is_some());
        let bad = [
            text.replace('\n', "\r\n"),
            text.trim_end().to_owned(),
            format!("{text}extra=1\n"),
            format!("# comment\n{text}"),
            text.replacen("channel=testnet\n", "channel=testnet\nchannel=testnet\n", 1),
            text.to_uppercase(),
            text.replacen("format=XCR_ARCHIVES_V1", "format=XCR_ARCHIVES_V2", 1),
        ];
        for b in bad {
            assert!(
                ReleaseArchiveManifest::from_manifest_text(&b).is_none(),
                "{b}"
            );
        }
        // Names that could escape a URL, a folder or a shell word.
        for name in [
            "../x.tar.gz",
            "a/b.tar.gz",
            "a b",
            ".hidden",
            "-rf",
            "x$(id)",
            "",
        ] {
            let a = ReleaseArchive {
                target: "linux-x86_64".into(),
                file_name: name.into(),
                sha256: [0; 32],
            };
            assert!(
                ReleaseArchiveManifest::new("v1", "testnet", vec![a]).is_none(),
                "{name}"
            );
        }
        let twice = |t1: &str, n1: &str, t2: &str, n2: &str| {
            let a = |t: &str, n: &str| ReleaseArchive {
                target: t.into(),
                file_name: n.into(),
                sha256: [0; 32],
            };
            ReleaseArchiveManifest::new("v1", "testnet", vec![a(t1, n1), a(t2, n2)])
        };
        assert!(twice("a", "x", "a", "y").is_none());
        assert!(twice("a", "x", "b", "x").is_none());
        assert!(twice("a", "x", "b", "y").is_some());
    }

    #[test]
    fn a_threshold_authority_needs_k_members() {
        let member =
            |s: u8| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]);
        let (mut a, mut b, c) = (member(1), member(2), member(3));
        let policy =
            MultisigPolicy::new(2, vec![a.public_key(), b.public_key(), c.public_key()]).unwrap();
        let (_, classical) = derive_release_signing_keypair(&SEED);
        let authority = ReleaseAuthority::threshold(classical, &policy).unwrap();

        let mut m = unsigned();
        m.sign_classical(&SEED);
        assert!(!m.verify(&authority));
        let digest = m.authority_signing_digest(&authority);
        let share_a = policy.sign_share(&mut a, digest.as_bytes()).unwrap();
        let share_b = policy.sign_share(&mut b, digest.as_bytes()).unwrap();
        // One member's own signature is not the policy's.
        assert!(!m.clone().attach_authority_signature(&authority, &share_a.1));
        let full = policy
            .combine(&[share_a, share_b], digest.as_bytes())
            .unwrap();
        assert!(m.attach_authority_signature(&authority, &full));
        assert!(m.verify(&authority));
        let parsed = ReleaseArchiveManifest::from_manifest_text(&m.to_manifest_text()).unwrap();
        assert!(parsed.verify(&authority));
    }
}
