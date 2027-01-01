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

//! Cryptographically Signed **Desktop Auto-Update Manifest (`XCR_UPDATE_V1`)**.
//!
//! Frozen pure logic lives in `xcr_wire_protocol::release_wire`; this module re-exports it for
//! `xcr-core` callers.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: `XCR_UPDATE_V1`/`V2`/`V3` manifest lines and signature domains
//!   are verified by already-shipped desktop apps; breaking existing lines or signatures bricks auto-updates.

pub use xcr_wire_protocol::release_wire::{
    DEFAULT_PROTOCOL_VERSION, DesktopUpdateManifest, ReleaseProtocol, UPDATE_MANIFEST_FORMAT,
    decode_hex_32, decode_hex_64, derive_hybrid_release_keypair, derive_release_signing_keypair,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release_authority::ReleaseAuthority;
    use xcr_crypto::{Keypair, MultisigPolicy, SignatureScheme, schnorr_verify, sha256};
    use xcr_primitives::Hash32;

    const SEED: [u8; 32] = [0x3c; 32];
    const FAKE_EXE: &[u8] = b"MZ\x90\x00-credits-desktop-release-binary-payload";
    const URL: &str = "https://github.com/xcr-org/xcr-credits/releases/download/v0.4.0-testnet/xcr-desktop-windows-x86_64.exe";

    fn sign_v2(protocol: ReleaseProtocol) -> (DesktopUpdateManifest, ReleaseAuthority) {
        DesktopUpdateManifest::sign_for_binary_with_protocol(
            &SEED,
            "0.4.120.abc1234",
            120,
            URL,
            "Protocol upgrade",
            FAKE_EXE,
            protocol,
        )
    }

    fn drop_lines(text: &str, prefixes: &[&str]) -> String {
        text.lines()
            .filter(|l| !prefixes.iter().any(|p| l.starts_with(p)))
            .map(|l| format!("{l}\n"))
            .collect()
    }

    /// The manifest text as V1 writers produced it, copied from the pre-V2 `to_manifest_text`.
    fn v1_writer_text(m: &DesktopUpdateManifest) -> String {
        let sha_hex = Hash32(m.windows_x86_64_sha256).to_hex();
        let sig_lo = Hash32::from_bytes(m.schnorr_sig[..32].try_into().unwrap()).to_hex();
        let sig_hi = Hash32::from_bytes(m.schnorr_sig[32..].try_into().unwrap()).to_hex();
        let clean_notes = m.notes.replace(['\r', '\n'], " ");
        format!(
            "format={UPDATE_MANIFEST_FORMAT}\nversion={}\nbuild_number={}\nwindows_x86_64_url={}\nwindows_x86_64_sha256={sha_hex}\nwindows_x86_64_sig={sig_lo}{sig_hi}\nnotes={clean_notes}\n",
            m.version, m.build_number, m.windows_x86_64_url
        )
    }

    /// What an installed (pre-V2) app does with manifest text: a copy of the V1 parser and V1
    /// `verify_signature`, which together decide whether the old updater accepts a release.
    fn v1_app_accepts(text: &str, pk: &[u8; 32]) -> bool {
        let mut fmt_ok = false;
        let mut version = String::new();
        let mut build_number = None;
        let mut url = String::new();
        let mut sha_bytes = None;
        let mut sig_bytes = None;
        let mut notes = String::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(v) = line.strip_prefix("format=") {
                fmt_ok = v.trim() == UPDATE_MANIFEST_FORMAT;
            } else if let Some(v) = line.strip_prefix("version=") {
                version = v.trim().to_owned();
            } else if let Some(v) = line.strip_prefix("build_number=") {
                build_number = v.trim().parse::<u64>().ok();
            } else if let Some(v) = line.strip_prefix("windows_x86_64_url=") {
                url = v.trim().to_owned();
            } else if let Some(v) = line.strip_prefix("windows_x86_64_sha256=") {
                sha_bytes = decode_hex_32(v.trim());
            } else if let Some(v) = line.strip_prefix("windows_x86_64_sig=") {
                sig_bytes = decode_hex_64(v.trim());
            } else if let Some(v) = line.strip_prefix("notes=") {
                notes = v.trim().to_owned();
            }
        }
        if !fmt_ok || version.is_empty() || url.is_empty() {
            return false;
        }
        let (Some(build_number), Some(sha), Some(sig)) = (build_number, sha_bytes, sig_bytes)
        else {
            return false;
        };
        if !url.starts_with("https://") {
            return false;
        }
        let digest =
            DesktopUpdateManifest::signing_digest(&version, build_number, &url, &sha, &notes);
        schnorr_verify(pk, digest.as_bytes(), &sig)
    }

    #[test]
    fn signed_desktop_update_manifest_roundtrips_and_rejects_any_tampering() {
        let (manifest, authority) = DesktopUpdateManifest::sign_for_binary(
            &SEED,
            "0.4.113.fe2b71f",
            113,
            URL,
            "Safety Vault & Auto-Updater",
            FAKE_EXE,
        );
        assert_eq!(manifest.display_version(), "0.4.113.fe2b71f");
        assert_eq!(manifest.protocol(), ReleaseProtocol::default());

        let text = manifest.to_manifest_text();
        let parsed = DesktopUpdateManifest::from_manifest_text(&text).expect("parse manifest");
        assert_eq!(parsed, manifest);
        assert!(parsed.verify(&authority));
        assert!(parsed.verify_downloaded_binary(&authority, FAKE_EXE));

        // 1. Tampered binary byte must be rejected:
        let mut corrupted_exe = FAKE_EXE.to_vec();
        corrupted_exe[10] ^= 0x01;
        assert!(!parsed.verify_downloaded_binary(&authority, &corrupted_exe));

        // 2. Wrong/attacker signing key must be rejected:
        assert!(!parsed.verify(&ReleaseAuthority::single_signer(&[0x99; 32])));

        // 3. Tampered URL in manifest must fail verification:
        let mut hijacked = parsed.clone();
        hijacked.windows_x86_64_url = String::from("https://evil.example/malware.exe");
        assert!(!hijacked.verify(&authority));
    }

    #[test]
    fn v2_manifest_roundtrips_and_verifies() {
        let protocol = ReleaseProtocol {
            protocol_version: 2,
            required_by_epoch: Some(4_321),
        };
        let (manifest, authority) = sign_v2(protocol);
        let text = manifest.to_manifest_text();
        assert!(text.starts_with("format=XCR_UPDATE_V1\n"));
        assert!(text.contains("\nprotocol_version=2\n"));
        assert!(text.contains("\nrequired_by_epoch=4321\n"));
        assert!(text.contains("\nschnorr_sig_v2="));
        // The V1 block is exactly what a V1 writer would have produced.
        assert!(text.starts_with(&v1_writer_text(&manifest)));

        let parsed = DesktopUpdateManifest::from_manifest_text(&text).expect("parse v2");
        assert_eq!(parsed, manifest);
        assert_eq!(parsed.protocol(), protocol);
        assert!(parsed.verify(&authority));
        assert!(parsed.verify_downloaded_binary(&authority, FAKE_EXE));

        // No required epoch: the line is left out and the manifest still round-trips.
        let (plain, authority) = sign_v2(ReleaseProtocol {
            protocol_version: 3,
            required_by_epoch: None,
        });
        let text = plain.to_manifest_text();
        assert!(!text.contains("required_by_epoch="));
        let parsed = DesktopUpdateManifest::from_manifest_text(&text).expect("parse v2");
        assert_eq!(parsed, plain);
        assert!(parsed.verify(&authority));
    }

    #[test]
    fn tampered_protocol_fields_fail_verification() {
        let (manifest, authority) = sign_v2(ReleaseProtocol {
            protocol_version: 2,
            required_by_epoch: Some(4_321),
        });

        let mut m = manifest.clone();
        m.protocol_version = 3;
        assert!(!m.verify(&authority));

        let mut m = manifest.clone();
        m.required_by_epoch = Some(4_322);
        assert!(!m.verify(&authority));

        let mut m = manifest.clone();
        m.required_by_epoch = None;
        assert!(!m.verify(&authority));

        let mut m = manifest.clone();
        m.required_by_epoch = Some(0);
        assert!(!m.verify(&authority));

        // Same tampering, done to the text an attacker would actually serve.
        let text = manifest.to_manifest_text();
        for forged in [
            text.replace("protocol_version=2", "protocol_version=1"),
            text.replace("required_by_epoch=4321", "required_by_epoch=999999"),
            drop_lines(&text, &["required_by_epoch="]),
        ] {
            let parsed = DesktopUpdateManifest::from_manifest_text(&forged).expect("still parses");
            assert!(!parsed.verify(&authority));
        }

        // Signing for "no epoch" must not verify as "epoch 0", and the other way round.
        let (no_epoch, authority) = sign_v2(ReleaseProtocol {
            protocol_version: 2,
            required_by_epoch: None,
        });
        let mut m = no_epoch;
        m.required_by_epoch = Some(0);
        assert!(!m.verify(&authority));
    }

    /// The downgrade the quantum-safe signature exists to stop: someone who can forge the
    /// classical signatures (here, by holding the classical key) serves a manifest without V3.
    #[test]
    fn a_manifest_without_the_quantum_safe_signature_is_refused() {
        let (manifest, authority) = sign_v2(ReleaseProtocol::default());

        // Exactly what a V1-only publisher wrote, with a valid V1 signature.
        let v1_text = v1_writer_text(&manifest);
        let v1_only = DesktopUpdateManifest::from_manifest_text(&v1_text).expect("parse v1");
        assert!(v1_app_accepts(&v1_text, authority.classical_pubkey()));
        assert!(!v1_only.verify(&authority));
        assert!(!v1_only.verify_downloaded_binary(&authority, FAKE_EXE));
        assert!(
            !v1_only
                .verify_downloaded_binary_for_os_arch("windows", "x86_64", &authority, FAKE_EXE)
        );

        // V1 and V2 both valid, V3 lines stripped.
        let stripped = drop_lines(
            &manifest.to_manifest_text(),
            &["hybrid_commitment_v3=", "hybrid_sig_v3="],
        );
        let v2_only = DesktopUpdateManifest::from_manifest_text(&stripped).expect("parse v2");
        assert!(!v2_only.verify(&authority));

        // A malicious binary signed with the real classical key and the attacker's own
        // quantum-safe key, naming either key's commitment.
        let malware: &[u8] = b"MZ\x90\x00-not-the-real-release";
        let (mut forged, _) = DesktopUpdateManifest::sign_classical_for_binary(
            &SEED,
            "0.4.121.bad0bad",
            121,
            URL,
            "Totally legitimate",
            malware,
            ReleaseProtocol::default(),
        );
        assert!(!forged.verify(&authority));
        forged.attach_v3_hybrid(&[0x99; 32]);
        assert!(!forged.verify(&authority));
        forged.hybrid_commitment_v3 = Some(*authority.commitment());
        assert!(!forged.verify(&authority));
        assert!(!forged.verify_downloaded_binary(&authority, malware));
    }

    #[test]
    fn v2_fields_without_v2_signature_are_rejected() {
        let (manifest, authority) = sign_v2(ReleaseProtocol {
            protocol_version: 2,
            required_by_epoch: Some(4_321),
        });
        let text = manifest.to_manifest_text();

        // Signature line stripped: the parser refuses the manifest outright.
        assert!(
            DesktopUpdateManifest::from_manifest_text(&drop_lines(&text, &["schnorr_sig_v2="]))
                .is_none()
        );
        // Protocol lines added to a V1-only manifest, unsigned: refused.
        let mut v1_plus = v1_writer_text(&manifest);
        v1_plus.push_str("required_by_epoch=10\n");
        assert!(DesktopUpdateManifest::from_manifest_text(&v1_plus).is_none());
        // A V2 signature with no protocol_version line: refused.
        assert!(
            DesktopUpdateManifest::from_manifest_text(&drop_lines(&text, &["protocol_version="]))
                .is_none()
        );
        // Malformed V2 values: refused rather than silently defaulted.
        for bad in [
            text.replace("protocol_version=2", "protocol_version=70000"),
            text.replace("required_by_epoch=4321", "required_by_epoch=soon"),
            text.replace("schnorr_sig_v2=", "schnorr_sig_v2=zz"),
        ] {
            assert!(DesktopUpdateManifest::from_manifest_text(&bad).is_none());
        }

        // The same rule holds on the struct: protocol fields set without a V2 signature fail.
        let mut m = manifest;
        m.schnorr_sig_v2 = None;
        assert!(!m.verify(&authority));
    }

    #[test]
    fn v2_manifest_is_accepted_by_v1_rules() {
        let (manifest, authority) = sign_v2(ReleaseProtocol {
            protocol_version: 2,
            required_by_epoch: Some(4_321),
        });
        let text = manifest.to_manifest_text();
        assert!(v1_app_accepts(&text, authority.classical_pubkey()));

        // Sanity: the copied V1 rules do reject a bad V1 signature.
        let (_, attacker_pk) = derive_release_signing_keypair(&[0x99; 32]);
        assert!(!v1_app_accepts(&text, &attacker_pk));
    }

    /// Flips one bit in the Schnorr half (`schnorr = true`) or the ML-DSA-65 half of an encoded
    /// single-signer hybrid signature (`[scheme][Schnorr 64][ML-DSA-65 3,309][flag][bundle]`).
    fn break_half(sig: &mut [u8], schnorr: bool) {
        sig[if schnorr { 1 + 33 } else { 1 + 64 + 7 }] ^= 1;
    }

    /// A desktop update needs the classical signature AND both halves of the V3 hybrid one.
    #[test]
    fn a_desktop_update_needs_the_classical_signature_and_both_hybrid_halves() {
        let (manifest, authority) = DesktopUpdateManifest::sign_for_binary(
            &SEED,
            "0.5.201.abcdef2",
            201,
            URL,
            "both halves",
            FAKE_EXE,
        );
        assert!(manifest.verify(&authority));
        for schnorr in [true, false] {
            let mut m = manifest.clone();
            break_half(m.hybrid_sig_v3.as_mut().unwrap(), schnorr);
            assert!(!m.verify(&authority), "hybrid schnorr broken: {schnorr}");
        }
        let mut m = manifest.clone();
        m.schnorr_sig[33] ^= 1;
        assert!(!m.verify(&authority), "classical broken");
    }

    #[test]
    fn v3_signature_covers_every_field_and_both_halves_must_hold() {
        let protocol = ReleaseProtocol {
            protocol_version: 3,
            required_by_epoch: Some(9_000),
        };
        let (mut manifest, authority) = DesktopUpdateManifest::sign_for_binary_with_protocol(
            &SEED,
            "0.5.200.abcdef1",
            200,
            URL,
            "Post-quantum hybrid release signing",
            FAKE_EXE,
            protocol,
        );
        manifest.linux_x86_64 = Some((
            "https://github.com/xcr-org/xcr-credits/releases/download/v0.5.0/xcr-desktop-linux"
                .to_owned(),
            sha256(b"linux build"),
        ));
        assert!(!manifest.verify(&authority));
        manifest.resign_multi_os(&SEED);

        let text = manifest.to_manifest_text();
        assert!(text.contains("\nhybrid_commitment_v3="));
        assert!(text.contains("\nhybrid_sig_v3="));
        assert!(v1_app_accepts(&text, authority.classical_pubkey()));

        let parsed = DesktopUpdateManifest::from_manifest_text(&text).expect("parse v3 manifest");
        assert_eq!(parsed, manifest);
        assert!(parsed.verify(&authority));
        assert!(parsed.verify_downloaded_binary(&authority, FAKE_EXE));
        assert!(parsed.verify_downloaded_binary_for_os_arch(
            "linux",
            "x86_64",
            &authority,
            b"linux build"
        ));
        assert!(
            !parsed.verify_downloaded_binary_for_os_arch("linux", "x86_64", &authority, FAKE_EXE)
        );

        // The right classical key with someone else's quantum-safe key, and the reverse.
        let other = ReleaseAuthority::single_signer(&[0x77; 32]);
        let mixed_a =
            ReleaseAuthority::new(*authority.classical_pubkey(), *other.quantum_safe_key())
                .unwrap();
        let mixed_b =
            ReleaseAuthority::new(*other.classical_pubkey(), *authority.quantum_safe_key())
                .unwrap();
        assert!(!parsed.verify(&mixed_a));
        assert!(!parsed.verify(&mixed_b));

        // Corrupting the Schnorr half, the ML-DSA-65 half or the key bundle must fail.
        for idx in [10usize, 500usize, 3_500usize] {
            let mut tampered = parsed.clone();
            tampered.hybrid_sig_v3.as_mut().unwrap()[idx] ^= 0x01;
            assert!(!tampered.verify(&authority));
        }

        // A V3-covered field changed after signing, with V1 and V2 re-signed by the classical key.
        let mut swapped = parsed.clone();
        swapped.linux_x86_64.as_mut().unwrap().1 = sha256(b"another linux build");
        let v3 = (swapped.hybrid_commitment_v3, swapped.hybrid_sig_v3.clone());
        swapped.resign_classical(&SEED);
        (swapped.hybrid_commitment_v3, swapped.hybrid_sig_v3) = v3;
        assert!(!swapped.verify(&authority));

        // Stripping one of the two V3 lines must be rejected by the parser:
        assert!(
            DesktopUpdateManifest::from_manifest_text(&drop_lines(&text, &["hybrid_sig_v3="]))
                .is_none()
        );
        assert!(
            DesktopUpdateManifest::from_manifest_text(&drop_lines(
                &text,
                &["hybrid_commitment_v3="]
            ))
            .is_none()
        );
        // A classical signature can't be passed off as the V3 one.
        let classical_as_v3 = text
            .lines()
            .map(|l| {
                if l.starts_with("hybrid_sig_v3=") {
                    format!("hybrid_sig_v3=00{}\n", "11".repeat(64))
                } else {
                    format!("{l}\n")
                }
            })
            .collect::<String>();
        assert!(DesktopUpdateManifest::from_manifest_text(&classical_as_v3).is_none());
    }

    #[test]
    fn a_threshold_release_needs_k_members_of_the_pinned_policy() {
        let member =
            |seed: u8| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32]);
        let (mut a, mut b, mut c) = (member(1), member(2), member(3));
        let policy =
            MultisigPolicy::new(2, vec![a.public_key(), b.public_key(), c.public_key()]).unwrap();
        let (manifest, classical_pk) = DesktopUpdateManifest::sign_classical_for_binary(
            &SEED,
            "0.6.0.1234567",
            300,
            URL,
            "Threshold-signed release",
            FAKE_EXE,
            ReleaseProtocol {
                protocol_version: 4,
                required_by_epoch: None,
            },
        );
        let authority = ReleaseAuthority::threshold(classical_pk, &policy).unwrap();
        assert!(!manifest.verify(&authority));

        let digest = manifest.authority_signing_digest(&authority);
        let share_a = policy.sign_share(&mut a, digest.as_bytes()).unwrap();
        let share_c = policy.sign_share(&mut c, digest.as_bytes()).unwrap();

        // One member is not enough, and one member's signature is not a policy signature.
        let mut one = manifest.clone();
        assert!(!one.attach_authority_signature(&authority, &share_a.1));
        assert_eq!(one, manifest);

        let combined = policy
            .combine(&[share_a, share_c], digest.as_bytes())
            .unwrap();
        let mut signed = manifest.clone();
        assert!(signed.attach_authority_signature(&authority, &combined));

        let text = signed.to_manifest_text();
        let parsed = DesktopUpdateManifest::from_manifest_text(&text).expect("parse threshold");
        assert_eq!(parsed, signed);
        assert!(parsed.verify(&authority));
        assert!(parsed.verify_downloaded_binary(&authority, FAKE_EXE));
        assert!(v1_app_accepts(&text, authority.classical_pubkey()));

        // The classical signer acting alone, even with a hybrid key of their own, is refused.
        assert!(!parsed.verify(&ReleaseAuthority::single_signer(&SEED)));
        let mut solo = manifest.clone();
        solo.attach_v3_hybrid(&SEED);
        assert!(!solo.verify(&authority));

        // Two members of a different policy are refused.
        let mut d = member(4);
        let other = MultisigPolicy::new(2, vec![b.public_key(), d.public_key()]).unwrap();
        let other_authority = ReleaseAuthority::threshold(classical_pk, &other).unwrap();
        let other_digest = manifest.authority_signing_digest(&other_authority);
        let other_sig = other
            .combine(
                &[
                    other.sign_share(&mut b, other_digest.as_bytes()).unwrap(),
                    other.sign_share(&mut d, other_digest.as_bytes()).unwrap(),
                ],
                other_digest.as_bytes(),
            )
            .unwrap();
        let mut wrong_policy = manifest.clone();
        assert!(!wrong_policy.attach_authority_signature(&authority, &other_sig));
        wrong_policy.hybrid_commitment_v3 = Some(*authority.commitment());
        wrong_policy.hybrid_sig_v3 = Some(other_sig.to_bytes());
        assert!(!wrong_policy.verify(&authority));
    }

    #[test]
    fn multiline_notes_sanitize_identically_and_duplicate_keys_are_rejected() {
        let (manifest, authority) = DesktopUpdateManifest::sign_for_binary(
            &SEED,
            "0.6.1.1234567",
            301,
            URL,
            "Line one\nwindows_x86_64_url=https://evil.example/a\r\nLine two",
            FAKE_EXE,
        );
        assert!(!manifest.notes.contains('\n'));
        assert!(!manifest.notes.contains('\r'));
        let text = manifest.to_manifest_text();
        let parsed = DesktopUpdateManifest::from_manifest_text(&text).expect("parse sanitized");
        assert_eq!(parsed, manifest);
        assert!(parsed.verify(&authority));

        // Duplicate keys in manifest text must be rejected.
        let dup = format!("{text}notes=override\n");
        assert!(DesktopUpdateManifest::from_manifest_text(&dup).is_none());
        let dup_url = format!("{text}windows_x86_64_url=https://evil.example/b\n");
        assert!(DesktopUpdateManifest::from_manifest_text(&dup_url).is_none());
    }
}
