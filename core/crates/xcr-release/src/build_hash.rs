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

//! The build hash of a release file: its SHA-256 as it was built, before any Authenticode
//! signature was added (`docs/REPRODUCIBLE_BUILDS.md`).
//!
//! Frozen pure logic lives in `xcr_wire_protocol::release_wire`; this module re-exports it for
//! `xcr-core` callers.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Reproducible-build SHA-256 hashing and PE Authenticode stripping
//!   (`unsigned_form`) define the build hash signed in manifests and miner signals; altering it breaks verification.

pub use xcr_wire_protocol::release_wire::{UnsignedFormError, build_sha256, unsigned_form};

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::sha256;

    const PE32_PLUS_MAGIC: u16 = 0x20b;
    const SECURITY_DIRECTORY: usize = 4;
    const PE32_PLUS_OPT_SIZE: u16 = 112 + 16 * 8;

    /// A minimal valid PE32+ image as `contrib/repro` leaves it: 0x400 bytes (8-byte aligned) of
    /// headers + 1 `.text` section (`0x200..0x400`), zero checksum, no certificate table.
    fn built_exe() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[..2].copy_from_slice(b"MZ");
        b[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        // COFF NumberOfSections = 1, SizeOfOptionalHeader = 240
        b[0x80 + 6..0x80 + 8].copy_from_slice(&1u16.to_le_bytes());
        b[0x80 + 20..0x80 + 22].copy_from_slice(&PE32_PLUS_OPT_SIZE.to_le_bytes());
        let opt = 0x80 + 24;
        b[opt..opt + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        // SizeOfHeaders = 0x200
        b[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        // NumberOfRvaAndSizes = 16
        b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        // Section 0 header right after optional header (`opt + 240 = 0x188`)
        let sec = opt + usize::from(PE32_PLUS_OPT_SIZE);
        b[sec..sec + 5].copy_from_slice(b".text");
        b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        for (i, byte) in b.iter_mut().enumerate().skip(0x200) {
            *byte = (i % 251) as u8;
        }
        b
    }

    /// Builds a valid 8-byte-aligned `WIN_CERTIFICATE` PKCS#7 SignedData record wrapping a DER
    /// `SEQUENCE` of `body_len` bytes.
    fn win_cert_record(body_len: usize) -> Vec<u8> {
        let mut der = Vec::new();
        der.push(0x30); // ASN.1 SEQUENCE
        if body_len < 0x80 {
            der.push(body_len as u8);
        } else if body_len <= 0xff {
            der.push(0x81);
            der.push(body_len as u8);
        } else {
            der.push(0x82);
            der.push(((body_len >> 8) & 0xff) as u8);
            der.push((body_len & 0xff) as u8);
        }
        der.resize(der.len() + body_len, 0xA5);

        let dw_length = (8 + der.len()) as u32;
        let mut rec = Vec::new();
        rec.extend_from_slice(&dw_length.to_le_bytes());
        rec.extend_from_slice(&0x0200u16.to_le_bytes()); // WIN_CERT_REVISION_2_0
        rec.extend_from_slice(&0x0002u16.to_le_bytes()); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        rec.extend_from_slice(&der);
        rec.resize(rec.len().next_multiple_of(8), 0);
        rec
    }

    /// What Authenticode signing does to `exe`: a new checksum, a valid `WIN_CERTIFICATE` PKCS#7
    /// table appended at an 8-byte boundary after all sections, and `SECURITY_DIRECTORY` pointing
    /// at it.
    fn signed(exe: &[u8]) -> Vec<u8> {
        let mut b = exe.to_vec();
        let opt = 0x80 + 24;
        b[opt + 64..opt + 68].copy_from_slice(&0x0012_3456u32.to_le_bytes());
        b.resize(b.len().next_multiple_of(8), 0);
        let offset = b.len() as u32;
        let cert = win_cert_record(1492);
        b.extend_from_slice(&cert);
        let entry = opt + 112 + SECURITY_DIRECTORY * 8;
        b[entry..entry + 4].copy_from_slice(&offset.to_le_bytes());
        b[entry + 4..entry + 8].copy_from_slice(&(cert.len() as u32).to_le_bytes());
        b
    }

    #[test]
    fn a_built_exe_is_already_in_unsigned_form() {
        let exe = built_exe();
        assert_eq!(unsigned_form(&exe).unwrap().as_ref(), exe.as_slice());
    }

    #[test]
    fn signing_then_stripping_gives_back_the_built_bytes() {
        let exe = built_exe();
        let signed = signed(&exe);
        assert_ne!(signed, exe);
        assert_eq!(unsigned_form(&signed).unwrap().as_ref(), exe.as_slice());
        assert_eq!(build_sha256(&signed).unwrap(), sha256(&exe));
    }

    #[test]
    fn unaligned_pe_and_smuggled_certificate_overlays_are_refused() {
        // Unaligned PE image (length not a multiple of 8) is refused so 1..7 zero bytes cannot
        // collide with an unsigned build hash.
        let mut unaligned = built_exe();
        unaligned.extend_from_slice(&[1, 2, 3]);
        assert_eq!(unsigned_form(&unaligned), Err(UnsignedFormError::BadHeader));

        // Forged certificate table with raw non-DER payload bytes is refused.
        let mut forged_cert = built_exe();
        let opt = 0x80 + 24;
        let offset = forged_cert.len() as u32;
        forged_cert.extend_from_slice(&[0xA5u8; 64]);
        let entry = opt + 112 + SECURITY_DIRECTORY * 8;
        forged_cert[entry..entry + 4].copy_from_slice(&offset.to_le_bytes());
        forged_cert[entry + 4..entry + 8].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(
            unsigned_form(&forged_cert),
            Err(UnsignedFormError::UnexpectedCertificateTable)
        );

        // Certificate table overlapping a PE section (`offset < max_raw_end`) is refused.
        let mut overlapping = built_exe();
        let cert = win_cert_record(0x100);
        let overlap_offset = 0x300u32;
        overlapping.truncate(overlap_offset as usize);
        overlapping.extend_from_slice(&cert);
        overlapping[entry..entry + 4].copy_from_slice(&overlap_offset.to_le_bytes());
        overlapping[entry + 4..entry + 8].copy_from_slice(&(cert.len() as u32).to_le_bytes());
        assert_eq!(
            unsigned_form(&overlapping),
            Err(UnsignedFormError::UnexpectedCertificateTable)
        );
    }

    #[test]
    fn a_change_outside_the_signature_still_shows() {
        let exe = built_exe();
        let mut tampered = signed(&exe);
        tampered[0x300] ^= 1;
        assert_ne!(build_sha256(&tampered).unwrap(), sha256(&exe));
    }

    #[test]
    fn data_after_the_certificate_table_is_refused() {
        let mut b = signed(&built_exe());
        b.extend_from_slice(b"appended");
        assert_eq!(
            unsigned_form(&b),
            Err(UnsignedFormError::UnexpectedCertificateTable)
        );
    }

    #[test]
    fn other_files_are_hashed_as_they_are() {
        for data in [
            &b""[..],
            b"#!/bin/sh\n",
            b"\x7fELF\x02\x01\x01",
            b"MZ but too short",
        ] {
            assert_eq!(build_sha256(data).unwrap(), sha256(data));
        }
    }

    #[test]
    fn a_damaged_header_is_refused_not_guessed() {
        let mut b = built_exe();
        b[0x80 + 24] = 0x77;
        assert_eq!(unsigned_form(&b), Err(UnsignedFormError::BadHeader));
    }
}
