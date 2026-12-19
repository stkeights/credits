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

    /// A minimal PE32+ image as `contrib/repro` leaves it: 0x400 bytes of headers and section,
    /// zero checksum, no certificate table.
    fn built_exe() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[..2].copy_from_slice(b"MZ");
        b[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let opt = 0x80 + 24;
        b[opt..opt + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        for (i, byte) in b.iter_mut().enumerate().skip(0x200) {
            *byte = (i % 251) as u8;
        }
        b
    }

    /// What Authenticode signing does to `exe`: a new checksum, the certificate table appended
    /// at an 8-byte boundary, and the header entry pointing at it.
    fn signed(exe: &[u8]) -> Vec<u8> {
        let mut b = exe.to_vec();
        let opt = 0x80 + 24;
        b[opt + 64..opt + 68].copy_from_slice(&0x0012_3456u32.to_le_bytes());
        b.resize(b.len().next_multiple_of(8), 0);
        let offset = b.len() as u32;
        let cert = [0xA5u8; 1500];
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
    fn padding_before_the_signature_is_part_of_the_unsigned_form() {
        // A file whose length isn't a multiple of 8: signing pads it first, and so does the
        // unsigned form, so both sides agree.
        let mut exe = built_exe();
        exe.extend_from_slice(&[1, 2, 3]);
        let stripped = unsigned_form(&signed(&exe)).unwrap().into_owned();
        assert_eq!(stripped, unsigned_form(&exe).unwrap().into_owned());
        assert_eq!(stripped.len() % 8, 0);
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
