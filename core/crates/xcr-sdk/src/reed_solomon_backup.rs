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

//! **Language-Neutral `GF(256)` Reed–Solomon `RS(44, 36)` Century Backup Codec** (`century_backup`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `RS(44, 36)` over `GF(256)` (`0x11D`), Welch–Berlekamp
//!   decoding, and `XCR.CENTURY.BACKUP.V1` plate/URI codecs now delegate directly to
//!   `xcr-protocol` (`xcr_contracts::century_backup`).

pub use xcr_contracts::century_backup::{
    CENTURY_BACKUP_DATA_GROUPS, CENTURY_BACKUP_DOMAIN, CENTURY_BACKUP_PARITY_GROUPS,
    CENTURY_BACKUP_TOTAL_GROUPS, CENTURY_BACKUP_URI_PREFIX, CenturyBackupError,
    encode_century_backup_uri, encode_century_rs_codeword, format_century_backup_plate,
    recover_century_backup,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn century_backup_roundtrips_plate_and_uri() {
        let seed = [0x5au8; 32];
        let plate = format_century_backup_plate(&seed);
        assert_eq!(plate.lines().count(), 11);
        let recovered = recover_century_backup(&plate).expect("clean plate recovers");
        assert_eq!(recovered.as_bytes(), &seed);

        let uri = encode_century_backup_uri(&seed);
        assert!(uri.starts_with(CENTURY_BACKUP_URI_PREFIX));
        let recovered_uri = recover_century_backup(&uri).expect("URI recovers");
        assert_eq!(recovered_uri.as_bytes(), &seed);
    }

    #[test]
    fn heals_up_to_8_destroyed_erasure_groups() {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let code = encode_century_rs_codeword(&seed);
        // Destroy 8 scattered groups across seed, tag, and parity (`???`):
        let erased_indices = [0usize, 5, 11, 19, 27, 31, 34, 41];
        let damaged: String = code
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if erased_indices.contains(&i) {
                    "???".to_owned()
                } else {
                    format!("{b:03}")
                }
            })
            .collect::<Vec<_>>()
            .join("-");

        let recovered = recover_century_backup(&damaged).expect("8 erasures must self-heal");
        assert_eq!(recovered.as_bytes(), &seed);

        // A 9th erasure exceeds `d_min - 1 = 8` and must be refused cleanly:
        let over_erased: String = code
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if erased_indices.contains(&i) || i == 43 {
                    "???".to_owned()
                } else {
                    format!("{b:03}")
                }
            })
            .collect::<Vec<_>>()
            .join("-");
        assert!(matches!(
            recover_century_backup(&over_erased),
            Err(CenturyBackupError::TooManyErasures { erasures: 9, .. })
        ));
    }

    #[test]
    fn locates_and_heals_4_unknown_silent_corruptions_and_mixed_damage() {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(91) ^ 0xc3;
        }
        let mut corrupted = encode_century_rs_codeword(&seed);
        // Silently corrupt 4 arbitrary unmarked positions (seed, checksum tag, and parity!):
        corrupted[2] ^= 0xff;
        corrupted[14] ^= 0x73;
        corrupted[33] ^= 0xaa;
        corrupted[40] ^= 0x19;
        let text = corrupted
            .iter()
            .map(|b| format!("{b:03}"))
            .collect::<Vec<_>>()
            .join(" ");
        let recovered = recover_century_backup(&text).expect("4 silent errors must self-heal");
        assert_eq!(recovered.as_bytes(), &seed);

        // Mixed damage: 4 erasures (`???`) + 2 silent errors (`2*2 + 4 == 8`):
        let mut mixed = encode_century_rs_codeword(&seed);
        mixed[7] ^= 0x55;
        mixed[28] ^= 0xfe;
        let mixed_text: String = mixed
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if matches!(i, 1 | 16 | 32 | 42) {
                    "???".to_owned()
                } else {
                    format!("{b:03}")
                }
            })
            .collect::<Vec<_>>()
            .join("-");
        let recovered_mixed =
            recover_century_backup(&mixed_text).expect("2 errors + 4 erasures must self-heal");
        assert_eq!(recovered_mixed.as_bytes(), &seed);

        // 5 silent errors exceed unique decoding radius (`2*5 = 10 > 8`) and must NEVER return a wrong seed:
        corrupted[22] ^= 0x42;
        let too_corrupt = corrupted
            .iter()
            .map(|b| format!("{b:03}"))
            .collect::<Vec<_>>()
            .join("-");
        assert!(recover_century_backup(&too_corrupt).is_err());
    }
}
