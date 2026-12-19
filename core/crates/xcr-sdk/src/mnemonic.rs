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

//! Checksummed **24-Word Paper Backup & Recovery Codec** (`256-bit` Seed + `8-bit` SHA-256 Checksum).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]` / `[INTEROP-FROZEN]`: The pure 24-word wordlist, bit-packing,
//!   and 8-bit SHA-256 checksum now delegate directly to `xcr-protocol` (`xcr_contracts::mnemonic`).

pub use xcr_contracts::mnemonic::{
    MNEMONIC_WORD_COUNT, MNEMONIC_WORDLIST_SIZE, MnemonicError, ROOTS_64, SUFFIXES_32,
    decode_mnemonic_24, decode_seed_words, encode_mnemonic_24, encode_seed_words,
    format_backup_card_24, is_valid_word, lookup_word, word_at,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn all_2048_words_are_strictly_unique_and_bijective() {
        let mut set = BTreeSet::new();
        for idx in 0..2048u16 {
            let w = word_at(idx);
            assert!(set.insert(w.clone()), "collision on word '{w}'");
            assert_eq!(lookup_word(&w), Some(idx), "roundtrip failed for '{w}'");
        }
        assert_eq!(set.len(), 2048);
    }

    #[test]
    fn mnemonic_24_roundtrip_and_checksum_tamper_rejection() {
        let seed = [0x7Au8; 32];
        let phrase = encode_mnemonic_24(&seed);
        assert_eq!(phrase.split_whitespace().count(), 24);
        assert_eq!(decode_mnemonic_24(&phrase).unwrap(), seed);

        // Swapping word 0 and word 1 triggers ChecksumMismatch:
        let mut words: Vec<&str> = phrase.split_whitespace().collect();
        words.swap(0, 1);
        let tampered = words.join(" ");
        assert_eq!(
            decode_mnemonic_24(&tampered),
            Err(MnemonicError::ChecksumMismatch)
        );
    }
}
