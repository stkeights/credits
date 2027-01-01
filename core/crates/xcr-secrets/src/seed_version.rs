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

//! Telling seeds made by this version of Credits apart from guessable ones made by earlier builds.
//!
//! Frozen pure seed-version classification and marked-seed candidate search live in
//! `xcr_crypto::wallet_derivation`; this module re-exports them and supplies the OS CSPRNG wrapper
//! [`new_master_seed`].
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: `XCR.SEED.VERSION_MARK.V2` (`SEED_MARK`) detection is baked
//!   into existing seeds and recovery phrases; changing the tag or mark breaks seed-version classification.

pub use xcr_crypto::wallet_derivation::{
    MOVE_TO_NEW_WALLET_MEMO, SEED_MARK, SEED_MARK_TAG, is_current_seed,
};

/// A fresh 32-byte master seed from the operating system's generator, carrying the version mark.
/// Use this for every wallet, node identity, node wallet and release-signing key.
///
/// # Panics
/// Panics if the operating system's generator fails (see `xcr_crypto::os_random_fill`): there is
/// deliberately no weaker fallback.
#[must_use]
pub fn new_master_seed() -> [u8; 32] {
    loop {
        let mut base = xcr_crypto::os_random_32();
        let found = xcr_crypto::wallet_derivation::derive_marked_seed_from_entropy(&base);
        crate::wipe_bytes(&mut base);
        if let Some(seed) = found {
            return *seed.as_bytes();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::domain_hash;

    #[test]
    fn new_seeds_carry_the_mark_and_differ() {
        let a = new_master_seed();
        let b = new_master_seed();
        assert!(is_current_seed(&a));
        assert!(is_current_seed(&b));
        assert_ne!(a, b);
    }

    #[test]
    fn clock_derived_seeds_are_flagged() {
        // The old desktop and CLI seeds: a hash of a timestamp. Almost none carry the mark.
        let marked = (0u64..10_000)
            .map(|t| {
                domain_hash(
                    "XCR.DESKTOP.NEW_WALLET.V1",
                    &[
                        &(1_764_000_000_000_000_000u128 + u128::from(t)).to_le_bytes(),
                        &4242u32.to_le_bytes(),
                    ],
                )
                .0
            })
            .filter(is_current_seed)
            .count();
        assert!(marked <= 2, "{marked} of 10,000 old seeds looked current");
        assert!(!is_current_seed(&[42u8; 32]));
    }
}
