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

//! **Asynchronous Delay-Tolerant Locality Bridge Commits** (`docs/LONG_TERM_SUSTAINABILITY.md` #7).

use xcr_crypto::domain_hash;
use xcr_primitives::{Amount, EpochId, Hash32};

/// Asynchronous conservation-checked locality bridge bundle between two latency-isolated meshes
/// (e.g. Earth <-> Lunar / Mars habitats or severed continents, `docs/LONG_TERM_SUSTAINABILITY.md` #7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalityBridgeCommit {
    pub source_zone_id: u32,
    pub target_zone_id: u32,
    pub source_epoch: EpochId,
    pub burned_on_source: Amount,
    pub claimable_on_target: Amount,
    pub stark_state_root: Hash32,
}

impl LocalityBridgeCommit {
    pub fn is_conservation_valid(&self) -> bool {
        self.source_zone_id != self.target_zone_id
            && !self.burned_on_source.is_zero()
            && self.burned_on_source == self.claimable_on_target
            && self.stark_state_root != Hash32::ZERO
    }

    pub fn bridge_nullifier(&self) -> Hash32 {
        domain_hash(
            "XCR.NET.LOCALITY_BRIDGE_NULLIFIER.V1",
            &[
                &self.source_zone_id.to_le_bytes(),
                &self.target_zone_id.to_le_bytes(),
                &self.source_epoch.0.to_le_bytes(),
                &self.burned_on_source.bits().to_le_bytes(),
                self.stark_state_root.as_bytes(),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locality_bridge_commit_enforces_conservation() {
        let bridge = LocalityBridgeCommit {
            source_zone_id: 1,
            target_zone_id: 2,
            source_epoch: EpochId(1_000),
            burned_on_source: Amount::from_credits(250).unwrap(),
            claimable_on_target: Amount::from_credits(250).unwrap(),
            stark_state_root: Hash32::from_bytes([0x99; 32]),
        };
        assert!(bridge.is_conservation_valid());
        assert_ne!(bridge.bridge_nullifier(), Hash32::ZERO);
    }
}
