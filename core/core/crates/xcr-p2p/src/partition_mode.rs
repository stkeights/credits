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

//! **Continental Partition Settlement Mode Controller** (`docs/LONG_TERM_SUSTAINABILITY.md` #26).

/// Settlement regime selected automatically according to reachable global committee weight (#26).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementConnectivityMode {
    /// `> 2/3` (`>= 6_667 bps`) of global committee weight reachable: normal 1-RTT L1 finality.
    GlobalFastQuorum,
    /// `< 2/3` reachable for `>= partition_grace_epochs`: restrict new local commerce to pre-escrowed
    /// `StoredOfflineAllowance` claims so partitioned continents merge with zero chain reorgs on heal.
    PartitionOfflineAllowance,
}

/// Tracks reachable quorum weight and switches deterministically into `PartitionOfflineAllowance`
/// mode during multi-epoch submarine cable cuts or geomagnetic storms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionModeController {
    pub degraded_epochs: u32,
    pub partition_grace_epochs: u32,
    pub mode: SettlementConnectivityMode,
}

impl PartitionModeController {
    pub const fn new(partition_grace_epochs: u32) -> Self {
        Self {
            degraded_epochs: 0,
            partition_grace_epochs: if partition_grace_epochs == 0 {
                3
            } else {
                partition_grace_epochs
            },
            mode: SettlementConnectivityMode::GlobalFastQuorum,
        }
    }

    pub fn observe_reachable_quorum_bps(
        &mut self,
        reachable_bps: u32,
    ) -> SettlementConnectivityMode {
        if reachable_bps >= 6_667 {
            self.degraded_epochs = 0;
            self.mode = SettlementConnectivityMode::GlobalFastQuorum;
        } else {
            self.degraded_epochs = self.degraded_epochs.saturating_add(1);
            if self.degraded_epochs >= self.partition_grace_epochs {
                self.mode = SettlementConnectivityMode::PartitionOfflineAllowance;
            }
        }
        self.mode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_controller_transitions_after_grace_epochs() {
        let mut ctrl = PartitionModeController::new(3);
        assert_eq!(
            ctrl.observe_reachable_quorum_bps(4_500),
            SettlementConnectivityMode::GlobalFastQuorum
        );
        let _ = ctrl.observe_reachable_quorum_bps(4_500);
        assert_eq!(
            ctrl.observe_reachable_quorum_bps(4_500),
            SettlementConnectivityMode::PartitionOfflineAllowance
        );
        assert_eq!(
            ctrl.observe_reachable_quorum_bps(8_000),
            SettlementConnectivityMode::GlobalFastQuorum
        );
    }
}
