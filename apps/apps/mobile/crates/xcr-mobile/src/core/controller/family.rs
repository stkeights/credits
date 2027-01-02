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

//! Family Accounts and the vault guardian key on the command thread. The wallet logic is shared
//! with Credits Desktop in `xcr_wallet::family` and `xcr_wallet::guardian`; anything that signs
//! arrives here only after the review sheet.

use xcr_wallet::family::FamilyAction;
use xcr_wallet::guardian::GuardianAction;
use xcr_wallet::payments::PaymentsCtx;

use super::{Worker, mutate, now_secs, read};
use crate::core::net::Network;

impl Worker {
    /// `dir` is [`crate::core::storage::Paths::data`], so a decoy session's family files stay in
    /// its throwaway folder.
    fn wallet_ctx<'a>(&self, network: Network, dir: &'a std::path::Path) -> PaymentsCtx<'a> {
        PaymentsCtx {
            seed: self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes()),
            node: self.endpoint(),
            dir,
            network: network.tag(),
            now_unix: now_secs(),
        }
    }

    pub(super) fn family(&self, action: FamilyAction) {
        let snap = read(&self.state);
        let dir = self.paths.data();
        let ctx = self.wallet_ctx(snap.network, &dir);
        // Background refreshes stay quiet when they fail; the screen keeps what it had.
        let quiet = action.is_background();
        let mut view = snap.family.clone();
        let res = xcr_wallet::family::run(action, &ctx, &mut view);
        mutate(&self.state, |st| st.family = view);
        match res {
            Ok(m) if !m.is_empty() => self.ok(m),
            Err(e) if !quiet => self.fail(e),
            _ => {}
        }
    }

    pub(super) fn guardian(&self, action: GuardianAction) {
        let snap = read(&self.state);
        let dir = self.paths.data();
        let ctx = self.wallet_ctx(snap.network, &dir);
        let quiet = action.is_background();
        let mut view = snap.guardian.clone();
        let res = xcr_wallet::guardian::run(action, &ctx, &mut view);
        mutate(&self.state, |st| st.guardian = view);
        match res {
            Ok(m) if !m.is_empty() => self.ok(m),
            Err(e) if !quiet => self.fail(e),
            _ => {}
        }
    }
}
