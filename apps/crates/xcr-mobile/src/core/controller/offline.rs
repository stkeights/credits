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

//! Paying with no internet and sending with poor internet (`docs/OFFLINE.md`).
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! The wallet-side logic is shared with Credits Desktop in `xcr_wallet::offline`.

use xcr_wallet::offline::{OfflineAction, OfflineCtx, load_on_chain, run};

use super::{Worker, mutate, now_secs, read};

impl Worker {
    pub(super) fn offline(&self, action: OfflineAction) {
        let snap = read(&self.state);
        let seed = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
        let network = snap.network.tag();
        let node = self.endpoint();
        let ctx = OfflineCtx {
            seed,
            node,
            dir: &self.paths.data(),
            network,
            now_unix: now_secs(),
        };
        let quiet = action.is_background();
        let refresh = action == OfflineAction::Refresh;
        let mut view = snap.offline.clone();
        let res = run(action, &ctx, &mut view);
        if refresh && view.online {
            load_on_chain(node, &mut view);
        }
        mutate(&self.state, |st| st.offline = view);
        // This wallet's payments to send later are listed in the outbox too.
        if let Some(seed) = &seed {
            self.sync_outbox(seed);
        }
        match res {
            Ok(m) if !m.is_empty() => self.ok(m),
            Err(e) if !quiet => self.fail(e),
            _ => {}
        }
    }
}
