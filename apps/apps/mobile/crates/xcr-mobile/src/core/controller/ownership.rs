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

//! Deeds, endorsements and the deposit filter on the command thread. The commands themselves
//! are shared with Credits Desktop (`xcr_wallet::ownership_panel`).

use xcr_wallet::ownership_panel::{self, OwnershipCommand, OwnershipCtx};

use super::{Worker, mutate, now_secs, read, toast};

impl Worker {
    pub(super) fn handle_ownership(&self, cmd: OwnershipCommand) {
        let Some(seed) = self.seed() else { return };
        let snap = read(&self.state);
        let key = (snap.address, snap.network);
        let net = snap.network.tag();
        let journal = self
            .paths
            .data()
            .join(ownership_panel::journal_file_name(&snap.address, net));
        let signs = !matches!(
            cmd,
            OwnershipCommand::Refresh
                | OwnershipCommand::Lookup { .. }
                | OwnershipCommand::CheckProof { .. }
        );
        mutate(&self.state, |st| {
            st.ownership.busy = true;
            if signs {
                st.busy = Some("Signing…".to_owned());
            }
        });
        self.repaint();
        let update = ownership_panel::run(
            cmd,
            &OwnershipCtx {
                seed: &seed,
                journal: &journal,
                node: self.endpoint(),
                now_unix: now_secs(),
                needs_load: !snap.ownership.is_loaded_for(&key),
            },
        );
        mutate(&self.state, |st| {
            if let Some((msg, ok)) = update.toast.clone() {
                toast(st, msg, ok);
            }
            st.ownership.apply(update, key);
            st.ownership.busy = false;
            if signs {
                st.busy = None;
            }
        });
        self.repaint();
    }
}
