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

//! The wallet one background poller tick works for.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use xcr_primitives::Address;

use super::UnlockedSeed;
use super::snapshot::{ActiveNetworkMode, SharedUiState};

/// One tick's wallet: its view, its data folder and its seed, read together, so everything a
/// tick does is for one wallet even when another opens while it runs.
pub(super) struct TickWallet {
    pub(super) mode: ActiveNetworkMode,
    pub(super) addr: Address,
    pub(super) dir: PathBuf,
    seed: Option<[u8; 32]>,
}

impl TickWallet {
    pub(super) fn read(
        real_app_dir: &Path,
        state: &SharedUiState,
        unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    ) -> Self {
        // The seed first: opening a wallet sets its view and session before its seed, and
        // locking clears the seed before they go. The folder is read under the view's lock, as
        // sessions start and end under it.
        let seed = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes());
        let (mode, addr, dir) = {
            let st = state.lock().unwrap();
            let dir = crate::safety_tab::data_dir(real_app_dir);
            (st.active_mode, st.account_address, dir)
        };
        // A seed of another wallet or network than the view (one opening, locking or
        // switching) is not this tick's. Honor rotated account bindings for primary sessions.
        let primary_wallet = (dir == real_app_dir).then(|| real_app_dir.join("wallet.dat"));
        let seed = seed.filter(|s| {
            xcr_wallet::key_change::active_account_for_wallet(primary_wallet.as_deref(), s).0
                == addr
        });
        Self {
            mode,
            addr,
            dir,
            seed,
        }
    }

    /// The tick's seed, while its wallet is still the one open and its data still goes to the
    /// tick's folder: files are never written for a wallet that has locked.
    pub(super) fn seed(
        &self,
        real_app_dir: &Path,
        unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    ) -> Option<[u8; 32]> {
        let seed = self.seed?;
        let now = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes());
        (now == Some(seed) && crate::safety_tab::data_dir(real_app_dir) == self.dir).then_some(seed)
    }
}
