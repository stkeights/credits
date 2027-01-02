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

//! What the Settings screen changes: appearance, hidden figures, the network in use, the
//! backup reminder and the wallet's handle. Also the two commands that only nudge the app.

use xcr_p2p::NodeRpcResponse;
use xcr_sdk::{UnlockedSeed, ZeroizingSeed};
use xcr_wallet::cli_register_handle_with_seed;

use super::shared::{mutate, network_error, read};
use super::{Worker, safety};
use crate::core::net::Network;
use crate::core::state::Appearance;
use crate::core::storage::save_network_handle;

/// Tells core which network the app is on. Core keeps one network for the whole process
/// (`xcr_wallet::cli_network`, mainnet unless told), and uses it for the scam shield's cancel
/// windows, the kit file's name and the decoy's keys in Silent SOS, the fiat escrow's mediator
/// rule and every other `cli_*` helper. Called before anything runs on a network: at start,
/// on every switch, and when a decoy session ends and the real wallet's network is back.
pub(super) fn tell_core_network(n: Network) {
    xcr_wallet::set_cli_network(n.profile());
}

impl Worker {
    pub(super) fn confirm_backup(&self) {
        mutate(&self.state, |st| st.backup_confirmed = true);
        self.save_settings();
    }

    pub(super) fn set_appearance(&self, v: Appearance) {
        mutate(&self.state, |st| st.appearance = v);
        self.save_settings();
    }

    pub(super) fn set_hide_figures(&self, v: bool) {
        mutate(&self.state, |st| st.hide_figures = v);
        self.save_settings();
    }

    pub(super) fn set_network(&self, n: Network) {
        if n == Network::Mainnet && read(&self.state).seed_outdated {
            return self.fail(
                "Move to a new wallet before using mainnet: this wallet's key can be guessed.",
            );
        }
        // Each network has its own keys and address; the seed's lock is released before
        // the state's is taken.
        tell_core_network(n);
        // Persist the target network before publishing `st.network` so a restart immediately
        // after observing the switch never reads the previous network from disk.
        {
            let st = read(&self.state);
            crate::core::storage::Settings {
                appearance: st.appearance,
                hide_figures: st.hide_figures,
                network: n,
                handle: st.handle.clone(),
                backup_confirmed: st.backup_confirmed,
                device_bound: st.device_bound,
                biometric_unlock: st.biometric_unlock,
            }
            .save(&self.paths);
        }
        let switched = self.seed.lock().unwrap().as_mut().map(|s| {
            s.set_network(n.profile());
            UnlockedSeed::new(ZeroizingSeed::new(*s.master()), n.profile())
        });
        mutate(&self.state, |st| {
            safety::reset_network_scoped_state(&self.paths, st, n, switched.as_ref());
        });
        if let Some(s) = switched {
            self.publish_stealth_address(ZeroizingSeed::new(*s.as_bytes()));
            self.load_lightning(s.as_bytes());
        }
        self.save_settings();
        self.load_home_node();
        let _ = self.poke.send(());
    }

    /// Registers `handle` for this wallet and remembers it for the network in use.
    pub(super) fn claim_handle(&self, handle: &str) {
        let Some(seed) = self.seed() else { return };
        match cli_register_handle_with_seed(&seed, handle, self.endpoint()) {
            Ok((shown, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
                let net = mutate(&self.state, |st| {
                    st.handle = shown.clone();
                    st.network
                });
                save_network_handle(&self.paths, net, &shown);
                self.save_settings();
                self.ok(format!("{shown} is yours"));
            }
            Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => self.fail(message),
            Ok(_) => self.fail("Unexpected reply from node."),
            Err(e) => self.fail(network_error(&e)),
        }
    }

    /// Wakes the poller, which fetches balances and the market now.
    pub(super) fn refresh(&self) {
        let _ = self.poke.send(());
    }

    pub(super) fn dismiss_toast(&self) {
        mutate(&self.state, |st| st.toast = None);
    }
}
