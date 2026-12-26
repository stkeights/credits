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

//! Keeps the other-chain engine (`xcr_multichain::app`) in step with the wallet: it holds keys
//! only while this wallet is unlocked, and always the keys of the wallet, network and data
//! folder in use.

use std::sync::{Arc, Mutex};

use xcr_multichain::app::Engine;

use super::Worker;
use super::shared::read;
use crate::core::net::Network;

/// The engine, and which wallet it was last handed.
pub(super) struct Link {
    engine: Arc<Engine>,
    /// A fingerprint of the master seed, network and data folder the engine holds; `None`
    /// while it is locked.
    holds: Mutex<Option<[u8; 32]>>,
}

impl Link {
    pub(super) fn new(engine: Arc<Engine>) -> Self {
        Self {
            engine,
            holds: Mutex::new(None),
        }
    }
}

/// The other chains' network that goes with a Credits network: real money with mainnet, test
/// coins with the practice network.
pub fn external_network(network: Network) -> xcr_multichain::Network {
    match network {
        Network::Mainnet => xcr_multichain::Network::Mainnet,
        Network::Testnet => xcr_multichain::Network::Practice,
    }
}

impl Worker {
    /// Hands the engine the wallet now unlocked, or locks it. Called after every command, so
    /// unlock, lock, a network switch and the decoy wallet opening or closing all reach it.
    pub(super) fn sync_external(&self) {
        let st = read(&self.state);
        let dir = self.paths.data();
        // A wallet whose seed an earlier build made guessable gets no keys on other chains:
        // they would be guessable too. It gets them once moved to a new wallet.
        let master = if st.ready() && !st.seed_outdated {
            self.seed.lock().unwrap().as_ref().map(|s| *s.master())
        } else {
            None
        };
        let network = external_network(st.network);
        let want = master.as_ref().map(|seed| {
            let tag = [u8::from(network == xcr_multichain::Network::Mainnet)];
            xcr_crypto::domain_hash(
                "XCR.MOBILE.EXTERNAL_SESSION.V1",
                &[seed, &tag, dir.to_string_lossy().as_bytes()],
            )
            .0
        });
        let mut holds = self.external.holds.lock().unwrap();
        if *holds == want {
            return;
        }
        match &master {
            // The master seed, not the per-network Credits seed: other chains tell their own
            // networks apart, and the recovery words must restore these keys.
            Some(seed) => self.external.engine.unlock(seed, network, dir),
            None => self.external.engine.lock(),
        }
        *holds = want;
    }
}
