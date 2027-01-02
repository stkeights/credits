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

//! An app folder and the command thread's shared state, for tests that open wallets through
//! the command thread's own entry point. They change process-wide state (the decoy session,
//! core's network and armed wallet, the miner): such tests hold [`super::guards_test_lock`].

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use xcr_sdk::{UnlockedSeed, ZeroizingSeed, encode_mnemonic_24};

use super::dispatch::{CommandCtx, handle_command};
use super::worker::Worker;
use super::{SharedUiState, UiSnapshot, UserCommand, read_state};
use crate::safety_tab::SafetyCommand;

pub(super) const PASSWORD: &str = "correct horse battery";
pub(super) const PIN: &str = "25804619";

/// One app folder and the command thread's shared state.
pub(super) struct App {
    pub(super) dir: PathBuf,
    pub(super) state: SharedUiState,
    pub(super) unlocked: Arc<Mutex<Option<UnlockedSeed>>>,
    pub(super) bot: Arc<Mutex<Option<ZeroizingSeed>>>,
    pub(super) t_port: Arc<Mutex<Option<u16>>>,
    pub(super) m_port: Arc<Mutex<Option<u16>>>,
}

impl App {
    pub(super) fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("xcr-desk-sos-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
        Self {
            dir,
            state: Arc::new(Mutex::new(Arc::new(UiSnapshot::default()))),
            unlocked: Arc::new(Mutex::new(None)),
            bot: Arc::new(Mutex::new(None)),
            t_port: Arc::new(Mutex::new(None)),
            m_port: Arc::new(Mutex::new(None)),
        }
    }

    pub(super) fn run(&self, cmd: UserCommand) {
        handle_command(
            cmd,
            &self.dir,
            &self.state,
            &self.unlocked,
            &self.bot,
            &self.t_port,
            &self.m_port,
        );
    }

    /// The last toast, cleared.
    pub(super) fn toast(&self) -> String {
        let said = read_state(&self.state)
            .toast
            .clone()
            .map(|(s, ..)| s)
            .unwrap_or_default();
        super::mutate_state(&self.state, |st| st.toast = None);
        said
    }

    pub(super) fn snap(&self) -> Arc<UiSnapshot> {
        read_state(&self.state)
    }

    pub(super) fn wallet(&self) -> PathBuf {
        self.dir.join("wallet.dat")
    }

    /// Runs `f` with a command context as the command thread would make one now.
    pub(super) fn ctx<T>(&self, f: impl FnOnce(&CommandCtx<'_>) -> T) -> T {
        let wallet = self.wallet();
        let cache = self.dir.join("public_identity.hex");
        let ctx = CommandCtx {
            real_app_dir: &self.dir,
            state: &self.state,
            unlocked_seed: &self.unlocked,
            bot_proxy_seed: &self.bot,
            t_port: &self.t_port,
            m_port: &self.m_port,
            wallet_file: &wallet,
            pubkey_cache_file: &cache,
        };
        f(&ctx)
    }

    /// Runs `f` with a worker as the command thread would make one now.
    pub(super) fn worker<T>(&self, f: impl FnOnce(&Worker<'_>) -> T) -> T {
        let wallet = self.wallet();
        let cache = self.dir.join("public_identity.hex");
        let ctx = CommandCtx {
            real_app_dir: &self.dir,
            state: &self.state,
            unlocked_seed: &self.unlocked,
            bot_proxy_seed: &self.bot,
            t_port: &self.t_port,
            m_port: &self.m_port,
            wallet_file: &wallet,
            pubkey_cache_file: &cache,
        };
        f(&Worker::new(&ctx))
    }

    /// A new wallet with a duress PIN whose decoy is `decoy`, left locked.
    pub(super) fn with_duress_pin(name: &str, decoy: &[u8; 32]) -> Self {
        let app = Self::new(name);
        app.run(UserCommand::CreateOrSetupWallet {
            password: Some(PASSWORD.into()),
            recovery_words: None,
        });
        app.run(UserCommand::Safety(SafetyCommand::SetDuressPin {
            password: PASSWORD.into(),
            pin: PIN.into(),
            decoy_words: encode_mnemonic_24(decoy),
        }));
        assert_eq!(app.toast(), "Duress PIN is on.");
        app.run(UserCommand::LockWallet);
        app
    }
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// True while the duress PIN's decoy is open in `app` (its data goes to a throwaway folder).
pub(super) fn in_decoy(app: &App) -> bool {
    crate::safety_tab::data_dir(&app.dir) != app.dir
}
