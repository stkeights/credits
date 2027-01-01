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

//! Runs each [`SafetyCommand`] on the backend thread: [`SafetyCtx`] and the routing table from
//! each command to its handler.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use xcr_primitives::Address;
use xcr_wallet::wallet_safety::{self, SafetyAction};

use crate::backend::{
    ActiveNetworkMode, SharedUiState, UnlockedSeed, mutate_state, read_state,
    refresh_vault_and_legacy_from_node, set_toast,
};

use super::command::SafetyCommand;
use super::session::{data_dir, save_notebook};
use super::{duress_ops, legacy_ops, shamir_ops, vault_ops};

/// What every Safeguards handler may use.
#[derive(Clone, Copy)]
pub(super) struct SafetyCtx<'a> {
    /// The app's own folder, even while the duress PIN's decoy is open.
    pub(super) app_dir: &'a Path,
    pub(super) wallet_file: &'a Path,
    pub(super) state: &'a SharedUiState,
    pub(super) unlocked_seed: &'a Arc<Mutex<Option<UnlockedSeed>>>,
    pub(super) primary: SocketAddr,
    pub(super) fallback: SocketAddr,
}

/// The unlocked wallet a command works on.
pub(super) struct Unlocked {
    /// The seed for the network in use.
    pub(super) seed: [u8; 32],
    pub(super) master_seed: [u8; 32],
    /// Where wallet data goes: the app's folder, or the decoy session's throwaway folder.
    pub(super) data_dir: PathBuf,
}

impl SafetyCtx<'_> {
    /// The unlocked wallet, or `None` after telling the user to unlock it.
    pub(super) fn unlocked(&self) -> Option<Unlocked> {
        let Some((seed, master_seed)) = self
            .unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| (*z.as_bytes(), *z.master()))
        else {
            self.toast("Unlock your wallet first.", false);
            return None;
        };
        Some(Unlocked {
            seed,
            master_seed,
            data_dir: data_dir(self.app_dir),
        })
    }

    pub(super) fn toast(&self, msg: impl Into<String>, ok: bool) {
        mutate_state(self.state, |st| set_toast(st, msg, ok));
    }

    /// Asks the wallet's own node, and the fallback node if that fails.
    pub(super) fn ask_either_node<T, E>(
        &self,
        ask: impl Fn(SocketAddr) -> Result<T, E>,
    ) -> Result<T, E> {
        ask(self.primary).or_else(|_| ask(self.fallback))
    }

    /// Reloads the vault and Legacy state of `owner` on `mode` from the network.
    pub(super) fn refresh_vault_and_legacy(
        &self,
        wallet: &Unlocked,
        mode: ActiveNetworkMode,
        owner: Address,
    ) {
        refresh_vault_and_legacy_from_node(
            &wallet.data_dir,
            mode,
            owner,
            &wallet.seed,
            self.primary,
            self.fallback,
            self.state,
        );
    }
}

/// Runs a Safeguards command on the backend thread.
pub(crate) fn handle(
    cmd: SafetyCommand,
    app_dir: &Path,
    wallet_file: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    primary: SocketAddr,
    fallback: SocketAddr,
) {
    let ctx = &SafetyCtx {
        app_dir,
        wallet_file,
        state,
        unlocked_seed,
        primary,
        fallback,
    };
    use SafetyCommand as C;
    match cmd {
        // These three work while the wallet is locked; every other handler asks for it unlocked.
        C::ClearShamirShares => shamir_ops::clear_shares(ctx),
        C::CombineShamirShares { raw_shares } => shamir_ops::combine_shares(&raw_shares, ctx),
        C::DismissExecutorCard => legacy_ops::dismiss_executor_card(ctx),

        C::Notebook(action) => apply_notebook_action(action, ctx),
        C::SetDuressPin {
            password,
            pin,
            decoy_words,
        } => duress_ops::set_pin(&password, &pin, &decoy_words, ctx),
        C::RemoveDuressPin { password } => duress_ops::remove_pin(&password, ctx),
        C::RefreshVaultAndLegacy => vault_ops::refresh(ctx),
        C::VaultQueueWithdrawTo {
            destination,
            amount_str,
        } => vault_ops::queue_withdraw_to(&destination, &amount_str, ctx),
        cmd @ C::SaveLegacyPlan { .. } => legacy_ops::save_plan(cmd, ctx),
        C::ClearLegacyPlan => legacy_ops::clear_plan(ctx),
        C::ProofOfLife => legacy_ops::heartbeat_ping(ctx),
        C::CancelLegacyClaim => legacy_ops::cancel_claim(ctx),
        C::ExportExecutorCard => legacy_ops::show_executor_card(ctx),
        C::ScanFinalizedLegacies => legacy_ops::scan_finalized(ctx),
        C::SplitShamirShares {
            threshold,
            total_shares,
        } => shamir_ops::split_shares(threshold, total_shares, ctx),
    }
}

/// Contacts, envelopes and alerts: the change is made by the shared wallet logic and saved in
/// the wallet's notebook.
fn apply_notebook_action(action: SafetyAction, ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let mut view = read_state(ctx.state).safety.clone();
    let res = wallet_safety::apply(action, &mut view);
    mutate_state(ctx.state, |st| {
        st.safety = view;
        match res {
            Ok(true) => save_notebook(ctx.app_dir, st, &wallet.seed),
            Ok(false) => {}
            Err(e) => set_toast(st, e, false),
        }
    });
}
