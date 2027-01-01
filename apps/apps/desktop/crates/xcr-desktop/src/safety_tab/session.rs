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

//! The decoy session, the notebook it opens, and the hooks the backend calls after money moves.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use xcr_primitives::Amount;
use xcr_sdk::{
    ShamirShare, SlotRole, WalletNotebook, ZeroizingSeed, account_keypair, combine_secret_shamir,
    encode_mnemonic_24, network_seed,
};
use xcr_wallet::duress_pin::DecoyScratch;
use xcr_wallet::wallet_safety;
use xcr_wallet::wallet_safety::{SafetyView, notebook_path};

use crate::backend::{ActiveNetworkMode, SharedUiState, UiSnapshot, mutate_state, set_toast};

/// A duress PIN "set" inside a decoy session: the decoy can't hold a second decoy, so the PIN
/// and the wallet it would open live in that session's memory until it locks. Kept so that
/// what a real wallet does with its duress PIN (open the Silent SOS setup for it) the decoy
/// does with this one (`backend/sos.rs`, `session_decoy_seed`). The PIN is kept only as a hash.
pub(super) struct SessionPin {
    pub(super) pin: [u8; 32],
    pub(super) master: ZeroizingSeed,
}

/// What the real wallet's view was when a decoy session opened: put back when it locks. The
/// decoy may switch network or change settings; what it saves goes to its throwaway folder, and
/// the network is saved nowhere, so neither the app's folder nor a missing settings file can
/// say what the real wallet's view was.
pub(crate) struct RealView {
    pub(crate) mode: ActiveNetworkMode,
    pub(crate) settings: String,
    /// The miner, the nodes and the node lists, which the decoy changes for the whole app.
    pub(crate) app: crate::backend::AppWide,
}

/// An open decoy session: the app folder it stands in for, its throwaway folder, a duress PIN
/// set inside it, and the real wallet's view to put back.
struct DecoySession {
    real: PathBuf,
    scratch: DecoyScratch,
    pin: Option<SessionPin>,
    view: RealView,
}

/// The open decoy sessions, one at most per app folder. Everything a session holds belongs to
/// its app folder alone: another folder (another app's data, or a test's) never sees it, and
/// it goes when that folder's wallet locks or another wallet opens there.
static DECOYS: Mutex<Vec<DecoySession>> = Mutex::new(Vec::new());

/// Runs `f` on the decoy session open for `app_dir`, if there is one.
fn with_decoy<R>(app_dir: &Path, f: impl FnOnce(&mut DecoySession) -> R) -> Option<R> {
    let mut all = DECOYS.lock().unwrap();
    all.iter_mut().find(|d| d.real == app_dir).map(f)
}

/// Where wallet data goes: the app's folder, or its decoy session's throwaway folder.
pub(crate) fn data_dir(app_dir: &Path) -> PathBuf {
    with_decoy(app_dir, |d| d.scratch.path().to_path_buf()).unwrap_or_else(|| app_dir.to_path_buf())
}

/// The app's own folder, even when `dir` is a decoy session's throwaway folder. For things that
/// aren't wallet data: the background node and updates.
pub(crate) fn real_dir(dir: &Path) -> PathBuf {
    let all = DECOYS.lock().unwrap();
    all.iter()
        .find(|d| d.scratch.path() == dir)
        .map_or_else(|| dir.to_path_buf(), |d| d.real.clone())
}

/// `true` while the duress PIN's wallet is open in the app whose folder is `app_dir`.
pub(crate) fn decoy_open(app_dir: &Path) -> bool {
    with_decoy(app_dir, |_| ()).is_some()
}

/// The duress PIN set in `app_dir`'s decoy session: read or replace it. `None` without a
/// decoy session.
pub(super) fn with_session_pin<R>(
    app_dir: &Path,
    f: impl FnOnce(&mut Option<SessionPin>) -> R,
) -> Option<R> {
    with_decoy(app_dir, |d| f(&mut d.pin))
}

/// Called after an unlock with what opened. Starts a decoy session for the decoy, and loads the
/// wallet's notebook into the snapshot either way. `app_dir` is the app's own folder.
pub(crate) fn begin_session(app_dir: &Path, st: &mut UiSnapshot, seed: &[u8; 32], role: SlotRole) {
    // Whatever was open in this folder before is over: its throwaway folder and PIN go.
    DECOYS.lock().unwrap().retain(|d| d.real != app_dir);
    if role.is_decoy()
        && let Ok(scratch) = DecoyScratch::create()
    {
        DECOYS.lock().unwrap().push(DecoySession {
            real: app_dir.to_path_buf(),
            scratch,
            pin: None,
            view: RealView {
                mode: st.active_mode,
                settings: crate::backend::format_settings_body(st),
                app: crate::backend::app_wide_now(),
            },
        });
    }
    let path = notebook_path(&data_dir(app_dir), st.account_address);
    let mut safety = SafetyView::default();
    safety.notebook = WalletNotebook::load(&path, seed);
    safety.duress_on = role == SlotRole::Guarded;
    st.safety = safety;
}

/// After switching network: the notebook of the wallet's address there (keys and addresses are
/// per network). The rest of the session stays as it is.
pub(crate) fn reload_notebook(app_dir: &Path, st: &mut UiSnapshot, seed: &[u8; 32]) {
    let path = notebook_path(&data_dir(app_dir), st.account_address);
    st.safety.notebook = WalletNotebook::load(&path, seed);
}

/// Called on lock with the app's own folder. Ends its decoy session (deleting its folder and
/// forgetting a PIN set in it) and, if one was open, returns the real wallet's view to put
/// back.
pub(crate) fn end_session(app_dir: &Path, st: &mut UiSnapshot) -> Option<RealView> {
    st.safety = SafetyView::default();
    let mut all = DECOYS.lock().unwrap();
    let at = all.iter().position(|d| d.real == app_dir)?;
    Some(all.remove(at).view)
}

pub(super) fn save_notebook(app_dir: &Path, st: &UiSnapshot, seed: &[u8; 32]) {
    let path = notebook_path(&data_dir(app_dir), st.account_address);
    let _ = st.safety.notebook.save(&path, seed);
}

pub(super) fn mainnet(st: &UiSnapshot) -> bool {
    st.active_mode == ActiveNetworkMode::MainnetLiveOrStandby
}

/// After a send went through: remember the recipient, fill the envelope, raise alerts.
pub(crate) fn after_send(
    app_dir: &Path,
    state: &SharedUiState,
    seed: &[u8; 32],
    to: &str,
    amount: Amount,
) {
    mutate_state(state, |st| {
        let main = mainnet(st);
        if wallet_safety::after_send(&mut st.safety, to, amount, main) {
            save_notebook(app_dir, st, seed);
        }
    });
}

/// After the history noticed a balance change, or a private payment came in.
pub(crate) fn after_balance_change(state: &SharedUiState, kind: &str, amount: Amount) {
    mutate_state(state, |st| {
        if let Some(text) = wallet_safety::after_balance_change(&mut st.safety, kind, amount) {
            set_toast(st, text, true);
        }
    });
}

/// Parses newline-, semicolon-, or comma-separated `xcrshare1_...` Guardian Share URIs and
/// reconstructs `(short_address, mnemonic_24_words)`.
pub(crate) fn reconstruct_from_share_lines(
    raw_shares: &str,
    mode: ActiveNetworkMode,
) -> Result<(String, String), String> {
    let tokens: Vec<&str> = raw_shares
        .split(['\n', '\r', ';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return Err(String::from(
            "Paste at least two share codes (each starts with xcrshare1_).",
        ));
    }
    let mut parsed = Vec::with_capacity(tokens.len());
    for tok in tokens {
        let sh = ShamirShare::from_uri(tok).map_err(|e| format!("{e}"))?;
        parsed.push(sh);
    }
    let master_seed = combine_secret_shamir(&parsed).map_err(|e| format!("{e}"))?;
    let words = encode_mnemonic_24(master_seed.as_bytes());
    let net_seed = network_seed(master_seed.as_bytes(), mode.network());
    let short_addr = account_keypair(&net_seed).address().short_hex();
    Ok((short_addr, words))
}
