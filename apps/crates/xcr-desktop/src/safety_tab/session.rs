// SPDX-License-Identifier: Apache-2.0

//! The decoy session, the notebook it opens, and the hooks the backend calls after money moves.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use xcr_cli::duress_pin::DecoyScratch;
use xcr_cli::wallet_safety;
use xcr_cli::wallet_safety::{SafetyView, notebook_path};
use xcr_sdk::{
    ShamirShare, SlotRole, WalletNotebook, combine_secret_shamir, encode_mnemonic_24, network_seed,
    pocket_keypair,
};
use xcr_types::Amount;

use crate::backend::{ActiveNetworkMode, SharedUiState, UiSnapshot, mutate_state, set_toast};

/// The open decoy session: its throwaway folder and the real data folder it stands in for.
static DECOY: Mutex<Option<(DecoyScratch, PathBuf)>> = Mutex::new(None);

/// Where wallet data goes: the app's folder, or the decoy session's throwaway folder.
pub(crate) fn data_dir(app_dir: &Path) -> PathBuf {
    match DECOY.lock().unwrap().as_ref() {
        Some((scratch, real)) if real == app_dir => scratch.path().to_path_buf(),
        _ => app_dir.to_path_buf(),
    }
}

/// The app's own folder, even when `dir` is a decoy session's throwaway folder. For things that
/// aren't wallet data: the background node and updates.
pub(crate) fn real_dir(dir: &Path) -> PathBuf {
    match DECOY.lock().unwrap().as_ref() {
        Some((scratch, real)) if scratch.path() == dir => real.clone(),
        _ => dir.to_path_buf(),
    }
}

/// `true` while the duress PIN's wallet is open.
pub(crate) fn decoy_open() -> bool {
    DECOY.lock().unwrap().is_some()
}

/// Called after an unlock with what opened. Starts a decoy session for the decoy, and loads the
/// wallet's notebook into the snapshot either way.
pub(crate) fn begin_session(app_dir: &Path, st: &mut UiSnapshot, seed: &[u8; 32], role: SlotRole) {
    super::duress_ops::forget_session_decoy();
    if role.is_decoy() {
        if let Ok(scratch) = DecoyScratch::create() {
            *DECOY.lock().unwrap() = Some((scratch, app_dir.to_path_buf()));
        }
    } else {
        *DECOY.lock().unwrap() = None;
    }
    let path = notebook_path(&data_dir(app_dir), st.pocket_address);
    st.safety = SafetyView {
        notebook: WalletNotebook::load(&path, seed),
        duress_on: role == SlotRole::Guarded,
        ..SafetyView::default()
    };
}

/// After switching network: the notebook of the wallet's address there (keys and addresses are
/// per network). The rest of the session stays as it is.
pub(crate) fn reload_notebook(app_dir: &Path, st: &mut UiSnapshot, seed: &[u8; 32]) {
    let path = notebook_path(&data_dir(app_dir), st.pocket_address);
    st.safety.notebook = WalletNotebook::load(&path, seed);
}

/// Called on lock. Ends a decoy session (deleting its folder) and returns `true` if one was
/// open, so the backend can put the real wallet's view back.
pub(crate) fn end_session(st: &mut UiSnapshot) -> bool {
    super::duress_ops::forget_session_decoy();
    st.safety = SafetyView::default();
    DECOY.lock().unwrap().take().is_some()
}

pub(super) fn save_notebook(app_dir: &Path, st: &UiSnapshot, seed: &[u8; 32]) {
    let path = notebook_path(&data_dir(app_dir), st.pocket_address);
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
            "Paste at least two xcrshare1_ Guardian Share lines.",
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
    let short_addr = pocket_keypair(&net_seed).address().short_hex();
    Ok((short_addr, words))
}
