// SPDX-License-Identifier: Apache-2.0

//! Tax records: the wallet's encrypted history, kept in step with its balance (`xcr_sdk::PocketBook`).

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::{env, fs};

use xcr_types::{Address, Amount};

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::snapshot::{ActiveNetworkMode, SharedUiState, mutate_state, read_state, set_toast};

static POCKET_BOOK: Mutex<Option<xcr_sdk::PocketBook>> = Mutex::new(None);

/// One history per wallet and network, so practice coins never mix with real ones.
fn history_file(app_dir: &Path, addr: Address, mode: ActiveNetworkMode) -> PathBuf {
    let net = match mode {
        ActiveNetworkMode::PracticeTestnet => "practice",
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
    };
    app_dir.join(format!("history-{}-{net}.dat", addr.short_hex()))
}

/// Runs `f` with the history book of this wallet on this network.
pub(super) fn with_book<R>(
    app_dir: &Path,
    addr: Address,
    mode: ActiveNetworkMode,
    f: impl FnOnce(&mut xcr_sdk::PocketBook) -> R,
) -> R {
    let path = history_file(app_dir, addr, mode);
    let mut guard = POCKET_BOOK.lock().unwrap();
    if guard
        .as_ref()
        .is_none_or(|b| b.history_path() != path.as_path())
    {
        *guard = Some(xcr_sdk::PocketBook::open(path));
    }
    f(guard.as_mut().expect("just opened"))
}

/// Writes down something the wallet did, in the current wallet's history.
pub(crate) fn record_in_book(
    app_dir: &Path,
    state: &SharedUiState,
    seed: &[u8; 32],
    kind: &str,
    amount: Amount,
    reference: &str,
    memo: &str,
) {
    let snap = read_state(state);
    with_book(app_dir, snap.pocket_address, snap.active_mode, |b| {
        b.record(seed, kind, amount, reference, memo);
    });
}

/// The user's Downloads folder, if there is one.
fn downloads_dir() -> Option<PathBuf> {
    let home = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME"))?;
    let d = PathBuf::from(home).join("Downloads");
    d.is_dir().then_some(d)
}

pub(super) fn handle_export_tax_records(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::ExportTaxRecords { year } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let snap = read_state(state);
        let entries = with_book(app_dir, snap.pocket_address, snap.active_mode, |b| {
            b.entries(&seed)
        });
        let csv = xcr_sdk::tax_csv(&entries, year);
        let rows = csv.lines().count().saturating_sub(1);
        let practice = if snap.active_mode == ActiveNetworkMode::PracticeTestnet {
            "practice-"
        } else {
            ""
        };
        let span = year.map_or_else(|| "all".to_string(), |y| y.to_string());
        let path = downloads_dir()
            .unwrap_or_else(|| app_dir.to_path_buf())
            .join(format!("credits-{practice}tax-{span}.csv"));
        match fs::write(&path, csv) {
            Ok(()) => mutate_state(state, |st| {
                st.last_tax_export = path.display().to_string();
                set_toast(
                    st,
                    format!(
                        "✔ Saved {rows} payment{} to {}",
                        if rows == 1 { "" } else { "s" },
                        path.display()
                    ),
                    true,
                );
            }),
            Err(e) => mutate_state(state, |st| {
                set_toast(st, format!("Couldn't save {}: {e}", path.display()), false);
            }),
        }
    }
    true
}
