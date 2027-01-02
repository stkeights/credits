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

//! Tax records: the wallet's encrypted history, kept in step with its balance (`xcr_sdk::AccountBook`).

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::{env, fs};

use xcr_primitives::{Address, Amount};

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::snapshot::{ActiveNetworkMode, SharedUiState, mutate_state, read_state, set_toast};

static ACCOUNT_BOOK: Mutex<Option<xcr_sdk::AccountBook>> = Mutex::new(None);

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
    f: impl FnOnce(&mut xcr_sdk::AccountBook) -> R,
) -> R {
    let path = history_file(app_dir, addr, mode);
    let mut guard = ACCOUNT_BOOK.lock().unwrap();
    if guard
        .as_ref()
        .is_none_or(|b| b.history_path() != path.as_path())
    {
        count_the_safety_vault_from_now(&path);
        *guard = Some(xcr_sdk::AccountBook::open(path));
    }
    f(guard.as_mut().expect("just opened"))
}

/// The history's last balance used to be the Account alone; it is now Account plus Safety Vault.
/// Once per wallet, the old reading is set aside so the first new one starts the count again,
/// instead of taking XCR already in the Safety Vault for a payment received.
pub(super) fn count_the_safety_vault_from_now(history: &Path) {
    let mark = history.with_extension("vault");
    if !mark.exists() {
        let _ = std::fs::remove_file(history.with_extension("balance"));
        let _ = std::fs::write(mark, "The last balance counts Pocket plus Safety Vault.\n");
    }
}

/// Writes down something the wallet did, in the current wallet's history, and refreshes the
/// persistent activity list shown on the Activity screen.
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
    let entries = with_book(app_dir, snap.account_address, snap.active_mode, |b| {
        b.record(seed, kind, amount, reference, memo);
        let mut all = b.entries(seed);
        all.reverse();
        if all.len() > 500 {
            all.truncate(500);
        }
        all
    });
    mutate_state(state, |st| {
        st.activity_history = entries;
    });
}

/// Reloads persistent encrypted activity entries from `AccountBook` (newest first) into the
/// snapshot for the current wallet and network.
pub(crate) fn load_activity_history_into_snapshot(
    app_dir: &Path,
    addr: Address,
    mode: ActiveNetworkMode,
    seed: &[u8; 32],
    st: &mut super::snapshot::UiSnapshot,
) {
    let mut entries = with_book(app_dir, addr, mode, |b| b.entries(seed));
    entries.reverse();
    if entries.len() > 500 {
        entries.truncate(500);
    }
    st.activity_history = entries;
}

pub(super) fn handle_refresh_activity_history(ctx: &CommandCtx<'_>) {
    let Some(seed) = ctx
        .unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        return;
    };
    let snap = read_state(ctx.state);
    let app_dir = ctx.data_dir();
    let mut entries = with_book(&app_dir, snap.account_address, snap.active_mode, |b| {
        b.entries(&seed)
    });
    entries.reverse();
    if entries.len() > 500 {
        entries.truncate(500);
    }
    mutate_state(ctx.state, |st| {
        st.activity_history = entries;
    });
}

/// The user's Downloads folder, if there is one.
pub(super) fn downloads_dir() -> Option<PathBuf> {
    let home = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME"))?;
    let d = PathBuf::from(home).join("Downloads");
    d.is_dir().then_some(d)
}

pub(super) fn handle_export_tax_records(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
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
            return;
        };
        let snap = read_state(state);
        // A cash link's reference spends the money, so it never reaches the file.
        let csv = super::tax::plain_csv(app_dir, state, &seed, year);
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
                        "Saved {rows} payment{} to {}",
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
}
