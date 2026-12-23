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

//! Moving to a new wallet when the seed was made by an earlier build and can be guessed.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use std::{fs, thread};

use xcr_crypto::PublicKey;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{PLAIN_WALLET_MAGIC, ZeroizingSeed, encode_mnemonic_24, open_wallet_bytes};
use xcr_wallet::cli_move_to_new_wallet_with_seeds;

use super::UnlockedSeed;
use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::history::record_in_book;
use super::node_supervisor::{ensure_node_running, stop_node_if_running};
use super::session::{apply_derived_identity, derive_identity_from_seed};
use super::snapshot::{
    ActiveNetworkMode, UiSnapshot, WalletMove, lock_unpoisoned, mutate_state, read_state, set_toast,
};

/// Records whether the wallet's seed is current, for code that runs while the wallet is locked.
const SEED_CHECK_FILE: &str = "seed_check.txt";
/// The replacement wallet, saved before any money moves to it.
const PENDING_MOVE_FILE: &str = "wallet-move-pending.dat";
/// The replacement wallet's seed while a move is in progress.
static PENDING_MOVE: Mutex<Option<ZeroizingSeed>> = Mutex::new(None);

/// Clears any staged wallet-move seed held in memory (called on wallet lock).
pub(super) fn clear_pending_move() {
    *lock_unpoisoned(&PENDING_MOVE) = None;
}

/// Writes down whether `seed` (the wallet at `addr`) is current, and returns `true` if it was
/// made by an earlier build and can be guessed.
pub(super) fn note_seed_check(app_dir: &Path, seed: &[u8; 32], addr: Address) -> bool {
    let current = xcr_sdk::is_current_seed(seed);
    let verdict = if current { "current" } else { "outdated" };
    let _ = fs::write(
        app_dir.join(SEED_CHECK_FILE),
        format!("{verdict} {}\n", Hash32(addr.0).to_hex()),
    );
    !current
}

/// `true` only if the wallet that owns `pk` has been checked and its seed is current. The mainnet
/// node can start while the wallet is locked, so it relies on this note.
pub(super) fn seed_checked_current(app_dir: &Path, pk: &PublicKey) -> bool {
    fs::read_to_string(app_dir.join(SEED_CHECK_FILE))
        .is_ok_and(|s| s.trim() == format!("current {}", Hash32(pk.to_address().0).to_hex()))
}

/// Why the money can't be moved yet, if there's a reason.
pub fn wallet_move_blocker(snap: &UiSnapshot) -> Option<&'static str> {
    if !snap.total_in_vault().is_zero() {
        Some(
            "Withdraw everything from your Safety Vault first. Withdrawals take 24 hours; then come back here.",
        )
    } else {
        None
    }
}

pub(super) fn handle_prepare_wallet_move(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        wallet_file,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    if app_dir != ctx.real_app_dir {
        mutate_state(state, |st| {
            set_toast(st, "Wallet move is not available in this session.", false);
        });
        return;
    }
    let UserCommand::PrepareWalletMove { password } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        // The master seed: it's what the wallet files hold.
        let Some(old) = lock_unpoisoned(unlocked_seed)
            .as_ref()
            .map(|z| ZeroizingSeed::new(*z.master()))
        else {
            mutate_state(state, |st| {
                set_toast(st, "Unlock your wallet first.", false)
            });
            return;
        };
        let snap = read_state(state);
        if let Some(why) = wallet_move_blocker(&snap) {
            mutate_state(state, |st| set_toast(st, why, false));
            return;
        }
        let pw = snap.encrypted_on_disk.then_some(password.as_str());
        // The new wallet is sealed with this wallet's password, so check it opens this wallet.
        let opens = fs::read(wallet_file)
            .ok()
            .and_then(|raw| open_wallet_bytes(&raw, pw).ok())
            .is_some_and(|s| xcr_crypto::ct_eq_slice(s.as_bytes(), old.as_bytes()));
        if !opens {
            mutate_state(state, |st| {
                set_toast(st, "That password doesn't open this wallet.", false);
            });
            return;
        }
        let pending_file = app_dir.join(PENDING_MOVE_FILE);
        // A wallet prepared earlier is reused: its words were shown, and money may already be
        // on its way to it.
        let reused = fs::read(&pending_file)
            .ok()
            .and_then(|raw| open_wallet_bytes(&raw, pw).ok())
            .map(|s| *s.as_bytes())
            .filter(|s| xcr_sdk::is_current_seed(s) && !xcr_crypto::ct_eq_slice(s, old.as_bytes()));
        let new_seed = if let Some(s) = reused {
            s
        } else {
            let s = xcr_sdk::new_master_seed();
            let mut bytes = match pw {
                Some(pw) => match xcr_sdk::seal_paired_wallet(&s, pw) {
                    Ok(b) => b.to_vec(),
                    Err(e) => {
                        mutate_state(state, |st| {
                            set_toast(st, format!("Couldn't encrypt the new wallet: {e}"), false);
                        });
                        return;
                    }
                },
                None => [PLAIN_WALLET_MAGIC.as_slice(), s.as_slice()].concat(),
            };
            let write_res = xcr_secrets::write_owner_only_file(&pending_file, &bytes);
            bytes.fill(0);
            std::hint::black_box(&mut bytes);
            if let Err(e) = write_res {
                mutate_state(state, |st| {
                    set_toast(st, format!("Couldn't save the new wallet: {e}"), false);
                });
                return;
            }
            s
        };
        let words = encode_mnemonic_24(&new_seed);
        let new_short = xcr_sdk::account_keypair(&xcr_sdk::network_seed(
            &new_seed,
            snap.active_mode.network(),
        ))
        .address()
        .short_hex();
        *lock_unpoisoned(&PENDING_MOVE) = Some(ZeroizingSeed::new(new_seed));
        mutate_state(state, |st| {
            st.wallet_move = WalletMove::Ready { words, new_short };
        });
    }
}

pub(super) fn handle_confirm_wallet_move(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        t_port,
        m_port,
        wallet_file,
        pubkey_cache_file,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    if app_dir != ctx.real_app_dir {
        mutate_state(state, |st| {
            set_toast(st, "Wallet move is not available in this session.", false);
        });
        return;
    }
    let UserCommand::ConfirmWalletMove = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let Some(old) = lock_unpoisoned(unlocked_seed)
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| {
                set_toast(st, "Unlock your wallet first.", false)
            });
            return;
        };
        let pending = lock_unpoisoned(&PENDING_MOVE)
            .as_ref()
            .map(|z| *z.as_bytes());
        let snap = read_state(state);
        let (Some(new_seed), WalletMove::Ready { new_short, .. }) = (pending, &snap.wallet_move)
        else {
            mutate_state(state, |st| st.wallet_move = WalletMove::Idle);
            return;
        };
        let new_short = new_short.clone();
        let ready_backup = snap.wallet_move.clone();
        if let Some(why) = wallet_move_blocker(&snap) {
            mutate_state(state, |st| set_toast(st, why, false));
            return;
        }
        mutate_state(state, |st| st.wallet_move = WalletMove::Moving);
        let ep = ctx.wallet_rpc_endpoint(snap.active_mode);
        // Both wallets' keys on the network in use: `old` is already the unlocked wallet's.
        let moved = match cli_move_to_new_wallet_with_seeds(
            &old,
            &xcr_sdk::network_seed(&new_seed, snap.active_mode.network()),
            snap.available_wallet_balance(),
            ep,
        ) {
            Ok(m) => m,
            Err(e) => {
                mutate_state(state, |st| {
                    st.wallet_move = ready_backup;
                    set_toast(
                        st,
                        format!(
                            "Nothing was moved: {e}. Your new wallet is saved, so you can try again."
                        ),
                        false,
                    );
                });
                return;
            }
        };
        if !moved.is_zero() {
            record_in_book(
                app_dir,
                state,
                &old,
                xcr_sdk::KIND_MOVED_OUT,
                moved,
                &new_short,
                xcr_sdk::MOVE_TO_NEW_WALLET_MEMO,
            );
        }
        // The old file is kept: anything left at the old address can still be recovered.
        let kept = app_dir.join(format!("wallet-earlier-build-{}.dat", snap.short_address));
        let pending_file = app_dir.join(PENDING_MOVE_FILE);
        let switched = fs::rename(wallet_file, &kept).and_then(|()| {
            fs::rename(&pending_file, wallet_file).inspect_err(|_| {
                let _ = fs::rename(&kept, wallet_file);
            })
        });
        if let Err(e) = switched {
            mutate_state(state, |st| {
                st.wallet_move = ready_backup;
                set_toast(
                    st,
                    format!(
                        "Your money was sent to the new wallet, but switching files failed ({e}). Try again, or restore the new wallet from its 24 words."
                    ),
                    false,
                );
            });
            return;
        }
        *lock_unpoisoned(&PENDING_MOVE) = None;
        let derived = derive_identity_from_seed(&new_seed, snap.active_mode);
        let _ = fs::write(pubkey_cache_file, &derived.pubkey_cache_hex);
        note_seed_check(app_dir, &new_seed, derived.mainnet_pubkey.to_address());
        let (new_practice, new_mainnet) = (derived.practice_pubkey, derived.mainnet_pubkey);
        let keys = ZeroizingSeed::new(*derived.keys_seed.as_bytes());
        *lock_unpoisoned(unlocked_seed) = Some(UnlockedSeed::new(
            ZeroizingSeed::new(new_seed),
            snap.active_mode.network(),
        ));
        let (onboarded, earning, run_main) = mutate_state(state, |st| {
            apply_derived_identity(st, derived);
            st.seed_outdated = false;
            st.balance = Amount::ZERO;
            st.session_start_balance = None;
            st.balance_history.clear();
            st.wallet_move = WalletMove::Done { moved };
            crate::safety_tab::begin_session(
                ctx.real_app_dir,
                st,
                keys.as_bytes(),
                xcr_sdk::SlotRole::Alone,
            );
            // The new wallet's own words: the checkup asks for them to be checked afresh.
            super::phrase_check::load(&crate::safety_tab::data_dir(ctx.real_app_dir), st);
            set_toast(st, "You're now using your new wallet.", true);
            (
                st.onboarding_done,
                st.earning_enabled,
                st.auto_mainnet_armed || st.active_mode == ActiveNetworkMode::MainnetLiveOrStandby,
            )
        });
        // Mine into the new wallet from now on.
        stop_node_if_running(t_port);
        stop_node_if_running(m_port);
        if onboarded && earning {
            thread::sleep(Duration::from_millis(1_500));
            ensure_node_running(app_dir, false, new_practice, t_port);
            if run_main {
                ensure_node_running(app_dir, true, new_mainnet, m_port);
            }
        }
    }
}

pub(super) fn handle_dismiss_wallet_move(ctx: &CommandCtx<'_>) {
    mutate_state(ctx.state, |st| st.wallet_move = WalletMove::Idle);
}
