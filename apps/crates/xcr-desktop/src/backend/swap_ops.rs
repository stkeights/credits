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

//! Cross-chain swaps: offers, HTLC locks, claims and refunds, and the swaps snapshot.

use std::collections::BTreeMap;
use std::fmt::Display;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{decode_hex_32, parse_decimal_xcr};
use xcr_wallet::atomic_swaps::{
    HtlcView, StoredSwapSecret, claim_htlc, claimable_htlcs, load_swap_secrets, lock_htlc,
    post_cross_chain_offer, refund_htlc,
};
use xcr_wallet::cli_htlc_claim;
use xcr_wallet::fiat_escrow::SwapBoard;

use crate::atomic_swap::probe_bitcoin_p2wsh_utxo;

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::fallback_rpc_endpoint;
use super::rpc_pool::{PollerRpcPool, rpc_call_prefer_primary_pooled};
use super::snapshot::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, mutate_state, read_state, set_toast,
};

/// Upper bound on cross-chain HTLC timelock duration (48 hours) to prevent locking funds
/// indefinitely via a crafted offer.
pub(crate) const MAX_SWAP_TIMELOCK_SECS: u64 = 48 * 3_600;

const EXPECTATIONS_FILE: &str = "swap_expectations.txt";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExpectedSwapClaim {
    pub owner: Address,
    pub mode: ActiveNetworkMode,
    pub min_xcr_bits: u64,
}

static EXPECTED_SWAP_CLAIMS: Mutex<BTreeMap<Hash32, ExpectedSwapClaim>> =
    Mutex::new(BTreeMap::new());

fn mode_slug(mode: ActiveNetworkMode) -> &'static str {
    match mode {
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
        ActiveNetworkMode::PracticeTestnet => "practice",
    }
}

/// Scoped per-(account, network) directory for atomic-swap secrets and claim expectations so
/// secrets never cross wallets, networks, or duress sessions.
pub(super) fn swap_secrets_dir(app_dir: &Path, owner: Address, mode: ActiveNetworkMode) -> PathBuf {
    app_dir
        .join("swaps")
        .join(format!("{}-{}", mode_slug(mode), Hash32(owner.0).to_hex()))
}

/// Clears all in-memory expected swap claim bounds (called on lock and network switch).
pub(super) fn clear_swap_session_state() {
    EXPECTED_SWAP_CLAIMS.lock().unwrap().clear();
}

/// Loads swap secrets and expected minimum XCR claim amounts strictly for `(owner, mode)` after
/// the wallet has been unlocked.
pub(super) fn load_scoped_swap_state(
    app_dir: &Path,
    owner: Address,
    mode: ActiveNetworkMode,
) -> Vec<StoredSwapSecret> {
    let dir = swap_secrets_dir(app_dir, owner, mode);
    let secrets = load_swap_secrets(&dir);
    let loaded = load_expectations_file(&dir, owner, mode);
    let mut map = EXPECTED_SWAP_CLAIMS.lock().unwrap();
    map.clear();
    map.extend(loaded);
    secrets
}

fn load_expectations_file(
    dir: &Path,
    owner: Address,
    mode: ActiveNetworkMode,
) -> BTreeMap<Hash32, ExpectedSwapClaim> {
    let mut out = BTreeMap::new();
    let Ok(raw) = fs::read_to_string(dir.join(EXPECTATIONS_FILE)) else {
        return out;
    };
    let expected_slug = mode_slug(mode);
    let expected_owner = Hash32(owner.0).to_hex();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() != 4 {
            continue;
        }
        if parts[1] != expected_slug || parts[2] != expected_owner {
            continue;
        }
        let Some(hl) = decode_hex_32(parts[0]).map(Hash32) else {
            continue;
        };
        let Ok(min_xcr_bits) = parts[3].parse::<u64>() else {
            continue;
        };
        if min_xcr_bits > 0 {
            out.insert(
                hl,
                ExpectedSwapClaim {
                    owner,
                    mode,
                    min_xcr_bits,
                },
            );
        }
    }
    out
}

fn record_expected_claim(
    dir: &Path,
    hashlock: Hash32,
    owner: Address,
    mode: ActiveNetworkMode,
    min_xcr_bits: u64,
) {
    if min_xcr_bits == 0 {
        return;
    }
    let snapshot: Vec<(Hash32, ExpectedSwapClaim)> = {
        let mut map = EXPECTED_SWAP_CLAIMS.lock().unwrap();
        map.insert(
            hashlock,
            ExpectedSwapClaim {
                owner,
                mode,
                min_xcr_bits,
            },
        );
        map.iter()
            .filter(|(_, exp)| exp.owner == owner && exp.mode == mode)
            .map(|(k, v)| (*k, *v))
            .collect()
    };
    let _ = xcr_secrets::ensure_owner_only_dir(dir);
    let mut body = String::new();
    let slug = mode_slug(mode);
    let owner_hex = Hash32(owner.0).to_hex();
    for (hl, exp) in snapshot {
        body.push_str(&format!(
            "{}|{slug}|{owner_hex}|{}\n",
            hl.to_hex(),
            exp.min_xcr_bits
        ));
    }
    let _ = xcr_secrets::write_owner_only_file(&dir.join(EXPECTATIONS_FILE), body.as_bytes());
}

/// Fail-closed gate for auto-claiming an incoming HTLC: requires an unlocked wallet, matching
/// `(owner, mode)`, a recorded minimum expected XCR amount for `h.hashlock`, and
/// `h.amount.bits() >= expected_min_xcr_bits` so a 1-bit dust bait HTLC can never trick the
/// wallet into revealing a preimage.
pub(crate) fn should_auto_claim_htlc(
    h: &HtlcView,
    owner: Address,
    mode: ActiveNetworkMode,
    unlocked: bool,
    expected: &BTreeMap<Hash32, ExpectedSwapClaim>,
) -> bool {
    if !unlocked || !h.is_open() || h.recipient != owner {
        return false;
    }
    expected.get(&h.hashlock).is_some_and(|exp| {
        exp.owner == owner
            && exp.mode == mode
            && exp.min_xcr_bits > 0
            && h.amount.bits() >= exp.min_xcr_bits
    })
}

pub(super) fn handle_post_cross_chain_offer(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::PostCrossChainOffer {
        counter_asset,
        counter_amount,
        xcr_amount_str,
        timelock_secs,
    } = cmd
    else {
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
        let Some(xcr_amt) = parse_decimal_xcr(&xcr_amount_str).filter(|a| !a.is_zero()) else {
            mutate_state(state, |st| set_toast(st, "Invalid XCR amount.", false));
            return;
        };
        if timelock_secs > MAX_SWAP_TIMELOCK_SECS {
            mutate_state(state, |st| {
                set_toast(st, "Time limit cannot exceed 48 hours.", false);
            });
            return;
        }
        let snap = read_state(state);
        let mode = snap.active_mode;
        let owner = snap.account_address;
        let scoped_dir = swap_secrets_dir(app_dir, owner, mode);
        if let Err(e) = xcr_secrets::ensure_owner_only_dir(&scoped_dir) {
            mutate_state(state, |st| {
                set_toast(st, format!("Couldn't secure swap storage: {e}"), false);
            });
            return;
        }
        let ep = ctx.wallet_rpc_endpoint(mode);
        let (secret, res) = post_cross_chain_offer(
            &scoped_dir,
            &seed,
            xcr_amt,
            &counter_asset,
            &counter_amount,
            timelock_secs,
            ep,
        );
        record_expected_claim(&scoped_dir, secret.hashlock, owner, mode, xcr_amt.bits());
        let addr = mutate_state(state, |st| {
            if !st.locked && st.account_address == owner && st.active_mode == mode {
                st.atomic_swaps.local_secrets.push(secret);
            }
            st.account_address
        });
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        format!(
                            "Swap offered: your {} for {counter_amount} {counter_asset}.",
                            xcr_amt.format_display()
                        ),
                        true,
                    );
                });
                refresh_swaps_and_fiat_snapshot(
                    addr,
                    mode,
                    ep,
                    fallback_rpc_endpoint(mode),
                    state,
                    None,
                );
            }
            Ok(other) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("Offer reply: {other:?}"), false);
                });
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
        }
    }
}

pub(super) fn handle_lock_cross_chain_htlc(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::LockCrossChainHtlc {
        recipient,
        xcr_amount_str,
        hashlock,
        timelock_secs,
    } = cmd
    else {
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
        let Some(xcr_amt) = parse_decimal_xcr(&xcr_amount_str).filter(|a| !a.is_zero()) else {
            mutate_state(state, |st| set_toast(st, "Invalid XCR amount.", false));
            return;
        };
        if timelock_secs > MAX_SWAP_TIMELOCK_SECS {
            mutate_state(state, |st| {
                set_toast(st, "Swap time limit cannot exceed 48 hours.", false);
            });
            return;
        }
        let snap = read_state(state);
        if xcr_amt.saturating_add(Amount::from_bits(MIN_BASE_FEE_BITS))
            > snap.available_wallet_balance()
        {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "That's more than your available balance. XCR in the Safety Vault can't be locked in a swap.",
                    false,
                );
            });
            return;
        }
        let addr = snap.account_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let res = lock_htlc(&seed, &recipient, xcr_amt, hashlock, timelock_secs, ep);
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                let done = format!(
                    "Locked {} for the swap. The other side gets it when they claim it with the secret; if they don't, you can take it back once the time limit passes.",
                    xcr_amt.format_display()
                );
                mutate_state(state, |st| set_toast(st, done, true));
                refresh_swaps_and_fiat_snapshot(
                    addr,
                    mode,
                    ep,
                    fallback_rpc_endpoint(mode),
                    state,
                    None,
                );
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
}

pub(super) fn handle_claim_cross_chain_htlc(
    escrow_hex: &str,
    preimage_hex: &str,
    ctx: &CommandCtx<'_>,
) {
    let snap = read_state(ctx.state);
    let ep = ctx.wallet_rpc_endpoint(snap.active_mode);
    let res = cli_htlc_claim(escrow_hex.trim(), preimage_hex.trim(), ep);
    show_htlc_receipt(res, "Claimed the swap's XCR.", &snap, ep, ctx.state);
}

pub(super) fn handle_refund_cross_chain_htlc(escrow_id: Hash32, ctx: &CommandCtx<'_>) {
    let snap = read_state(ctx.state);
    let ep = ctx.wallet_rpc_endpoint(snap.active_mode);
    let res = refund_htlc(escrow_id, ep);
    show_htlc_receipt(
        res,
        "Refunded: the XCR you locked is back in your wallet.",
        &snap,
        ep,
        ctx.state,
    );
}

/// Toasts the node's answer to a claim or refund sent to `ep`, and refreshes the swaps board
/// when it was accepted: `done` in plain words, or the node's reason when it refused. `snap` is
/// the wallet as it was when the request went out.
fn show_htlc_receipt<E: Display>(
    res: Result<NodeRpcResponse, E>,
    done: &str,
    snap: &UiSnapshot,
    ep: SocketAddr,
    state: &SharedUiState,
) {
    match res {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
            mutate_state(state, |st| set_toast(st, done, true));
            refresh_swaps_and_fiat_snapshot(
                snap.account_address,
                snap.active_mode,
                ep,
                fallback_rpc_endpoint(snap.active_mode),
                state,
                None,
            );
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
            mutate_state(state, |st| set_toast(st, message, false));
        }
        Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
        _ => {}
    }
}

/// Looks up a Bitcoin P2WSH address off the command thread and shows what it found.
pub(super) fn handle_probe_bitcoin_p2wsh_address(
    address: String,
    expected_sats: Option<u64>,
    ctx: &CommandCtx<'_>,
) {
    let state_c = Arc::clone(ctx.state);
    thread::spawn(move || {
        let msg = match probe_bitcoin_p2wsh_utxo(&address, expected_sats) {
            Ok(s) => s,
            Err(e) => e,
        };
        mutate_state(&state_c, |st| {
            st.atomic_swaps.btc_address_probe_status = msg;
        });
    });
}

pub(super) fn refresh_swaps_and_fiat_snapshot(
    owner: Address,
    mode: ActiveNetworkMode,
    primary: SocketAddr,
    fallback: SocketAddr,
    state: &SharedUiState,
    mut pool: Option<&mut PollerRpcPool>,
) {
    let board = SwapBoard::fetch(owner, &mut |req| {
        rpc_call_prefer_primary_pooled(pool.as_deref_mut(), primary, fallback, req)
    });

    // Claim any incoming HTLC that one of our saved secrets unlocks, ONLY when unlocked,
    // matching (owner, mode), and meeting the recorded minimum expected XCR amount.
    if let Some(htlcs) = &board.htlcs {
        let snap = read_state(state);
        if !snap.locked && snap.account_address == owner && snap.active_mode == mode {
            let secrets = snap.atomic_swaps.local_secrets.clone();
            let expected = EXPECTED_SWAP_CLAIMS.lock().unwrap().clone();
            for (h, preimage) in claimable_htlcs(htlcs, &owner, &secrets) {
                if !should_auto_claim_htlc(h, owner, mode, true, &expected) {
                    continue;
                }
                if let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) =
                    claim_htlc(h.escrow_id, preimage, primary)
                {
                    let amt = h.amount;
                    mutate_state(state, |st| {
                        set_toast(
                            st,
                            format!("Claimed an incoming swap: +{}", amt.format_display()),
                            true,
                        );
                    });
                }
            }
        }
    }

    if !board.is_empty() {
        mutate_state(state, |st| {
            let st = &mut *st;
            if st.account_address == owner && st.active_mode == mode {
                board.apply(&mut st.atomic_swaps, &mut st.p2p_fiat);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_htlc(recipient: Address, hashlock: Hash32, bits: u64) -> HtlcView {
        HtlcView {
            escrow_id: Hash32([1; 32]),
            sender: Address([2; 32]),
            recipient,
            amount: Amount::from_bits(bits),
            hashlock,
            expiry_unix: 2_000_000_000,
            status: HtlcView::OPEN,
            revealed_preimage: None,
        }
    }

    #[test]
    fn auto_claim_refuses_dust_locked_wrong_network_and_unrecorded_hashlocks() {
        let me = Address([0x11; 32]);
        let hl = Hash32([0x22; 32]);
        let expected_bits = Amount::from_credits(10).unwrap().bits();
        let mut expected = BTreeMap::new();
        expected.insert(
            hl,
            ExpectedSwapClaim {
                owner: me,
                mode: ActiveNetworkMode::MainnetLiveOrStandby,
                min_xcr_bits: expected_bits,
            },
        );

        // 1-bit dust bait HTLC MUST be refused so preimage is never leaked.
        let dust = sample_htlc(me, hl, 1);
        assert!(!should_auto_claim_htlc(
            &dust,
            me,
            ActiveNetworkMode::MainnetLiveOrStandby,
            true,
            &expected
        ));

        // Full amount while locked MUST be refused.
        let full = sample_htlc(me, hl, expected_bits);
        assert!(!should_auto_claim_htlc(
            &full,
            me,
            ActiveNetworkMode::MainnetLiveOrStandby,
            false,
            &expected
        ));

        // Wrong network MUST be refused.
        assert!(!should_auto_claim_htlc(
            &full,
            me,
            ActiveNetworkMode::PracticeTestnet,
            true,
            &expected
        ));

        // Unrecorded hashlock MUST be refused.
        let unknown = sample_htlc(me, Hash32([0x33; 32]), expected_bits);
        assert!(!should_auto_claim_htlc(
            &unknown,
            me,
            ActiveNetworkMode::MainnetLiveOrStandby,
            true,
            &expected
        ));

        // Full amount, unlocked, matching owner & network is allowed.
        assert!(should_auto_claim_htlc(
            &full,
            me,
            ActiveNetworkMode::MainnetLiveOrStandby,
            true,
            &expected
        ));
    }
}
