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

//! Peer-to-peer fiat trades: offers, escrows and tickets.

use xcr_crypto::PublicKey;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;
use xcr_sdk::parse_decimal_xcr;
use xcr_wallet::fiat_escrow::{
    buyer_sign_fiat_sent, decode_fiat_escrow_ticket_for_network, decode_pubkey_hex66,
    default_community_mediator_pubkey, fiat_lock_total, lock_fiat_escrow_with_mediator,
    post_fiat_offer, save_fiat_escrows, seller_bond, seller_release_fiat_escrow,
};

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::fallback_rpc_endpoint;
use super::snapshot::{ActiveNetworkMode, mutate_state, read_state, set_toast};
use super::swap_ops::refresh_swaps_and_fiat_snapshot;

/// Resolves and validates the P2P fiat escrow mediator key for `mode` (`C-29b`).
///
/// On Mainnet (`ActiveNetworkMode::MainnetLiveOrStandby`), the Testnet demo mediator is disabled
/// so an explicit, verified, quantum-safe Hybrid mediator key distinct from both buyer and seller
/// is mandatory — preventing sellers from locking funds into an unspendable Mainnet P2SH.
pub(crate) fn resolve_fiat_escrow_mediator(
    mode: ActiveNetworkMode,
    buyer_pk: &PublicKey,
    seller_pk: &PublicKey,
    mediator_hex: &str,
) -> Result<Option<PublicKey>, String> {
    let demo_med = default_community_mediator_pubkey();
    let trimmed = mediator_hex.trim();
    let custom_med = if trimmed.is_empty() {
        if mode == ActiveNetworkMode::MainnetLiveOrStandby {
            return Err(String::from(
                "Mainnet cash trade protection needs a verified quantum-safe mediator key (the practice demo mediator is turned off on Mainnet).",
            ));
        }
        None
    } else {
        let Some(pk) = decode_pubkey_hex66(trimmed) else {
            return Err(String::from("Enter a valid mediator key."));
        };
        Some(pk)
    };
    let effective_med = custom_med.unwrap_or(demo_med);
    if buyer_pk == seller_pk || *buyer_pk == effective_med || *seller_pk == effective_med {
        return Err(String::from(
            "Cash trade protection needs three different keys (buyer, seller, mediator).",
        ));
    }
    if mode == ActiveNetworkMode::MainnetLiveOrStandby {
        if effective_med == demo_med {
            return Err(String::from(
                "The practice demo mediator key is turned off on Mainnet; enter a verified quantum-safe mediator key.",
            ));
        }
        if !buyer_pk.scheme.is_quantum_safe_account()
            || !seller_pk.scheme.is_quantum_safe_account()
            || !effective_med.scheme.is_quantum_safe_account()
        {
            return Err(String::from(
                "Mainnet cash trade protection needs quantum-safe keys for buyer, seller, and mediator.",
            ));
        }
    }
    Ok(custom_med)
}

pub(super) fn handle_post_p2p_fiat_offer(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::PostP2pFiatOffer {
        fiat_rail_code,
        fiat_amount_str,
        xcr_amount_str,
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
        let Some(xcr_amt) = parse_decimal_xcr(&xcr_amount_str) else {
            mutate_state(state, |st| set_toast(st, "Invalid XCR amount.", false));
            return;
        };
        let snap = read_state(state);
        let cap_xcr = Amount::from_credits(u128::from(snap.p2p_fiat.max_trade_limit_xcr()))
            .unwrap_or(Amount::ZERO);
        if xcr_amt > cap_xcr {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!(
                        "That's more than your cash trade limit of {} for now. The limit rises as you finish cash trades.",
                        cap_xcr.format_display()
                    ),
                    false,
                );
            });
            return;
        }
        let addr = snap.account_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let res = post_fiat_offer(&seed, xcr_amt, &fiat_rail_code, &fiat_amount_str, ep);
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        format!(
                            "Cash offer posted: {} for {fiat_amount_str} by {fiat_rail_code}.",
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
                    set_toast(st, format!("Fiat offer: {other:?}"), false);
                });
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
        }
    }
}

pub(super) fn handle_lock_p2p_fiat_escrow(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::LockP2pFiatEscrow {
        buyer_pubkey_hex66,
        mediator_pubkey_hex66,
        trade_xcr_str,
        bond_pct,
        fiat_label,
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
        let Some(buyer_pk) = decode_pubkey_hex66(&buyer_pubkey_hex66) else {
            mutate_state(state, |st| {
                set_toast(st, "Enter a valid Buyer PublicKey.", false);
            });
            return;
        };
        let pin_wallet = ctx.handle_pin_wallet_path();
        let seller_pk = xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), &seed)
            .1
            .public_key();
        let snap = read_state(state);
        let custom_mediator = match resolve_fiat_escrow_mediator(
            snap.active_mode,
            &buyer_pk,
            &seller_pk,
            &mediator_pubkey_hex66,
        ) {
            Ok(m) => m,
            Err(msg) => {
                mutate_state(state, |st| set_toast(st, msg, false));
                return;
            }
        };
        let Some(trade_xcr) = parse_decimal_xcr(&trade_xcr_str) else {
            mutate_state(state, |st| {
                set_toast(st, "Invalid Trade XCR amount.", false)
            });
            return;
        };
        let bond_xcr = seller_bond(trade_xcr, bond_pct);
        let total_need = fiat_lock_total(trade_xcr, bond_xcr);

        if total_need > snap.available_wallet_balance() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "The trade and its bond are more than your available balance. XCR in the Safety Vault can't be used to trade.",
                    false,
                );
            });
            return;
        }
        xcr_wallet::set_cli_network(snap.active_mode.network());
        let ep = ctx.wallet_rpc_endpoint(snap.active_mode);
        match lock_fiat_escrow_with_mediator(
            &seed,
            buyer_pk,
            custom_mediator,
            trade_xcr,
            bond_xcr,
            &fiat_label,
            ep,
        ) {
            Ok((
                escrow,
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                },
            )) => {
                let escrows_snapshot = mutate_state(state, |st| {
                    st.p2p_fiat.escrows.push(escrow);
                    let copy = st.p2p_fiat.escrows.clone();
                    set_toast(
                        st,
                        format!(
                            "The XCR and your bond are in the shared lock. Send the buyer the trade code. ({message})"
                        ),
                        true,
                    );
                    copy
                });
                if let Err(e) = save_fiat_escrows(app_dir, &escrows_snapshot) {
                    mutate_state(state, |st| {
                        set_toast(
                            st,
                            format!("Trade locked, but couldn't save locally: {e}"),
                            false,
                        );
                    });
                }
            }
            Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
}

pub(super) fn handle_import_p2p_fiat_ticket(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx { state, .. } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::ImportP2pFiatTicket { ticket } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let network = read_state(state).active_mode.network();
        let Some(esc) = decode_fiat_escrow_ticket_for_network(&ticket, network) else {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "That trade code isn't valid, or it was changed. Ask the seller to send it again.",
                    false,
                );
            });
            return;
        };
        let maybe_escrows = mutate_state(state, |st| {
            if !st
                .p2p_fiat
                .escrows
                .iter()
                .any(|e| e.vault_id == esc.vault_id)
            {
                st.p2p_fiat.escrows.push(esc);
                let copy = st.p2p_fiat.escrows.clone();
                set_toast(st, "Checked the trade code and added the trade.", true);
                Some(copy)
            } else {
                None
            }
        });
        if let Some(escrows) = maybe_escrows
            && let Err(e) = save_fiat_escrows(app_dir, &escrows)
        {
            mutate_state(state, |st| {
                set_toast(st, format!("Couldn't save your cash trades: {e}"), false);
            });
        }
    }
}

pub(super) fn handle_buyer_sign_fiat_sent(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::BuyerSignFiatSent { vault_id } = cmd else {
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
        let Some(esc) = read_state(state)
            .p2p_fiat
            .escrows
            .iter()
            .find(|e| e.vault_id == vault_id)
            .cloned()
        else {
            return;
        };
        match buyer_sign_fiat_sent(&seed, &esc) {
            Ok(sig_hex) => {
                let maybe_escrows = mutate_state(state, |st| {
                    let slot = st
                        .p2p_fiat
                        .escrows
                        .iter_mut()
                        .find(|e| e.vault_id == vault_id)?;
                    slot.buyer_cosig_hex = sig_hex;
                    let copy = st.p2p_fiat.escrows.clone();
                    set_toast(
                        st,
                        "Signed: you've told the seller the cash is on its way. If their app doesn't pick it up, use Copy my signature and send it to them.",
                        true,
                    );
                    Some(copy)
                });
                if let Some(escrows) = maybe_escrows
                    && let Err(e) = save_fiat_escrows(app_dir, &escrows)
                {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Signed, but couldn't save locally: {e}"), false);
                    });
                }
            }
            Err(e) => mutate_state(state, |st| set_toast(st, e, false)),
        }
    }
}

pub(super) fn handle_seller_release_fiat_escrow(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::SellerReleaseFiatEscrow {
        vault_id,
        buyer_cosig_hex,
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
        let snap = read_state(state);
        let Some(esc) = snap
            .p2p_fiat
            .escrows
            .iter()
            .find(|e| e.vault_id == vault_id)
            .cloned()
        else {
            return;
        };
        let addr = snap.account_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        match seller_release_fiat_escrow(&seed, &esc, &buyer_cosig_hex, ep) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => {
                let escrows_snapshot = mutate_state(state, |st| {
                    if let Some(slot) = st
                        .p2p_fiat
                        .escrows
                        .iter_mut()
                        .find(|e| e.vault_id == vault_id)
                    {
                        slot.settled = true;
                    }
                    let copy = st.p2p_fiat.escrows.clone();
                    set_toast(
                        st,
                        format!(
                            "Released the XCR to the buyer and got your bond back. ({message})"
                        ),
                        true,
                    );
                    copy
                });
                if let Err(e) = save_fiat_escrows(app_dir, &escrows_snapshot) {
                    mutate_state(state, |st| {
                        set_toast(
                            st,
                            format!("Released, but couldn't save locally: {e}"),
                            false,
                        );
                    });
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_wallet::fiat_escrow::encode_pubkey_hex66;

    #[test]
    fn mainnet_fiat_escrow_requires_explicit_verified_pq_mediator() {
        let seller = xcr_sdk::account_keypair(&[0x11; 32]).public_key();
        let buyer = xcr_sdk::account_keypair(&[0x22; 32]).public_key();
        let pq_med = xcr_sdk::account_keypair(&[0x33; 32]).public_key();
        let demo_med = default_community_mediator_pubkey();
        let classical_med = Keypair::from_seed(SignatureScheme::Ed25519, [0x44; 32]).public_key();

        // Mainnet MUST reject empty/None mediator (C-29b fund-freeze guard).
        assert!(
            resolve_fiat_escrow_mediator(
                ActiveNetworkMode::MainnetLiveOrStandby,
                &buyer,
                &seller,
                ""
            )
            .is_err()
        );
        // Mainnet MUST reject explicit demo mediator pubkey.
        assert!(
            resolve_fiat_escrow_mediator(
                ActiveNetworkMode::MainnetLiveOrStandby,
                &buyer,
                &seller,
                &encode_pubkey_hex66(&demo_med),
            )
            .is_err()
        );
        // Mainnet MUST reject classical (non-PQ) mediator pubkey.
        assert!(
            resolve_fiat_escrow_mediator(
                ActiveNetworkMode::MainnetLiveOrStandby,
                &buyer,
                &seller,
                &encode_pubkey_hex66(&classical_med),
            )
            .is_err()
        );
        // Mainnet MUST reject duplicate buyer/mediator key.
        assert!(
            resolve_fiat_escrow_mediator(
                ActiveNetworkMode::MainnetLiveOrStandby,
                &buyer,
                &seller,
                &encode_pubkey_hex66(&buyer),
            )
            .is_err()
        );
        // Mainnet ACCEPTS an explicit distinct verified PQ Hybrid mediator key.
        assert_eq!(
            resolve_fiat_escrow_mediator(
                ActiveNetworkMode::MainnetLiveOrStandby,
                &buyer,
                &seller,
                &encode_pubkey_hex66(&pq_med),
            ),
            Ok(Some(pq_med))
        );
        // Practice Testnet still permits blank (demo mediator) or explicit PQ key.
        assert_eq!(
            resolve_fiat_escrow_mediator(ActiveNetworkMode::PracticeTestnet, &buyer, &seller, ""),
            Ok(None)
        );
        assert_eq!(
            resolve_fiat_escrow_mediator(
                ActiveNetworkMode::PracticeTestnet,
                &buyer,
                &seller,
                &encode_pubkey_hex66(&pq_med),
            ),
            Ok(Some(pq_med))
        );
    }

    #[test]
    fn fiat_ticket_decode_uses_explicit_network_not_global_cli_network() {
        use xcr_consensus::NetworkProfile;
        use xcr_primitives::Hash32;
        use xcr_sdk::CredScript;
        use xcr_wallet::fiat_escrow::{LocalFiatEscrow, encode_fiat_escrow_ticket};

        let seller = xcr_sdk::account_keypair(&[0x11; 32]).public_key();
        let buyer = xcr_sdk::account_keypair(&[0x22; 32]).public_key();
        let demo_med = default_community_mediator_pubkey();
        let pq_med = xcr_sdk::account_keypair(&[0x33; 32]).public_key();

        let make_ticket = |med: PublicKey| {
            let script = CredScript::two_of_three_escrow(buyer, seller, med);
            encode_fiat_escrow_ticket(&LocalFiatEscrow {
                vault_id: Hash32([0x55; 32]),
                script_uri: script.to_uri(),
                seller_address: seller.to_address(),
                buyer_address: buyer.to_address(),
                buyer_pubkey: buyer,
                seller_pubkey: seller,
                mediator_pubkey: med,
                trade_xcr: Amount::from_credits(10).unwrap(),
                seller_bond_xcr: Amount::from_credits(2).unwrap(),
                fiat_label: "USD:Zelle".into(),
                buyer_cosig_hex: String::new(),
                settled: false,
            })
        };

        let demo_ticket = make_ticket(demo_med);
        let pq_ticket = make_ticket(pq_med);

        // Even if global cli_network() is Testnet, explicit Mainnet decode MUST reject demo tickets.
        xcr_wallet::set_cli_network(NetworkProfile::TestnetBeta);
        assert!(
            decode_fiat_escrow_ticket_for_network(
                &demo_ticket,
                ActiveNetworkMode::MainnetLiveOrStandby.network(),
            )
            .is_none()
        );
        assert!(
            decode_fiat_escrow_ticket_for_network(
                &demo_ticket,
                ActiveNetworkMode::PracticeTestnet.network(),
            )
            .is_some()
        );
        assert!(
            decode_fiat_escrow_ticket_for_network(
                &pq_ticket,
                ActiveNetworkMode::MainnetLiveOrStandby.network(),
            )
            .is_some()
        );
    }
}
