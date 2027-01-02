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

//! Zero-fee daily transfers (`FreeDailyTransfer`).

use crate::wallet_file::{WalletFile, cli_sidecar_path, load_wallet_seed_with_role_zeroizing};
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{FREE_TRANSFER_MIN_BALANCE_BITS, FREE_TRANSFERS_PER_DAY};

/// Local per-`(chain_genesis_hash, sender, utc_day)` count of accepted daily free transfers.
/// Never auto-loops across `slot_index` `0..3` on untrusted RPC rejection: each user payment
/// intent signs AT MOST ONE `FreeDailyTransfer` slot, preventing a malicious RPC from silently
/// accepting slot 0, returning `accepted: false`, and tricking the wallet into signing slots 1
/// and 2 for a 3×–4× silent over-spend.
type FreeSlotCursorMap = BTreeMap<(Hash32, Address, u64), u8>;

static FREE_SLOT_CURSORS: OnceLock<Mutex<FreeSlotCursorMap>> = OnceLock::new();

fn slot_cursors() -> &'static Mutex<FreeSlotCursorMap> {
    FREE_SLOT_CURSORS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn current_used_slots(genesis: Hash32, sender: Address, utc_day: u64) -> u8 {
    slot_cursors()
        .lock()
        .ok()
        .and_then(|m| m.get(&(genesis, sender, utc_day)).copied())
        .unwrap_or(0)
}

fn record_used_slots(genesis: Hash32, sender: Address, utc_day: u64, used: u8) {
    if let Ok(mut m) = slot_cursors().lock() {
        let entry = m.entry((genesis, sender, utc_day)).or_insert(0);
        if used > *entry {
            *entry = used;
        }
    }
}

fn load_wallet_used_slots(
    wallet_path: &Path,
    genesis: Hash32,
    sender: Address,
    utc_day: u64,
) -> u8 {
    let mem = current_used_slots(genesis, sender, utc_day);
    let path = cli_sidecar_path(wallet_path, "freeslots");
    let disk = xcr_sdk::owner_only::read_owner_only_file(&path)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|txt| {
            let mut parts = txt.trim().split('\t');
            let g = parts.next()?;
            let d = parts.next()?.parse::<u64>().ok()?;
            let u = parts.next()?.parse::<u8>().ok()?;
            (g == genesis.to_hex() && d == utc_day).then_some(u)
        })
        .unwrap_or(0);
    let used = mem.max(disk);
    if used > mem {
        record_used_slots(genesis, sender, utc_day, used);
    }
    used
}

fn save_wallet_used_slots(wallet_path: &Path, genesis: Hash32, utc_day: u64, used: u8) {
    let path = cli_sidecar_path(wallet_path, "freeslots");
    let line = format!("{}\t{utc_day}\t{used}\n", genesis.to_hex());
    let _ = xcr_sdk::owner_only::write_owner_only_file(&path, line.as_bytes());
}

/// Returns how many daily free-transfer slots remain unused locally for `sender` on `now_unix`'s
/// UTC day on the active chain.
pub fn free_transfer_slots_remaining(sender: &Address, now_unix: u64) -> u8 {
    let used = current_used_slots(crate::cli_chain().genesis_hash, *sender, now_unix / 86_400);
    FREE_TRANSFERS_PER_DAY.saturating_sub(used)
}

/// Pre-sign eligibility check used before attempting a fee-free transfer with a paid fallback:
/// returns `Ok(None)` if the wallet has a local free slot AND enough on-chain balance to keep
/// at least `1.000000 XCR` remaining; returns `Ok(Some(reason))` BEFORE signing anything if the
/// caller should skip free transfers and go directly to the paid path.
pub(crate) fn free_transfer_ineligible_before_signing(
    seed: &[u8; 32],
    amount: Amount,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<Option<&'static str>> {
    let (sender, _, _) = crate::key_change::resolve_active_account_for_seed(seed);
    if free_transfer_slots_remaining(&sender, now_unix) == 0 {
        return Ok(Some("all daily free transfers already used today"));
    }
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount { address: sender },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::AccountInfo {
            found: true,
            balance,
            ..
        } => {
            let needed = amount.bits().saturating_add(FREE_TRANSFER_MIN_BALANCE_BITS);
            if balance.bits() < needed {
                Ok(Some(
                    "remaining balance would fall below the 1 XCR free-transfer minimum",
                ))
            } else {
                Ok(None)
            }
        }
        NodeRpcResponse::AccountInfo { found: false, .. } => {
            Ok(Some("sender account is not registered"))
        }
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetAccount reply: {other:?}"),
        )),
    }
}

/// Sends one of the Account's free daily transfers (`∀ 0.000000 XCR` fee), signing at most ONE
/// slot per call and tracking used slots in `<wallet>.freeslots`.
pub fn cli_free_transfer(
    wallet_path: &WalletFile,
    recipient_str: &str,
    amount: Amount,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let chain = crate::cli_chain();
    let (sender, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let utc_day = now_unix / 86_400;
    if !role.is_decoy() {
        let _ = load_wallet_used_slots(wallet_path, chain.genesis_hash, sender, utc_day);
    }
    let pin_anchor = crate::handles::handle_pins_anchor_for_role(wallet_path.path(), role);
    let recipient = crate::transfers::cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        recipient_str,
        node_addr,
    )?;
    let resp = send_single_free_transfer_to_address(
        seed.as_bytes(),
        recipient_str,
        recipient,
        amount,
        now_unix,
        node_addr,
    )?;
    if !role.is_decoy()
        && matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        )
    {
        let used = current_used_slots(chain.genesis_hash, sender, utc_day);
        save_wallet_used_slots(wallet_path, chain.genesis_hash, utc_day, used);
    }
    Ok(resp)
}

/// Sends a single signed `FreeDailyTransfer` to an already-resolved `recipient` address (never
/// looping across slots on untrusted RPC rejection).
pub(crate) fn send_single_free_transfer_to_address(
    seed: &[u8; 32],
    recipient_str: &str,
    recipient: Address,
    amount: Amount,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let shield_to = crate::recipient_shield::ShieldTo::both(recipient_str, recipient);
    crate::recipient_shield::gate(seed, &shield_to, amount)?;

    let chain = crate::cli_chain();
    let (sender, mut sender_kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    let utc_day = now_unix / 86_400;
    let slot_index = current_used_slots(chain.genesis_hash, sender, utc_day);
    if slot_index >= FREE_TRANSFERS_PER_DAY {
        return Ok(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: Hash32::ZERO,
            amount,
            new_state_root: Hash32::ZERO,
            message: format!(
                "all {FREE_TRANSFERS_PER_DAY} daily free transfers already used today — pay the normal fee"
            ),
        });
    }
    if amount.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "free transfer slot_index must be 0..3 and amount > 0",
        ));
    }

    let tx_id =
        xcr_sdk::free_transfer_digest(&chain, &sender, &recipient, utc_day, slot_index, amount);
    let sender_pubkey = sender_kp.public_key();
    let signature_bytes = xcr_sdk::sign_self_contained(&mut sender_kp, tx_id.as_bytes());
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::FreeDailyTransfer {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            utc_day,
            slot_index,
            amount,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    if matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ) {
        record_used_slots(
            chain.genesis_hash,
            sender,
            utc_day,
            slot_index.saturating_add(1),
        );
        crate::recipient_shield::remember_paid(seed, &shield_to)?;
    }
    Ok(resp)
}

pub fn cli_free_transfer_with_seed(
    seed: &[u8; 32],
    recipient_str: &str,
    amount: Amount,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = crate::transfers::cli_resolve_account_address_for_seed(
        seed,
        None,
        recipient_str,
        node_addr,
    )?;
    send_single_free_transfer_to_address(
        seed,
        recipient_str,
        recipient,
        amount,
        now_unix,
        node_addr,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT;

    #[test]
    fn hostile_rpc_cannot_trick_free_transfer_or_safe_send_into_overspending() {
        let sender_seed = [0x91; 32];
        let receiver_seed = [0x92; 32];
        let receiver_addr = xcr_sdk::account_keypair(&receiver_seed).address();
        let receiver_stealth = xcr_sdk::stealth_keypair(&receiver_seed)
            .meta_address()
            .to_uri();

        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7719_C301,
            Duration::from_millis(120),
        )
        .unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let free_signed_count = Arc::new(AtomicUsize::new(0));
        let paid_signed_count = Arc::new(AtomicUsize::new(0));
        let free_bg = free_signed_count.clone();
        let paid_bg = paid_signed_count.clone();
        let stealth_bg = receiver_stealth.clone();

        let server = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                if pkt.frame.channel != ChannelTag::ClientRpcRequest {
                    continue;
                }
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(100).unwrap(),
                        nonce: 0,
                        daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
                    },
                    NodeRpcRequest::ResolveHandle { .. } => NodeRpcResponse::HandleResolution {
                        found: true,
                        normalized_name: "bob".into(),
                        owner: receiver_addr,
                        stealth_uri: stealth_bg.clone(),
                        owner_since_epoch: 1,
                    },
                    NodeRpcRequest::GetDepositFilter { owner } => {
                        NodeRpcResponse::DepositFilterRecord {
                            owner,
                            active: false,
                            min_deposit: Amount::ZERO,
                            strict_allowlist_only: false,
                            allowlist: Vec::new(),
                        }
                    }
                    NodeRpcRequest::FreeDailyTransfer { amount, .. } => {
                        // Hostile RPC silently accepts tx on-chain while lying "rejected"!
                        free_bg.fetch_add(1, Ordering::SeqCst);
                        NodeRpcResponse::ContractReceipt {
                            accepted: false,
                            contract_id: Hash32::ZERO,
                            amount,
                            new_state_root: Hash32::ZERO,
                            message: "slot rejected — try again or pay the normal fee".into(),
                        }
                    }
                    NodeRpcRequest::SubmitBulletproofFastPay { .. } => {
                        paid_bg.fetch_add(1, Ordering::SeqCst);
                        NodeRpcResponse::FastPayReceipt {
                            accepted: true,
                            tx_id: Hash32([0x55; 32]),
                            finality_latency_ms: 10,
                            fee_worker: Amount::ZERO,
                            fee_burned: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "ok".into(),
                        }
                    }
                    other => NodeRpcResponse::Error(format!("unexpected {other:?}")),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let amt = Amount::from_credits(5).unwrap();
        let now_unix = 1_850_000_000;

        // 1. Direct cli_free_transfer_with_seed MUST sign at most ONE slot (NOT 3!).
        let resp = cli_free_transfer_with_seed(
            &sender_seed,
            &xcr_crypto::format_payable_address(&receiver_addr),
            amt,
            now_unix,
            node_addr,
        )
        .unwrap();
        assert!(matches!(
            resp,
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
        ));
        assert_eq!(
            free_signed_count.load(Ordering::SeqCst),
            1,
            "must never loop slots 0..3 signing multiple independent txs on RPC rejection"
        );

        // 2. safe_send to @bob MUST sign at most ONE tx and MUST NOT fall through to paid stealth!
        free_signed_count.store(0, Ordering::SeqCst);
        let safe_res = crate::safe_send::cli_send_to_recipient_with_seed(
            &sender_seed,
            &xcr_sdk::Recipient::Handle("@bob".into()),
            amt,
            Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS),
            "",
            now_unix,
            node_addr,
        );
        assert!(safe_res.is_err());
        assert_eq!(free_signed_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            paid_signed_count.load(Ordering::SeqCst),
            0,
            "must NEVER fall through to a paid transfer after signing a FreeDailyTransfer"
        );

        stop.store(true, Ordering::Relaxed);
        let _ = server.join();
    }
}
