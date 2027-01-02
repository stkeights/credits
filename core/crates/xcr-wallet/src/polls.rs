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

//! Polls: create a poll, delegate a vote and cast one.

use std::io;
use std::net::SocketAddr;

use crate::handles::handle_pins_anchor_for_role;
use crate::helpers::decode_hex32_cli;
use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::pq_wallet::pool_spending_key;
use crate::transfers::cli_resolve_account_address_for_wallet;
use crate::wallet_file::{WalletFile, load_wallet_seed_with_role_zeroizing};
use xcr_consensus::holder_consent::{
    HolderChoiceWire, SealedHolderSignal, encode_holder_signal_op,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, PollWireRecord};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::polls::{
    check_poll_parameter, poll_create_digest, poll_delegate_digest, poll_vote_digest,
};
use xcr_stark_circuits::association_set_air::{CleanOriginWitness, try_clean_leaf_in_era};
use xcr_stark_circuits::holder_signal::{HolderChoice, SpentKeyGaps, prove_holder_signal_pq128};
use xcr_stark_circuits::pool::{
    NoteTree, digest_bytes, digest_from_bytes, nullifier_in_era, split_global_position,
};
use xcr_stark_circuits::pool_tx::note_from_bytes;
use xcr_state_transition::holder_consent::{
    MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS, holder_proposal_id_for_version,
};

pub fn cli_create_poll(
    wallet_path: &WalletFile,
    title: &str,
    param_key: &str,
    param_value: u64,
    deadline_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let t = title.trim();
    let k = param_key.trim();
    if t.is_empty() || t.len() > 48 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "poll title must be 1..=48 bytes",
        ));
    }
    check_poll_parameter(k, param_value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (actor, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let actor_pubkey = kp.public_key();
    let tx_id = poll_create_digest(
        &crate::cli_chain(),
        &actor,
        t,
        k,
        param_value,
        deadline_unix,
        &salt,
    );
    let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
    rpc_call(
        node_addr,
        &NodeRpcRequest::PollAction {
            kind: 0,
            tx_id,
            actor,
            actor_pubkey,
            target_id: Hash32::ZERO,
            title: t.to_owned(),
            param_key: k.to_owned(),
            param_value,
            deadline_unix,
            choice: 0,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_poll_delegate(
    wallet_path: &WalletFile,
    delegate_str: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let delegate = cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        delegate_str,
        node_addr,
    )?;
    let (actor, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let actor_pubkey = kp.public_key();
    let tx_id = poll_delegate_digest(&crate::cli_chain(), &actor, &delegate, &salt);
    let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
    rpc_call(
        node_addr,
        &NodeRpcRequest::PollAction {
            kind: 1,
            tx_id,
            actor,
            actor_pubkey,
            target_id: Hash32(delegate.0),
            title: String::new(),
            param_key: String::new(),
            param_value: 0,
            deadline_unix: 0,
            choice: 0,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_poll_vote(
    wallet_path: &WalletFile,
    poll_hex: &str,
    choice_str: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let poll_id = Hash32::from_bytes(decode_hex32_cli(poll_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "poll-id must be 64 hex chars")
    })?);
    let choice = match choice_str.trim().to_ascii_lowercase().as_str() {
        "yes" | "1" => 1u8,
        "no" | "0" => 0u8,
        "abstain" | "2" => 2u8,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "choice must be yes, no, or abstain",
            ));
        }
    };
    let (actor, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let actor_pubkey = kp.public_key();
    let tx_id = poll_vote_digest(&crate::cli_chain(), &poll_id, &actor, choice);
    let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
    rpc_call(
        node_addr,
        &NodeRpcRequest::PollAction {
            kind: 2,
            tx_id,
            actor,
            actor_pubkey,
            target_id: poll_id,
            title: String::new(),
            param_key: String::new(),
            param_value: 0,
            deadline_unix: 0,
            choice,
            salt: [0u8; 16],
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_list_polls(node_addr: SocketAddr) -> io::Result<(u64, Vec<PollWireRecord>)> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPollSummary,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PollSnapshot {
            polls,
            total_delegates,
        } => Ok((total_delegates, polls)),
        other => Err(io::Error::other(format!(
            "unexpected polls reply: {other:?}"
        ))),
    }
}

/// Submits a sealed constitutional holder-consent signal (`NodeRpcRequest::SubmitHolderSignal`,
/// tag `219`) encoded via `xcr_consensus::holder_consent::encode_holder_signal_op`.
pub fn cli_submit_holder_signal(
    signal_bytes: Vec<u8>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if signal_bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "holder-consent signal payload must not be empty",
        ));
    }
    rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitHolderSignal { signal_bytes },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Queries the current constitutional holder-consent tally for an explicit `proposal_id`
/// (`NodeRpcRequest::GetHolderTally`, tag `220` -> `NodeRpcResponse::HolderTally`, tag `157`).
pub fn cli_get_holder_tally(
    proposal_id: Hash32,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node_addr,
        &NodeRpcRequest::GetHolderTally { proposal_id },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Queries the current constitutional holder-consent tally for protocol release `version`,
/// deriving the canonical `proposal_id` via
/// [`xcr_state_transition::holder_consent::holder_proposal_id_for_version`].
pub fn cli_get_holder_tally_for_version(
    version: u16,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let proposal_id = xcr_state_transition::holder_consent::holder_proposal_id_for_version(version);
    cli_get_holder_tally(proposal_id, node_addr)
}

/// Output of [`cli_build_holder_signal`] / [`cli_build_holder_signal_with_seed`] (`UPGRADES.md §12`):
/// a proven PQ-128 (`suite 0x02`) [`SealedHolderSignal`] ready for `SubmitHolderSignal` (RPC 219).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltHolderSignal {
    pub proposal_id: Hash32,
    pub version: u16,
    pub choice: HolderChoiceWire,
    pub note_position: u64,
    pub note_value_bits: u128,
    pub pool_value_at_snapshot: u128,
    pub snapshot_root: Hash32,
    pub unspent_root: Hash32,
    pub signal_nullifier: Hash32,
    pub signal_bytes: Vec<u8>,
}

/// Parses a constitutional holder-consent choice string (`yes`/`1` or `no`/`0`).
pub fn parse_holder_choice(choice_str: &str) -> io::Result<HolderChoiceWire> {
    match choice_str.trim().to_ascii_lowercase().as_str() {
        "yes" | "1" | "accept" => Ok(HolderChoiceWire::Yes),
        "no" | "0" | "refuse" | "veto" => Ok(HolderChoiceWire::No),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "holder signal choice must be 'yes' or 'no'",
        )),
    }
}

/// Constructs and proves a real PQ-128 (`suite 0x02`, SHA3-384) [`SealedHolderSignal`] from an
/// unspent shielded pool note belonging to `seed` (`UPGRADES.md §12`).
///
/// - Fetches the full shielded pool note set from `node_addr` (`GetPqPoolNotes`) and reconstructs
///   the exact clean-origin snapshot [`NoteTree`] matching
///   `xcr_state_transition::holder_consent::derive_onchain_clean_snapshot_root`.
/// - Builds [`SpentKeyGaps`] from `spent_raw_pool_nullifiers` (canonical 32-byte RPO pool spend
///   nullifiers spent by the snapshot; pass `&[]` when no pool spends occurred prior to snapshot)
///   and verifies the chosen note is also unspent on the node via `CheckPqNullifiers`.
/// - Selects `note_position` if specified, otherwise the largest unspent owned note meeting
///   [`MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS`].
pub fn cli_build_holder_signal_with_seed(
    seed: &[u8; 32],
    version: u16,
    choice_str: &str,
    note_position: Option<u64>,
    spent_raw_pool_nullifiers: &[[u8; 32]],
    node_addr: SocketAddr,
) -> io::Result<BuiltHolderSignal> {
    if version == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protocol version for holder signal must be > 0",
        ));
    }
    let choice_wire = parse_holder_choice(choice_str)?;
    let stark_choice = match choice_wire {
        HolderChoiceWire::Yes => HolderChoice::Yes,
        HolderChoiceWire::No => HolderChoice::No,
    };
    let proposal_id = holder_proposal_id_for_version(version);
    let spent_gaps = SpentKeyGaps::try_from_pool_nullifier_bytes(spent_raw_pool_nullifiers.iter())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "spent_raw_pool_nullifiers contains a non-canonical 32-byte RPO pool nullifier",
            )
        })?;

    // 1. Page all shielded notes starting from index 0 so we reconstruct the exact authoritative
    //    clean-origin snapshot tree root expected by `submit_holder_signal`.
    let mut raw_notes: Vec<Vec<u8>> = Vec::new();
    let expected_total: u64;
    let pool_balance: Amount;
    let mut cursor = 0u64;
    loop {
        let resp = rpc_call(
            node_addr,
            &NodeRpcRequest::GetPqPoolNotes {
                start_index: cursor,
            },
            DEFAULT_RPC_TIMEOUT,
        )?;
        let NodeRpcResponse::PqPoolNotes {
            total_notes,
            start_index,
            pool_balance: bal,
            notes,
            ..
        } = resp
        else {
            return Err(io::Error::other(format!(
                "unexpected GetPqPoolNotes reply: {resp:?}"
            )));
        };
        if start_index != cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "node returned non-contiguous pool notes page (expected {cursor}, got {start_index})"
                ),
            ));
        }
        if notes.is_empty() {
            expected_total = total_notes;
            pool_balance = bal;
            break;
        }
        cursor = cursor.saturating_add(notes.len() as u64);
        raw_notes.extend(notes);
        if cursor >= total_notes {
            expected_total = total_notes;
            pool_balance = bal;
            break;
        }
    }
    let total_notes = expected_total;
    if total_notes == 0 || (raw_notes.len() as u64) != total_notes {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "cannot build holder signal: full shielded pool snapshot unavailable (have {}, total {total_notes})",
                raw_notes.len()
            ),
        ));
    }

    // 2. Build the clean-origin snapshot tree and decrypt notes belonging to this wallet.
    let sk = pool_spending_key(seed);
    let ivk = sk.incoming_viewing_key();
    let mut clean_tree = NoteTree::new();
    let mut candidates = Vec::new();
    for (idx, raw) in raw_notes.iter().enumerate() {
        let cm_bytes = raw.get(..32).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("truncated pool note at index {idx}"),
            )
        })?;
        let cm = digest_from_bytes(cm_bytes).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("non-canonical note commitment at index {idx}"),
            )
        })?;
        let global_pos = u64::try_from(idx)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pool note index overflow"))?;
        let (era, local_pos) = split_global_position(global_pos).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "pool note era/position overflow",
            )
        })?;
        let leaf = try_clean_leaf_in_era(&cm, era, local_pos).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid clean-origin leaf")
        })?;
        clean_tree
            .append(leaf)
            .map_err(|e| io::Error::other(format!("snapshot tree append failed: {e:?}")))?;

        if let Some(enc) = note_from_bytes(raw)
            && let Some(note) = ivk.decrypt(&enc)
        {
            let spend_nf = nullifier_in_era(&cm, &sk.nk, era, local_pos);
            candidates.push((global_pos, note, spend_nf));
        }
    }
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wallet owns no shielded pool notes at this snapshot",
        ));
    }

    // 3. Check live nullifier status so we only select a genuinely unspent note.
    let nf_queries: Vec<[u8; 32]> = candidates
        .iter()
        .map(|(_, _, nf)| digest_bytes(nf))
        .collect();
    let spent_flags = match rpc_call(
        node_addr,
        &NodeRpcRequest::CheckPqNullifiers {
            nullifiers: nf_queries,
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PqNullifierStatus { spent } if spent.len() == candidates.len() => spent,
        other => {
            return Err(io::Error::other(format!(
                "unexpected CheckPqNullifiers reply: {other:?}"
            )));
        }
    };

    let eligible: Vec<_> = candidates
        .into_iter()
        .zip(spent_flags)
        .filter_map(|((pos, note, spend_nf), is_spent)| {
            if is_spent || spent_gaps.contains_pool_nullifier(&spend_nf) {
                return None;
            }
            if u128::from(note.value) < MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS {
                return None;
            }
            Some((pos, note))
        })
        .collect();

    let (selected_pos, selected_note) = match note_position {
        Some(target_pos) => eligible
            .into_iter()
            .find(|(pos, _)| *pos == target_pos)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "shielded note at position {target_pos} is not owned, is spent, or is below {MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS} bits"
                    ),
                )
            })?,
        None => eligible
            .into_iter()
            .max_by_key(|(pos, note)| (note.value, std::cmp::Reverse(*pos)))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "no unspent shielded note with at least {MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS} bits available for holder signal"
                    ),
                )
            })?,
    };

    let siblings = clean_tree.path(selected_pos).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "could not compute clean-origin Merkle path for selected note",
        )
    })?;
    let witness = CleanOriginWitness::from_note_global(
        &selected_note,
        sk.ask,
        sk.nk,
        selected_pos,
        selected_pos,
        siblings,
    )
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid global position for holder-signal witness",
        )
    })?;

    let (stmt, proof) = prove_holder_signal_pq128(
        clean_tree.root(),
        &spent_gaps,
        &witness,
        proposal_id.0,
        stark_choice,
        xcr_crypto::os_random_32(),
    )
    .map_err(|e| io::Error::other(format!("holder-signal STARK proving failed: {e:?}")))?;

    let snapshot_root = digest_bytes(&stmt.snapshot_root);
    let unspent_root = digest_bytes(&stmt.unspent_root);
    let signal_nullifier = digest_bytes(&stmt.signal_nullifier);
    let sealed = SealedHolderSignal {
        snapshot_root,
        unspent_root,
        proposal: stmt.proposal,
        choice: choice_wire,
        value: stmt.value,
        signal_nullifier,
        version,
        pool_value_at_snapshot: pool_balance.bits(),
        proof: proof.to_bytes(),
    };
    let signal_bytes = encode_holder_signal_op(&sealed);

    Ok(BuiltHolderSignal {
        proposal_id,
        version,
        choice: choice_wire,
        note_position: selected_pos,
        note_value_bits: stmt.value,
        pool_value_at_snapshot: pool_balance.bits(),
        snapshot_root: Hash32::from_bytes(snapshot_root),
        unspent_root: Hash32::from_bytes(unspent_root),
        signal_nullifier: Hash32::from_bytes(signal_nullifier),
        signal_bytes,
    })
}

/// Wallet-file entrypoint for [`cli_build_holder_signal_with_seed`].
pub fn cli_build_holder_signal(
    wallet_path: &WalletFile,
    version: u16,
    choice_str: &str,
    note_position: Option<u64>,
    spent_raw_pool_nullifiers: &[[u8; 32]],
    node_addr: SocketAddr,
) -> io::Result<BuiltHolderSignal> {
    let (seed, _role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    cli_build_holder_signal_with_seed(
        seed.as_bytes(),
        version,
        choice_str,
        note_position,
        spent_raw_pool_nullifiers,
        node_addr,
    )
}

/// Builds, PQ-128 STARK-proves, and submits a constitutional holder-consent signal
/// (`UPGRADES.md §12`, RPC 219 `SubmitHolderSignal`).
pub fn cli_build_and_submit_holder_signal(
    wallet_path: &WalletFile,
    version: u16,
    choice_str: &str,
    note_position: Option<u64>,
    spent_raw_pool_nullifiers: &[[u8; 32]],
    node_addr: SocketAddr,
) -> io::Result<(BuiltHolderSignal, NodeRpcResponse)> {
    let built = cli_build_holder_signal(
        wallet_path,
        version,
        choice_str,
        note_position,
        spent_raw_pool_nullifiers,
        node_addr,
    )?;
    let resp = cli_submit_holder_signal(built.signal_bytes.clone(), node_addr)?;
    Ok((built, resp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use xcr_p2p::{ChannelTag, DatagramEndpoint};

    #[test]
    fn holder_consent_submit_and_tally_roundtrip_over_mock_rpc() {
        let mut ep = DatagramEndpoint::bind_loopback(0xc741, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let expected_pid = xcr_state_transition::holder_consent::holder_proposal_id_for_version(2);

        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::SubmitHolderSignal { signal_bytes } => {
                        assert_eq!(signal_bytes, vec![0xaa, 0xbb, 0xcc]);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: expected_pid,
                            amount: xcr_primitives::Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "signal recorded".into(),
                        }
                    }
                    NodeRpcRequest::GetHolderTally { proposal_id } => {
                        assert_eq!(proposal_id, expected_pid);
                        NodeRpcResponse::HolderTally {
                            found: true,
                            proposal_id,
                            version: 2,
                            yes_weight: 900,
                            no_weight: 100,
                            pool_value_at_snapshot: 1_000,
                            transparent_yes_weight: 500,
                            transparent_no_weight: 50,
                            snapshot_transparent_supply: Some(2_000),
                            signal_count: 14,
                            refuses: false,
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        assert!(cli_submit_holder_signal(Vec::new(), node_addr).is_err());
        let sub = cli_submit_holder_signal(vec![0xaa, 0xbb, 0xcc], node_addr).unwrap();
        assert!(matches!(
            sub,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        let tally = cli_get_holder_tally_for_version(2, node_addr).unwrap();
        assert!(matches!(
            tally,
            NodeRpcResponse::HolderTally {
                found: true,
                version: 2,
                signal_count: 14,
                refuses: false,
                ..
            }
        ));
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn build_holder_signal_proves_pq128_and_passes_state_transition_submit_holder_signal() {
        let seed = [0x58; 32];
        let sk = pool_spending_key(&seed);
        let (_, enc0) = xcr_stark_circuits::pool::create_note(
            &sk.address(),
            5_000,
            b"holder-vote-note",
            &[0x19; 32],
        )
        .unwrap();
        let raw0 = xcr_stark_circuits::pool_tx::note_bytes(&enc0);

        let mut pool_tree = NoteTree::new();
        pool_tree.append(enc0.cm).unwrap();
        let pool_root = digest_bytes(&pool_tree.root());
        let raw0_srv = raw0.clone();

        let mut ep = DatagramEndpoint::bind_loopback(0xc742, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetPqPoolNotes { start_index } => {
                        NodeRpcResponse::PqPoolNotes {
                            total_notes: 1,
                            start_index,
                            pool_balance: Amount::from_bits(5_000),
                            root: pool_root,
                            notes: if start_index == 0 {
                                vec![raw0_srv.clone()]
                            } else {
                                Vec::new()
                            },
                        }
                    }
                    NodeRpcRequest::CheckPqNullifiers { nullifiers } => {
                        NodeRpcResponse::PqNullifierStatus {
                            spent: vec![false; nullifiers.len()],
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let built = cli_build_holder_signal_with_seed(&seed, 2, "no", None, &[], node_addr)
            .expect("PQ-128 holder signal builds");
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        assert_eq!(built.version, 2);
        assert_eq!(built.choice, HolderChoiceWire::No);
        assert_eq!(built.note_position, 0);
        assert_eq!(built.note_value_bits, 5_000);
        assert_eq!(built.pool_value_at_snapshot, 5_000);

        // Verify the encoded sealed op passes the real on-chain `submit_holder_signal` transition!
        let mut state = xcr_state::LedgerState::new();
        state.pq_pool_balance = Amount::from_bits(5_000);
        state.pq_pool_total_notes = 1;
        state.pq_pool_notes = vec![raw0];
        state.signal_tally.rows.push((2, 10, 10, None, None));
        let (_snap, snap_rec) =
            xcr_state_transition::holder_consent::capture_holder_proposal_snapshot(
                &state,
                2,
                xcr_primitives::EpochId(1),
            )
            .expect("capture immutable HolderProposalSnapshot");
        state.apply_in_memory(snap_rec, true);

        let outcome = xcr_state_transition::holder_consent::submit_holder_signal(
            &NodeRpcRequest::SubmitHolderSignal {
                signal_bytes: built.signal_bytes.clone(),
            },
            &state,
        );
        match outcome {
            xcr_state_transition::Outcome::Write(change) => {
                assert_eq!(change.records.len(), 1);
                match &change.records[0] {
                    xcr_state::WalRecord::RecordHolderSignal {
                        version,
                        choice_yes,
                        weight_bits,
                        nullifier,
                        snapshot_pool_bits,
                    } => {
                        assert_eq!(*version, 2);
                        assert!(!*choice_yes);
                        assert_eq!(*weight_bits, 5_000);
                        assert_eq!(*nullifier, built.signal_nullifier);
                        assert_eq!(*snapshot_pool_bits, 5_000);
                    }
                    other => panic!("expected RecordHolderSignal, got {other:?}"),
                }
            }
            other => panic!("expected Outcome::Write, got {other:?}"),
        }
    }
}
