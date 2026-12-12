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

//! Shared field encoders and decoders for P2P messages: shares, fast payments, seal contents, Bitcoin header chains and byte strings.

use super::*;
use xcr_primitives::{MAX_BATCH_FAST_OUTPUTS, MAX_DIRECT_STEALTH_OUTPUTS, StealthTransferOutput};

/// Wire size of a Bitcoin header chain: a `u16` count and 80 bytes per header.
pub(crate) fn btc_header_chain_encoded_len(headers: &[[u8; 80]]) -> usize {
    2 + headers.len() * BITCOIN_HEADER_BYTES
}

/// Writes a Bitcoin header chain as a `u16` little-endian count followed by the headers. Shared
/// by P2P `AnnounceGenesisProof` (`tag 27`) and RPC `UnlockGenesisWithHeaders` (`tag 190`).
pub(crate) fn encode_btc_header_chain(headers: &[[u8; 80]], out: &mut Vec<u8>) {
    out.extend_from_slice(&(headers.len().min(usize::from(u16::MAX)) as u16).to_le_bytes());
    for hdr in headers.iter().take(usize::from(u16::MAX)) {
        out.extend_from_slice(hdr);
    }
}

/// Reads a Bitcoin header chain written by [`encode_btc_header_chain`]. `None` when the count is
/// outside [`MIN_GENESIS_CHAIN_HEADERS`]`..=`[`MAX_GENESIS_CHAIN_HEADERS`] or the bytes that
/// follow are fewer than the count claims; nothing is allocated before both checks pass. The
/// old two-header form (160 bytes, no count) never decodes.
pub(crate) fn decode_btc_header_chain(bytes: &[u8], pos: &mut usize) -> Option<Vec<[u8; 80]>> {
    let raw = bytes.get(*pos..pos.checked_add(2)?)?;
    let count = usize::from(u16::from_le_bytes([raw[0], raw[1]]));
    if !(MIN_GENESIS_CHAIN_HEADERS..=MAX_GENESIS_CHAIN_HEADERS).contains(&count) {
        return None;
    }
    let start = *pos + 2;
    let body = bytes.get(start..start.checked_add(count * BITCOIN_HEADER_BYTES)?)?;
    let (headers, _) = body.as_chunks::<80>();
    *pos = start + body.len();
    Some(headers.to_vec())
}

#[inline]
pub(super) const fn work_encoded_len(share: &ComputeShare) -> usize {
    // A reward address (work tags 6 and 7) follows the work. `EdgeRelay` and the retired
    // earn-only work can't carry one.
    let reward = if share.reward.is_some() { 32 } else { 0 };
    match share.work {
        WorkProof::CpuVm { .. } => 1 + 8 + 32 + reward,
        WorkProof::RecursiveZkState { .. } => 1 + 4 + 8 + 32 + 32 + reward,
        WorkProof::EdgeRelay { .. } => 1 + 4 + 32,
        WorkProof::EarnOnlyCpu { .. } => 1 + 8 + 32,
    }
}

#[inline]
pub(super) fn share_encoded_len(share: &ComputeShare) -> usize {
    32 + 8 + 32 + 4 + share.parents.len() * 32 + 8 + 4 + work_encoded_len(share)
}

#[inline]
pub(crate) fn fast_tx_head_encoded_len(kind: &TransactionKind) -> usize {
    let extra = match kind {
        TransactionKind::FastTransfer {
            innocence_nullifier: Some(_),
            ..
        } => 32,
        TransactionKind::FastTransfer {
            innocence_nullifier: None,
            ..
        } => 0,
        TransactionKind::BatchFastTransfer { outputs, .. } => {
            1 + outputs.len().saturating_sub(1) * 41
        }
        TransactionKind::DirectStealthTransfer { outputs, .. } => outputs.len() * 41,
        TransactionKind::VaultQueueWithdrawal { .. }
        | TransactionKind::VaultEmergencyCancel { .. } => 0,
    };
    32 * 4 + 1 + 8 * 3 + 1 + extra
}

#[inline]
pub(super) fn fast_tx_encoded_len(tx: &Transaction) -> usize {
    fast_tx_head_encoded_len(&tx.kind) + 4 + tx.signature_bytes.len()
}

pub(super) fn encode_share(share: &ComputeShare, out: &mut Vec<u8>) {
    out.extend_from_slice(share.id.as_bytes());
    out.extend_from_slice(&share.epoch.0.to_le_bytes());
    out.extend_from_slice(share.author.as_bytes());
    out.extend_from_slice(&(share.parents.len() as u32).to_le_bytes());
    for p in &share.parents {
        out.extend_from_slice(p.as_bytes());
    }
    out.extend_from_slice(&share.verified_weight.to_le_bytes());
    out.extend_from_slice(&share.signal_bits.to_le_bytes());
    match &share.work {
        // Work committing to a reward address has tags of its own (6 and 7), followed by it.
        WorkProof::CpuVm { nonce, digest } => {
            out.push(if share.reward.is_some() { 6 } else { 1 });
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(digest.as_bytes());
            if let Some(reward) = &share.reward {
                out.extend_from_slice(reward.as_bytes());
            }
        }
        WorkProof::RecursiveZkState {
            verified_tx_count,
            zk_nonce,
            state_root,
            proof_digest,
        } => {
            out.push(if share.reward.is_some() { 7 } else { 4 });
            out.extend_from_slice(&verified_tx_count.to_le_bytes());
            out.extend_from_slice(&zk_nonce.to_le_bytes());
            out.extend_from_slice(state_root.as_bytes());
            out.extend_from_slice(proof_digest.as_bytes());
            if let Some(reward) = &share.reward {
                out.extend_from_slice(reward.as_bytes());
            }
        }
        // Relay work can't commit to a reward address, so a relay share naming one is refused by
        // every validator and never gossiped; it has no wire form.
        WorkProof::EdgeRelay {
            relayed_packets,
            receipt_root,
        } => {
            out.push(3);
            out.extend_from_slice(&relayed_packets.to_le_bytes());
            out.extend_from_slice(receipt_root.as_bytes());
        }
        WorkProof::EarnOnlyCpu { nonce, digest } => {
            out.push(5);
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(digest.as_bytes());
        }
    }
}

pub(super) fn decode_share(bytes: &[u8], pos: &mut usize) -> Option<ComputeShare> {
    let id = Hash32::from_bytes(take32(bytes, pos)?);
    let epoch = EpochId(take_u64(bytes, pos)?);
    let author = Address::from_bytes(take32(bytes, pos)?);
    let p_count = take_u32(bytes, pos)? as usize;
    let rem = bytes.get(*pos..)?;
    if p_count > rem.len() / HASH32_WIRE_BYTES {
        return None;
    }
    let mut parents = Vec::with_capacity(p_count.min(32).min(rem.len() / HASH32_WIRE_BYTES));
    for _ in 0..p_count {
        parents.push(Hash32::from_bytes(take32(bytes, pos)?));
    }
    let verified_weight = take_u64(bytes, pos)?;
    let signal_bits = take_u32(bytes, pos)?;
    let w_tag = *bytes.get(*pos)?;
    *pos += 1;
    let mut reward = None;
    let work = match w_tag {
        1 => WorkProof::CpuVm {
            nonce: take_u64(bytes, pos)?,
            digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        3 => WorkProof::EdgeRelay {
            relayed_packets: take_u32(bytes, pos)?,
            receipt_root: Hash32::from_bytes(take32(bytes, pos)?),
        },
        4 => WorkProof::RecursiveZkState {
            verified_tx_count: take_u32(bytes, pos)?,
            zk_nonce: take_u64(bytes, pos)?,
            state_root: Hash32::from_bytes(take32(bytes, pos)?),
            proof_digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        5 => WorkProof::EarnOnlyCpu {
            nonce: take_u64(bytes, pos)?,
            digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        // Work that commits to a reward address (`ComputeShare::reward`): tag 1's or tag 4's
        // fields, then the address.
        6 => {
            let work = WorkProof::CpuVm {
                nonce: take_u64(bytes, pos)?,
                digest: Hash32::from_bytes(take32(bytes, pos)?),
            };
            reward = Some(Address::from_bytes(take32(bytes, pos)?));
            work
        }
        7 => {
            let work = WorkProof::RecursiveZkState {
                verified_tx_count: take_u32(bytes, pos)?,
                zk_nonce: take_u64(bytes, pos)?,
                state_root: Hash32::from_bytes(take32(bytes, pos)?),
                proof_digest: Hash32::from_bytes(take32(bytes, pos)?),
            };
            reward = Some(Address::from_bytes(take32(bytes, pos)?));
            work
        }
        _ => return None,
    };
    Some(ComputeShare {
        id,
        epoch,
        author,
        parents,
        work,
        verified_weight,
        signal_bits,
        reward,
    })
}

pub(crate) fn encode_fast_tx_head(id: &Hash32, kind: &TransactionKind, out: &mut Vec<u8>) {
    match kind {
        TransactionKind::FastTransfer {
            from,
            to_stealth,
            stealth_view_tag,
            amount,
            fee,
            nonce,
            commitment,
            innocence_nullifier,
        } => {
            out.extend_from_slice(id.as_bytes());
            out.extend_from_slice(from.as_bytes());
            out.extend_from_slice(to_stealth.as_bytes());
            out.push(*stealth_view_tag);
            out.extend_from_slice(&amount.bits().to_le_bytes());
            out.extend_from_slice(&fee.bits().to_le_bytes());
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(commitment.as_bytes());
            match innocence_nullifier {
                Some(n) => {
                    out.push(1);
                    out.extend_from_slice(n.as_bytes());
                }
                None => out.push(0),
            }
        }
        TransactionKind::BatchFastTransfer {
            from,
            outputs,
            fee,
            nonce,
            expires_epoch,
        } => {
            assert!(
                outputs.len() <= MAX_BATCH_FAST_OUTPUTS,
                "BatchFastTransfer exceeds MAX_BATCH_FAST_OUTPUTS"
            );
            let word2_addr = outputs.first().map_or(Address::ZERO, |o| o.to_stealth);
            let byte_a = outputs.first().map_or(0, |o| o.stealth_view_tag);
            let u64_a = outputs.first().map_or(Amount::ZERO, |o| o.amount);
            let mut hash_d = [0u8; 32];
            hash_d[..8].copy_from_slice(&expires_epoch.0.to_le_bytes());

            out.extend_from_slice(id.as_bytes());
            out.extend_from_slice(from.as_bytes());
            out.extend_from_slice(word2_addr.as_bytes());
            out.push(byte_a);
            out.extend_from_slice(&u64_a.bits().to_le_bytes());
            out.extend_from_slice(&fee.bits().to_le_bytes());
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(&hash_d);
            out.push(2);
            out.push(outputs.len() as u8);
            for o in outputs.iter().skip(1) {
                out.extend_from_slice(o.to_stealth.as_bytes());
                out.push(o.stealth_view_tag);
                out.extend_from_slice(&o.amount.bits().to_le_bytes());
            }
        }
        TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            input_amount,
            spend_pub,
            stealth_tweak,
            outputs,
            fee,
            expires_epoch,
        } => {
            assert!(
                (1..=MAX_DIRECT_STEALTH_OUTPUTS).contains(&outputs.len()),
                "DirectStealthTransfer requires 1..=MAX_DIRECT_STEALTH_OUTPUTS outputs"
            );
            out.extend_from_slice(id.as_bytes());
            out.extend_from_slice(input_one_time_address.as_bytes());
            out.extend_from_slice(spend_pub);
            out.push(outputs.len() as u8);
            out.extend_from_slice(&input_amount.bits().to_le_bytes());
            out.extend_from_slice(&fee.bits().to_le_bytes());
            out.extend_from_slice(&expires_epoch.0.to_le_bytes());
            out.extend_from_slice(stealth_tweak);
            out.push(3);
            for o in outputs {
                out.extend_from_slice(o.to_stealth.as_bytes());
                out.push(o.stealth_view_tag);
                out.extend_from_slice(&o.amount.bits().to_le_bytes());
            }
        }
        TransactionKind::VaultQueueWithdrawal { .. }
        | TransactionKind::VaultEmergencyCancel { .. } => {
            panic!("Fast-path wire codec expects a fast-path TransactionKind variant");
        }
    }
}

fn decode_stealth_output(bytes: &[u8], pos: &mut usize) -> Option<StealthTransferOutput> {
    let to_stealth = Address::from_bytes(take32(bytes, pos)?);
    let stealth_view_tag = *bytes.get(*pos)?;
    *pos += 1;
    let amount = Amount::from_bits(take_u64(bytes, pos)?);
    Some(StealthTransferOutput {
        to_stealth,
        stealth_view_tag,
        amount,
    })
}

pub(crate) fn decode_fast_tx_head(
    bytes: &[u8],
    pos: &mut usize,
) -> Option<(Hash32, TransactionKind)> {
    let id = Hash32::from_bytes(take32(bytes, pos)?);
    let word1_addr = Address::from_bytes(take32(bytes, pos)?);
    let word2_addr = Address::from_bytes(take32(bytes, pos)?);
    let byte_a = *bytes.get(*pos)?;
    *pos += 1;
    let u64_a = Amount::from_bits(take_u64(bytes, pos)?);
    let u64_b = Amount::from_bits(take_u64(bytes, pos)?);
    let u64_c = take_u64(bytes, pos)?;
    let hash_d = Hash32::from_bytes(take32(bytes, pos)?);
    let disc_tag = *bytes.get(*pos)?;
    *pos += 1;

    let kind = match disc_tag {
        0 => TransactionKind::FastTransfer {
            from: word1_addr,
            to_stealth: word2_addr,
            stealth_view_tag: byte_a,
            amount: u64_a,
            fee: u64_b,
            nonce: u64_c,
            commitment: hash_d,
            innocence_nullifier: None,
        },
        1 => {
            let nullifier = Hash32::from_bytes(take32(bytes, pos)?);
            TransactionKind::FastTransfer {
                from: word1_addr,
                to_stealth: word2_addr,
                stealth_view_tag: byte_a,
                amount: u64_a,
                fee: u64_b,
                nonce: u64_c,
                commitment: hash_d,
                innocence_nullifier: Some(nullifier),
            }
        }
        2 => {
            if hash_d.as_bytes()[8..] != [0u8; 24] {
                return None;
            }
            let exp_bytes: [u8; 8] = hash_d.as_bytes()[..8].try_into().ok()?;
            let expires_epoch = EpochId(u64::from_le_bytes(exp_bytes));
            let count = *bytes.get(*pos)? as usize;
            *pos += 1;
            if count > MAX_BATCH_FAST_OUTPUTS {
                return None;
            }
            let outputs = if count == 0 {
                if word2_addr != Address::ZERO || byte_a != 0 || !u64_a.is_zero() {
                    return None;
                }
                Vec::new()
            } else {
                let mut outs = Vec::with_capacity(count);
                outs.push(StealthTransferOutput {
                    to_stealth: word2_addr,
                    stealth_view_tag: byte_a,
                    amount: u64_a,
                });
                for _ in 1..count {
                    outs.push(decode_stealth_output(bytes, pos)?);
                }
                outs
            };
            TransactionKind::BatchFastTransfer {
                from: word1_addr,
                outputs,
                fee: u64_b,
                nonce: u64_c,
                expires_epoch,
            }
        }
        3 => {
            let count = byte_a as usize;
            if !(1..=MAX_DIRECT_STEALTH_OUTPUTS).contains(&count) {
                return None;
            }
            let mut outputs = Vec::with_capacity(count);
            for _ in 0..count {
                outputs.push(decode_stealth_output(bytes, pos)?);
            }
            TransactionKind::DirectStealthTransfer {
                input_one_time_address: word1_addr,
                input_amount: u64_a,
                spend_pub: *word2_addr.as_bytes(),
                stealth_tweak: *hash_d.as_bytes(),
                outputs,
                fee: u64_b,
                expires_epoch: EpochId(u64_c),
            }
        }
        _ => return None,
    };
    Some((id, kind))
}

pub(super) fn encode_fast_tx(tx: &Transaction, out: &mut Vec<u8>) {
    encode_fast_tx_head(&tx.id, &tx.kind, out);
    push_bytes(out, &tx.signature_bytes);
}

pub(super) fn decode_fast_tx(bytes: &[u8], pos: &mut usize) -> Option<Transaction> {
    let (id, kind) = decode_fast_tx_head(bytes, pos)?;
    let signature_bytes = take_bytes(bytes, pos)?;
    Some(Transaction {
        id,
        kind,
        signature_bytes,
    })
}

pub(super) fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

pub(super) fn take32(bytes: &[u8], pos: &mut usize) -> Option<[u8; 32]> {
    let end = pos.checked_add(32)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    s.try_into().ok()
}

pub(super) fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

pub(super) fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

/// Largest contract record in a sync item (a compaction chunk of 16 pool notes is about
/// 28 KB; 1,024 pool roots are 32 KB).
pub const MAX_SYNC_CONTRACT_RECORD_BYTES: usize = 96 * 1024;

/// Largest contract RPC a peer gossips (a pool transaction plus its RPC framing).
pub const MAX_GOSSIPED_CONTRACT_RPC_BYTES: usize = crate::rpc::MAX_PQ_POOL_TX_BYTES + 1024;

pub(super) fn take_bytes(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = take_u32(bytes, pos)? as usize;
    let end = pos.checked_add(len)?;
    let s = bytes.get(*pos..end)?.to_vec();
    *pos = end;
    Some(s)
}
