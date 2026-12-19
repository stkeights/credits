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

//! Field codecs for RPC messages, beside the general ones in `xcr_contracts::wire`. The
//! codecs of the wire record structs are next to the structs, in the module of their topic.

use alloc::boxed::Box;
use alloc::vec::Vec;
use xcr_contracts::wire::{
    Addr, Bytes, Bytes16, Codec, Raw, SampleMode, Sampler, U8, U16, U32, U64,
};

use super::wire::{
    COMPACT_STEALTH_HEADER_BYTES, MAX_PQ_NOTE_WIRE_BYTES, MAX_PQ_POOL_TX_BYTES,
    PQ_POOL_NOTES_PER_PAGE, PQ_POOL_PAGE_BYTES,
};
use super::{CompactStealthHeaderWire, NodeRpcRequest};
use crate::rpc_inheritance::{
    FinalizedEntry, FinalizedLegacyEntryWire, MAX_FINALIZED_LEGACY_PAGE,
    MAX_FINALIZED_LEGACY_PAGE_BYTES,
};

/// A byte that may be at most the given value: a status or a small count.
pub(crate) struct AtMost(pub u8);
impl Codec<u8> for AtMost {
    fn put(&self, value: &u8, out: &mut Vec<u8>) {
        out.push(*value);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<u8> {
        U8.take(bytes, pos).filter(|v| *v <= self.0)
    }
    fn len(&self, _: &u8) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> u8 {
        (s.next() % (u64::from(self.0) + 1)) as u8
    }
}

/// Tag of [`NodeRpcRequest::WithCookie`].
const WITH_COOKIE_TAG: u8 = 175;
/// Tag of [`NodeRpcRequest::WithAdminToken`].
const WITH_ADMIN_TOKEN_TAG: u8 = 193;
/// Tag of [`NodeRpcRequest::UnlockMainnetGenesis`].
const UNLOCK_MAINNET_GENESIS_TAG: u8 = 7;
/// Tag of [`NodeRpcRequest::UnlockGenesisWithHeaders`].
const UNLOCK_GENESIS_WITH_HEADERS_TAG: u8 = 190;
/// Largest request a cookie wraps (`512 KiB`, accommodating `SLH-DSA-256s` multisig vault/key
/// rotation RPCs and `160 KiB` shielded pool transactions, `[E-04]`).
const MAX_COOKIE_INNER_BYTES: usize = 512 * 1024;

/// The request a cookie wraps: its encoded bytes with a `u32` length. It may not wrap another
/// `WithCookie`, `WithAdminToken`, or loopback-only genesis unlock requests (`7` / `190`).
pub(crate) struct CookieInner;
impl Codec<Box<NodeRpcRequest>> for CookieInner {
    fn put(&self, value: &Box<NodeRpcRequest>, out: &mut Vec<u8>) {
        Bytes(MAX_COOKIE_INNER_BYTES).put(&value.encode(), out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Box<NodeRpcRequest>> {
        let inner = Bytes(MAX_COOKIE_INNER_BYTES).take(bytes, pos)?;
        if matches!(
            inner.first(),
            Some(
                &WITH_COOKIE_TAG
                    | &WITH_ADMIN_TOKEN_TAG
                    | &UNLOCK_MAINNET_GENESIS_TAG
                    | &UNLOCK_GENESIS_WITH_HEADERS_TAG
            )
        ) {
            return None;
        }
        NodeRpcRequest::decode(&inner).map(Box::new)
    }
    fn len(&self, value: &Box<NodeRpcRequest>) -> usize {
        4 + value.encoded_size_hint()
    }
    fn sample(&self, s: &mut Sampler) -> Box<NodeRpcRequest> {
        Box::new(match s.mode {
            SampleMode::Smallest => NodeRpcRequest::GetStatus,
            SampleMode::Typical => NodeRpcRequest::GetAccount {
                address: Addr.sample(s),
            },
            SampleMode::Largest => NodeRpcRequest::PqPoolTransact {
                tx_bytes: s.bytes(MAX_PQ_POOL_TX_BYTES),
            },
        })
    }
}

/// Encrypted pool notes in a `NodeRpcResponse::PqPoolNotes` page, enforcing both
/// [`PQ_POOL_NOTES_PER_PAGE`] and [`PQ_POOL_PAGE_BYTES`] (96 KiB) on decode.
pub(crate) struct PqPoolNotesList;
impl Codec<Vec<Vec<u8>>> for PqPoolNotesList {
    fn put(&self, value: &Vec<Vec<u8>>, out: &mut Vec<u8>) {
        let count = u16::try_from(value.len()).expect("PqPoolNotes count exceeds u16::MAX");
        U16.put(&count, out);
        for note in value {
            Bytes16(MAX_PQ_NOTE_WIRE_BYTES).put(note, out);
        }
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<Vec<u8>>> {
        let count = usize::from(U16.take(bytes, pos)?);
        if count > PQ_POOL_NOTES_PER_PAGE || count > bytes.len().saturating_sub(*pos) / 2 {
            return None;
        }
        let start = *pos;
        let mut notes = Vec::with_capacity(count);
        for _ in 0..count {
            notes.push(Bytes16(MAX_PQ_NOTE_WIRE_BYTES).take(bytes, pos)?);
            if *pos - start > PQ_POOL_PAGE_BYTES {
                return None;
            }
        }
        Some(notes)
    }
    fn len(&self, value: &Vec<Vec<u8>>) -> usize {
        2 + value.iter().map(|n| 2 + n.len()).sum::<usize>()
    }
    fn min_encoded_bytes(&self) -> usize {
        2
    }
    fn sample(&self, s: &mut Sampler) -> Vec<Vec<u8>> {
        let target = match s.mode {
            SampleMode::Smallest => 0,
            SampleMode::Typical => (1 + (s.next() as usize % 8)).min(PQ_POOL_NOTES_PER_PAGE),
            SampleMode::Largest => PQ_POOL_NOTES_PER_PAGE,
        };
        let mut notes = Vec::with_capacity(target);
        let mut used = 0usize;
        while notes.len() < target {
            let note = Bytes16(MAX_PQ_NOTE_WIRE_BYTES).sample(s);
            let step = 2 + note.len();
            if used.saturating_add(step) > PQ_POOL_PAGE_BYTES {
                break;
            }
            used += step;
            notes.push(note);
        }
        notes
    }
}

/// Finalized legacy entries in a `NodeRpcResponse::FinalizedLegacyPage`, enforcing both
/// [`MAX_FINALIZED_LEGACY_PAGE`] and [`MAX_FINALIZED_LEGACY_PAGE_BYTES`] (96 KiB) on decode.
pub(crate) struct FinalizedLegacyList;
impl Codec<Vec<FinalizedLegacyEntryWire>> for FinalizedLegacyList {
    fn put(&self, value: &Vec<FinalizedLegacyEntryWire>, out: &mut Vec<u8>) {
        let count = u8::try_from(value.len()).expect("FinalizedLegacyPage count exceeds u8::MAX");
        U8.put(&count, out);
        for entry in value {
            FinalizedEntry.put(entry, out);
        }
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<FinalizedLegacyEntryWire>> {
        let count = usize::from(U8.take(bytes, pos)?);
        let min_entry = FinalizedEntry.min_encoded_bytes().max(1);
        if count > MAX_FINALIZED_LEGACY_PAGE || count > bytes.len().saturating_sub(*pos) / min_entry
        {
            return None;
        }
        let start = *pos;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(FinalizedEntry.take(bytes, pos)?);
            if *pos - start > MAX_FINALIZED_LEGACY_PAGE_BYTES {
                return None;
            }
        }
        Some(entries)
    }
    fn len(&self, value: &Vec<FinalizedLegacyEntryWire>) -> usize {
        1 + value.iter().map(|e| FinalizedEntry.len(e)).sum::<usize>()
    }
    fn min_encoded_bytes(&self) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> Vec<FinalizedLegacyEntryWire> {
        let target = match s.mode {
            SampleMode::Smallest => 0,
            SampleMode::Typical => (1 + (s.next() as usize % 2)).min(MAX_FINALIZED_LEGACY_PAGE),
            SampleMode::Largest => MAX_FINALIZED_LEGACY_PAGE,
        };
        let mut entries = Vec::with_capacity(target);
        let mut used = 0usize;
        while entries.len() < target {
            let entry = FinalizedEntry.sample(s);
            let step = FinalizedEntry.len(&entry);
            if used.saturating_add(step) > MAX_FINALIZED_LEGACY_PAGE_BYTES {
                break;
            }
            used += step;
            entries.push(entry);
        }
        entries
    }
}

/// Fixed 16-byte codec for [`CompactStealthHeaderWire`] (`[S5-E3]`).
pub(crate) struct CompactStealthHeader;
impl Codec<CompactStealthHeaderWire> for CompactStealthHeader {
    fn put(&self, value: &CompactStealthHeaderWire, out: &mut Vec<u8>) {
        U64.put(&value.seq, out);
        U8.put(&value.view_tag, out);
        U8.put(&value.pq_view_tag, out);
        U32.put(&value.epoch_hint, out);
        Raw.put(&value.short_digest, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<CompactStealthHeaderWire> {
        let seq = U64.take(bytes, pos)?;
        let view_tag = U8.take(bytes, pos)?;
        let pq_view_tag = U8.take(bytes, pos)?;
        let epoch_hint = U32.take(bytes, pos)?;
        let short_digest = Raw.take(bytes, pos)?;
        Some(CompactStealthHeaderWire {
            seq,
            view_tag,
            pq_view_tag,
            epoch_hint,
            short_digest,
        })
    }
    fn len(&self, _: &CompactStealthHeaderWire) -> usize {
        COMPACT_STEALTH_HEADER_BYTES
    }
    fn min_encoded_bytes(&self) -> usize {
        COMPACT_STEALTH_HEADER_BYTES
    }
    fn sample(&self, s: &mut Sampler) -> CompactStealthHeaderWire {
        CompactStealthHeaderWire {
            seq: U64.sample(s),
            view_tag: U8.sample(s),
            pq_view_tag: U8.sample(s),
            epoch_hint: U32.sample(s),
            short_digest: Raw.sample(s),
        }
    }
}
