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

//! Field codecs for P2P messages and sync items, beside the general ones in
//! `xcr_contracts::wire`: socket addresses, peers, mining shares, instant payments, and the
//! consensus messages, whose bytes `xcr_consensus` defines.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use xcr_consensus::vote_batch::MAX_PROOF_DEPTH;
use xcr_consensus::{BatchVote, MAX_SEAL_SIGNATURE_BYTES, SealPrecommit};
use xcr_contracts::wire::{
    Addr, Amt, Bundle, Bytes, Codec, Epoch, Hash, List32, NonEmptyBytes, Opt, Pubkey, Raw,
    SampleMode, Sampler, Sig, Str, U8, U32, U64, Unique32, ZeroIsUnset,
};

use super::*;

/// A socket address: the byte 4 and an IPv4 address, or the byte 6 and an IPv6 address, then
/// the port.
pub(super) struct SockAddr;
impl Codec<SocketAddr> for SockAddr {
    fn put(&self, value: &SocketAddr, out: &mut Vec<u8>) {
        encode_socket_addr(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SocketAddr> {
        decode_socket_addr(bytes, pos)
    }
    fn len(&self, value: &SocketAddr) -> usize {
        match value {
            SocketAddr::V4(_) => 7,
            SocketAddr::V6(_) => 19,
        }
    }
    fn sample(&self, s: &mut Sampler) -> SocketAddr {
        let port = s.next() as u16;
        let ip = if s.next() & 1 == 0 {
            IpAddr::V4(Ipv4Addr::from(s.next() as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(
                u128::from(s.next()) << 64 | u128::from(s.next()),
            ))
        };
        SocketAddr::new(ip, port)
    }
}

/// A peer: its address, its X25519 key and where to reach it.
pub(super) struct Peer;
impl Codec<PeerDescriptor> for Peer {
    fn put(&self, value: &PeerDescriptor, out: &mut Vec<u8>) {
        value.encode_into(out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<PeerDescriptor> {
        PeerDescriptor::decode_from(bytes, pos)
    }
    fn len(&self, value: &PeerDescriptor) -> usize {
        64 + SockAddr.len(&value.socket_addr)
    }
    fn sample(&self, s: &mut Sampler) -> PeerDescriptor {
        PeerDescriptor {
            address: Addr.sample(s),
            static_x25519: Raw.sample(s),
            socket_addr: SockAddr.sample(s),
        }
    }
}

/// A list with a `u32` count and no maximum of its own: the size of a packet is its bound.
/// Samples hold at most the given number of items.
pub(super) struct PacketBounded<C>(pub C, pub usize);
impl<T, C: Codec<T>> Codec<Vec<T>> for PacketBounded<C> {
    fn put(&self, value: &Vec<T>, out: &mut Vec<u8>) {
        U32.put(&(value.len() as u32), out);
        for item in value {
            self.0.put(item, out);
        }
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<T>> {
        let count = U32.take(bytes, pos)? as usize;
        // Every item takes at least one byte, so nothing is allocated for a forged count.
        if count > bytes.len().saturating_sub(*pos) {
            return None;
        }
        let mut items = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            items.push(self.0.take(bytes, pos)?);
        }
        Some(items)
    }
    fn len(&self, value: &Vec<T>) -> usize {
        4 + value.iter().map(|v| self.0.len(v)).sum::<usize>()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<T> {
        let count = s.count(0, self.1);
        (0..count).map(|_| self.0.sample(s)).collect()
    }
}

/// Bytes with a `u32` length and no maximum of their own: the size of a packet is their
/// bound. Samples are at most the given length.
pub(super) struct PacketBoundedBytes(pub usize);
impl Codec<Vec<u8>> for PacketBoundedBytes {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Bytes(usize::MAX).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(usize::MAX).take(bytes, pos)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        Bytes(self.0).sample(s)
    }
}

/// Text that may not be empty, with a `u32` length of at most the given number of bytes.
pub(super) struct NonEmptyStr(pub usize);
impl Codec<String> for NonEmptyStr {
    fn put(&self, value: &String, out: &mut Vec<u8>) {
        Str(self.0).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<String> {
        Str(self.0).take(bytes, pos).filter(|text| !text.is_empty())
    }
    fn len(&self, value: &String) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> String {
        let len = s.length(1, self.0);
        s.text(len)
    }
}

/// The message inside a `ReliableGossip`: an encoded `P2pMessage`, never empty and never
/// another `ReliableGossip` (tag 24) or a `GossipAck` (tag 25).
pub(super) struct GossipPayload;
impl Codec<Vec<u8>> for GossipPayload {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Bytes(usize::MAX).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(usize::MAX)
            .take(bytes, pos)
            .filter(|payload| !matches!(payload.first(), None | Some(24 | 25)))
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(1, 4096);
        let mut payload = s.bytes(len);
        if matches!(payload[0], 24 | 25) {
            payload[0] = 1;
        }
        payload
    }
}

/// A mining share. Its work decides its layout, so it is written by hand
/// (`encode_share`, `decode_share`).
pub(super) struct Share;
impl Codec<ComputeShare> for Share {
    fn put(&self, value: &ComputeShare, out: &mut Vec<u8>) {
        encode_share(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<ComputeShare> {
        decode_share(bytes, pos)
    }
    fn len(&self, value: &ComputeShare) -> usize {
        share_encoded_len(value)
    }
    fn sample(&self, s: &mut Sampler) -> ComputeShare {
        let id = Hash.sample(s);
        let epoch = EpochId(s.next());
        let author = Addr.sample(s);
        let parents = (0..s.count(0, 8)).map(|_| Hash.sample(s)).collect();
        // Only CPU and proof work can name a reward address.
        let (work, may_reward) = match s.next() % 4 {
            0 => (
                WorkProof::CpuVm {
                    nonce: s.next(),
                    digest: Hash.sample(s),
                },
                true,
            ),
            1 => (
                WorkProof::RecursiveZkState {
                    verified_tx_count: s.next() as u32,
                    zk_nonce: s.next(),
                    state_root: Hash.sample(s),
                    proof_digest: Hash.sample(s),
                },
                true,
            ),
            2 => (
                WorkProof::EdgeRelay {
                    relayed_packets: s.next() as u32,
                    receipt_root: Hash.sample(s),
                },
                false,
            ),
            _ => (
                WorkProof::EarnOnlyCpu {
                    nonce: s.next(),
                    digest: Hash.sample(s),
                },
                false,
            ),
        };
        let reward = (may_reward && s.next() & 1 == 1).then(|| Addr.sample(s));
        ComputeShare {
            id,
            epoch,
            author,
            parents,
            work,
            verified_weight: s.next(),
            signal_bits: s.next() as u32,
            reward,
        }
    }
}

/// A share with its author's key and the key its reward is paid to.
pub(super) const SHARE_AND_KEYS: (Share, Pubkey, Pubkey) = (Share, Pubkey, Pubkey);

/// The shares of one seal: at most [`MAX_EPOCH_SEAL_SHARES`], taking at most
/// [`MAX_SEAL_SHARES_WIRE_BYTES`] together.
pub(super) struct SealShares;
impl Codec<Vec<(ComputeShare, PublicKey, PublicKey)>> for SealShares {
    fn put(&self, value: &Vec<(ComputeShare, PublicKey, PublicKey)>, out: &mut Vec<u8>) {
        U32.put(&(value.len() as u32), out);
        for share in value {
            SHARE_AND_KEYS.put(share, out);
        }
    }
    fn take(
        &self,
        bytes: &[u8],
        pos: &mut usize,
    ) -> Option<Vec<(ComputeShare, PublicKey, PublicKey)>> {
        let count = U32.take(bytes, pos)? as usize;
        if count > MAX_EPOCH_SEAL_SHARES
            || count > bytes.len().saturating_sub(*pos) / MIN_SHARE_TUPLE_WIRE_BYTES
        {
            return None;
        }
        let start = *pos;
        let mut shares = Vec::with_capacity(count);
        for _ in 0..count {
            shares.push(SHARE_AND_KEYS.take(bytes, pos)?);
        }
        (*pos - start <= MAX_SEAL_SHARES_WIRE_BYTES).then_some(shares)
    }
    fn len(&self, value: &Vec<(ComputeShare, PublicKey, PublicKey)>) -> usize {
        4 + seal_shares_wire_bytes(value)
    }
    fn sample(&self, s: &mut Sampler) -> Vec<(ComputeShare, PublicKey, PublicKey)> {
        let count = s.count(0, MAX_EPOCH_SEAL_SHARES);
        let mut shares = Vec::with_capacity(count);
        let mut used = 0;
        while shares.len() < count {
            let share = SHARE_AND_KEYS.sample(s);
            used += SHARE_AND_KEYS.len(&share);
            if used > MAX_SEAL_SHARES_WIRE_BYTES {
                break;
            }
            shares.push(share);
        }
        shares
    }
}

/// An instant payment (`TransactionKind::FastTransfer`) with its signature.
pub(super) struct FastTx;
impl Codec<Transaction> for FastTx {
    fn put(&self, value: &Transaction, out: &mut Vec<u8>) {
        encode_fast_tx(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Transaction> {
        decode_fast_tx(bytes, pos)
    }
    fn len(&self, value: &Transaction) -> usize {
        fast_tx_encoded_len(value)
    }
    fn sample(&self, s: &mut Sampler) -> Transaction {
        Transaction {
            id: Hash.sample(s),
            kind: TransactionKind::FastTransfer {
                from: Addr.sample(s),
                to_stealth: Addr.sample(s),
                stealth_view_tag: U8.sample(s),
                amount: Amt.sample(s),
                fee: Amt.sample(s),
                nonce: s.next(),
                commitment: Hash.sample(s),
                innocence_nullifier: Opt(Hash).sample(s),
            },
            signature_bytes: Sig.sample(s),
        }
    }
}

/// A Bitcoin header chain: a `u16` count between [`MIN_GENESIS_CHAIN_HEADERS`] and
/// [`MAX_GENESIS_CHAIN_HEADERS`], then 80 bytes for each header.
pub(crate) struct BtcHeaders;
impl Codec<Vec<[u8; 80]>> for BtcHeaders {
    fn put(&self, value: &Vec<[u8; 80]>, out: &mut Vec<u8>) {
        encode_btc_header_chain(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<[u8; 80]>> {
        decode_btc_header_chain(bytes, pos)
    }
    fn len(&self, value: &Vec<[u8; 80]>) -> usize {
        btc_header_chain_encoded_len(value)
    }
    fn sample(&self, s: &mut Sampler) -> Vec<[u8; 80]> {
        let count = s.count(MIN_GENESIS_CHAIN_HEADERS, MAX_GENESIS_CHAIN_HEADERS);
        (0..count)
            .map(|_| {
                let mut header = [0u8; 80];
                s.fill(&mut header);
                header
            })
            .collect()
    }
}

/// What a seal's id commits to ([`SealHeader`]), in its fixed layout.
pub(super) struct Header;
impl Codec<SealHeader> for Header {
    fn put(&self, value: &SealHeader, out: &mut Vec<u8>) {
        value.encode_into(out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SealHeader> {
        SealHeader::decode_from(bytes, pos)
    }
    fn len(&self, _value: &SealHeader) -> usize {
        SealHeader::ENCODED_LEN
    }
    fn sample(&self, s: &mut Sampler) -> SealHeader {
        SealHeader {
            epoch: EpochId(s.next()),
            epoch_seed: Hash.sample(s),
            prev_seal_id: Hash.sample(s),
            time_unix: s.next(),
            body_digest: Hash.sample(s),
            next_epoch_seed: Hash.sample(s),
            next_committee_root: Hash.sample(s),
            endurance_after: Amt.sample(s),
        }
    }
}

/// A committee seat: the member's address, its key and its voting weight.
pub(super) const SEAT: (Addr, Pubkey, U64) = (Addr, Pubkey, U64);

/// What a seal's operations are given to spend (`SealReserves`): two lists in address order.
pub(super) struct Reserves;
impl Codec<SealReserves> for Reserves {
    fn put(&self, value: &SealReserves, out: &mut Vec<u8>) {
        value.encode_into(out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SealReserves> {
        SealReserves::decode_from(bytes, pos)
    }
    fn len(&self, value: &SealReserves) -> usize {
        value.encoded_len()
    }
    fn sample(&self, s: &mut Sampler) -> SealReserves {
        fn in_order(s: &mut Sampler, max: usize) -> Vec<Address> {
            let mut addresses: Vec<Address> =
                (0..s.count(0, max)).map(|_| Addr.sample(s)).collect();
            addresses.sort();
            addresses.dedup();
            addresses
        }
        SealReserves {
            account_nonce_pins: in_order(s, MAX_SEAL_RESERVED_ACCOUNTS)
                .into_iter()
                .map(|address| (address, s.next()))
                .collect(),
            stealth: in_order(s, MAX_SEAL_RESERVED_STEALTH)
                .into_iter()
                .map(|address| (address, Amt.sample(s)))
                .collect(),
            // The list's reference is covered by its own tests (`p2p::tests`); sampling it here
            // would shift every pinned vector after it.
            pool: None,
            relay: None,
            dag_batches: None,
        }
    }
}

/// An Account's balance, payment count, daily spending and spare commitment.
pub(super) struct Account;
impl Codec<AccountState> for Account {
    fn put(&self, value: &AccountState, out: &mut Vec<u8>) {
        Amt.put(&value.balance, out);
        U64.put(&value.nonce, out);
        Amt.put(&value.daily_spent, out);
        Amt.put(&value.daily_limit, out);
        U64.put(&value.current_day, out);
        ZeroIsUnset.put(&value.aux_commitment, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<AccountState> {
        Some(AccountState {
            balance: Amt.take(bytes, pos)?,
            nonce: U64.take(bytes, pos)?,
            daily_spent: Amt.take(bytes, pos)?,
            daily_limit: Amt.take(bytes, pos)?,
            current_day: U64.take(bytes, pos)?,
            aux_commitment: ZeroIsUnset.take(bytes, pos)?,
        })
    }
    fn len(&self, value: &AccountState) -> usize {
        40 + ZeroIsUnset.len(&value.aux_commitment)
    }
    fn sample(&self, s: &mut Sampler) -> AccountState {
        AccountState {
            balance: Amt.sample(s),
            nonce: s.next(),
            daily_spent: Amt.sample(s),
            daily_limit: Amt.sample(s),
            current_day: s.next(),
            aux_commitment: ZeroIsUnset.sample(s),
        }
    }
}

/// A sync item inside a page: a flags byte, the item's length and the item
/// (`SyncItem::encode_framed`).
pub(super) struct FramedItem;
impl Codec<SyncItem> for FramedItem {
    fn put(&self, value: &SyncItem, out: &mut Vec<u8>) {
        value.encode_framed(out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SyncItem> {
        SyncItem::decode_framed(bytes, pos)
    }
    fn len(&self, value: &SyncItem) -> usize {
        value.framed_len()
    }
    /// An item of any kind. A page of the largest items would be far bigger than a packet, so
    /// items are never sampled at their largest here.
    fn sample(&self, s: &mut Sampler) -> SyncItem {
        static ITEMS: std::sync::OnceLock<[Vec<SyncItem>; 2]> = std::sync::OnceLock::new();
        let [smallest, typical] = ITEMS.get_or_init(|| {
            [SampleMode::Smallest, SampleMode::Typical].map(|mode| {
                let mut items = sync_item_table::samples(mode);
                items.push(SyncItem::Unrecognized {
                    critical: mode == SampleMode::Typical,
                    body: vec![200, 1, 2, 3],
                });
                items
            })
        });
        let items = match s.mode {
            SampleMode::Smallest => smallest,
            _ => typical,
        };
        items[s.next() as usize % items.len()].clone()
    }
}

/// A signature on a seal message: a `u16` length between 1 and [`MAX_SEAL_SIGNATURE_BYTES`].
fn sample_seal_signature(s: &mut Sampler) -> Vec<u8> {
    let len = match s.mode {
        SampleMode::Smallest => 1,
        SampleMode::Typical => 65,
        SampleMode::Largest => MAX_SEAL_SIGNATURE_BYTES,
    };
    s.bytes(len)
}

fn sample_inclusion_proof(s: &mut Sampler) -> InclusionProof {
    InclusionProof {
        leaf_count: s.next() as u32,
        index: s.next() as u32,
        siblings: (0..s.count(0, MAX_PROOF_DEPTH))
            .map(|_| Hash.sample(s))
            .collect(),
    }
}

/// A codec for a type whose bytes `xcr_consensus` defines with `encode_into`, `decode_from`
/// and `encoded_len`.
macro_rules! consensus_codec {
    ($(#[$doc:meta])* $name:ident, $ty:ty, |$s:ident| $sample:expr) => {
        $(#[$doc])*
        pub(super) struct $name;
        impl Codec<$ty> for $name {
            fn put(&self, value: &$ty, out: &mut Vec<u8>) {
                value.encode_into(out);
            }
            fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<$ty> {
                <$ty>::decode_from(bytes, pos)
            }
            fn len(&self, value: &$ty) -> usize {
                value.encoded_len()
            }
            fn sample(&self, $s: &mut Sampler) -> $ty {
                $sample
            }
        }
    };
}

consensus_codec!(
    /// The proof that a payment is in the batch a validator signed.
    Proof,
    InclusionProof,
    |s| sample_inclusion_proof(s)
);
consensus_codec!(
    /// The votes that make an instant payment final.
    QuorumCert,
    QuorumCertificate,
    |s| QuorumCertificate {
        epoch: EpochId(s.next()),
        votes: (0..s.count(0, 4))
            .map(|_| BatchVote {
                validator: Addr.sample(s),
                proof: sample_inclusion_proof(s),
                signature: Sig.sample(s),
            })
            .collect(),
    }
);
consensus_codec!(
    /// A committee member's nomination of a seal.
    Proposal,
    SealProposal,
    |s| SealProposal {
        epoch: EpochId(s.next()),
        round: s.next() as u32,
        valid_round: Opt(U32).sample(s),
        seal_id: Hash.sample(s),
        proposer: Addr.sample(s),
        signature: sample_seal_signature(s),
    }
);
consensus_codec!(
    /// A committee member's prevote or precommit.
    Vote,
    SealVote,
    |s| SealVote {
        epoch: EpochId(s.next()),
        round: s.next() as u32,
        kind: if s.next() & 1 == 0 {
            xcr_consensus::SealVoteKind::Prevote
        } else {
            xcr_consensus::SealVoteKind::Precommit
        },
        seal_id: Opt(Hash).sample(s),
        state_root: Hash.sample(s),
        validator: Addr.sample(s),
        signature: sample_seal_signature(s),
        reported_unix: None,
        wide_state_commitment: None,
    }
);
consensus_codec!(
    /// The committee's decision on a seal: one to 21 precommits.
    SealCert,
    SealCertificate,
    |s| SealCertificate {
        epoch: EpochId(s.next()),
        round: s.next() as u32,
        seal_id: Hash.sample(s),
        precommits: (0..s.count(1, xcr_consensus::MAX_COMMITTEE_MEMBERS))
            .map(|_| SealPrecommit {
                validator: Addr.sample(s),
                state_root: Hash.sample(s),
                signature: sample_seal_signature(s),
                reported_unix: None,
                wide_state_commitment: None,
            })
            .collect(),
    }
);
consensus_codec!(
    /// A checkpoint committee member's handover to the next checkpoint seal.
    HandoverVoteCodec,
    HandoverVote,
    |s| HandoverVote {
        from_epoch: EpochId(s.next() >> 1),
        from_seal_id: Hash.sample(s),
        to_epoch: EpochId(u64::MAX),
        to_seal_id: Hash.sample(s),
        validator: Addr.sample(s),
        signature: sample_seal_signature(s),
    }
);
consensus_codec!(
    /// A checkpoint committee's handover to the next checkpoint seal: one to 21 signatures.
    HandoverCert,
    HandoverCertificate,
    |s| HandoverCertificate {
        from_epoch: EpochId(s.next() >> 1),
        from_seal_id: Hash.sample(s),
        to_epoch: EpochId(u64::MAX),
        to_seal_id: Hash.sample(s),
        signatures: (0..s.count(1, xcr_consensus::MAX_COMMITTEE_MEMBERS))
            .map(|_| HandoverSignature {
                validator: Addr.sample(s),
                signature: sample_seal_signature(s),
            })
            .collect(),
    }
);

/// Extended committee member seal vote (`P2pMessage::SealVoteV2`, tag 67): V1 body followed by
/// optional `reported_unix` (`CLAIM-SAFE-10b`) and/or wide `StateCommitment` (`CLAIM-SAFE-14`).
pub(super) struct VoteV2;
impl Codec<SealVote> for VoteV2 {
    fn put(&self, value: &SealVote, out: &mut Vec<u8>) {
        value.encode_extended_into(out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SealVote> {
        SealVote::decode_extended_from(bytes, pos)
    }
    fn len(&self, value: &SealVote) -> usize {
        value.encoded_extended_len()
    }
    fn sample(&self, s: &mut Sampler) -> SealVote {
        let mut vote = Vote.sample(s);
        match s.mode {
            SampleMode::Smallest => {}
            SampleMode::Typical => {
                vote.reported_unix = Some(s.next());
                let mut wide = [0u8; 48];
                s.fill(&mut wide);
                vote.wide_state_commitment = Some(StateCommitment::V2_384(wide));
            }
            SampleMode::Largest => {
                vote.reported_unix = Some(s.next());
                let mut wide = [0u8; 64];
                s.fill(&mut wide);
                vote.wide_state_commitment = Some(StateCommitment::V3_512(wide));
            }
        }
        vote
    }
}

/// Canonical network-profile tag + 32-byte genesis hash for a [`ChainDomain`].
///
/// Only the three canonical [`NetworkProfile`] chain IDs (`Mainnet`, `TestnetBeta`,
/// `LocalDevnet`) are accepted on the wire so decoding never allocates or leaks `&'static str`.
pub(super) struct ChainDomainCodec;
impl ChainDomainCodec {
    const MAINNET_TAG: u8 = 1;
    const TESTNET_BETA_TAG: u8 = 2;
    const LOCAL_DEVNET_TAG: u8 = 3;

    fn tag_for(chain_id: &str) -> u8 {
        if chain_id == NetworkProfile::Mainnet.chain_id() {
            Self::MAINNET_TAG
        } else if chain_id == NetworkProfile::TestnetBeta.chain_id() {
            Self::TESTNET_BETA_TAG
        } else if chain_id == NetworkProfile::LocalDevnet.chain_id() {
            Self::LOCAL_DEVNET_TAG
        } else {
            0
        }
    }

    fn chain_id_for(tag: u8) -> Option<&'static str> {
        match tag {
            Self::MAINNET_TAG => Some(NetworkProfile::Mainnet.chain_id()),
            Self::TESTNET_BETA_TAG => Some(NetworkProfile::TestnetBeta.chain_id()),
            Self::LOCAL_DEVNET_TAG => Some(NetworkProfile::LocalDevnet.chain_id()),
            _ => None,
        }
    }
}
impl Codec<ChainDomain> for ChainDomainCodec {
    fn put(&self, value: &ChainDomain, out: &mut Vec<u8>) {
        out.push(Self::tag_for(value.chain_id));
        Hash.put(&value.genesis_hash, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<ChainDomain> {
        let tag = U8.take(bytes, pos)?;
        let chain_id = Self::chain_id_for(tag)?;
        let genesis_hash = Hash.take(bytes, pos)?;
        Some(ChainDomain::new(chain_id, genesis_hash))
    }
    fn len(&self, _: &ChainDomain) -> usize {
        33
    }
    fn sample(&self, s: &mut Sampler) -> ChainDomain {
        let tag = 1 + (s.next() % 3) as u8;
        let chain_id = Self::chain_id_for(tag).expect("1..=3");
        ChainDomain::new(chain_id, Hash.sample(s))
    }
}

/// Signed forwarding receipt (`CLAIM-MINE-02`), checking `RelayTrafficKind::from_u8` and
/// bounding signature length to `1..=HYBRID_SIGNATURE_WITH_KEY_BYTES`.
pub(super) struct RelayReceiptCodec;
impl Codec<SignedRelayReceipt> for RelayReceiptCodec {
    fn put(&self, value: &SignedRelayReceipt, out: &mut Vec<u8>) {
        ChainDomainCodec.put(&value.chain, out);
        Epoch.put(&value.epoch, out);
        Addr.put(&value.relay_node, out);
        Addr.put(&value.receiver_node, out);
        U8.put(&value.traffic_kind.as_u8(), out);
        Hash.put(&value.packet_digest, out);
        NonEmptyBytes(HYBRID_SIGNATURE_WITH_KEY_BYTES).put(&value.signature, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SignedRelayReceipt> {
        let chain = ChainDomainCodec.take(bytes, pos)?;
        let epoch = Epoch.take(bytes, pos)?;
        let relay_node = Addr.take(bytes, pos)?;
        let receiver_node = Addr.take(bytes, pos)?;
        let traffic_kind = RelayTrafficKind::from_u8(U8.take(bytes, pos)?)?;
        let packet_digest = Hash.take(bytes, pos)?;
        let signature = NonEmptyBytes(HYBRID_SIGNATURE_WITH_KEY_BYTES).take(bytes, pos)?;
        Some(SignedRelayReceipt {
            chain,
            epoch,
            relay_node,
            receiver_node,
            traffic_kind,
            packet_digest,
            signature,
        })
    }
    fn len(&self, value: &SignedRelayReceipt) -> usize {
        ChainDomainCodec.len(&value.chain)
            + Epoch.len(&value.epoch)
            + Addr.len(&value.relay_node)
            + Addr.len(&value.receiver_node)
            + 1
            + Hash.len(&value.packet_digest)
            + NonEmptyBytes(HYBRID_SIGNATURE_WITH_KEY_BYTES).len(&value.signature)
    }
    fn sample(&self, s: &mut Sampler) -> SignedRelayReceipt {
        let kind_u8 = 1 + (s.next() % 4) as u8;
        SignedRelayReceipt {
            chain: ChainDomainCodec.sample(s),
            epoch: Epoch.sample(s),
            relay_node: Addr.sample(s),
            receiver_node: Addr.sample(s),
            traffic_kind: RelayTrafficKind::from_u8(kind_u8).expect("1..=4"),
            packet_digest: Hash.sample(s),
            signature: sample_seal_signature(s),
        }
    }
}

/// Authenticated BFT DAG vertex (`CLAIM-CONS-01`), enforcing `MAX_DAG_VERTEX_PARENTS` unique
/// parent hashes, `MAX_DAG_VERTEX_SHARED_TXS` shared op IDs, canonical `ChainDomain`, and a
/// validator signature (`FastSchnorr` or `Hybrid`) of at most `HYBRID_SIGNATURE_WITH_KEY_BYTES`.
pub(super) struct DagVertexCodec;
impl DagVertexCodec {
    fn sig_encoded_len(sig: &Signature) -> usize {
        match sig {
            Signature::FastSchnorr { .. } => 65,
            Signature::Hybrid {
                ml_dsa_sig,
                key_bundle: None,
                ..
            } => 1 + 64 + ml_dsa_sig.len() + 1,
            Signature::Hybrid {
                ml_dsa_sig,
                key_bundle: Some(_),
                ..
            } => 1 + 64 + ml_dsa_sig.len() + 1 + HYBRID_KEY_BUNDLE_BYTES,
            other => other.to_bytes().len(),
        }
    }
}
impl Codec<DagVertex> for DagVertexCodec {
    fn put(&self, value: &DagVertex, out: &mut Vec<u8>) {
        Hash.put(&value.id, out);
        ChainDomainCodec.put(&value.chain, out);
        Epoch.put(&value.epoch, out);
        U64.put(&value.round, out);
        Addr.put(&value.author, out);
        Pubkey.put(&value.public_key, out);
        Unique32(0..=MAX_DAG_VERTEX_PARENTS, Hash).put(&value.parents, out);
        List32(0..=MAX_DAG_VERTEX_SHARED_TXS, Hash).put(&value.shared_tx_ids, out);
        let sig_bytes = value.signature.to_bytes();
        NonEmptyBytes(HYBRID_SIGNATURE_WITH_KEY_BYTES).put(&sig_bytes, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<DagVertex> {
        let id = Hash.take(bytes, pos)?;
        let chain = ChainDomainCodec.take(bytes, pos)?;
        let epoch = Epoch.take(bytes, pos)?;
        let round = U64.take(bytes, pos)?;
        let author = Addr.take(bytes, pos)?;
        let public_key = Pubkey.take(bytes, pos)?;
        let parents = Unique32(0..=MAX_DAG_VERTEX_PARENTS, Hash).take(bytes, pos)?;
        let shared_tx_ids = List32(0..=MAX_DAG_VERTEX_SHARED_TXS, Hash).take(bytes, pos)?;
        let sig_bytes = NonEmptyBytes(HYBRID_SIGNATURE_WITH_KEY_BYTES).take(bytes, pos)?;
        let signature = Signature::from_bytes(&sig_bytes)?;
        if !matches!(
            signature,
            Signature::FastSchnorr { .. } | Signature::Hybrid { .. }
        ) {
            return None;
        }
        Some(DagVertex {
            id,
            chain,
            epoch,
            round,
            author,
            public_key,
            parents,
            shared_tx_ids,
            signature,
        })
    }
    fn len(&self, value: &DagVertex) -> usize {
        Hash.len(&value.id)
            + ChainDomainCodec.len(&value.chain)
            + Epoch.len(&value.epoch)
            + U64.len(&value.round)
            + Addr.len(&value.author)
            + Pubkey.len(&value.public_key)
            + Unique32(0..=MAX_DAG_VERTEX_PARENTS, Hash).len(&value.parents)
            + List32(0..=MAX_DAG_VERTEX_SHARED_TXS, Hash).len(&value.shared_tx_ids)
            + 4
            + Self::sig_encoded_len(&value.signature)
    }
    fn sample(&self, s: &mut Sampler) -> DagVertex {
        let id = Hash.sample(s);
        let chain = ChainDomainCodec.sample(s);
        let epoch = Epoch.sample(s);
        let round = U64.sample(s);
        let author = Addr.sample(s);
        let public_key = Pubkey.sample(s);
        let parents = Unique32(0..=MAX_DAG_VERTEX_PARENTS, Hash).sample(s);
        let shared_tx_ids = List32(0..=MAX_DAG_VERTEX_SHARED_TXS, Hash).sample(s);
        let signature = match s.mode {
            SampleMode::Smallest => Signature::FastSchnorr {
                scheme: SignatureScheme::AccountSchnorr25519,
                sig64: Raw.sample(s),
            },
            SampleMode::Typical => Signature::Hybrid {
                sig64: Raw.sample(s),
                ml_dsa_sig: s.bytes(HYBRID_SIGNATURE_BYTES - 66).into_boxed_slice(),
                key_bundle: None,
            },
            SampleMode::Largest => Signature::Hybrid {
                sig64: Raw.sample(s),
                ml_dsa_sig: s.bytes(HYBRID_SIGNATURE_BYTES - 66).into_boxed_slice(),
                key_bundle: Some(Box::new(Bundle.sample(s))),
            },
        };
        DagVertex {
            id,
            chain,
            epoch,
            round,
            author,
            public_key,
            parents,
            shared_tx_ids,
            signature,
        }
    }
}

consensus_codec!(
    /// One committee member's signed vote attesting a linearized BFT DAG wave (`CLAIM-CONS-01`).
    DagOrderVoteCodec,
    DagOrderVote,
    |s| DagOrderVote {
        epoch: EpochId(s.next()),
        wave: s.next(),
        anchor_id: Hash.sample(s),
        batch_digest: Hash.sample(s),
        validator: Addr.sample(s),
        signature: sample_seal_signature(s),
    }
);

consensus_codec!(
    /// Quorum certificate over a linearized BFT DAG wave (`CLAIM-CONS-01`).
    DagOrderCertCodec,
    DagOrderCertificate,
    |s| DagOrderCertificate {
        epoch: EpochId(s.next()),
        wave: s.next(),
        anchor_id: Hash.sample(s),
        batch_digest: Hash.sample(s),
        votes: (0..s.count(1, xcr_consensus::MAX_COMMITTEE_MEMBERS))
            .map(|_| (Addr.sample(s), sample_seal_signature(s)))
            .collect(),
    }
);
