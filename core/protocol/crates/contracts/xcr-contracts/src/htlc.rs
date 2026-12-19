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

//! Hash Time-Locked Contract (`HTLC`) preimage generation, verification, and lock digests.

use alloc::vec::Vec;
use xcr_crypto::{PublicKey, chain_domain_hash, domain_hash, sha256};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

pub fn generate_htlc_secret(entropy: &[u8; 32]) -> ([u8; 32], Hash32) {
    let preimage = domain_hash("XCR.HTLC.PREIMAGE.V1", &[entropy]).0;
    let hashlock = Hash32(sha256(&preimage));
    (preimage, hashlock)
}

/// Verifies `SHA-256(preimage) == hashlock` (compatible with Bitcoin `OP_SHA256` & Lightning HTLCs).
#[inline]
pub fn verify_htlc_preimage(preimage: &[u8; 32], hashlock: &Hash32) -> bool {
    Hash32(sha256(preimage)) == *hashlock
}

/// Computes the canonical `escrow_id` and signing digest for locking an on-chain HTLC.
#[allow(clippy::too_many_arguments)]
pub fn htlc_lock_signing_digest(
    chain: &ChainDomain,
    sender: &Address,
    recipient: &Address,
    amount: Amount,
    fee: Amount,
    hashlock: &Hash32,
    expiry_unix: u64,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HTLC.LOCK_MSG.V2",
        chain,
        &[
            sender.as_bytes(),
            recipient.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            hashlock.as_bytes(),
            &expiry_unix.to_le_bytes(),
            salt,
        ],
    )
}

/// Signs an `HtlcLock` request with the sender's `Spending Account` keypair.
#[allow(clippy::too_many_arguments)]
pub fn sign_htlc_lock(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    amount: Amount,
    fee: Amount,
    hashlock: &Hash32,
    expiry_unix: u64,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(master_seed);
    let sender = kp.address();
    let pk = kp.public_key();
    let escrow_id = htlc_lock_signing_digest(
        chain,
        &sender,
        recipient,
        amount,
        fee,
        hashlock,
        expiry_unix,
        &salt,
    );
    let sig_vec = crate::keys::sign_self_contained(&mut kp, escrow_id.as_bytes());
    let signature_bytes = sig_vec;
    (sender, pk, escrow_id, signature_bytes)
}

/// Maximum Bitcoin SPV Merkle branch depth (`2^32` transactions per block).
pub const MAX_BTC_SPV_MERKLE_BRANCH_LEN: usize = 32;

/// Pure Bitcoin double-SHA-256 (`SHA256(SHA256(data))`) helper with zero upward crate dependencies.
#[inline]
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

/// Trustless Bitcoin SPV claim witness (`Stage-2 #6b`) proving inclusion of `expected_btc_txid_le`
/// inside a Bitcoin block header's Merkle root using pure double-SHA-256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcSpvClaimWitness {
    /// Expected Bitcoin transaction ID in internal little-endian byte order.
    pub expected_btc_txid_le: [u8; 32],
    /// Minimum confirmation depth required by the HTLC policy.
    pub expected_min_confirmations: u16,
    /// Merkle authentication branch siblings from leaf level upward (max 32).
    pub merkle_branch: Vec<[u8; 32]>,
    /// Zero-based transaction index within the Bitcoin block.
    pub tx_index: u32,
}

impl BtcSpvClaimWitness {
    /// Fixed header byte size (`txid(32) + min_conf(2) + tx_index(4) + branch_len(1) = 39`).
    pub const HEADER_LEN: usize = 32 + 2 + 4 + 1;

    /// Canonical encoding:
    /// `expected_btc_txid_le(32) || expected_min_confirmations(2 LE) || tx_index(4 LE) || branch_len(1) || branch(32 * len)`.
    /// Returns `None` if `merkle_branch.len() > MAX_BTC_SPV_MERKLE_BRANCH_LEN`.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.merkle_branch.len() > MAX_BTC_SPV_MERKLE_BRANCH_LEN {
            return None;
        }
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.merkle_branch.len() * 32);
        out.extend_from_slice(&self.expected_btc_txid_le);
        out.extend_from_slice(&self.expected_min_confirmations.to_le_bytes());
        out.extend_from_slice(&self.tx_index.to_le_bytes());
        out.push(self.merkle_branch.len() as u8);
        for node in &self.merkle_branch {
            out.extend_from_slice(node);
        }
        Some(out)
    }

    /// Decodes a canonical [`BtcSpvClaimWitness`], enforcing the 32-level branch cap and exact length.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::HEADER_LEN {
            return None;
        }
        let expected_btc_txid_le: [u8; 32] = bytes[0..32].try_into().ok()?;
        let expected_min_confirmations = u16::from_le_bytes(bytes[32..34].try_into().ok()?);
        let tx_index = u32::from_le_bytes(bytes[34..38].try_into().ok()?);
        let branch_len = usize::from(bytes[38]);
        if branch_len > MAX_BTC_SPV_MERKLE_BRANCH_LEN
            || bytes.len() != Self::HEADER_LEN + branch_len * 32
        {
            return None;
        }
        let mut merkle_branch = Vec::with_capacity(branch_len);
        for i in 0..branch_len {
            let off = Self::HEADER_LEN + i * 32;
            let node: [u8; 32] = bytes[off..off + 32].try_into().ok()?;
            merkle_branch.push(node);
        }
        Some(Self {
            expected_btc_txid_le,
            expected_min_confirmations,
            merkle_branch,
            tx_index,
        })
    }
}

/// Verifies a Bitcoin SPV Merkle inclusion proof (`witness`) against `block_merkle_root` using
/// pure SHA-256d, rejecting zero txids, oversized branches, out-of-range `tx_index` bits, and
/// CVE-2012-2459 right-duplicate malleability.
pub fn verify_btc_spv_witness(witness: &BtcSpvClaimWitness, block_merkle_root: &[u8; 32]) -> bool {
    let depth = witness.merkle_branch.len();
    if depth > MAX_BTC_SPV_MERKLE_BRANCH_LEN || witness.expected_btc_txid_le == [0u8; 32] {
        return false;
    }
    if depth < 32 && (witness.tx_index >> depth) != 0 {
        return false;
    }
    let mut current = witness.expected_btc_txid_le;
    let mut idx = witness.tx_index;
    let mut pair = [0u8; 64];
    for sibling in &witness.merkle_branch {
        if (idx & 1) == 0 {
            pair[0..32].copy_from_slice(&current);
            pair[32..64].copy_from_slice(sibling);
        } else {
            // Reject CVE-2012-2459 duplicate right-child malleability.
            if current == *sibling {
                return false;
            }
            pair[0..32].copy_from_slice(sibling);
            pair[32..64].copy_from_slice(&current);
        }
        current = sha256d(&pair);
        idx >>= 1;
    }
    current == *block_merkle_root
}

/// Verifies both the Bitcoin SPV Merkle inclusion proof and that `observed_confirmations` meets
/// `witness.expected_min_confirmations`.
pub fn verify_btc_spv_witness_with_confirmations(
    witness: &BtcSpvClaimWitness,
    block_merkle_root: &[u8; 32],
    observed_confirmations: u16,
) -> bool {
    observed_confirmations >= witness.expected_min_confirmations
        && verify_btc_spv_witness(witness, block_merkle_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn htlc_preimage_verifies_against_hashlock() {
        let (preimage, hashlock) = generate_htlc_secret(&[0x71; 32]);
        assert!(verify_htlc_preimage(&preimage, &hashlock));
        assert!(!verify_htlc_preimage(&[0u8; 32], &hashlock));
    }

    #[test]
    fn btc_spv_claim_witness_verifies_merkle_branch_and_roundtrips() {
        let tx0 = sha256d(b"btc-coinbase-tx");
        let tx1 = sha256d(b"btc-htlc-funding-tx");
        let tx2 = sha256d(b"btc-third-tx");

        let hash_pair = |l: &[u8; 32], r: &[u8; 32]| {
            let mut buf = [0u8; 64];
            buf[0..32].copy_from_slice(l);
            buf[32..64].copy_from_slice(r);
            sha256d(&buf)
        };

        // 1. Single-tx block: root == tx0, empty branch, tx_index = 0.
        let single = BtcSpvClaimWitness {
            expected_btc_txid_le: tx0,
            expected_min_confirmations: 6,
            merkle_branch: Vec::new(),
            tx_index: 0,
        };
        assert!(verify_btc_spv_witness(&single, &tx0));
        assert!(verify_btc_spv_witness_with_confirmations(&single, &tx0, 6));
        assert!(!verify_btc_spv_witness_with_confirmations(&single, &tx0, 5));
        let mut bad_single = single.clone();
        bad_single.tx_index = 1;
        assert!(!verify_btc_spv_witness(&bad_single, &tx0));

        // 2. Odd 3-tx Bitcoin block: level 1 is [H(tx0, tx1), H(tx2, tx2)], root = H(n01, n22).
        let n01 = hash_pair(&tx0, &tx1);
        let n22 = hash_pair(&tx2, &tx2);
        let root = hash_pair(&n01, &n22);

        // Verify tx1 (index 1: right child of n01, left child of root) and encode/decode roundtrip.
        let w1 = BtcSpvClaimWitness {
            expected_btc_txid_le: tx1,
            expected_min_confirmations: 3,
            merkle_branch: alloc::vec![tx0, n22],
            tx_index: 1,
        };
        let raw = w1.encode().unwrap();
        assert_eq!(BtcSpvClaimWitness::decode(&raw), Some(w1.clone()));
        assert!(verify_btc_spv_witness(&w1, &root));

        // Verify tx2 (index 2: rightmost odd leaf duplicated on right -> valid left-position pair).
        let w2 = BtcSpvClaimWitness {
            expected_btc_txid_le: tx2,
            expected_min_confirmations: 3,
            merkle_branch: alloc::vec![tx2, n01],
            tx_index: 2,
        };
        assert!(verify_btc_spv_witness(&w2, &root));

        // CVE-2012-2459: claiming tx2 at phantom index 3 (right duplicate of itself) MUST fail!
        let w3_forged = BtcSpvClaimWitness {
            expected_btc_txid_le: tx2,
            expected_min_confirmations: 3,
            merkle_branch: alloc::vec![tx2, n01],
            tx_index: 3,
        };
        assert!(!verify_btc_spv_witness(&w3_forged, &root));

        // Tampered root, wrong txid, trailing bytes, and oversized branch all fail cleanly.
        assert!(!verify_btc_spv_witness(&w1, &[0x99; 32]));
        let mut tampered_tx = w1.clone();
        tampered_tx.expected_btc_txid_le[0] ^= 1;
        assert!(!verify_btc_spv_witness(&tampered_tx, &root));
        let mut trailing = raw;
        trailing.push(0);
        assert!(BtcSpvClaimWitness::decode(&trailing).is_none());
        let oversized = BtcSpvClaimWitness {
            expected_btc_txid_le: tx1,
            expected_min_confirmations: 1,
            merkle_branch: alloc::vec![[1u8; 32]; MAX_BTC_SPV_MERKLE_BRANCH_LEN + 1],
            tx_index: 0,
        };
        assert!(oversized.encode().is_none());
        assert!(!verify_btc_spv_witness(&oversized, &root));
    }
}
