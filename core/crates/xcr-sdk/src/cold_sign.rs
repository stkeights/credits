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

//! **Air-gapped cold signing** (`xcrunsigned2_` request, `xcrsigned2_` reply).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Pure `xcrunsigned1_`/`xcrunsigned2_`/`xcrsigned2_`/`xcrclaimreq1_`/
//!   `xcrclaimsig1_`/`xcrview1_` wire framing, codecs, and reply verification now delegate to
//!   `xcr-protocol` (`xcr_wire_protocol::cold_sign_wire`), while local offline wallet signing,
//!   Pedersen/Bulletproof derivation, review formatting, and QR rendering remain here.

use xcr_crypto::{PublicKey, Signature};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32, Transaction, TransactionKind};
use xcr_wire_protocol::cold_sign_wire as wire;

pub use xcr_state_transition::fast_pay::fast_transfer_commit_tag;
pub use xcr_wire_protocol::cold_sign_wire::{
    ColdReplyProgress, ColdSignError, require_quantum_safe_account,
};

use crate::qr::{QrCode, QrError};

mod checked;
mod claims;
mod signer;

// In reading order, one group each: the developer site lists the module's items in this order,
// and rustfmt sorts `use` lines that touch.
pub use checked::*;

pub use signer::*;

pub use claims::*;

/// Compact `137-byte` unsigned FastTransfer request (`287` ASCII chars as `xcrunsigned1_<274-hex>`).
///
/// It names only the one-time address it pays, so an offline device can't check the recipient:
/// prefer a [`ColdTransferRequest`] (`xcrunsigned2_`), which signs the same transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedColdTransfer {
    pub from: Address,
    pub to_stealth: Address,
    pub stealth_view_tag: u8,
    pub amount: Amount,
    pub fee: Amount,
    pub nonce: u64,
    pub value_commitment: [u8; 32],
}

impl From<wire::UnsignedColdTransfer> for UnsignedColdTransfer {
    fn from(u: wire::UnsignedColdTransfer) -> Self {
        Self {
            from: u.from,
            to_stealth: u.to_stealth,
            stealth_view_tag: u.stealth_view_tag,
            amount: u.amount,
            fee: u.fee,
            nonce: u.nonce,
            value_commitment: u.value_commitment,
        }
    }
}

/// The air-gapped device's reply: the id of the transfer it signed and the account's signature
/// over it (`xcrsigned2_<url-safe base64: tx_id (32) ‖ signature>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedColdTransfer(wire::SignedColdTransfer);

impl UnsignedColdTransfer {
    pub const PREFIX: &'static str = wire::UnsignedColdTransfer::PREFIX;
    pub const RAW_LEN: usize = wire::UnsignedColdTransfer::RAW_LEN;

    pub(crate) fn to_wire(&self) -> wire::UnsignedColdTransfer {
        wire::UnsignedColdTransfer {
            from: self.from,
            to_stealth: self.to_stealth,
            stealth_view_tag: self.stealth_view_tag,
            amount: self.amount,
            fee: self.fee,
            nonce: self.nonce,
            value_commitment: self.value_commitment,
        }
    }

    pub fn to_transaction_kind(&self) -> TransactionKind {
        TransactionKind::FastTransfer {
            from: self.from,
            to_stealth: self.to_stealth,
            stealth_view_tag: self.stealth_view_tag,
            amount: self.amount,
            fee: self.fee,
            nonce: self.nonce,
            commitment: fast_transfer_commit_tag(&self.value_commitment),
            innocence_nullifier: None,
        }
    }

    /// The digest the cold device signs: this transfer on the network `chain`.
    pub fn signing_digest(&self, chain: &ChainDomain) -> Hash32 {
        self.to_wire().signing_digest(chain)
    }

    /// The 137-byte body of an `xcrunsigned1_` request.
    pub fn to_bytes(&self) -> [u8; Self::RAW_LEN] {
        self.to_wire().to_bytes()
    }

    /// Reads [`Self::to_bytes`].
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        wire::UnsignedColdTransfer::from_bytes(raw).map(Self::from)
    }

    pub fn to_uri(&self) -> String {
        self.to_wire().to_uri()
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        wire::UnsignedColdTransfer::from_uri(uri).map(Self::from)
    }

    pub fn to_qr_code(&self) -> Result<QrCode, QrError> {
        QrCode::encode_str(&self.to_uri())
    }

    /// Signs this transfer on the air-gapped device with an explicit canonical `account` and
    /// active post-quantum keypair `kp` (supporting rotated `SLH-DSA-256s` `0x07`,
    /// `HybridMlDsa87`, `SlhDsa`, and Genesis `Hybrid65` accounts; zero network I/O).
    pub fn sign_offline_with_keypair(
        &self,
        chain: &ChainDomain,
        account: Address,
        kp: &mut xcr_crypto::Keypair,
    ) -> Result<SignedColdTransfer, ColdSignError> {
        if account != self.from {
            return Err(ColdSignError::WrongWallet);
        }
        require_quantum_safe_account(&kp.public_key())?;
        let tx_id = self.signing_digest(chain);
        let signature = kp
            .sign_publishing_key_bundle(tx_id.as_bytes())
            .unwrap_or_else(|| kp.sign(tx_id.as_bytes()));
        SignedColdTransfer::new(tx_id, signature)
    }

    /// Signs this transfer on the air-gapped device with the wallet's hybrid account key (zero
    /// network I/O).
    pub fn sign_offline(
        &self,
        chain: &ChainDomain,
        master_seed: &[u8; 32],
    ) -> Result<SignedColdTransfer, ColdSignError> {
        let mut kp = crate::wallet_keys::account_keypair(master_seed);
        let addr = kp.address();
        self.sign_offline_with_keypair(chain, addr, &mut kp)
    }

    /// Turns this transfer and the air-gapped device's reply into the transaction to broadcast.
    pub fn attach_verified_signature(
        &self,
        chain: &ChainDomain,
        signed: &SignedColdTransfer,
        account_key: &PublicKey,
    ) -> Result<Transaction, ColdSignError> {
        self.to_wire()
            .attach_verified_signature(chain, &signed.0, account_key)
    }

    /// Turns this transfer and the air-gapped device's reply into the transaction to broadcast
    /// for a rotated PQ account whose active signing key `account_key` (`SLH-DSA-256s` /
    /// `HybridMlDsa87`) has `account_key.to_address() != self.from`.
    pub fn attach_verified_signature_for_rotated(
        &self,
        chain: &ChainDomain,
        signed: &SignedColdTransfer,
        account_key: &PublicKey,
    ) -> Result<Transaction, ColdSignError> {
        require_quantum_safe_account(account_key)?;
        let expected_id = self.signing_digest(chain);
        if signed.tx_id() != expected_id {
            return Err(ColdSignError::DifferentTransfer);
        }
        xcr_crypto::verify_account_spend(
            account_key,
            expected_id.as_bytes(),
            signed.signature(),
            None,
        )
        .map_err(|_| ColdSignError::InvalidSignature)?;
        Ok(Transaction::new(
            expected_id,
            self.to_transaction_kind(),
            signed.signature().to_bytes(),
        ))
    }
}

impl SignedColdTransfer {
    pub const PREFIX: &'static str = wire::SignedColdTransfer::PREFIX;
    /// Prefix of the retired reply format, which is refused wherever a reply is read.
    pub const RETIRED_PREFIX: &'static str = wire::SignedColdTransfer::RETIRED_PREFIX;
    /// Decoded length of a single-key reply: `tx_id` (32) and a hybrid signature with its key
    /// bundle (5,359).
    pub const SINGLE_KEY_RAW_LEN: usize = wire::SignedColdTransfer::SINGLE_KEY_RAW_LEN;
    /// Longest decoded reply: `tx_id` (32) and the largest agile/multisig signature (`144 KiB`,
    /// fitting single-signer `SLH-DSA-256s`, 8-of-8 `HybridMlDsa87`, and up to 4-member
    /// `SLH-DSA-256s` multisig inside [`crate::multipart_qr::MAX_PARTS`] QR frames, `[E-04]`).
    pub const MAX_RAW_LEN: usize = wire::SignedColdTransfer::MAX_RAW_LEN;
    /// QR codes a single-key reply is shown as (`9`).
    pub const SINGLE_KEY_QR_PARTS: usize = wire::SignedColdTransfer::SINGLE_KEY_QR_PARTS;
    /// QR codes the longest reply is shown as (`246`, within `MAX_PARTS = 250`).
    pub const MAX_QR_PARTS: usize = wire::SignedColdTransfer::MAX_QR_PARTS;

    /// Pairs a transfer id with the account's signature over it.
    pub fn new(tx_id: Hash32, signature: Signature) -> Result<Self, ColdSignError> {
        wire::SignedColdTransfer::new(tx_id, signature).map(Self)
    }

    /// Id (signing digest) of the transfer this reply signs.
    pub const fn tx_id(&self) -> Hash32 {
        self.0.tx_id()
    }

    /// The account's signature over [`Self::tx_id`].
    pub const fn signature(&self) -> &Signature {
        self.0.signature()
    }

    /// `xcrsigned2_<url-safe base64: tx_id (32) ‖ signature>`: 7,199 characters for a
    /// single-key reply.
    pub fn to_uri(&self) -> String {
        self.0.to_uri()
    }

    /// Reads a whole `xcrsigned2_` reply. An `xcrsigned1_` reply is refused by name, whatever it
    /// holds.
    pub fn from_uri(uri: &str) -> Result<Self, ColdSignError> {
        wire::SignedColdTransfer::from_uri(uri).map(Self)
    }

    /// The reply as numbered `xcrpart1_` parts of at most [`crate::multipart_qr::QR_PART_CHARS`]
    /// characters of code each.
    pub fn to_qr_parts(&self) -> Vec<String> {
        self.0.to_qr_parts()
    }

    /// [`Self::to_qr_parts`] as QR codes (each about Version 20).
    pub fn to_qr_codes(&self) -> Result<Vec<QrCode>, QrError> {
        self.to_qr_parts()
            .iter()
            .map(|part| QrCode::encode_str(part))
            .collect()
    }
}

#[derive(Clone, Debug)]
enum ColdReplyCollectorInner {
    Unrotated(wire::ColdReplyCollector),
    Rotated {
        chain: ChainDomain,
        unsigned: UnsignedColdTransfer,
        account_key: PublicKey,
        expected_head: String,
        parts: crate::multipart_qr::PartCollector,
    },
}

/// The watch-only device's side of the air gap: collects the QR parts of the reply to **one**
/// prepared transfer and turns them into the signed transaction.
#[derive(Clone, Debug)]
pub struct ColdReplyCollector(ColdReplyCollectorInner);

impl ColdReplyCollector {
    /// Starts collecting the reply to `unsigned`, signed for the network `chain`, which spends
    /// from the account `account_key`.
    pub fn new(
        chain: ChainDomain,
        unsigned: UnsignedColdTransfer,
        account_key: PublicKey,
    ) -> Result<Self, ColdSignError> {
        wire::ColdReplyCollector::new(chain, unsigned.to_wire(), account_key)
            .map(|c| Self(ColdReplyCollectorInner::Unrotated(c)))
    }

    /// Starts collecting the reply to `unsigned` for a rotated PQ account whose active signing key
    /// `account_key` (`SLH-DSA-256s` / `HybridMlDsa87`) differs from `unsigned.from`.
    pub fn new_for_rotated(
        chain: ChainDomain,
        unsigned: UnsignedColdTransfer,
        account_key: PublicKey,
    ) -> Result<Self, ColdSignError> {
        require_quantum_safe_account(&account_key)?;
        let mut expected_head = format!(
            "{}{}",
            SignedColdTransfer::PREFIX,
            crate::multipart_qr::b64url_encode(unsigned.signing_digest(&chain).as_bytes())
        );
        expected_head.truncate(SignedColdTransfer::PREFIX.len() + 42);
        Ok(Self(ColdReplyCollectorInner::Rotated {
            chain,
            unsigned,
            account_key,
            expected_head,
            parts: crate::multipart_qr::PartCollector::new(),
        }))
    }

    /// Parts collected so far and how many the reply has (`(0, 0)` before the first).
    pub fn progress(&self) -> (usize, usize) {
        match &self.0 {
            ColdReplyCollectorInner::Unrotated(c) => c.progress(),
            ColdReplyCollectorInner::Rotated { parts, .. } => parts.progress(),
        }
    }

    /// Forgets the parts collected so far.
    pub fn reset(&mut self) {
        match &mut self.0 {
            ColdReplyCollectorInner::Unrotated(c) => c.reset(),
            ColdReplyCollectorInner::Rotated { parts, .. } => parts.reset(),
        }
    }

    /// Adds one scanned QR code, or pasted text holding several parts or the whole reply.
    pub fn add(&mut self, scanned: &str) -> Result<ColdReplyProgress, ColdSignError> {
        match &mut self.0 {
            ColdReplyCollectorInner::Unrotated(c) => c.add(scanned),
            ColdReplyCollectorInner::Rotated {
                chain,
                unsigned,
                account_key,
                expected_head,
                parts,
            } => {
                let res = (|| {
                    for part in scanned
                        .split_whitespace()
                        .filter_map(crate::multipart_qr::parse_part)
                    {
                        if part.index == 1 {
                            let n = part.text.len().min(expected_head.len());
                            if part.text.as_bytes()[..n] != expected_head.as_bytes()[..n] {
                                return Err(
                                    if part.text.starts_with(SignedColdTransfer::RETIRED_PREFIX) {
                                        ColdSignError::RetiredReplyFormat
                                    } else if part.text.starts_with(SignedColdTransfer::PREFIX) {
                                        ColdSignError::DifferentTransfer
                                    } else {
                                        ColdSignError::NotAReply
                                    },
                                );
                            }
                        }
                    }
                    match parts.add(scanned) {
                        crate::multipart_qr::PartProgress::Partial { have, count } => {
                            Ok(ColdReplyProgress::Partial { have, count })
                        }
                        crate::multipart_qr::PartProgress::Whole(code)
                        | crate::multipart_qr::PartProgress::Complete(code) => {
                            let signed = SignedColdTransfer::from_uri(&code)?;
                            let tx = unsigned.attach_verified_signature_for_rotated(
                                chain,
                                &signed,
                                account_key,
                            )?;
                            Ok(ColdReplyProgress::Complete(Box::new(tx)))
                        }
                    }
                })();
                if res.is_err() {
                    parts.reset();
                }
                res
            }
        }
    }
}

#[cfg(test)]
mod checked_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::hex_encode;
    use crate::multipart_qr::{MAX_PARTS, QR_PART_CHARS, b64url_encode, split_into_parts};
    use crate::wallet_keys::{account_keypair, legacy_account_keypair};
    use xcr_consensus::tx_signing_digest;
    use xcr_crypto::{
        HYBRID_SIGNATURE_BYTES, HYBRID_SIGNATURE_WITH_KEY_BYTES, Keypair, SignatureScheme,
        verify_account_spend,
    };

    fn is_self_contained_hybrid(signature: &Signature) -> bool {
        matches!(
            signature,
            Signature::Hybrid {
                key_bundle: Some(_),
                ..
            }
        )
    }

    const COLD_SEED: [u8; 32] = [0x81; 32];

    fn unsigned_from(from: Address, nonce: u64) -> UnsignedColdTransfer {
        UnsignedColdTransfer {
            from,
            to_stealth: Address::from_bytes([0x55; 32]),
            stealth_view_tag: 0x2A,
            amount: Amount::from_chips(1_250).unwrap(),
            fee: Amount::from_bits(500),
            nonce,
            value_commitment: [0x33; 32],
        }
    }

    fn cold_account() -> (Keypair, UnsignedColdTransfer) {
        let kp = account_keypair(&COLD_SEED);
        let unsigned = unsigned_from(kp.address(), 7);
        (kp, unsigned)
    }

    /// What a watch-only device's camera does: reads the codes in the order given.
    fn scan(
        collector: &mut ColdReplyCollector,
        codes: &[&String],
    ) -> Result<Option<Transaction>, ColdSignError> {
        for code in codes {
            if let ColdReplyProgress::Complete(tx) = collector.add(code)? {
                return Ok(Some(*tx));
            }
        }
        Ok(None)
    }

    /// Replaces the id in a part's header, as someone trying to pass it off as a part of
    /// another code would.
    fn with_part_id(part: &str, id_from: &str) -> String {
        let id = &id_from["xcrpart1_".len().."xcrpart1_".len() + 8];
        format!("xcrpart1_{id}{}", &part["xcrpart1_".len() + 8..])
    }

    #[test]
    fn request_fits_one_qr_and_reply_is_hybrid_in_nine_qr_parts() {
        let (kp, unsigned) = cold_account();
        let u_uri = unsigned.to_uri();
        assert_eq!(u_uri.len(), 287);
        assert!(unsigned.to_qr_code().is_ok());

        let parsed_u = UnsignedColdTransfer::from_uri(&u_uri).unwrap();
        let signed = parsed_u
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        assert_eq!(signed.tx_id(), unsigned.signing_digest(&crate::TEST_CHAIN));
        // Both halves and the key bundle: never a bare or Schnorr-only signature.
        assert!(is_self_contained_hybrid(signed.signature()));
        assert_eq!(
            signed.signature().to_bytes().len(),
            HYBRID_SIGNATURE_WITH_KEY_BYTES
        );

        let s_uri = signed.to_uri();
        assert!(s_uri.starts_with("xcrsigned2_"));
        assert_eq!(s_uri.len(), 7_199);
        assert_eq!(SignedColdTransfer::from_uri(&s_uri).unwrap(), signed);

        // The worst case for one key is every case: the bundle always travels.
        assert_eq!(SignedColdTransfer::SINGLE_KEY_QR_PARTS, 9);
        let parts = signed.to_qr_parts();
        assert_eq!(parts.len(), SignedColdTransfer::SINGLE_KEY_QR_PARTS);
        let codes = signed.to_qr_codes().unwrap();
        assert_eq!(codes.len(), parts.len());
        // Each part is a code a phone reads off a screen (Version 20 holds 858 bytes).
        assert!(parts.iter().all(|p| p.len() <= 858));
        assert!(codes.iter().all(|c| c.version() <= 20));

        let mut collector =
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key()).unwrap();
        let tx = scan(&mut collector, &parts.iter().collect::<Vec<_>>())
            .unwrap()
            .expect("all parts were scanned");
        assert_eq!(tx.id, unsigned.signing_digest(&crate::TEST_CHAIN));
        assert_eq!(tx.kind, unsigned.to_transaction_kind());
        assert_eq!(tx.signature_bytes.len(), HYBRID_SIGNATURE_WITH_KEY_BYTES);
    }

    #[test]
    fn longest_multisig_reply_still_splits_into_parts() {
        assert_eq!(SignedColdTransfer::MAX_RAW_LEN, 32 + 144 * 1024);
        // Within the parts one code may have (checked at compile time too).
        assert_eq!(SignedColdTransfer::MAX_QR_PARTS, 246);
        assert_eq!(MAX_PARTS, 250);
        const { assert!(SignedColdTransfer::MAX_QR_PARTS <= MAX_PARTS) };
    }

    #[test]
    fn a_reply_signed_for_another_network_or_genesis_is_refused() {
        let (kp, unsigned) = cold_account();
        let signed = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        assert!(
            unsigned
                .attach_verified_signature(&crate::TEST_CHAIN, &signed, &kp.public_key())
                .is_ok()
        );
        let other_network = ChainDomain::new("xcr-other-network", crate::TEST_CHAIN.genesis_hash);
        let other_genesis = ChainDomain::new(crate::TEST_CHAIN.chain_id, Hash32([0x5e; 32]));
        for chain in [other_network, other_genesis] {
            assert_ne!(unsigned.signing_digest(&chain), signed.tx_id());
            assert_eq!(
                unsigned.attach_verified_signature(&chain, &signed, &kp.public_key()),
                Err(ColdSignError::DifferentTransfer)
            );
            let mut c = ColdReplyCollector::new(chain, unsigned.clone(), kp.public_key()).unwrap();
            assert_eq!(
                c.add(&signed.to_qr_parts()[0]),
                Err(ColdSignError::DifferentTransfer)
            );
        }
    }

    #[test]
    fn parts_join_in_any_order_with_repeats() {
        let (kp, unsigned) = cold_account();
        let signed = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        let parts = signed.to_qr_parts();
        let n = parts.len();

        // Backwards, forwards, and a shuffled pass in which every part is seen twice or more.
        let backwards: Vec<&String> = parts.iter().rev().collect();
        let stride: Vec<&String> = (0..3 * n).map(|i| &parts[(i * 4 + 5) % n]).collect();
        let mut with_repeats: Vec<&String> = Vec::new();
        for p in &parts {
            with_repeats.extend([p, p, &parts[0]]);
        }
        for order in [backwards, stride, with_repeats] {
            let mut c =
                ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key())
                    .unwrap();
            let tx = scan(&mut c, &order).unwrap().expect("every part was seen");
            assert_eq!(tx.signature_bytes, signed.signature().to_bytes());
            // A finished collector is empty again.
            assert_eq!(c.progress(), (0, 0));
        }

        // Progress counts distinct parts only.
        let mut c =
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key()).unwrap();
        for _ in 0..3 {
            assert_eq!(
                c.add(&parts[2]).unwrap(),
                ColdReplyProgress::Partial { have: 1, count: n }
            );
        }
        // Parts pasted together as text, or the whole reply pasted, work too.
        let pasted = parts.join("\n");
        assert!(matches!(
            c.add(&pasted).unwrap(),
            ColdReplyProgress::Complete(_)
        ));
        assert!(matches!(
            c.add(&signed.to_uri()).unwrap(),
            ColdReplyProgress::Complete(_)
        ));
    }

    #[test]
    fn a_missing_part_never_completes() {
        let (kp, unsigned) = cold_account();
        let parts = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap()
            .to_qr_parts();
        for missing in 0..parts.len() {
            let mut c =
                ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key())
                    .unwrap();
            let seen: Vec<&String> = parts
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != missing)
                .map(|(_, p)| p)
                .chain(parts.iter().filter(|p| **p != parts[missing]))
                .collect();
            assert_eq!(scan(&mut c, &seen).unwrap(), None, "part {missing} missing");
            assert_eq!(c.progress(), (parts.len() - 1, parts.len()));
        }
        // A reply cut short is not a reply.
        let uri = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap()
            .to_uri();
        assert_eq!(
            SignedColdTransfer::from_uri(&uri[..uri.len() - 4]),
            Err(ColdSignError::NotAReply)
        );
        assert_eq!(
            SignedColdTransfer::from_uri(&uri[..SignedColdTransfer::PREFIX.len() + 40]),
            Err(ColdSignError::NotAReply)
        );
    }

    #[test]
    fn a_corrupt_part_never_yields_a_transaction() {
        let (kp, unsigned) = cold_account();
        let signed = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        let parts = signed.to_qr_parts();
        for damaged in 0..parts.len() {
            // Change one character of the code carried by this part.
            let mut bad = parts.clone();
            let at = bad[damaged].len() - 7;
            let old = bad[damaged].as_bytes()[at];
            let new = if old == b'A' { "B" } else { "A" };
            bad[damaged].replace_range(at..=at, new);

            let mut c =
                ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key())
                    .unwrap();
            let outcome = scan(&mut c, &bad.iter().collect::<Vec<_>>());
            assert!(
                !matches!(outcome, Ok(Some(_))),
                "damaged part {damaged} produced a transaction"
            );
            // The good parts scanned afterwards still complete the reply.
            let tx = scan(&mut c, &parts.iter().collect::<Vec<_>>()).unwrap();
            assert!(tx.is_some());
        }

        // The same damage in a pasted whole reply gets past no part check, so the signature
        // check must refuse it: in the Schnorr half, the ML-DSA half and the key bundle alike.
        let uri = signed.to_uri();
        for at in [60, 100, 3_000, 4_553, 5_000, 7_190] {
            let mut bad = uri.clone();
            let new = if bad.as_bytes()[at] == b'A' { "B" } else { "A" };
            bad.replace_range(at..=at, new);
            let mut c =
                ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key())
                    .unwrap();
            let err = c.add(&bad).unwrap_err();
            assert!(
                matches!(
                    err,
                    ColdSignError::InvalidSignature | ColdSignError::NotAReply
                ),
                "char {at}: {err}"
            );
        }
    }

    #[test]
    fn parts_of_two_replies_never_mix_into_one() {
        let (kp, unsigned) = cold_account();
        // Two replies to the same transfer (signing is randomized, so they differ), and one to
        // a different transfer from the same account.
        let a = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        let b = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        assert_ne!(a, b);
        let other = unsigned_from(kp.address(), 8);
        let c_other = other.sign_offline(&crate::TEST_CHAIN, &COLD_SEED).unwrap();
        let (pa, pb, pc) = (a.to_qr_parts(), b.to_qr_parts(), c_other.to_qr_parts());
        let n = pa.len();

        for swapped in 0..n {
            // 1. A part of reply B shown in place of A's: the collector starts over on it, so
            //    a mix of the two is never joined.
            let mut c =
                ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key())
                    .unwrap();
            let mixed: Vec<&String> = (0..n)
                .map(|i| if i == swapped { &pb[i] } else { &pa[i] })
                .collect();
            assert_eq!(scan(&mut c, &mixed).unwrap(), None, "part {swapped}");

            // 2. The same part relabelled with A's id, so the collector does join them: the
            //    joined text is not the code A's id names, and nothing comes out.
            //    (The last parts hold only the key bundle, the same in every reply from this
            //    account, so relabelling one of those changes nothing: skip them.)
            let relabelled = with_part_id(&pb[swapped], &pa[0]);
            if relabelled == pa[swapped] {
                assert!(swapped >= 5, "part {swapped} holds signature bytes");
                continue;
            }
            let mut c =
                ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key())
                    .unwrap();
            let mixed: Vec<&String> = (0..n)
                .map(|i| if i == swapped { &relabelled } else { &pa[i] })
                .collect();
            assert_eq!(
                scan(&mut c, &mixed).unwrap(),
                None,
                "relabelled part {swapped}"
            );
        }

        // 3. Parts of a reply to another transfer: refused at its first part, before anything
        //    is joined, and refused again as a whole.
        let mut c =
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key()).unwrap();
        c.add(&pa[3]).unwrap();
        assert_eq!(c.add(&pc[0]), Err(ColdSignError::DifferentTransfer));
        assert_eq!(c.progress(), (0, 0));
        let relabelled_first = with_part_id(&pc[0], &pa[0]);
        assert_eq!(
            c.add(&relabelled_first),
            Err(ColdSignError::DifferentTransfer)
        );
        assert_eq!(
            c.add(&c_other.to_uri()),
            Err(ColdSignError::DifferentTransfer)
        );
        assert_eq!(
            unsigned.attach_verified_signature(&crate::TEST_CHAIN, &c_other, &kp.public_key()),
            Err(ColdSignError::DifferentTransfer)
        );

        // 4. Splicing by hand, with no part check in the way: the other transfer's signature
        //    under this transfer's id does not verify.
        let spliced = SignedColdTransfer::new(a.tx_id(), c_other.signature().clone()).unwrap();
        assert_eq!(
            unsigned.attach_verified_signature(&crate::TEST_CHAIN, &spliced, &kp.public_key()),
            Err(ColdSignError::InvalidSignature)
        );
        assert_eq!(
            c.add(&spliced.to_uri()),
            Err(ColdSignError::InvalidSignature)
        );

        // Both real replies still work after all that.
        for parts in [&pa, &pb] {
            assert!(
                scan(&mut c, &parts.iter().collect::<Vec<_>>())
                    .unwrap()
                    .is_some()
            );
        }
    }

    #[test]
    fn a_schnorr_only_reply_is_refused_everywhere() {
        // The account an attacker would want: one whose key is Schnorr-only.
        let mut classical = legacy_account_keypair(&COLD_SEED);
        assert_eq!(
            classical.public_key().scheme,
            SignatureScheme::AccountSchnorr25519
        );
        let unsigned = unsigned_from(classical.address(), 7);
        let tx_id = unsigned.signing_digest(&crate::TEST_CHAIN);
        let schnorr = classical.sign(tx_id.as_bytes());
        // It is a perfectly valid signature for that key, which is exactly the danger.
        assert!(classical.public_key().verify(tx_id.as_bytes(), &schnorr));
        assert_eq!(schnorr.to_bytes().len(), 65);

        // 1. The cold wallet never signs for that account.
        assert_eq!(
            unsigned.sign_offline(&crate::TEST_CHAIN, &COLD_SEED),
            Err(ColdSignError::WrongWallet)
        );
        // 2. It can't be put in a reply.
        assert_eq!(
            SignedColdTransfer::new(tx_id, schnorr.clone()),
            Err(ColdSignError::SignatureNotHybrid)
        );
        // 3. It can't be read from a reply, in the current format...
        let mut raw = tx_id.as_bytes().to_vec();
        raw.extend_from_slice(&schnorr.to_bytes());
        let as_v2 = format!("xcrsigned2_{}", b64url_encode(&raw));
        assert_eq!(
            SignedColdTransfer::from_uri(&as_v2),
            Err(ColdSignError::SignatureNotHybrid)
        );
        // ...or in the retired single-QR one, exactly as older wallets wrote it.
        let as_v1 = format!("xcrsigned1_{}", hex_encode(&raw));
        assert_eq!(as_v1.len(), 205);
        assert_eq!(
            SignedColdTransfer::from_uri(&as_v1),
            Err(ColdSignError::RetiredReplyFormat)
        );
        // 4. A watch-only wallet won't collect a reply for that account at all.
        assert_eq!(
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), classical.public_key())
                .unwrap_err(),
            ColdSignError::AccountNotQuantumSafe
        );
        // 5. Nor attach any reply to a transfer from it, even a well-formed hybrid one.
        let hybrid_unsigned = cold_account().1;
        let hybrid_reply = hybrid_unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        assert_eq!(
            unsigned.attach_verified_signature(
                &crate::TEST_CHAIN,
                &hybrid_reply,
                &classical.public_key()
            ),
            Err(ColdSignError::AccountNotQuantumSafe)
        );

        // The same goes for the other non-hybrid account schemes.
        for scheme in [SignatureScheme::Ed25519, SignatureScheme::WotsPlusMerkle] {
            let key = PublicKey {
                scheme,
                merkle_root: Hash32::from_bytes([7; 32]),
            };
            assert_eq!(
                require_quantum_safe_account(&key),
                Err(ColdSignError::AccountNotQuantumSafe)
            );
        }
    }

    #[test]
    fn a_hybrid_account_takes_no_lesser_signature() {
        let (mut kp, unsigned) = cold_account();
        let tx_id = unsigned.signing_digest(&crate::TEST_CHAIN);
        let key = kp.public_key();
        let mut collector =
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), key).unwrap();

        // The retired format is refused by name even when it holds this account's real hybrid
        // signature: there is no old format to fall back to.
        let good = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        let mut raw = tx_id.as_bytes().to_vec();
        raw.extend_from_slice(&good.signature().to_bytes());
        let as_v1 = format!("xcrsigned1_{}", hex_encode(&raw));
        assert_eq!(
            SignedColdTransfer::from_uri(&as_v1),
            Err(ColdSignError::RetiredReplyFormat)
        );
        assert_eq!(
            collector.add(&as_v1),
            Err(ColdSignError::RetiredReplyFormat)
        );
        let v1_parts = split_into_parts(&as_v1, QR_PART_CHARS).unwrap();
        assert_eq!(
            collector.add(&v1_parts[0]),
            Err(ColdSignError::RetiredReplyFormat)
        );

        // A Schnorr-only signature by the hybrid key's own Schnorr half, relabelled as a
        // Schnorr-scheme signature: not a reply.
        let Signature::Hybrid { sig64, .. } = good.signature().clone() else {
            panic!("cold replies are hybrid");
        };
        let lone_schnorr = Signature::FastSchnorr {
            scheme: SignatureScheme::AccountSchnorr25519,
            sig64,
        };
        assert_eq!(
            SignedColdTransfer::new(tx_id, lone_schnorr),
            Err(ColdSignError::SignatureNotHybrid)
        );

        // A hybrid signature without its key bundle (3,375 bytes) is not self-contained.
        let bare = kp.sign(tx_id.as_bytes());
        assert_eq!(bare.to_bytes().len(), HYBRID_SIGNATURE_BYTES);
        assert_eq!(
            SignedColdTransfer::new(tx_id, bare),
            Err(ColdSignError::SignatureNotHybrid)
        );

        // Breaking either half alone breaks the reply.
        let Signature::Hybrid {
            sig64,
            ml_dsa_sig,
            key_bundle,
        } = good.signature().clone()
        else {
            panic!("cold replies are hybrid");
        };
        let mut bad_schnorr = sig64;
        bad_schnorr[5] ^= 1;
        let mut bad_ml_dsa = ml_dsa_sig.clone();
        bad_ml_dsa[100] ^= 1;
        for (s, m) in [(bad_schnorr, ml_dsa_sig.clone()), (sig64, bad_ml_dsa)] {
            let half_broken = SignedColdTransfer::new(
                tx_id,
                Signature::Hybrid {
                    sig64: s,
                    ml_dsa_sig: m,
                    key_bundle: key_bundle.clone(),
                },
            )
            .unwrap();
            assert_eq!(
                unsigned.attach_verified_signature(&crate::TEST_CHAIN, &half_broken, &key),
                Err(ColdSignError::InvalidSignature)
            );
        }

        // Another wallet's hybrid signature over the same transfer id doesn't verify either.
        let mut stranger = account_keypair(&[0x99; 32]);
        let foreign = SignedColdTransfer::new(
            tx_id,
            stranger
                .sign_publishing_key_bundle(tx_id.as_bytes())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            unsigned.attach_verified_signature(&crate::TEST_CHAIN, &foreign, &key),
            Err(ColdSignError::InvalidSignature)
        );
        // And a key that isn't this transfer's account is refused before any signature check.
        assert_eq!(
            unsigned.attach_verified_signature(&crate::TEST_CHAIN, &good, &stranger.public_key()),
            Err(ColdSignError::WrongAccountKey)
        );
        assert_eq!(
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), stranger.public_key())
                .unwrap_err(),
            ColdSignError::WrongAccountKey
        );
        // Text that is no reply at all.
        assert_eq!(
            collector.add("address:hello"),
            Err(ColdSignError::NotAReply)
        );
        assert_eq!(
            collector.add(&unsigned.to_uri()),
            Err(ColdSignError::NotAReply)
        );
    }

    #[test]
    fn the_transaction_passes_the_check_a_node_makes() {
        let (kp, unsigned) = cold_account();
        let key = kp.public_key();
        let signed = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        let mut collector =
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), key).unwrap();
        let tx = scan(
            &mut collector,
            &signed.to_qr_parts().iter().collect::<Vec<_>>(),
        )
        .unwrap()
        .unwrap();

        // What a node does with a submitted transfer (`check_fast_transfer_signature`): decode
        // the signature bytes, recompute the id from the transfer itself, then
        // `verify_account_spend` against the account's registered key.
        let sig = Signature::from_bytes(&tx.signature_bytes).unwrap();
        let digest = tx_signing_digest(&crate::TEST_CHAIN, &tx.kind);
        assert_eq!(tx.id, digest);

        // First spend: no key bundle on chain yet. The node accepts and records the bundle.
        let published = verify_account_spend(&key, digest.as_bytes(), &sig, None)
            .expect("a first spend is accepted")
            .expect("and publishes the key bundle")
            .clone();
        assert_eq!(published.commitment(), key.merkle_root);
        // Later spends: the bundle is on chain, and the one in the signature matches it.
        assert_eq!(
            verify_account_spend(&key, digest.as_bytes(), &sig, Some(&published)),
            Ok(None)
        );

        // A node holding a different account's bundle, or checking a different transfer,
        // refuses the same bytes.
        let stranger = account_keypair(&[0x99; 32]);
        assert!(
            verify_account_spend(&key, digest.as_bytes(), &sig, stranger.hybrid_key_bundle())
                .is_err()
        );
        let other_digest = unsigned_from(kp.address(), 8).signing_digest(&crate::TEST_CHAIN);
        assert!(verify_account_spend(&key, other_digest.as_bytes(), &sig, None).is_err());

        // Commitment tag matches `xcr_state_transition::fast_pay::fast_transfer_commit_tag`
        // identically to the wire codec.
        assert_eq!(
            unsigned.to_transaction_kind(),
            unsigned.to_wire().to_transaction_kind()
        );
        match unsigned.to_transaction_kind() {
            TransactionKind::FastTransfer { commitment, .. } => {
                assert_eq!(
                    commitment,
                    fast_transfer_commit_tag(&unsigned.value_commitment)
                );
            }
            _ => unreachable!("expected FastTransfer"),
        }
    }
}
