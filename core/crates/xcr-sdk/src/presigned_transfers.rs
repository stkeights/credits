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

//! **Pre-signed lane transfers (`PresignedTransfer` & `PresignedTransferV2`).**
//!
//! - **`PresignedTransfer` (`xcrpresigned1_`):** signed offline (for example by QR on an
//!   air-gapped machine) on its own payment lane `(sender, lane_id, lane_seq)`, so it stays valid
//!   for days or weeks while the Account keeps spending on other lanes.
//! - **`PresignedTransferV2` (`xcrpresigned2_`):** also carries a time before which no node
//!   accepts it, used individually or in [`crate::subscription_schedules`].

use xcr_crypto::PublicKey;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

use crate::hex::{hex_decode_array, hex_encode_into};
use crate::lanes::{
    LanePayTimeError, check_lane_pay_not_before, parallel_lane_pay_digest,
    parallel_lane_pay_v2_digest, sign_parallel_lane_pay_v2,
};

/// Compact `84-byte` presigned offline unsigned transfer (`xcrpresigned1_<168-hex>`) immune to sequential
/// `AccountState::nonce` drift!
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresignedTransfer {
    pub sender: Address,
    pub recipient: Address,
    pub lane_id: u32,
    pub lane_seq: u64,
    pub amount: Amount,
    pub fee: Amount,
}

impl PresignedTransfer {
    pub const PREFIX: &'static str = xcr_crypto::PRESIGNED_TX_V1_PREFIX;

    pub fn signing_digest(&self, chain: &ChainDomain) -> Hash32 {
        parallel_lane_pay_digest(
            chain,
            &self.sender,
            &self.recipient,
            self.lane_id,
            self.lane_seq,
            self.amount,
            self.fee,
        )
    }

    pub fn to_uri(&self) -> String {
        let mut full = [0u8; 108];
        full[0..32].copy_from_slice(self.sender.as_bytes());
        full[32..64].copy_from_slice(self.recipient.as_bytes());
        full[64..68].copy_from_slice(&self.lane_id.to_le_bytes());
        full[68..76].copy_from_slice(&self.lane_seq.to_le_bytes());
        full[76..92].copy_from_slice(&self.amount.bits().to_le_bytes());
        full[92..108].copy_from_slice(&self.fee.bits().to_le_bytes());
        let mut s = String::with_capacity(Self::PREFIX.len() + 216);
        s.push_str(Self::PREFIX);
        hex_encode_into(&mut s, &full);
        s
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        let full = hex_decode_array::<108>(hex_part)?;
        Some(Self {
            sender: Address::from_bytes(full[0..32].try_into().ok()?),
            recipient: Address::from_bytes(full[32..64].try_into().ok()?),
            lane_id: u32::from_le_bytes(full[64..68].try_into().ok()?),
            lane_seq: u64::from_le_bytes(full[68..76].try_into().ok()?),
            amount: Amount::from_bits(u128::from_le_bytes(full[76..92].try_into().ok()?)),
            fee: Amount::from_bits(u128::from_le_bytes(full[92..108].try_into().ok()?)),
        })
    }

    /// Signs offline on an air-gapped device with an explicit canonical `account` and active
    /// keypair `kp` (supporting rotated `SLH-DSA-256s` `0x07`, `HybridMlDsa87`, `SlhDsa`, and
    /// Genesis `Hybrid65` accounts; zero network access).
    pub fn sign_offline_with_keypair(
        &self,
        chain: &ChainDomain,
        account: Address,
        kp: &mut xcr_crypto::Keypair,
    ) -> Result<(PublicKey, Vec<u8>), &'static str> {
        if account != self.sender {
            return Err("offline wallet account does not match PresignedTransfer sender");
        }
        let signature_bytes =
            crate::wallet_keys::sign_self_contained(kp, self.signing_digest(chain).as_bytes());
        Ok((kp.public_key(), signature_bytes))
    }

    /// Signs offline on an air-gapped device with zero network access, returning `(pubkey_hex66, sig_hex130)`.
    pub fn sign_offline(
        &self,
        chain: &ChainDomain,
        master_seed: &[u8; 32],
    ) -> Result<(PublicKey, Vec<u8>), &'static str> {
        let mut kp = crate::wallet_keys::account_keypair(master_seed);
        let addr = kp.address();
        self.sign_offline_with_keypair(chain, addr, &mut kp)
    }

    /// The signed transfer as one piece of text to carry back to an online device:
    /// `xcrpresigned1_<transfer>:<pubkey66>:<signature>`. The CLI's `presigned-sign` prints the
    /// last two parts; [`SignedPresignedTransfer::parse`] accepts either form.
    pub fn signed_code(&self, pubkey: &PublicKey, sig: &[u8]) -> String {
        let mut s = self.to_uri();
        s.push(':');
        hex_encode_into(&mut s, &[pubkey.scheme as u8]);
        hex_encode_into(&mut s, pubkey.merkle_root.as_bytes());
        s.push(':');
        hex_encode_into(&mut s, sig);
        s
    }
}

/// A pre-signed transfer with its signature, ready to broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPresignedTransfer {
    pub transfer: PresignedTransfer,
    pub pubkey: PublicKey,
    pub sig: Vec<u8>,
}

impl SignedPresignedTransfer {
    /// Reads `xcrpresigned1_<transfer>:<pubkey66>:<signature>` and verifies it against ledger
    /// `keys` (supporting rotated `SLH-DSA-256s` / `HybridMlDsa87` accounts via
    /// [`xcr_contracts::lanes::verify_lane_sig_in`]).
    pub fn parse_in(
        keys: &dyn xcr_contracts::key_rotation::AccountKeys,
        chain: &ChainDomain,
        code: &str,
    ) -> Option<Self> {
        let t = code.trim();
        let (uri, rest) = t
            .split_once(':')
            .filter(|(u, _)| !u.contains(char::is_whitespace))
            .or_else(|| t.split_once(char::is_whitespace))?;
        let transfer = PresignedTransfer::from_uri(uri)?;
        let (pk_hex, sig_hex) = rest.trim().split_once(':')?;
        let pk = hex_decode_array::<33>(pk_hex.trim())?;
        let pubkey = PublicKey {
            scheme: xcr_crypto::SignatureScheme::from_u8(pk[0])?,
            merkle_root: Hash32::from_bytes(pk[1..].try_into().ok()?),
        };
        let sig = crate::hex::hex_decode(sig_hex.trim())?;
        if sig.is_empty() || sig.len() > xcr_crypto::MAX_AGILE_SIG_BYTES {
            return None;
        }
        let ok = crate::lanes::verify_lane_sig_in(
            keys,
            &pubkey,
            &transfer.sender,
            &transfer.signing_digest(chain),
            &sig,
        );
        ok.then_some(Self {
            transfer,
            pubkey,
            sig,
        })
    }

    /// Reads `xcrpresigned1_<transfer>:<pubkey66>:<signature>` (whitespace instead of the first
    /// colon is accepted too, for a transfer and the CLI's `<pubkey66>:<signature>` pasted
    /// together). `None` if it's malformed or the signature doesn't match the sender.
    pub fn parse(chain: &ChainDomain, code: &str) -> Option<Self> {
        Self::parse_in(&xcr_contracts::key_rotation::NotRotated, chain, code)
    }
}

/// A pre-signed lane payment that no node accepts before a time the sender chose
/// (`xcrpresigned2_<200 hex>`, 100 bytes: the 92 of [`PresignedTransfer`] and `not_before_unix`).
///
/// The time is compared with the time of the seal that would run the payment
/// (`xcr_contracts::lanes::check_lane_pay_not_before`), never with a device's or a
/// node's own clock. `not_before_unix == 0` means "at once"; it is still signed differently
/// from a [`PresignedTransfer`], so neither can be presented as the other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresignedTransferV2 {
    pub sender: Address,
    pub recipient: Address,
    pub lane_id: u32,
    pub lane_seq: u64,
    pub amount: Amount,
    pub fee: Amount,
    pub not_before_unix: u64,
}

impl PresignedTransferV2 {
    pub const PREFIX: &'static str = xcr_crypto::PRESIGNED_TX_V2_PREFIX;
    /// Bytes of the encoded transfer.
    pub const RAW_LEN: usize = 116;

    pub fn signing_digest(&self, chain: &ChainDomain) -> Hash32 {
        parallel_lane_pay_v2_digest(
            chain,
            &self.sender,
            &self.recipient,
            self.lane_id,
            self.lane_seq,
            self.amount,
            self.fee,
            self.not_before_unix,
        )
    }

    /// Whether the payment may run in a seal dated `seal_time_unix`.
    pub fn check_not_before(&self, seal_time_unix: u64) -> Result<(), LanePayTimeError> {
        check_lane_pay_not_before(self.not_before_unix, seal_time_unix)
    }

    pub fn to_uri(&self) -> String {
        let mut raw = [0u8; Self::RAW_LEN];
        raw[0..32].copy_from_slice(self.sender.as_bytes());
        raw[32..64].copy_from_slice(self.recipient.as_bytes());
        raw[64..68].copy_from_slice(&self.lane_id.to_le_bytes());
        raw[68..76].copy_from_slice(&self.lane_seq.to_le_bytes());
        raw[76..92].copy_from_slice(&self.amount.bits().to_le_bytes());
        raw[92..108].copy_from_slice(&self.fee.bits().to_le_bytes());
        raw[108..116].copy_from_slice(&self.not_before_unix.to_le_bytes());
        let mut s = String::with_capacity(Self::PREFIX.len() + 2 * Self::RAW_LEN);
        s.push_str(Self::PREFIX);
        hex_encode_into(&mut s, &raw);
        s
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        let raw = hex_decode_array::<{ Self::RAW_LEN }>(hex_part)?;
        Some(Self {
            sender: Address::from_bytes(raw[0..32].try_into().ok()?),
            recipient: Address::from_bytes(raw[32..64].try_into().ok()?),
            lane_id: u32::from_le_bytes(raw[64..68].try_into().ok()?),
            lane_seq: u64::from_le_bytes(raw[68..76].try_into().ok()?),
            amount: Amount::from_bits(u128::from_le_bytes(raw[76..92].try_into().ok()?)),
            fee: Amount::from_bits(u128::from_le_bytes(raw[92..108].try_into().ok()?)),
            not_before_unix: u64::from_le_bytes(raw[108..116].try_into().ok()?),
        })
    }

    /// Signs offline with an explicit canonical `account` and active keypair `kp` (supporting
    /// rotated `SLH-DSA-256s` accounts), refusing lanes outside `1..=10000`, zero amounts, and
    /// `u64::MAX` sequence numbers.
    pub fn sign_offline_with_keypair(
        &self,
        chain: &ChainDomain,
        account: Address,
        kp: &mut xcr_crypto::Keypair,
    ) -> Result<(PublicKey, Vec<u8>), &'static str> {
        if account != self.sender {
            return Err("offline wallet account does not match PresignedTransfer sender");
        }
        if self.lane_id == 0 || self.lane_id > crate::lanes::MAX_LANE_ID {
            return Err("lane_id must be 1..=10000");
        }
        if self.amount.is_zero() {
            return Err("amount must be > 0");
        }
        if self.lane_seq == u64::MAX {
            return Err("lane sequence exhausted");
        }
        let sig =
            crate::wallet_keys::sign_self_contained(kp, self.signing_digest(chain).as_bytes());
        Ok((kp.public_key(), sig))
    }

    /// Signs offline: `(pubkey, signature)`. Refuses a seed that is not the sender's, a lane
    /// outside `1..=10000`, a zero amount and the last sequence number.
    pub fn sign_offline(
        &self,
        chain: &ChainDomain,
        master_seed: &[u8; 32],
    ) -> Result<(PublicKey, Vec<u8>), &'static str> {
        let (sender, pubkey, _, sig) = sign_parallel_lane_pay_v2(
            chain,
            master_seed,
            &self.recipient,
            self.lane_id,
            self.lane_seq,
            self.amount,
            self.fee,
            self.not_before_unix,
        )?;
        if sender != self.sender {
            return Err("offline wallet seed does not match PresignedTransfer sender");
        }
        Ok((pubkey, sig))
    }

    /// The signed transfer as one piece of text: `xcrpresigned2_<transfer>:<pubkey66>:<signature>`.
    pub fn signed_code(&self, pubkey: &PublicKey, sig: &[u8]) -> String {
        let mut s = self.to_uri();
        s.push(':');
        hex_encode_into(&mut s, &[pubkey.scheme as u8]);
        hex_encode_into(&mut s, pubkey.merkle_root.as_bytes());
        s.push(':');
        hex_encode_into(&mut s, sig);
        s
    }
}

/// A [`PresignedTransferV2`] with its signature, ready to hand to whoever will send it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPresignedTransferV2 {
    pub transfer: PresignedTransferV2,
    pub pubkey: PublicKey,
    pub sig: Vec<u8>,
}

impl SignedPresignedTransferV2 {
    /// Reads `xcrpresigned2_<transfer>:<pubkey66>:<signature>` and verifies it against ledger
    /// `keys` (supporting rotated `SLH-DSA-256s` accounts via
    /// [`xcr_contracts::lanes::verify_lane_sig_in`]).
    pub fn parse_in(
        keys: &dyn xcr_contracts::key_rotation::AccountKeys,
        chain: &ChainDomain,
        code: &str,
    ) -> Option<Self> {
        let (uri, rest) = code.trim().split_once(':')?;
        let transfer = PresignedTransferV2::from_uri(uri)?;
        let (pk_hex, sig_hex) = rest.trim().split_once(':')?;
        let pk = hex_decode_array::<33>(pk_hex.trim())?;
        let pubkey = PublicKey {
            scheme: xcr_crypto::SignatureScheme::from_u8(pk[0])?,
            merkle_root: Hash32::from_bytes(pk[1..].try_into().ok()?),
        };
        let sig = crate::hex::hex_decode(sig_hex.trim())?;
        if sig.is_empty() || sig.len() > xcr_crypto::MAX_AGILE_SIG_BYTES {
            return None;
        }
        let ok = crate::lanes::verify_lane_sig_in(
            keys,
            &pubkey,
            &transfer.sender,
            &transfer.signing_digest(chain),
            &sig,
        );
        ok.then_some(Self {
            transfer,
            pubkey,
            sig,
        })
    }

    /// Reads `xcrpresigned2_<transfer>:<pubkey66>:<signature>`. `None` if it's malformed, is a
    /// `xcrpresigned1_` code, or the signature doesn't match the sender and every field.
    pub fn parse(chain: &ChainDomain, code: &str) -> Option<Self> {
        Self::parse_in(&xcr_contracts::key_rotation::NotRotated, chain, code)
    }

    /// The text [`Self::parse`] reads.
    pub fn code(&self) -> String {
        self.transfer.signed_code(&self.pubkey, &self.sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presigned_transfer_and_restricted_key_verify() {
        let sender = crate::wallet_keys::account_keypair(&[0x19; 32]).address();
        let req = PresignedTransfer {
            sender,
            recipient: Address::from_bytes([0x88; 32]),
            lane_id: 777,
            lane_seq: 0,
            amount: Amount::from_credits(12).unwrap(),
            fee: Amount::from_bits(500),
        };
        let parsed = PresignedTransfer::from_uri(&req.to_uri()).unwrap();
        assert_eq!(parsed, req);
        let (pk, sig) = parsed
            .sign_offline(&crate::TEST_CHAIN, &[0x19; 32])
            .unwrap();
        assert!(crate::restricted_keys::verify_restricted_key_sig(
            &pk,
            &parsed.signing_digest(&crate::TEST_CHAIN),
            &sig
        ));
    }

    #[test]
    fn signed_presigned_code_round_trips_and_refuses_tampering() {
        let seed = [0x19; 32];
        let req = PresignedTransfer {
            sender: crate::wallet_keys::account_keypair(&seed).address(),
            recipient: Address::from_bytes([0x88; 32]),
            lane_id: 4_242,
            lane_seq: 0,
            amount: Amount::from_credits(7).unwrap(),
            fee: Amount::from_bits(500),
        };
        let (pk, sig) = req.sign_offline(&crate::TEST_CHAIN, &seed).unwrap();
        let code = req.signed_code(&pk, &sig);
        let back = SignedPresignedTransfer::parse(&crate::TEST_CHAIN, &code).unwrap();
        assert_eq!(back.transfer, req);
        // The CLI prints `<pubkey66>:<signature>` on its own; pasted after the transfer it works.
        let (_, cli_part) = code.split_once(':').unwrap();
        let pasted = format!("{}\n{cli_part}", req.to_uri());
        assert_eq!(
            SignedPresignedTransfer::parse(&crate::TEST_CHAIN, &pasted),
            Some(back)
        );
        // A changed amount no longer matches the signature.
        let other = PresignedTransfer {
            amount: Amount::from_credits(70).unwrap(),
            ..req
        };
        assert!(
            SignedPresignedTransfer::parse(
                &crate::TEST_CHAIN,
                &format!("{}:{cli_part}", other.to_uri())
            )
            .is_none()
        );
    }

    #[test]
    fn presigned_v2_code_round_trips_and_is_not_a_v1_code() {
        let seed = [0x19; 32];
        let t = PresignedTransferV2 {
            sender: crate::wallet_keys::account_keypair(&seed).address(),
            recipient: Address::from_bytes([0x88; 32]),
            lane_id: 4_242,
            lane_seq: 3,
            amount: Amount::from_credits(7).unwrap(),
            fee: Amount::from_bits(500),
            not_before_unix: 1_900_000_000,
        };
        let uri = t.to_uri();
        assert_eq!(
            uri.len(),
            PresignedTransferV2::PREFIX.len() + 2 * PresignedTransferV2::RAW_LEN
        );
        assert_eq!(PresignedTransferV2::from_uri(&uri), Some(t.clone()));
        // Neither kind of code parses as the other.
        assert!(PresignedTransfer::from_uri(&uri).is_none());
        let v1 = PresignedTransfer {
            sender: t.sender,
            recipient: t.recipient,
            lane_id: t.lane_id,
            lane_seq: t.lane_seq,
            amount: t.amount,
            fee: t.fee,
        };
        assert!(PresignedTransferV2::from_uri(&v1.to_uri()).is_none());
        assert_ne!(
            v1.signing_digest(&crate::TEST_CHAIN),
            t.signing_digest(&crate::TEST_CHAIN)
        );
        // Truncated, extended and non-hex codes are refused.
        assert!(PresignedTransferV2::from_uri(&uri[..uri.len() - 2]).is_none());
        assert!(PresignedTransferV2::from_uri(&format!("{uri}00")).is_none());
        assert!(PresignedTransferV2::from_uri(&uri.replace('0', "g")).is_none());

        let (pk, sig) = t.sign_offline(&crate::TEST_CHAIN, &seed).unwrap();
        let code = t.signed_code(&pk, &sig);
        let back = SignedPresignedTransferV2::parse(&crate::TEST_CHAIN, &code).unwrap();
        assert_eq!(back.transfer, t);
        assert_eq!(back.code(), code);
        // The V1 parser refuses a V2 code.
        assert!(SignedPresignedTransfer::parse(&crate::TEST_CHAIN, &code).is_none());
        let (_, tail) = code.split_once(':').unwrap();
        // A V2 signature pasted behind the same transfer written as V1 does not verify.
        assert!(
            SignedPresignedTransfer::parse(&crate::TEST_CHAIN, &format!("{}:{tail}", v1.to_uri()))
                .is_none()
        );
        // A V1 signature pasted behind the V2 transfer does not verify either.
        let (pk1, sig1) = v1.sign_offline(&crate::TEST_CHAIN, &seed).unwrap();
        let code1 = v1.signed_code(&pk1, &sig1);
        let (_, tail1) = code1.split_once(':').unwrap();
        assert!(
            SignedPresignedTransferV2::parse(&crate::TEST_CHAIN, &format!("{uri}:{tail1}"))
                .is_none()
        );
        // Changing any field breaks the signature: earlier time, no time, more money, other
        // recipient, other sequence number.
        for other in [
            PresignedTransferV2 {
                not_before_unix: 1_899_999_999,
                ..t.clone()
            },
            PresignedTransferV2 {
                not_before_unix: 0,
                ..t.clone()
            },
            PresignedTransferV2 {
                amount: Amount::from_credits(70).unwrap(),
                ..t.clone()
            },
            PresignedTransferV2 {
                recipient: Address::from_bytes([0x89; 32]),
                ..t.clone()
            },
            PresignedTransferV2 {
                lane_seq: 4,
                ..t.clone()
            },
        ] {
            assert!(
                SignedPresignedTransferV2::parse(
                    &crate::TEST_CHAIN,
                    &format!("{}:{tail}", other.to_uri())
                )
                .is_none()
            );
        }
        // A wrong seed cannot sign for this sender.
        assert!(t.sign_offline(&crate::TEST_CHAIN, &[0x1a; 32]).is_err());
        // The time is checked against the seal's time.
        assert!(t.check_not_before(1_899_999_999).is_err());
        assert!(t.check_not_before(1_900_000_000).is_ok());
    }

    #[test]
    fn presigned_v1_and_v2_accept_slh_dsa_256s_and_reject_oversized_sig() {
        let mut slh_kp = crate::wallet_keys::slh_dsa_256s_account_keypair(&[0x41; 32]);
        let slh_pk = slh_kp.public_key();
        let sender = slh_kp.address();

        let v1 = PresignedTransfer {
            sender,
            recipient: Address::from_bytes([0x88; 32]),
            lane_id: 777,
            lane_seq: 0,
            amount: Amount::from_credits(12).unwrap(),
            fee: Amount::from_bits(500),
        };
        let sig1 = crate::wallet_keys::sign_self_contained(
            &mut slh_kp,
            v1.signing_digest(&crate::TEST_CHAIN).as_bytes(),
        );
        assert_eq!(sig1.len(), xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES);
        let parsed1 =
            SignedPresignedTransfer::parse(&crate::TEST_CHAIN, &v1.signed_code(&slh_pk, &sig1))
                .expect("SLH-DSA-256s SignedPresignedTransfer must parse and verify");
        assert_eq!(parsed1.transfer, v1);
        assert_eq!(parsed1.pubkey, slh_pk);
        assert_eq!(parsed1.sig, sig1);

        let v2 = PresignedTransferV2 {
            sender,
            recipient: Address::from_bytes([0x88; 32]),
            lane_id: 778,
            lane_seq: 1,
            amount: Amount::from_credits(15).unwrap(),
            fee: Amount::from_bits(500),
            not_before_unix: 1_900_000_000,
        };
        let sig2 = crate::wallet_keys::sign_self_contained(
            &mut slh_kp,
            v2.signing_digest(&crate::TEST_CHAIN).as_bytes(),
        );
        assert_eq!(sig2.len(), xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES);
        let parsed2 =
            SignedPresignedTransferV2::parse(&crate::TEST_CHAIN, &v2.signed_code(&slh_pk, &sig2))
                .expect("SLH-DSA-256s SignedPresignedTransferV2 must parse and verify");
        assert_eq!(parsed2.transfer, v2);
        assert_eq!(parsed2.pubkey, slh_pk);
        assert_eq!(parsed2.sig, sig2);

        // Signatures larger than MAX_AGILE_SIG_BYTES are rejected by both V1 and V2 parsers.
        let oversized = vec![0xaa; xcr_crypto::MAX_AGILE_SIG_BYTES + 1];
        assert!(
            SignedPresignedTransfer::parse(
                &crate::TEST_CHAIN,
                &v1.signed_code(&slh_pk, &oversized)
            )
            .is_none()
        );
        assert!(
            SignedPresignedTransferV2::parse(
                &crate::TEST_CHAIN,
                &v2.signed_code(&slh_pk, &oversized)
            )
            .is_none()
        );
    }
}
