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

//! A payment of XRP: building it, signing it with the wallet's Ed25519 key, and its
//! transaction id. Nothing here touches the network.

use ed25519_dalek::{Signer, SigningKey};

use super::address::{AccountId, account_id, ledger_public_key};
use super::serialize::{Field, MAX_DROPS, serialize};
use crate::hash::sha512_half;
use crate::hex;

/// `Payment` in the ledger's list of transaction types.
const TRANSACTION_TYPE_PAYMENT: u16 = 0;
/// Requires the one canonical form of the signature. Always set.
pub const TF_FULLY_CANONICAL_SIG: u32 = 0x8000_0000;
/// Prefix of the bytes that are signed (`STX\0`).
const PREFIX_SIGN: [u8; 4] = [0x53, 0x54, 0x58, 0x00];
/// Prefix of the bytes hashed into the transaction id (`TXN\0`).
const PREFIX_TRANSACTION_ID: [u8; 4] = [0x54, 0x58, 0x4e, 0x00];
/// Most bytes a memo's type and data may hold together. The ledger refuses memos larger than
/// 1024 bytes once encoded; this leaves room for the encoding around them.
pub const MAX_MEMO_BYTES: usize = 1000;

/// A note attached to a payment. Anyone can read it on the ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Memo {
    /// What kind of data this is, such as `text/plain`. Optional.
    pub memo_type: Option<Vec<u8>>,
    pub data: Vec<u8>,
}

impl Memo {
    /// A plain-text memo.
    pub fn text(text: &str) -> Self {
        Self {
            memo_type: Some(b"text/plain".to_vec()),
            data: text.as_bytes().to_vec(),
        }
    }
}

/// An unsigned payment of XRP. Amounts are whole drops (one millionth of one XRP).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    pub account: AccountId,
    pub destination: AccountId,
    /// The tag an exchange or merchant uses to tell whose payment this is.
    pub destination_tag: Option<u32>,
    pub amount_drops: u64,
    pub fee_drops: u64,
    /// The sending account's next sequence number.
    pub sequence: u32,
    /// The last ledger this payment may be included in. After it, the payment can never
    /// succeed, so a payment that has not shown up by then has certainly failed.
    pub last_ledger_sequence: u32,
    pub memo: Option<Memo>,
}

/// A signed payment ready to submit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPayment {
    pub blob: Vec<u8>,
    /// [`Self::blob`] in upper-case hex, as the `submit` call takes it.
    pub tx_blob_hex: String,
    /// The transaction id, in upper-case hex.
    pub id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PaymentError {
    /// Nothing to send.
    ZeroAmount,
    /// More than all the XRP that exists.
    AmountTooLarge,
    FeeTooLarge,
    /// The account would be paying itself.
    SameAccount,
    /// The signing key does not belong to [`Payment::account`].
    WrongKey,
    /// The memo is longer than the ledger accepts.
    MemoTooLong,
}

impl Payment {
    fn fields(&self, public_key: &[u8; 33]) -> Result<Vec<Field>, PaymentError> {
        if self.amount_drops == 0 {
            return Err(PaymentError::ZeroAmount);
        }
        if self.amount_drops > MAX_DROPS {
            return Err(PaymentError::AmountTooLarge);
        }
        if self.account == self.destination {
            return Err(PaymentError::SameAccount);
        }
        let mut fields = vec![
            Field::transaction_type(TRANSACTION_TYPE_PAYMENT),
            Field::flags(TF_FULLY_CANONICAL_SIG),
            Field::sequence(self.sequence),
            Field::last_ledger_sequence(self.last_ledger_sequence),
            Field::amount(self.amount_drops).ok_or(PaymentError::AmountTooLarge)?,
            Field::fee(self.fee_drops).ok_or(PaymentError::FeeTooLarge)?,
            Field::signing_public_key(public_key),
            Field::account(&self.account),
            Field::destination(&self.destination),
        ];
        if let Some(tag) = self.destination_tag {
            fields.push(Field::destination_tag(tag));
        }
        if let Some(memo) = &self.memo {
            let memo_type = memo.memo_type.as_deref();
            if memo.data.len() + memo_type.map_or(0, <[u8]>::len) > MAX_MEMO_BYTES {
                return Err(PaymentError::MemoTooLong);
            }
            fields.push(Field::memos(memo_type, &memo.data).ok_or(PaymentError::MemoTooLong)?);
        }
        Ok(fields)
    }

    /// The exact bytes the signature covers, for `signing_key`'s public key.
    pub fn signing_bytes(&self, signing_key: &SigningKey) -> Result<Vec<u8>, PaymentError> {
        let public_key = ledger_public_key(&signing_key.verifying_key().to_bytes());
        if account_id(&public_key) != self.account {
            return Err(PaymentError::WrongKey);
        }
        let mut bytes = PREFIX_SIGN.to_vec();
        bytes.extend(serialize(self.fields(&public_key)?));
        Ok(bytes)
    }

    /// Signs the payment. Ed25519 signs the bytes themselves, with no hashing first.
    pub fn sign(&self, signing_key: &SigningKey) -> Result<SignedPayment, PaymentError> {
        let signature = signing_key
            .sign(&self.signing_bytes(signing_key)?)
            .to_bytes();
        let public_key = ledger_public_key(&signing_key.verifying_key().to_bytes());
        let mut fields = self.fields(&public_key)?;
        fields.push(Field::transaction_signature(&signature));
        let blob = serialize(fields);

        let mut hashed = PREFIX_TRANSACTION_ID.to_vec();
        hashed.extend_from_slice(&blob);
        Ok(SignedPayment {
            tx_blob_hex: hex::encode(&blob).to_ascii_uppercase(),
            id: hex::encode(&sha512_half(&hashed)).to_ascii_uppercase(),
            blob,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xrpl::address::{decode_ed25519_seed, ed25519_secret_from_seed, parse_classic};

    // Every expected value below was produced by the XRP Ledger Foundation's reference
    // library (xrpl-py: `encode_for_signing`, `keypairs.sign`, `encode`) for the seed
    // sEdT5XZZwwbcxzpgRsvH7XGwPnGfYLZ. Ed25519 signatures are deterministic, so the signed
    // blobs must match byte for byte.
    const HEAD: &str = "7321ED0E4D62E35A546581A222156E3E664E50915A24E83AC19ECE7FB0FF2C009EB386";
    const TAIL: &str =
        "811439F10A2D9B9D32DC5C56A821932A2545ECB3A6A68314AA066C988C712815CC37AF71472B7CBBBD4E2A0A";

    fn key() -> SigningKey {
        let seed = decode_ed25519_seed("sEdT5XZZwwbcxzpgRsvH7XGwPnGfYLZ").unwrap();
        SigningKey::from_bytes(&ed25519_secret_from_seed(&seed))
    }

    fn payment(amount: u64, fee: u64, sequence: u32, last: u32, tag: Option<u32>) -> Payment {
        Payment {
            account: parse_classic("raH4GCtncpFBZHtxTsZAU5ieinSp9yCchk").unwrap(),
            destination: parse_classic("rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf").unwrap(),
            destination_tag: tag,
            amount_drops: amount,
            fee_drops: fee,
            sequence,
            last_ledger_sequence: last,
            memo: None,
        }
    }

    /// Checks the bytes to sign, the signed blob and the id. `before` is everything ahead of
    /// the public key, `after` anything behind the destination (memos).
    fn check(p: &Payment, before: &str, signature: &str, after: &str, id: &str) {
        let signing = hex::encode(&p.signing_bytes(&key()).unwrap()).to_ascii_uppercase();
        assert_eq!(signing, format!("53545800{before}{HEAD}{TAIL}{after}"));
        let signed = p.sign(&key()).unwrap();
        assert_eq!(
            signed.tx_blob_hex,
            format!("{before}{HEAD}7440{signature}{TAIL}{after}")
        );
        assert_eq!(hex::decode(&signed.tx_blob_hex).unwrap(), signed.blob);
        assert_eq!(signed.id, id);
    }

    #[test]
    fn plain_payment() {
        check(
            &payment(1_000_000, 12, 1, 100, None),
            "12000022800000002400000001201B000000646140000000000F424068400000000000000C",
            "CD25BCAC605AB113D890C7B3C5CC948C9E9CC90427E36FA83709A6B15E8391D4C10FD19A0B1ED62D2743FD2358F69BDB9BE10DB69D7ADF404EE2FCBB1A9E7101",
            "",
            "82998F18F54624054245347A14EFEA9E61149B8DC7427CF22F4486F164C1BA13",
        );
    }

    #[test]
    fn payment_with_destination_tag() {
        check(
            &payment(2_500_000, 10, 7, 90_000_020, Some(12_345)),
            "120000228000000024000000072E00003039201B055D4A946140000000002625A068400000000000000A",
            "5A3DB36DC2AD8B71DFD5A5DE915B770C61EA492D3D434F4F3D051C5E5644AEDC0CAF1ACE7F47F9606DBD2F5D5018EBAB82F01FC1619D2C4199FC5F5264DC020C",
            "",
            "156047B2078F1D26F29BDDBC6E05846646868508A064F1401C5CBF420416C17D",
        );
    }

    /// Tag zero is a real tag and is written, unlike no tag.
    #[test]
    fn payment_with_tag_zero() {
        check(
            &payment(1, 10, 300, 70_000, Some(0)),
            "1200002280000000240000012C2E00000000201B0001117061400000000000000168400000000000000A",
            "68CB0AD94CD792CCA2F0277032DA93CBCAA93FD0F20FC4AC07AC70EB32A8B328E0EEA80E43F696C328A771B4D4C05D84AFFCF62236DC93EEC5F675319393B706",
            "",
            "68E410BE44D7361DF772930E2300D3D4A3EC30DB29D1ED05481707BA1BC7B158",
        );
    }

    /// The largest amount, sequence, ledger and tag.
    #[test]
    fn payment_at_the_limits() {
        check(
            &payment(MAX_DROPS, 5000, u32::MAX, u32::MAX, Some(u32::MAX)),
            "120000228000000024FFFFFFFF2EFFFFFFFF201BFFFFFFFF61416345785D8A0000684000000000001388",
            "A929F57549D1D93341470CAFA13E5DD35DD91CB22C5D73D7F309F17BB3C455828EB3512C5CB8CBC437EAC0CB0127C1A282A26FAF36CA2CA56BDCC8314CC86006",
            "",
            "A63E7EE9AAC0ABB26CB853B7CC1FB012BF6C13640E146FE6618F66E4079EFEC9",
        );
    }

    #[test]
    fn payment_with_memo_data_only() {
        let mut p = payment(1_000_000, 12, 2, 100, None);
        p.memo = Some(Memo {
            memo_type: None,
            data: b"invoice 42".to_vec(),
        });
        check(
            &p,
            "12000022800000002400000002201B000000646140000000000F424068400000000000000C",
            "3DBB7BC678C9C3F6241BBD92EC5C3B44F836FE9560923162C4DC9379C9131200B99E9BD0AE113B173EA11907DA18E0066B4FC6619DB2C1DC82BC44B402335B01",
            "F9EA7D0A696E766F696365203432E1F1",
            "496B279D93F3B666A386126D7BD252560861B87A02FA6E9020AF147C0FBA68EC",
        );
    }

    /// A typed memo long enough (200 bytes) to need a two-byte length prefix.
    #[test]
    fn payment_with_long_typed_memo() {
        let mut p = payment(1_000_000, 12, 2, 100, None);
        p.memo = Some(Memo::text(&"x".repeat(200)));
        let after = format!("F9EA7C0A746578742F706C61696E7DC107{}E1F1", "78".repeat(200));
        check(
            &p,
            "12000022800000002400000002201B000000646140000000000F424068400000000000000C",
            "63C771784D0BE421754C1CB812191A80587D6B003EF5637233B6FBD31812B051DA26E322F483310E74E847B63DC403B9F880A47AB352FEE73B08FCCC86FAD404",
            &after,
            "B2B727C8610390DACF10A06F59E6362BD1D835015D98B3CD30C39CA1957EBB17",
        );
    }

    #[test]
    fn the_signature_verifies() {
        use ed25519_dalek::Verifier;
        let p = payment(42, 12, 9, 500, Some(7));
        let signed = p.sign(&key()).unwrap();
        // The 64-byte signature follows the `7440` header, which follows the public key.
        let at = signed.tx_blob_hex.find(HEAD).unwrap() / 2 + HEAD.len() / 2 + 2;
        let signature: [u8; 64] = signed.blob[at..at + 64].try_into().unwrap();
        key()
            .verifying_key()
            .verify(
                &p.signing_bytes(&key()).unwrap(),
                &ed25519_dalek::Signature::from_bytes(&signature),
            )
            .unwrap();
    }

    #[test]
    fn bad_payments_are_refused() {
        let err = |p: Payment| p.sign(&key()).unwrap_err();
        assert_eq!(err(payment(0, 12, 1, 100, None)), PaymentError::ZeroAmount);
        assert_eq!(
            err(payment(MAX_DROPS + 1, 12, 1, 100, None)),
            PaymentError::AmountTooLarge
        );
        assert_eq!(
            err(payment(1, MAX_DROPS + 1, 1, 100, None)),
            PaymentError::FeeTooLarge
        );
        let mut same = payment(1, 12, 1, 100, None);
        same.destination = same.account;
        assert_eq!(err(same), PaymentError::SameAccount);
        let mut long = payment(1, 12, 1, 100, None);
        long.memo = Some(Memo::text(&"x".repeat(1100)));
        assert_eq!(err(long), PaymentError::MemoTooLong);
        // A key for some other account must not sign for this one.
        let other = SigningKey::from_bytes(&[9u8; 32]);
        assert_eq!(
            payment(1, 12, 1, 100, None).sign(&other),
            Err(PaymentError::WrongKey)
        );
    }
}
