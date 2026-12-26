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

//! The XRP Ledger's canonical binary format, as far as a payment of XRP needs it.
//!
//! A transaction is a set of fields. Each is written as a header naming its type and field
//! code, then its value, and the fields are ordered by type code and then field code. The
//! order is part of what is signed, so it is produced by sorting, never by hand.

use super::address::AccountId;

/// The most XRP that can ever exist, in drops (100 billion XRP).
pub const MAX_DROPS: u64 = 100_000_000_000_000_000;

/// Longest value the length prefix can describe.
const MAX_VL_LEN: usize = 918_744;

// Type codes.
const T_UINT16: u8 = 1;
const T_UINT32: u8 = 2;
const T_AMOUNT: u8 = 6;
const T_BLOB: u8 = 7;
const T_ACCOUNT: u8 = 8;
const T_OBJECT: u8 = 14;
const T_ARRAY: u8 = 15;

/// One field of a transaction: its type code, its field code and its encoded value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    type_code: u8,
    field_code: u8,
    value: Vec<u8>,
}

impl Field {
    fn new(type_code: u8, field_code: u8, value: Vec<u8>) -> Self {
        Self {
            type_code,
            field_code,
            value,
        }
    }

    /// `TransactionType`. A payment is 0.
    pub fn transaction_type(code: u16) -> Self {
        Self::new(T_UINT16, 2, code.to_be_bytes().to_vec())
    }

    pub fn flags(flags: u32) -> Self {
        Self::uint32(2, flags)
    }

    pub fn sequence(sequence: u32) -> Self {
        Self::uint32(4, sequence)
    }

    pub fn destination_tag(tag: u32) -> Self {
        Self::uint32(14, tag)
    }

    pub fn last_ledger_sequence(ledger: u32) -> Self {
        Self::uint32(27, ledger)
    }

    /// `Amount` in drops. `None` above [`MAX_DROPS`].
    pub fn amount(drops: u64) -> Option<Self> {
        Some(Self::new(T_AMOUNT, 1, xrp_amount(drops)?))
    }

    /// `Fee` in drops. `None` above [`MAX_DROPS`].
    pub fn fee(drops: u64) -> Option<Self> {
        Some(Self::new(T_AMOUNT, 8, xrp_amount(drops)?))
    }

    pub fn signing_public_key(key: &[u8; 33]) -> Self {
        let mut value = Vec::with_capacity(1 + key.len());
        value.push(key.len() as u8);
        value.extend_from_slice(key);
        Self::new(T_BLOB, 3, value)
    }

    pub fn transaction_signature(signature: &[u8; 64]) -> Self {
        let mut value = Vec::with_capacity(1 + signature.len());
        value.push(signature.len() as u8);
        value.extend_from_slice(signature);
        Self::new(T_BLOB, 4, value)
    }

    pub fn account(account: &AccountId) -> Self {
        Self::account_id(1, account)
    }

    pub fn destination(account: &AccountId) -> Self {
        Self::account_id(3, account)
    }

    /// `Memos` holding one memo: its data and, when given, its type (such as `text/plain`).
    /// `None` when either part is too long to encode.
    pub fn memos(memo_type: Option<&[u8]>, memo_data: &[u8]) -> Option<Self> {
        // Inside the memo object, MemoType (field 12) sorts before MemoData (field 13).
        let mut value = Field::new(T_OBJECT, 10, Vec::new()).header();
        if let Some(memo_type) = memo_type {
            Self::blob(12, memo_type)?.write(&mut value);
        }
        Self::blob(13, memo_data)?.write(&mut value);
        value.push(0xe1); // end of object
        value.push(0xf1); // end of array
        Some(Self::new(T_ARRAY, 9, value))
    }

    fn uint32(field_code: u8, value: u32) -> Self {
        Self::new(T_UINT32, field_code, value.to_be_bytes().to_vec())
    }

    fn blob(field_code: u8, data: &[u8]) -> Option<Self> {
        let mut value = length_prefix(data.len())?;
        value.extend_from_slice(data);
        Some(Self::new(T_BLOB, field_code, value))
    }

    fn account_id(field_code: u8, account: &AccountId) -> Self {
        let mut value = Vec::with_capacity(1 + account.len());
        value.push(account.len() as u8);
        value.extend_from_slice(account);
        Self::new(T_ACCOUNT, field_code, value)
    }

    /// The one to three bytes that name the field.
    fn header(&self) -> Vec<u8> {
        match (self.type_code < 16, self.field_code < 16) {
            (true, true) => vec![(self.type_code << 4) | self.field_code],
            (true, false) => vec![self.type_code << 4, self.field_code],
            (false, true) => vec![self.field_code, self.type_code],
            (false, false) => vec![0, self.type_code, self.field_code],
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.header());
        out.extend_from_slice(&self.value);
    }
}

/// Writes `fields` in canonical order: by type code, then by field code.
pub fn serialize(mut fields: Vec<Field>) -> Vec<u8> {
    fields.sort_by_key(|f| (f.type_code, f.field_code));
    let mut out = Vec::new();
    for field in &fields {
        field.write(&mut out);
    }
    out
}

/// An amount of XRP: 64 bits with the top bit clear (it is XRP, not an issued token) and the
/// next bit set (it is positive).
fn xrp_amount(drops: u64) -> Option<Vec<u8>> {
    (drops <= MAX_DROPS).then(|| (drops | 0x4000_0000_0000_0000).to_be_bytes().to_vec())
}

/// The length prefix of a variable-length value: one, two or three bytes.
fn length_prefix(len: usize) -> Option<Vec<u8>> {
    Some(if len <= 192 {
        vec![len as u8]
    } else if len <= 12_480 {
        let n = len - 193;
        vec![193 + (n >> 8) as u8, n as u8]
    } else if len <= MAX_VL_LEN {
        let n = len - 12_481;
        vec![241 + (n >> 16) as u8, (n >> 8) as u8, n as u8]
    } else {
        return None;
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn headers_and_values() {
        let mut out = Vec::new();
        Field::transaction_type(0).write(&mut out);
        Field::last_ledger_sequence(100).write(&mut out);
        Field::amount(1_000_000).unwrap().write(&mut out);
        assert_eq!(hex::encode(&out), "120000201b000000646140000000000f4240");
        assert_eq!(Field::amount(MAX_DROPS + 1), None);
        assert_eq!(Field::fee(u64::MAX), None);
        assert!(Field::amount(MAX_DROPS).is_some());
    }

    #[test]
    fn fields_are_sorted_whatever_order_they_arrive_in() {
        let a = vec![
            Field::destination(&[2; 20]),
            Field::fee(10).unwrap(),
            Field::sequence(1),
            Field::transaction_type(0),
            Field::account(&[1; 20]),
            Field::amount(5).unwrap(),
            Field::destination_tag(9),
            Field::flags(0x8000_0000),
        ];
        let mut b = a.clone();
        b.reverse();
        let out = serialize(a);
        assert_eq!(out, serialize(b));
        assert_eq!(out[..3], [0x12, 0, 0]);
        assert_eq!(out[3], 0x22);
    }

    /// Lengths on each side of the prefix's size steps, from the ledger's documentation.
    #[test]
    fn length_prefixes() {
        assert_eq!(length_prefix(0), Some(vec![0]));
        assert_eq!(length_prefix(192), Some(vec![192]));
        assert_eq!(length_prefix(193), Some(vec![193, 0]));
        assert_eq!(length_prefix(200), Some(vec![193, 7]));
        assert_eq!(length_prefix(12_480), Some(vec![240, 255]));
        assert_eq!(length_prefix(12_481), Some(vec![241, 0, 0]));
        assert_eq!(length_prefix(918_744), Some(vec![254, 212, 23]));
        assert_eq!(length_prefix(918_745), None);
    }
}
