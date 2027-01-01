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

//! Turning instructions into the bytes that are signed (a legacy message), and signing them.
//!
//! A message lists every account once, grouped by what the transaction may do with it, then
//! the instructions as indexes into that list. The grouping is part of what is signed, so it
//! must be built exactly as every other Solana wallet builds it: the fee payer first, then
//! signers that may be changed, signers that are only read, other accounts that may be
//! changed, and other accounts that are only read, each group in byte order.

use std::collections::BTreeMap;

use ed25519_dalek::{Signer, SigningKey};

use super::address::Pubkey;
use super::base64;
use super::instruction::Instruction;
use crate::base58;

/// The largest transaction a Solana node relays, in bytes.
pub const MAX_TRANSACTION_SIZE: usize = 1232;

pub type Blockhash = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxError {
    /// More than 256 accounts; instructions refer to accounts by one byte.
    TooManyAccounts,
    /// The transaction is larger than [`MAX_TRANSACTION_SIZE`] and would not be relayed.
    TooLarge,
    /// A required signer has no key among those given.
    MissingSigner,
    /// The token account for this owner and mint could not be derived.
    NoAssociatedAccount,
}

/// A compiled, unsigned legacy message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Signatures the transaction needs; the first that many accounts are the signers.
    pub num_required_signatures: u8,
    /// How many of the signers are only read.
    pub num_readonly_signed: u8,
    /// How many of the other accounts are only read.
    pub num_readonly_unsigned: u8,
    pub account_keys: Vec<Pubkey>,
    pub recent_blockhash: Blockhash,
    instructions: Vec<CompiledInstruction>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompiledInstruction {
    program_index: u8,
    account_indexes: Vec<u8>,
    data: Vec<u8>,
}

impl Message {
    /// Compiles `instructions`, with `fee_payer` paying the network fee.
    pub fn compile(
        fee_payer: &Pubkey,
        instructions: &[Instruction],
        recent_blockhash: Blockhash,
    ) -> Result<Self, TxError> {
        // Each account once, with the widest rights any instruction asks for. A map ordered
        // by key bytes gives the order within each group.
        let mut rights: BTreeMap<Pubkey, (bool, bool)> = BTreeMap::new();
        let mut merge = |key: Pubkey, signer: bool, writable: bool| {
            let entry = rights.entry(key).or_insert((false, false));
            entry.0 |= signer;
            entry.1 |= writable;
        };
        for ix in instructions {
            merge(ix.program_id, false, false);
            for meta in &ix.accounts {
                merge(meta.pubkey, meta.is_signer, meta.is_writable);
            }
        }
        rights.remove(fee_payer);

        let group = |signer: bool, writable: bool| {
            rights
                .iter()
                .filter(move |(_, r)| **r == (signer, writable))
                .map(|(k, _)| *k)
        };
        let mut account_keys = vec![*fee_payer];
        account_keys.extend(group(true, true));
        let writable_signers = account_keys.len();
        account_keys.extend(group(true, false));
        let signers = account_keys.len();
        account_keys.extend(group(false, true));
        let before_readonly = account_keys.len();
        account_keys.extend(group(false, false));
        if account_keys.len() > 256 {
            return Err(TxError::TooManyAccounts);
        }

        let index = |key: &Pubkey| -> Result<u8, TxError> {
            let pos = account_keys
                .iter()
                .position(|k| k == key)
                .ok_or(TxError::TooManyAccounts)?;
            u8::try_from(pos).map_err(|_| TxError::TooManyAccounts)
        };
        let mut compiled = Vec::with_capacity(instructions.len());
        for ix in instructions {
            let program_index = index(&ix.program_id)?;
            let mut account_indexes = Vec::with_capacity(ix.accounts.len());
            for meta in &ix.accounts {
                account_indexes.push(index(&meta.pubkey)?);
            }
            compiled.push(CompiledInstruction {
                program_index,
                account_indexes,
                data: ix.data.clone(),
            });
        }
        let instructions = compiled;

        if u16::try_from(instructions.len()).is_err() {
            return Err(TxError::TooLarge);
        }
        for ix in &instructions {
            if u16::try_from(ix.account_indexes.len()).is_err()
                || ix.data.len() > MAX_TRANSACTION_SIZE
            {
                return Err(TxError::TooLarge);
            }
        }
        Ok(Self {
            num_required_signatures: u8::try_from(signers).map_err(|_| TxError::TooManyAccounts)?,
            num_readonly_signed: (signers - writable_signers) as u8,
            num_readonly_unsigned: (account_keys.len() - before_readonly) as u8,
            account_keys,
            recent_blockhash,
            instructions,
        })
    }

    /// The accounts that must sign, in the order their signatures go.
    pub fn signers(&self) -> &[Pubkey] {
        &self.account_keys[..self.num_required_signatures as usize]
    }

    /// The bytes that are signed, failing with [`TxError::TooLarge`] if any vector length
    /// exceeds Solana's `u16` compact-array bound.
    pub fn try_serialize(&self) -> Result<Vec<u8>, TxError> {
        let mut out = vec![
            self.num_required_signatures,
            self.num_readonly_signed,
            self.num_readonly_unsigned,
        ];
        push_compact_u16(&mut out, self.account_keys.len())?;
        for key in &self.account_keys {
            out.extend_from_slice(key);
        }
        out.extend_from_slice(&self.recent_blockhash);
        push_compact_u16(&mut out, self.instructions.len())?;
        for ix in &self.instructions {
            out.push(ix.program_index);
            push_compact_u16(&mut out, ix.account_indexes.len())?;
            out.extend_from_slice(&ix.account_indexes);
            push_compact_u16(&mut out, ix.data.len())?;
            out.extend_from_slice(&ix.data);
        }
        Ok(out)
    }

    /// The bytes that are signed.
    pub fn serialize(&self) -> Vec<u8> {
        self.try_serialize().unwrap_or_default()
    }

    /// Signs with `keys`, which must include a key for every required signer; order does not
    /// matter and extra keys are ignored.
    pub fn sign(&self, keys: &[&SigningKey]) -> Result<SignedTransaction, TxError> {
        let message = self.try_serialize()?;
        let mut bytes = Vec::with_capacity(1 + 64 * self.signers().len() + message.len());
        push_compact_u16(&mut bytes, self.signers().len())?;
        let mut first = [0u8; 64];
        for (i, signer) in self.signers().iter().enumerate() {
            let key = keys
                .iter()
                .find(|k| k.verifying_key().as_bytes() == signer)
                .ok_or(TxError::MissingSigner)?;
            let signature = key.sign(&message).to_bytes();
            if i == 0 {
                first = signature;
            }
            bytes.extend_from_slice(&signature);
        }
        bytes.extend_from_slice(&message);
        if bytes.len() > MAX_TRANSACTION_SIZE {
            return Err(TxError::TooLarge);
        }
        Ok(SignedTransaction {
            bytes,
            signature: first,
        })
    }
}

/// A signed transaction ready to broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTransaction {
    /// The wire form: signatures, then the message.
    pub bytes: Vec<u8>,
    /// The fee payer's signature, which is also the transaction's id.
    pub signature: [u8; 64],
}

impl SignedTransaction {
    /// The transaction id as explorers and nodes show it: the first signature in Base58.
    pub fn id(&self) -> String {
        base58::encode(base58::BITCOIN, &self.signature)
    }

    /// The transaction in Base64, for `sendTransaction` with `"encoding": "base64"`.
    pub fn to_base64(&self) -> String {
        base64::encode(&self.bytes)
    }
}

/// Solana's variable-length count: seven bits a byte, low bits first, high bit set on every
/// byte but the last.
fn push_compact_u16(out: &mut Vec<u8>, len: usize) -> Result<(), TxError> {
    let mut rem = u16::try_from(len).map_err(|_| TxError::TooLarge)?;
    loop {
        let byte = (rem & 0x7f) as u8;
        rem >>= 7;
        if rem == 0 {
            out.push(byte);
            return Ok(());
        }
        out.push(byte | 0x80);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::solana::instruction::{AccountMeta, system_transfer};

    fn compact(len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        push_compact_u16(&mut out, len).unwrap();
        out
    }

    /// The examples in the Solana SDK's `short_vec` documentation.
    #[test]
    fn compact_u16_examples() {
        assert_eq!(compact(0), [0x00]);
        assert_eq!(compact(0x7f), [0x7f]);
        assert_eq!(compact(0x80), [0x80, 0x01]);
        assert_eq!(compact(0xff), [0xff, 0x01]);
        assert_eq!(compact(0x100), [0x80, 0x02]);
        assert_eq!(compact(0x7fff), [0xff, 0xff, 0x01]);
        assert_eq!(compact(0xffff), [0xff, 0xff, 0x03]);
        let mut out = Vec::new();
        assert_eq!(
            push_compact_u16(&mut out, usize::from(u16::MAX) + 1),
            Err(TxError::TooLarge)
        );
    }

    #[test]
    fn accounts_are_grouped_and_rights_merged() {
        let payer = [9u8; 32];
        let program = [7u8; 32];
        let ix = Instruction {
            program_id: program,
            accounts: vec![
                AccountMeta::readonly([5; 32], false),
                AccountMeta::writable([4; 32], false),
                AccountMeta::readonly([3; 32], true),
                AccountMeta::writable([2; 32], true),
                // The same account again asking for more: it becomes writable.
                AccountMeta::writable([5; 32], false),
                // The payer named read-only stays a writable signer.
                AccountMeta::readonly(payer, false),
            ],
            data: vec![1, 2, 3],
        };
        let message = Message::compile(&payer, &[ix], [0; 32]).unwrap();
        assert_eq!(
            message.account_keys,
            [payer, [2; 32], [3; 32], [4; 32], [5; 32], program]
        );
        assert_eq!(
            (
                message.num_required_signatures,
                message.num_readonly_signed,
                message.num_readonly_unsigned
            ),
            (3, 1, 1)
        );
        assert_eq!(message.instructions[0].program_index, 5);
        assert_eq!(message.instructions[0].account_indexes, [4, 3, 2, 1, 4, 0]);
    }

    #[test]
    fn signing_needs_every_signer_and_respects_the_size_limit() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let other = SigningKey::from_bytes(&[2; 32]);
        let from = key.verifying_key().to_bytes();
        let message =
            Message::compile(&from, &[system_transfer(&from, &[8; 32], 1)], [0; 32]).unwrap();
        assert_eq!(message.sign(&[&other]), Err(TxError::MissingSigner));
        assert_eq!(message.sign(&[]), Err(TxError::MissingSigner));
        let signed = message.sign(&[&other, &key]).unwrap();
        assert_eq!(signed.bytes[0], 1);
        assert_eq!(signed.bytes[1..65], signed.signature);
        assert_eq!(signed.bytes[65..], message.serialize());

        let big = crate::solana::instruction::memo(&"x".repeat(1200), &from);
        let message = Message::compile(&from, &[big], [0; 32]).unwrap();
        assert_eq!(message.sign(&[&key]), Err(TxError::TooLarge));
    }
}
