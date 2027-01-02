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

//! The instructions a payment is made of: move SOL, move a token, open the recipient's token
//! account, set a priority fee, attach a memo.

use super::address::Pubkey;
use super::programs::{
    ASSOCIATED_TOKEN_PROGRAM, COMPUTE_BUDGET_PROGRAM, MEMO_PROGRAM, SYSTEM_PROGRAM, TOKEN_PROGRAM,
};

/// An account an instruction touches, and what it may do with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountMeta {
    pub pubkey: Pubkey,
    /// The account must sign the transaction.
    pub is_signer: bool,
    /// The instruction may change the account.
    pub is_writable: bool,
}

impl AccountMeta {
    /// An account the instruction may change.
    pub fn writable(pubkey: Pubkey, is_signer: bool) -> Self {
        Self {
            pubkey,
            is_signer,
            is_writable: true,
        }
    }

    /// An account the instruction only reads.
    pub fn readonly(pubkey: Pubkey, is_signer: bool) -> Self {
        Self {
            pubkey,
            is_signer,
            is_writable: false,
        }
    }
}

/// One call to a program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub program_id: Pubkey,
    pub accounts: Vec<AccountMeta>,
    pub data: Vec<u8>,
}

/// Moves `lamports` of SOL from `from` to `to` (System program, instruction 2).
pub fn system_transfer(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![
            AccountMeta::writable(*from, true),
            AccountMeta::writable(*to, false),
        ],
        data,
    }
}

/// Moves `amount` smallest units of a token between two token accounts (SPL Token
/// `TransferChecked`, instruction 12). The chain refuses the transfer unless `mint` and
/// `decimals` are the token's real ones, so a wrong token or a misplaced decimal point cannot
/// go through.
///
/// `references` are extra read-only accounts added after the required four. They change
/// nothing on-chain; a Solana Pay till finds its payment by looking for them.
pub fn token_transfer_checked(
    source: &Pubkey,
    mint: &Pubkey,
    destination: &Pubkey,
    owner: &Pubkey,
    amount: u64,
    decimals: u8,
    references: &[Pubkey],
) -> Instruction {
    let mut data = Vec::with_capacity(10);
    data.push(12);
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    let mut accounts = vec![
        AccountMeta::writable(*source, false),
        AccountMeta::readonly(*mint, false),
        AccountMeta::writable(*destination, false),
        AccountMeta::readonly(*owner, true),
    ];
    accounts.extend(references.iter().map(|r| AccountMeta::readonly(*r, false)));
    Instruction {
        program_id: TOKEN_PROGRAM,
        accounts,
        data,
    }
}

/// Opens `owner`'s token account for `mint` at `associated_account`, paid for by `payer`
/// (Associated Token Account `CreateIdempotent`, instruction 1). Does nothing, and still
/// succeeds, when the account already exists.
pub fn create_associated_token_account_idempotent(
    payer: &Pubkey,
    associated_account: &Pubkey,
    owner: &Pubkey,
    mint: &Pubkey,
) -> Instruction {
    Instruction {
        program_id: ASSOCIATED_TOKEN_PROGRAM,
        accounts: vec![
            AccountMeta::writable(*payer, true),
            AccountMeta::writable(*associated_account, false),
            AccountMeta::readonly(*owner, false),
            AccountMeta::readonly(*mint, false),
            AccountMeta::readonly(SYSTEM_PROGRAM, false),
            AccountMeta::readonly(TOKEN_PROGRAM, false),
        ],
        data: vec![1],
    }
}

/// Caps the compute units the transaction may use (Compute Budget, instruction 2). The
/// priority fee is this limit times the unit price, so a tight limit keeps the fee small.
pub fn set_compute_unit_limit(units: u32) -> Instruction {
    let mut data = vec![2];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction {
        program_id: COMPUTE_BUDGET_PROGRAM,
        accounts: Vec::new(),
        data,
    }
}

/// Sets the priority fee per compute unit, in millionths of a lamport (Compute Budget,
/// instruction 3).
pub fn set_compute_unit_price(micro_lamports: u64) -> Instruction {
    let mut data = vec![3];
    data.extend_from_slice(&micro_lamports.to_le_bytes());
    Instruction {
        program_id: COMPUTE_BUDGET_PROGRAM,
        accounts: Vec::new(),
        data,
    }
}

/// Attaches `text` to the transaction, vouched for by `signer` (Memo program).
pub fn memo(text: &str, signer: &Pubkey) -> Instruction {
    Instruction {
        program_id: MEMO_PROGRAM,
        accounts: vec![AccountMeta::readonly(*signer, true)],
        data: text.as_bytes().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    /// Instruction data as the `solders` library (Solana's Rust SDK types) encodes it.
    #[test]
    fn instruction_data_matches_reference() {
        assert_eq!(
            hex::encode(&set_compute_unit_limit(60_000).data),
            "0260ea0000"
        );
        assert_eq!(
            hex::encode(&set_compute_unit_price(1_000).data),
            "03e803000000000000"
        );
        assert_eq!(
            hex::encode(&system_transfer(&[1; 32], &[2; 32], 1_500_000_000).data),
            "02000000002f685900000000"
        );
        let ix = token_transfer_checked(
            &[1; 32],
            &[2; 32],
            &[3; 32],
            &[4; 32],
            12_500_000,
            6,
            &[[5; 32]],
        );
        assert_eq!(hex::encode(&ix.data), "0c20bcbe000000000006");
        assert_eq!(ix.accounts.len(), 5);
        assert!(ix.accounts[3].is_signer && !ix.accounts[3].is_writable);
        assert!(!ix.accounts[4].is_signer && !ix.accounts[4].is_writable);
        assert_eq!(memo("order #42 ☕", &[1; 32]).data.len(), 13);
    }
}
