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

//! Transactions, their kinds, and the monetary phase they run in.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Unilateral edits to transaction kinds, output bounds, expiry limits,
//!   or monetary-phase rules fork mainnet; changes are safe ONLY via governed upgrade activation.

use super::*;
use alloc::vec::Vec;

/// The monetary phase. There is one, from epoch 0. Purchasing power is the sealed work rate,
/// not a basket of prices, and not a loan between people.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonetaryPhase {
    /// Credits earned through Proof of Network Compute from genesis, with no premine.
    Phase1Bootstrap {
        epoch: EpochId,
        circulating_supply: Amount,
        total_burned: Amount,
    },
}

/// Maximum recipient outputs permitted in a single [`TransactionKind::BatchFastTransfer`].
pub const MAX_BATCH_FAST_OUTPUTS: usize = 8;

/// Maximum recipient outputs permitted in a single [`TransactionKind::DirectStealthTransfer`].
pub const MAX_DIRECT_STEALTH_OUTPUTS: usize = 2;

/// Default validity window (in 1-minute epochs) applied to expiring fast-path transfers.
pub const DEFAULT_TX_EXPIRY_EPOCHS: u64 = 10;

/// Maximum forward expiry horizon (`24 hours = 1,440` 1-minute epochs) permitted on a transfer.
pub const MAX_TX_EXPIRY_HORIZON_EPOCHS: u64 = 1_440;

/// One recipient stealth output inside a batch or direct-stealth fast-path payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StealthTransferOutput {
    pub to_stealth: Address,
    pub stealth_view_tag: u8,
    pub amount: Amount,
}

/// Layer-1 transaction payload variants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransactionKind {
    /// Single-owner 1-RTT Fast-Path payment (~150-250 ms deterministic settlement).
    FastTransfer {
        from: Address,
        to_stealth: Address,
        stealth_view_tag: u8,
        amount: Amount,
        fee: Amount,
        nonce: u64,
        commitment: Hash32,
        innocence_nullifier: Option<Hash32>,
    },
    /// Multi-output 1-RTT Fast-Path payment (`1..=8` stealth outputs under one `(from, nonce)`
    /// lock and one signature, with mandatory `expires_epoch`), or `0`-output priority self-cancel
    /// advancing `(from, nonce)` by `+1` with zero transferred value.
    BatchFastTransfer {
        from: Address,
        outputs: Vec<StealthTransferOutput>,
        fee: Amount,
        nonce: u64,
        expires_epoch: EpochId,
    },
    /// Direct 1-RTT stealth-output spend (`1..=2` non-zero stealth outputs, mandatory
    /// `expires_epoch`) settling on the fast path without linking to a public `Account`.
    DirectStealthTransfer {
        input_one_time_address: Address,
        input_amount: Amount,
        spend_pub: [u8; 32],
        stealth_tweak: [u8; 32],
        outputs: Vec<StealthTransferOutput>,
        fee: Amount,
        expires_epoch: EpochId,
    },
    /// Shared/stateful Vault time-locked withdrawal initiation (routes via 3-round BFT DAG).
    VaultQueueWithdrawal {
        vault_owner: Address,
        destination: Address,
        amount: Amount,
        fee: Amount,
        nonce: u64,
    },
    /// Emergency cancellation of a pending Vault withdrawal (routes via 3-round BFT DAG).
    VaultEmergencyCancel {
        vault_owner: Address,
        withdrawal_id: u64,
        fee: Amount,
        nonce: u64,
    },
}

/// Default transaction envelope version (`1`).
pub const TX_VERSION_V1: u16 = 1;

/// Signed Layer-1 Credits transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub version: u16,
    pub shard_id: ShardId,
    pub id: Hash32,
    pub kind: TransactionKind,
    pub signature_bytes: Vec<u8>,
    pub extensions: Vec<u8>,
}

impl Transaction {
    /// Constructs a V1 shard-0 transaction with empty extension bytes.
    pub const fn new(id: Hash32, kind: TransactionKind, signature_bytes: Vec<u8>) -> Self {
        Self {
            version: TX_VERSION_V1,
            shard_id: 0,
            id,
            kind,
            signature_bytes,
            extensions: Vec::new(),
        }
    }
    /// Returns `true` if this transaction touches only single-owner state and therefore
    /// qualifies for 1-RTT Fast-Path finality (~150-250 ms, zero ordering extraction).
    pub const fn is_single_owner_fast_path(&self) -> bool {
        matches!(
            self.kind,
            TransactionKind::FastTransfer { .. }
                | TransactionKind::BatchFastTransfer { .. }
                | TransactionKind::DirectStealthTransfer { .. }
        )
    }

    /// Returns `true` when this transaction is a `0`-output fee-only priority self-cancel
    /// advancing `(from, nonce)` by `+1`.
    pub fn is_nonce_cancel(&self) -> bool {
        matches!(
            &self.kind,
            TransactionKind::BatchFastTransfer { outputs, .. } if outputs.is_empty()
        )
    }

    pub const fn fee(&self) -> Amount {
        match &self.kind {
            TransactionKind::FastTransfer { fee, .. }
            | TransactionKind::BatchFastTransfer { fee, .. }
            | TransactionKind::DirectStealthTransfer { fee, .. }
            | TransactionKind::VaultQueueWithdrawal { fee, .. }
            | TransactionKind::VaultEmergencyCancel { fee, .. } => *fee,
        }
    }

    /// Returns the mandatory expiry epoch for V1 expiring fast-path variants, or `None` for
    /// non-expiring variants.
    pub const fn expires_epoch(&self) -> Option<EpochId> {
        match &self.kind {
            TransactionKind::BatchFastTransfer { expires_epoch, .. }
            | TransactionKind::DirectStealthTransfer { expires_epoch, .. } => Some(*expires_epoch),
            TransactionKind::FastTransfer { .. }
            | TransactionKind::VaultQueueWithdrawal { .. }
            | TransactionKind::VaultEmergencyCancel { .. } => None,
        }
    }

    /// Computes the checked output sum across fast-path transfer variants, enforcing output-count
    /// bounds and non-zero per-output rules (`0` outputs permitted only for `BatchFastTransfer`
    /// priority self-cancel). Returns `None` on invalid output count, zero output, overflow, or
    /// non-fast-transfer Vault variants.
    pub fn checked_output_sum(&self) -> Option<Amount> {
        match &self.kind {
            TransactionKind::FastTransfer { amount, .. } => {
                if amount.is_zero() {
                    None
                } else {
                    Some(*amount)
                }
            }
            TransactionKind::BatchFastTransfer { outputs, .. } => {
                if outputs.is_empty() {
                    return Some(Amount::ZERO);
                }
                if outputs.len() > MAX_BATCH_FAST_OUTPUTS {
                    return None;
                }
                let mut sum = Amount::ZERO;
                for out in outputs {
                    if out.amount.is_zero() {
                        return None;
                    }
                    sum = sum.checked_add(out.amount)?;
                }
                Some(sum)
            }
            TransactionKind::DirectStealthTransfer { outputs, .. } => {
                if outputs.is_empty() || outputs.len() > MAX_DIRECT_STEALTH_OUTPUTS {
                    return None;
                }
                let mut sum = Amount::ZERO;
                for out in outputs {
                    if out.amount.is_zero() {
                        return None;
                    }
                    sum = sum.checked_add(out.amount)?;
                }
                Some(sum)
            }
            TransactionKind::VaultQueueWithdrawal { .. }
            | TransactionKind::VaultEmergencyCancel { .. } => None,
        }
    }

    /// Minimum required fee (in bits) given `min_base_fee_bits`:
    /// - `2x` base fee for `0`-output priority self-cancel (`BatchFastTransfer` with empty outputs);
    /// - `1x` base fee for the first output plus `⌈0.5x⌉` base fee per extra output leaf on
    ///   `BatchFastTransfer` (`k >= 1`) and `DirectStealthTransfer` (`k >= 1`) so extra outputs
    ///   never cost `0` even when `min_base_fee_bits == 1`;
    /// - `1x` base fee otherwise.
    pub fn required_min_fee_bits(&self, min_base_fee_bits: u128) -> u128 {
        match &self.kind {
            TransactionKind::BatchFastTransfer { outputs, .. } => {
                if outputs.is_empty() {
                    min_base_fee_bits.saturating_mul(2)
                } else {
                    let extra = outputs.len().saturating_sub(1) as u128;
                    min_base_fee_bits
                        .saturating_add(extra.saturating_mul(min_base_fee_bits.div_ceil(2)))
                }
            }
            TransactionKind::DirectStealthTransfer { outputs, .. } if !outputs.is_empty() => {
                let extra = outputs.len().saturating_sub(1) as u128;
                min_base_fee_bits
                    .saturating_add(extra.saturating_mul(min_base_fee_bits.div_ceil(2)))
            }
            _ => min_base_fee_bits,
        }
    }

    /// Validates that an expiring transaction has neither passed `expires_epoch` nor been set
    /// further than [`MAX_TX_EXPIRY_HORIZON_EPOCHS`] (`24 hours`) ahead of `current_epoch`.
    pub const fn check_expiry_at(&self, current_epoch: EpochId) -> Result<(), &'static str> {
        if let Some(exp) = self.expires_epoch() {
            if current_epoch.0 > exp.0 {
                return Err("transaction expired");
            }
            if exp.0 > current_epoch.0.saturating_add(MAX_TX_EXPIRY_HORIZON_EPOCHS) {
                return Err("transaction expiry horizon exceeds 24-hour maximum");
            }
        }
        Ok(())
    }
}
