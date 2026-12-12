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

//! **What a contract operation may spend from an Account**, enforced by the ledger itself.
//!
//! Every contract record that lowers an Account's balance is a spend from that Account. The ledger
//! charges each one against the Account's daily limit, on the day of the seal the operation runs
//! in, and counts it as a sign of the owner's life at that seal's epoch (Heartbeat Legacy
//! Splits). It does so for every handler alike: a handler builds its record with the balances
//! it computes, and the ledger refuses the record if it would take more than the Account may
//! still spend today. No handler can forget the limit, and none needs its own copy of it.
//!
//! The seal's day and epoch come from the [`WalRecord::OpenSeal`] record a node writes before
//! a seal's operations, so a node replaying its log, or one applying the same seal at another
//! moment of its own clock, charges exactly the same day and refreshes exactly the same epoch.
//!
//! One spend is not charged: moving money from an Account into its owner's own Safety Vault
//! ([`WalRecord::UpsertVaultState`] lowering the vault owner's own Account). An Account whose daily
//! limit has fallen below what it must move can always rescue its money into its own vault
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #25), and an estate being distributed is cleared the same
//! way.
//!
//! Instant payments are not contract records: each carries its own new daily spend, day and
//! certified epoch ([`WalRecord::RecordFastFinality`]).

use xcr_primitives::{AccountError, AccountState, Address, Amount, EpochId, Hash32};

use crate::ledger_state::LedgerState;
use crate::records::StoredAccount;
use crate::state_leaves::account_leaf_hash;
use crate::wal_record::WalRecord;

/// The seal whose operations are being applied: its epoch and its UTC day (its time divided by
/// 86,400). Set by [`WalRecord::OpenSeal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealClock {
    pub epoch: EpochId,
    pub day: u64,
}

impl SealClock {
    pub const fn at(epoch: EpochId, time_unix: u64) -> Self {
        Self {
            epoch,
            day: time_unix / 86_400,
        }
    }
}

/// The error an append returns when a record would take more from an Account than its daily
/// limit still allows today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DailyLimitExceeded {
    pub address: Address,
    pub remaining_today: Amount,
    pub requested: Amount,
}

impl std::fmt::Display for DailyLimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Pocket {} may spend {} more today; this needs {}",
            self.address.short_hex(),
            self.remaining_today.format_symbolic(),
            self.requested.format_symbolic()
        )
    }
}

impl std::error::Error for DailyLimitExceeded {}

/// The error an append returns when a free transfer names another day than the seal it runs
/// in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeTransferOffSealDay {
    pub sender: Address,
    pub day: u64,
    pub seal_day: u64,
}

impl std::fmt::Display for FreeTransferOffSealDay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "a free transfer for day {} cannot run in a seal of day {}: sign it again for that day",
            self.day, self.seal_day
        )
    }
}

impl std::error::Error for FreeTransferOffSealDay {}

/// Minimum cooling timelock (`24 hours` = `86,400,000 ms`) for a guardian-less Safety Vault
/// deposit to be exempt from the Account's `daily_limit` (`STATE-05`).
pub const MIN_DAILY_LIMIT_EXEMPT_VAULT_TIMELOCK_MS: u64 = 86_400_000;

/// What `record` takes from each Account it spends from: every Account whose balance it lowers,
/// with how much, except an Account moving money into its owner's own Safety Vault when that
/// vault enforces either a `>= 24h` cooling timelock or an active guardian root (or when an
/// estate distribution clears both Account and Vault to zero).
pub fn contract_debits(
    accounts: &std::collections::BTreeMap<Address, StoredAccount>,
    record: &WalRecord,
) -> Vec<(Address, Amount)> {
    let own_vault = match record {
        WalRecord::UpsertVaultState { owner, vault, .. }
            if vault.timelock_ms >= MIN_DAILY_LIMIT_EXEMPT_VAULT_TIMELOCK_MS
                || vault.pq_guardian_root != Hash32::ZERO
                || vault.guardian_threshold > 0
                || (vault.balance.is_zero() && vault.pending.is_empty()) =>
        {
            Some(*owner)
        }
        _ => None,
    };
    record
        .account_updates()
        .iter()
        .filter(|(address, _)| own_vault != Some(*address))
        .filter_map(|(address, new_balance)| {
            let held = accounts.get(address)?.state.balance;
            held.checked_sub(*new_balance)
                .filter(|taken| !taken.is_zero())
                .map(|taken| (*address, taken))
        })
        .collect()
}

impl LedgerState {
    /// The seal whose operations are being applied, if any (see [`SealClock`]).
    pub const fn seal_clock(&self) -> Option<SealClock> {
        self.seal_clock
    }

    /// The day a spend from `state` is charged to: the seal's, or the Account's own current day
    /// when no seal is being applied.
    fn spending_day(&self, state: &AccountState) -> u64 {
        self.seal_clock.map_or(state.current_day, |clock| clock.day)
    }

    /// How `address`'s Account would stand after spending `amount` now: the one rule for every
    /// contract spend ([`AccountState::debit_contract`] on the seal's day). Handlers may call it
    /// to word a refusal; the ledger applies it to every record whatever the handler did.
    pub fn contract_debit_preview(
        &self,
        address: &Address,
        amount: Amount,
    ) -> Result<AccountState, AccountError> {
        let Some(account) = self.accounts.get(address) else {
            return Err(AccountError::InsufficientBalance {
                available: Amount::ZERO,
                requested: amount,
            });
        };
        let mut next = account.state.clone();
        next.debit_contract(amount, self.spending_day(&account.state))?;
        Ok(next)
    }

    /// Refuses `record` if it takes more from an Account than the Account's daily limit still
    /// allows on the seal's day.
    pub fn refuse_over_daily_limit(&self, record: &WalRecord) -> Result<(), DailyLimitExceeded> {
        for (address, taken) in contract_debits(&self.accounts, record) {
            if let Err(AccountError::DailyAccountLimitExceeded {
                remaining_today,
                requested,
            }) = self.contract_debit_preview(&address, taken)
            {
                return Err(DailyLimitExceeded {
                    address,
                    remaining_today,
                    requested,
                });
            }
        }
        Ok(())
    }

    /// Refuses a free transfer whose day is not the day of the seal it runs in. Each sender has
    /// three free transfers a day, counted per signed day; a handler that took any day near
    /// the seal's let a sender use the slots of yesterday, today and tomorrow on one day (nine
    /// in all). Outside a seal nothing is checked: a record read back from the log or a state
    /// imported by sync was checked when it was first written.
    pub fn refuse_free_transfer_off_seal_day(
        &self,
        record: &WalRecord,
    ) -> Result<(), FreeTransferOffSealDay> {
        if let (
            Some(clock),
            WalRecord::UpsertPriceOrFreeTransfer {
                free_slot: Some((sender, day, _)),
                ..
            },
        ) = (self.seal_clock, record)
            && *day != clock.day
        {
            return Err(FreeTransferOffSealDay {
                sender: *sender,
                day: *day,
                seal_day: clock.day,
            });
        }
        Ok(())
    }

    /// Charges what `record` takes from each Account to that Account's daily spend, after the
    /// record itself has set the new balances, and counts it as a sign of life at the seal's
    /// epoch. `debits` is [`contract_debits`] of the record, taken before it was applied.
    pub fn charge_contract_debits(&mut self, debits: Vec<(Address, Amount)>, update_acc: bool) {
        for (address, taken) in debits {
            let Some(account) = self.accounts.get(&address) else {
                continue;
            };
            let day = self.spending_day(&account.state);
            let old_leaf = account_leaf_hash(&address, &account.state);
            let Some(account) = self.accounts.get_mut(&address) else {
                continue;
            };
            let state = &mut account.state;
            if day > state.current_day {
                state.current_day = day;
                state.daily_spent = Amount::ZERO;
            }
            // Checked when the record was appended; a record read back from the log was too.
            state.daily_spent = state.daily_spent.saturating_add(taken);
            let new_leaf = account_leaf_hash(&address, state);
            if update_acc && new_leaf != old_leaf {
                self.state_tree.replace(Some(&old_leaf), Some(new_leaf));
            }
            if let Some(clock) = self.seal_clock {
                self.touch_legacy_activity_mem(&address, clock.epoch.0, update_acc);
            }
        }
    }
}
