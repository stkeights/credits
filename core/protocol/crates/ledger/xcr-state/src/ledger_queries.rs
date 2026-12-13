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

//! Read-only questions about ledger state: supply, counts and admission checks.

use xcr_crypto::{HybridKeyBundle, PublicKey, SignatureScheme};
use xcr_primitives::{Address, Amount};

use crate::ledger_state::LedgerState;
use crate::records::SupplyCheckReport;

impl LedgerState {
    /// Returns the live count of unspent `CredScript` smart vaults in `O(1)`.
    #[inline]
    pub const fn open_script_vaults_count(&self) -> u32 {
        self.open_script_vaults_count
    }

    /// Enforces a recipient's opt-in `DepositFilter` (`min_deposit` and sender allowlist).
    pub fn check_deposit_filter_allowed(
        &self,
        sender: &Address,
        recipient: &Address,
        amount: Amount,
    ) -> Result<(), &'static str> {
        if sender == recipient {
            return Ok(());
        }
        let Some(sh) = self.deposit_filters.get(recipient) else {
            return Ok(());
        };
        if sh.allowlist.contains(sender) {
            return Ok(());
        }
        if sh.strict_allowlist_only {
            return Err(xcr_primitives::DEPOSIT_FILTER_NOT_APPROVED);
        }
        if amount < sh.min_deposit {
            return Err(xcr_primitives::DEPOSIT_FILTER_BELOW_MINIMUM);
        }
        Ok(())
    }

    /// Computes exact 128-bit sum of all live user-held and contract-locked `XCR` bits for
    /// Delta-conservation check across every transaction (`O(1)`).
    #[inline]
    pub const fn total_live_accounted_bits(&self) -> u128 {
        self.accounts_total_bits
            + self.stealth_utxos_total_bits
            + self.locked_contracts_total_bits
            + self.archived_total_bits
    }

    /// Produces a live supply check: supply and contract conservation breakdown (`O(1)`).
    #[inline]
    pub fn supply_check_report(&self) -> SupplyCheckReport {
        let max_u64 = u128::from(u64::MAX);
        let fits_u64 = self.accounts_total_bits <= max_u64
            && self.stealth_utxos_total_bits <= max_u64
            && self.locked_contracts_total_bits <= max_u64
            && self.archived_total_bits <= max_u64;
        let delta_conservation_verified = fits_u64
            && self.total_live_accounted_bits() <= u128::from(self.circulating_supply.bits());
        SupplyCheckReport {
            accounts_total: Amount::from_bits(self.accounts_total_bits.min(max_u64) as u64),
            stealth_utxos_total: Amount::from_bits(
                self.stealth_utxos_total_bits.min(max_u64) as u64,
            ),
            locked_contracts_total: Amount::from_bits(
                self.locked_contracts_total_bits.min(max_u64) as u64,
            ),
            archived_accounts_total: Amount::from_bits(self.archived_total_bits.min(max_u64) as u64),
            circulating_supply: self.circulating_supply,
            total_burned: self.total_burned,
            delta_conservation_verified,
        }
    }

    /// `true` if `bundle` may be recorded for `address`: the account exists, is a hybrid account
    /// whose commitment `bundle` hashes to, and has no bundle on record yet.
    pub fn key_bundle_fits(&self, address: &Address, bundle: &HybridKeyBundle) -> bool {
        !self.key_bundles.contains_key(address)
            && self
                .accounts
                .get(address)
                .is_some_and(|p| key_bundle_matches(&p.public_key, bundle))
    }
}

/// `true` if `bundle` is the key material committed to by the hybrid account key `public_key`.
pub fn key_bundle_matches(public_key: &PublicKey, bundle: &HybridKeyBundle) -> bool {
    public_key.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
        && bundle.commitment() == public_key.merkle_root
}

#[cfg(test)]
mod supply_check_tests {
    use xcr_contracts::keys::account_keypair;
    use xcr_primitives::{AccountState, Amount, EpochId};

    use crate::{LedgerState, WalRecord};

    #[test]
    fn supply_check_report_detects_real_conservation_and_inflation() {
        let mut state = LedgerState::new();
        assert!(state.supply_check_report().delta_conservation_verified);

        let kp = account_keypair(&[0x44; 32]);
        state.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_credits(10).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(10).unwrap(),
                    Amount::from_credits(10).unwrap(),
                ),
            },
            true,
        );
        assert!(state.supply_check_report().delta_conservation_verified);

        // Unauthorized balance inflation past circulating_supply must fail verification!
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(11).unwrap(),
                    Amount::from_credits(11).unwrap(),
                ),
            },
            true,
        );
        assert!(!state.supply_check_report().delta_conservation_verified);
    }
}
