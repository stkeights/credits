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

//! **When the network frees an `@name.xcr` handle** (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
//!
//! A handle stays with its wallet until the owner releases it. The network frees it only when
//! the wallet holding it has no XCR, in its Account or its Savings Vault, **and** has shown no
//! signed activity for the rule table's dormancy period plus its grace period (or holds at most
//! `0.01 XCR` of dust with zero signed activity for `25 years` where `SR-12` is active). A wallet
//! with funds, cold storage included, keeps its handle indefinitely without renewing.
//!
//! "Signed activity" is read from state every node already agrees on, so no new record is
//! needed to keep it:
//! - the day of the Account's latest spend (`AccountState::current_day`): every payment and
//!   every contract operation that charges the Account, fees included, sets it to the day of
//!   the seal it ran in or the payment was certified in;
//! - the epoch the owner took the handle (`StoredOnchainHandle::owner_since_epoch`);
//! - the owner's legacy-plan liveness (`StoredLegacyState::last_active_epoch`), which also
//!   counts heartbeats.
//!
//! Receiving money is not activity, but it gives the wallet a balance, which keeps the handle
//! on its own. A payment that empties the wallet is itself activity, certified at a known epoch,
//! so nodes that have applied it and nodes that have not yet both keep the handle.

use xcr_primitives::Address;

use crate::LedgerState;

/// Seconds in a nominal epoch, for comparing an Account's last spending day with epoch counts.
const EPOCH_SECS: u64 = 60;

/// Dust balance ceiling (`0.01 XCR` = `10,000 bits`): a handle whose owner wallet holds at most
/// this dust amount and shows zero signed activity for `dust_max_dormancy_epochs` (`25 years`)
/// is freed (`docs/SELF_REGULATION.md` §3.4 `SR-12`), preventing `1-bit` dust from locking handles
/// for a millennium while wallets holding `> 0.01 XCR` keep their handles forever.
pub const DUST_HANDLE_BALANCE_CEILING_BITS: u64 = 10_000;

impl LedgerState {
    /// Total XCR (in bits) held across `owner`'s Account, Savings Vault (including pending
    /// withdrawals), and cold-archived Account stubs.
    pub fn wallet_xcr_bits(&self, owner: &Address) -> u128 {
        let account = self
            .accounts
            .get(owner)
            .map_or(0u128, |p| p.state.balance.bits() as u128);
        let vault = self.vaults.get(owner).map_or(0u128, |v| {
            (v.balance.bits() as u128)
                + v.pending
                    .iter()
                    .fold(0u128, |acc, w| acc + w.amount.bits() as u128)
        });
        let archived = self
            .archived_stubs
            .get(owner)
            .map_or(0u128, |s| s.archived_bits as u128);
        account + vault + archived
    }

    /// Whether `owner` holds any XCR in its Account, Savings Vault, or cold-archived stub.
    pub fn wallet_holds_xcr(&self, owner: &Address) -> bool {
        self.wallet_xcr_bits(owner) > 0
    }

    /// Whether the handle `name` is due to be freed at a seal of `epoch` carrying
    /// `seal_time_unix`: its wallet holds no XCR and has shown no signed activity for
    /// `inactive_epochs` (dormancy plus grace). `false` for a handle that does not exist.
    pub fn handle_is_abandoned(
        &self,
        name: &str,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
    ) -> bool {
        self.handle_is_abandoned_with_dust(name, epoch, seal_time_unix, inactive_epochs, 0)
    }

    /// [`Self::handle_is_abandoned`] extended with the `25-year` dust-parking horizon
    /// (`dust_max_dormancy_epochs`, `SR-12`).
    pub fn handle_is_abandoned_with_dust(
        &self,
        name: &str,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
        dust_max_dormancy_epochs: u64,
    ) -> bool {
        let Some(handle) = self.handles.get(name) else {
            return false;
        };
        let owner = handle.owner;
        let held_bits = self.wallet_xcr_bits(&owner);
        let required_inactive = if held_bits == 0 {
            inactive_epochs
        } else if dust_max_dormancy_epochs > 0
            && held_bits <= DUST_HANDLE_BALANCE_CEILING_BITS as u128
        {
            dust_max_dormancy_epochs.max(inactive_epochs)
        } else {
            return false;
        };
        let last_active_epoch = self
            .legacy_states
            .get(&owner)
            .map_or(0, |l| l.last_active_epoch)
            .max(handle.owner_since_epoch);
        if epoch < last_active_epoch.saturating_add(required_inactive) {
            return false;
        }
        // The Account's latest spend happened at the latest at the end of its day.
        let last_spend_ends_unix = self.accounts.get(&owner).map_or(0, |p| {
            p.state.current_day.saturating_add(1).saturating_mul(86_400)
        });
        seal_time_unix
            >= last_spend_ends_unix.saturating_add(required_inactive.saturating_mul(EPOCH_SECS))
    }

    /// Every handle due to be freed at a seal of `epoch` carrying `seal_time_unix`
    /// ([`Self::handle_is_abandoned`]), in name order.
    pub fn abandoned_handles(
        &self,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
    ) -> Vec<String> {
        self.abandoned_handles_with_dust(epoch, seal_time_unix, inactive_epochs, 0)
    }

    /// Every handle due to be freed at a seal of `epoch` carrying `seal_time_unix` under both
    /// empty-wallet dormancy (`inactive_epochs`) and dust-wallet dormancy
    /// (`dust_max_dormancy_epochs`, `SR-12`), in name order.
    pub fn abandoned_handles_with_dust(
        &self,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
        dust_max_dormancy_epochs: u64,
    ) -> Vec<String> {
        self.handles
            .values()
            .filter(|h| epoch >= h.owner_since_epoch.saturating_add(inactive_epochs))
            .filter(|h| {
                self.handle_is_abandoned_with_dust(
                    &h.name,
                    epoch,
                    seal_time_unix,
                    inactive_epochs,
                    dust_max_dormancy_epochs,
                )
            })
            .map(|h| h.name.clone())
            .collect()
    }
}

#[cfg(test)]
mod state_10_tests {
    use super::*;
    use crate::archival::ArchivedAccountStub;
    use crate::records::StoredOnchainHandle;
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::Hash32;

    #[test]
    fn archived_account_with_balance_retains_handle_state_10() {
        let mut st = LedgerState::new();
        let owner = Address::from_bytes([0x88; 32]);
        st.handles.insert(
            "alice".to_owned(),
            StoredOnchainHandle {
                name: "alice".to_owned(),
                owner,
                owner_pubkey: PublicKey {
                    scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                    merkle_root: Hash32([0x88; 32]),
                },
                stealth_uri: String::new(),
                owner_since_epoch: 1,
            },
        );
        assert!(!st.wallet_holds_xcr(&owner));
        assert!(st.handle_is_abandoned("alice", 100_000, 10_000_000, 1_000));

        st.archived_stubs.insert(
            owner,
            ArchivedAccountStub {
                nonce_floor: 5,
                outstanding: 1,
                archived_bits: 50_000,
            },
        );
        assert!(st.wallet_holds_xcr(&owner));
        assert!(!st.handle_is_abandoned("alice", 100_000, 10_000_000, 1_000));
        assert!(st.abandoned_handles(100_000, 10_000_000, 1_000).is_empty());
    }
}
