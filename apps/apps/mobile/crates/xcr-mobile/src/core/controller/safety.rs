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

//! The Safeguards screen's commands, On-Chain Safety Vaults (`VaultState` + WOTS+ Guardian
//! Cancel), Heartbeat Legacy Splits + 1-Tap Live Veto, Shamir `k`-of-`n` Guardian Share backups,
//! and the duress PIN's decoy session.
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! The wallet-side logic is shared with `xcr-cli` and `xcr-desktop` in
//! `xcr_wallet::inheritance`, `xcr_wallet::wallet_safety`, and `xcr_wallet::duress_pin`.

use xcr_primitives::Amount;
use xcr_sdk::{ShamirShare, ZeroizingSeed, combine_secret_shamir};
use xcr_wallet::wallet_safety::SafetyAction;

/// The router for [`SafetyCommand`].
mod commands;
/// Opening the two-slot wallet file, device binding and the duress PIN.
mod duress;
/// The estate seal: inheritance cards for the owner, and claiming for the heirs.
pub mod estate;
/// Heartbeat Legacy Splits, the Live Veto and finalized gifts.
mod legacy;
/// Guardian Shares: splitting the seed and combining shares.
mod shamir;
/// The scam shield, the co-pilot and the people this wallet looks after.
pub mod shield;
/// Silent SOS: guardians told when the duress PIN's decoy gives up money.
pub mod sos;
/// Safety Vault transactions and the vault / Legacy sync.
mod vault;
/// The snapshot's view of the open wallet: network-scoped state, notebook, decoy session.
mod view;

pub(crate) use duress::ct_eq_secret_text;
pub(super) use vault::poll_legacy_status;
pub use vault::vault_state_from_wire;
pub(crate) use vault::{paid_out, record_paid_out};
pub(super) use view::{alert, reset_network_scoped_state};

/// 60-second epochs per UTC day (`1,440`).
pub const EPOCHS_PER_DAY: u64 = 1_440;
/// Public-network Legacy Split inactivity bounds in days (`LegacyWindowRules::PUBLIC`).
pub const LEGACY_INACTIVITY_DAYS_RANGE: (u64, u64) = (30, 1_825);
/// Public-network Legacy Split grace bounds in days (`LegacyWindowRules::PUBLIC`).
pub const LEGACY_GRACE_DAYS_RANGE: (u64, u64) = (30, 90);

/// What the Safeguards screen asks for.
pub enum SafetyCommand {
    Notebook(SafetyAction),
    SetDuressPin {
        passcode: String,
        pin: String,
        decoy_words: String,
    },
    RemoveDuressPin {
        passcode: String,
    },
    /// Queries live on-chain `VaultState` and `LegacyOwnerStatusWire` for the active wallet.
    RefreshVaultAndLegacy,
    /// Deposits `amount` into the on-chain Safety Vault (`timelock_ms == 0` uses 24h default).
    VaultDeposit {
        amount: Amount,
        timelock_ms: u64,
    },
    /// Queues a time-locked withdrawal of `amount` from the Safety Vault to `destination`
    /// (empty string sends back to this wallet's own Account).
    VaultQueueWithdrawal {
        amount: Amount,
        destination: String,
    },
    /// Immediately cancels queued withdrawal `withdrawal_id` (zero network fee), signing with this
    /// phone's active WOTS+ Guardian key if ready or falling back to owner hybrid signature.
    VaultEmergencyCancel {
        withdrawal_id: u64,
    },
    /// Saves a stealth-blinded multi-recipient Heartbeat Legacy Split policy.
    SaveLegacyPolicy {
        recipients_spec: String,
        inactivity_days: u64,
        grace_days: u64,
    },
    /// Clears the wallet's Heartbeat Legacy Split policy on-chain.
    ClearLegacyPolicy,
    /// Zero-fee 1-tap owner Heartbeat Check-In resetting `last_active_epoch`.
    ProofOfLife,
    /// Zero-fee 1-tap Live Veto aborting an active Legacy claim during its grace window.
    CancelLegacyClaim,
    /// Exports `(owner_address, xcrlegacy1_...)` so an executor can sweep shielded pool notes
    /// after finalization without ever holding spend authority.
    ExportExecutorCard,
    /// Hides the exported Executor Card from memory.
    DismissExecutorCard,
    /// Scans **strictly finalized** Legacy distributions (`finalized_epoch.is_some()`), decrypting
    /// 512-byte personal notes and claiming stealth shares addressed to this wallet.
    CheckFinalizedLegacyGifts,
    /// Splits the unlocked master seed into `total_shares` (`n`) Shamir Guardian Shares with
    /// reconstruction threshold `threshold` (`k`).
    SplitShamirShares {
        threshold: u8,
        total_shares: u8,
    },
    /// Parses and combines `k` `xcrshare1_...` Guardian Share URIs via `combine_secret_shamir`.
    CombineShamirShares {
        raw_shares: String,
    },
    /// Clears generated or reconstructed Shamir share material from memory.
    ClearShamir,
    /// The scam shield and the co-pilot.
    Shield(shield::ShieldCommand),
    /// The estate seal.
    Estate(estate::EstateCommand),
    /// Silent SOS.
    Sos(sos::SosCommand),
}

impl std::fmt::Debug for SafetyCommand {
    /// Passcodes, duress PINs, decoy phrases, and Shamir shares never reach logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Notebook(_) => f.write_str("Notebook(..)"),
            Self::SetDuressPin { .. } => f.write_str("SetDuressPin { .. }"),
            Self::RemoveDuressPin { .. } => f.write_str("RemoveDuressPin { .. }"),
            Self::RefreshVaultAndLegacy => f.write_str("RefreshVaultAndLegacy"),
            Self::VaultDeposit {
                amount,
                timelock_ms,
            } => f
                .debug_struct("VaultDeposit")
                .field("amount", amount)
                .field("timelock_ms", timelock_ms)
                .finish(),
            Self::VaultQueueWithdrawal { amount, .. } => f
                .debug_struct("VaultQueueWithdrawal")
                .field("amount", amount)
                .finish(),
            Self::VaultEmergencyCancel { withdrawal_id } => f
                .debug_struct("VaultEmergencyCancel")
                .field("withdrawal_id", withdrawal_id)
                .finish(),
            Self::SaveLegacyPolicy {
                inactivity_days,
                grace_days,
                ..
            } => f
                .debug_struct("SaveLegacyPolicy")
                .field("inactivity_days", inactivity_days)
                .field("grace_days", grace_days)
                .finish(),
            Self::ClearLegacyPolicy => f.write_str("ClearLegacyPolicy"),
            Self::ProofOfLife => f.write_str("ProofOfLife"),
            Self::CancelLegacyClaim => f.write_str("CancelLegacyClaim"),
            Self::ExportExecutorCard => f.write_str("ExportExecutorCard"),
            Self::DismissExecutorCard => f.write_str("DismissExecutorCard"),
            Self::CheckFinalizedLegacyGifts => f.write_str("CheckFinalizedLegacyGifts"),
            Self::SplitShamirShares {
                threshold,
                total_shares,
            } => f
                .debug_struct("SplitShamirShares")
                .field("threshold", threshold)
                .field("total_shares", total_shares)
                .finish(),
            Self::CombineShamirShares { .. } => {
                f.write_str("CombineShamirShares { raw_shares: <redacted> }")
            }
            Self::ClearShamir => f.write_str("ClearShamir"),
            Self::Shield(c) => f.debug_tuple("Shield").field(c).finish(),
            Self::Estate(c) => f.debug_tuple("Estate").field(c).finish(),
            Self::Sos(c) => f.debug_tuple("Sos").field(c).finish(),
        }
    }
}

impl SafetyCommand {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::VaultDeposit { .. } => Some("Moving into Safety Vault…"),
            Self::VaultQueueWithdrawal { .. } => Some("Queueing withdrawal…"),
            Self::VaultEmergencyCancel { .. } => Some("Cancelling withdrawal…"),
            Self::SaveLegacyPolicy { .. } => Some("Saving Legacy Split plan…"),
            Self::ClearLegacyPolicy => Some("Clearing Legacy Split plan…"),
            Self::ProofOfLife => Some("Checking in…"),
            Self::CancelLegacyClaim => Some("Cancelling Legacy claim…"),
            Self::CheckFinalizedLegacyGifts => Some("Checking finalized Legacy gifts…"),
            Self::Shield(c) => c.busy_label(),
            Self::Estate(c) => c.busy_label(),
            Self::Sos(c) => c.busy_label(),
            _ => None,
        }
    }
}

/// Parses whitespace-, newline-, comma-, or semicolon-separated `xcrshare1_...` Guardian Share
/// URIs and reconstructs the 32-byte secret via [`combine_secret_shamir`].
pub fn parse_and_combine_shamir_uris(
    raw: &str,
) -> Result<(ZeroizingSeed, Vec<ShamirShare>), String> {
    let shares: Vec<ShamirShare> = raw
        .split(['\n', '\r', ';', ',', ' ', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|uri| ShamirShare::from_uri(uri).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let secret = combine_secret_shamir(&shares).map_err(|e| e.to_string())?;
    Ok((secret, shares))
}

#[cfg(test)]
mod tests;
