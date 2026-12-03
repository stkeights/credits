// SPDX-License-Identifier: Apache-2.0

//! [`SafetyCommand`]: what the Safeguards tab asks the backend to do.

use xcr_cli::wallet_safety::SafetyAction;

use crate::state::LegacyDraftRow;

/// What the Safeguards tab asks the backend to do.
pub enum SafetyCommand {
    Notebook(SafetyAction),
    SetDuressPin {
        password: String,
        pin: String,
        decoy_words: String,
    },
    RemoveDuressPin {
        password: String,
    },
    RefreshVaultAndLegacy,
    VaultQueueWithdrawTo {
        destination: String,
        amount_str: String,
    },
    SaveLegacyPlan {
        rows: Vec<LegacyDraftRow>,
        raw_batch_spec: String,
        inactivity_days: u64,
        grace_days: u64,
        deeds_recipient_index: u8,
    },
    ClearLegacyPlan,
    HeartbeatPing,
    CancelLegacyClaim,
    ExportExecutorCard,
    DismissExecutorCard,
    ScanFinalizedLegacies,
    SplitShamirShares {
        threshold: u8,
        total_shares: u8,
    },
    ClearShamirShares,
    CombineShamirShares {
        raw_shares: String,
    },
}

// ---------------------------------------------------------------------------------------------
// Decoy session
// ---------------------------------------------------------------------------------------------
