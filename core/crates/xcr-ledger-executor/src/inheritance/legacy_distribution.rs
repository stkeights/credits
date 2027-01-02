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

//! Legacy distribution: splitting an estate between its allocations, finalizing a claim, the status query and the per-epoch advance.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Deterministic `share_bps` estate splitting, recipient payout routing,
//!   and per-epoch legacy advances must conserve balances bit-for-bit; unilateral edits fork
//!   Mainnet. Pure frozen consensus logic now delegates to
//!   `xcr_state_transition::legacy_distribution` in `xcr-protocol`; this module only persists
//!   emitted WAL records and stealth announcements.

use std::collections::BTreeSet;

use super::*;

/// Credits `payout_amount` across `allocations` by exact `share_bps` (`sum == 10,000`), recording
/// stealth UTXOs + announcements for stealth-blinded recipients and Account/HeldPayment credits for
/// direct recipients. Preserves `total_live_accounted_bits` to the single micro-credit.
pub fn distribute_amount_to_legacy_allocations(
    tx_anchor: Hash32,
    deceased_owner: Address,
    allocations: &[LegacyAllocation],
    splits: Vec<(Address, Amount)>,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
) -> io::Result<Vec<(Address, StealthAnnouncement)>> {
    // `CR-17`: Promote cold-evicted owner and heir recipient accounts before distribution.
    if ledger.has_cold_evicted_accounts() {
        let mut cold: Vec<Address> = Vec::new();
        if !ledger.accounts.contains_key(&deceased_owner) {
            cold.push(deceased_owner);
        }
        for alloc in allocations {
            if !ledger.accounts.contains_key(&alloc.destination) {
                cold.push(alloc.destination);
            }
        }
        for &(dest, _) in &splits {
            if !ledger.accounts.contains_key(&dest) {
                cold.push(dest);
            }
        }
        ledger.promote_cold_accounts(&cold)?;
    }
    let output =
        xcr_state_transition::legacy_distribution::distribute_to_legacy_allocations_records(
            tx_anchor,
            deceased_owner,
            allocations,
            splits,
            ledger,
        );
    apply_estate_cascade_output(output, ledger, stealth_announcements, data_dir)
}

/// The owners whose estates the seal opening `next_epoch` pays out: plans whose grace window
/// has ended, and finalized estates that have received XCR since. A seal pays an estate out
/// only if it reserves the owner's Account (see [`advance_legacy_policies_at_epoch`]), so the
/// proposer reserves the Accounts of these owners.
pub fn estates_due_at(ledger: &PersistentLedger, next_epoch: EpochId) -> Vec<Address> {
    xcr_state_transition::legacy_distribution::estates_due_at(ledger, next_epoch)
}

/// Deterministically advances due `StoredLegacyState` timers at epoch boundary `next_epoch`.
///
/// Called inside `apply_epoch_seal` on every peer so that even if an owner left 100% to charities,
/// foundations, or friends who had zero prior knowledge of the plan, the grace window begins and
/// finalizes automatically once `inactivity_epochs + grace_epochs` elapses!
///
/// Paying an estate out empties the owner's Account, so it is a spend like a seal's operations,
/// and payments are not ordered by seals: a payment from that Account final at the same moment
/// would be applied before the payout on some nodes and after it on others, and they would
/// pay the heirs different sums. An estate is therefore paid out only by a seal that reserves
/// the owner's Account (`reserved`, CONSENSUS_PONC §4.2.2): every node then applies exactly the
/// payments the seal counted before it, and none that could race it. An owner without a
/// Account has nothing a payment could take. A due estate the seal did not reserve waits for a
/// later seal, on every node alike.
///
/// `rules` are those of the seal; under them a first distribution opens the heirs' claim
/// window, and every due window closes here ([`close_due_estate_windows`]).
pub fn advance_legacy_policies_at_epoch(
    chain: &ChainDomain,
    rules: &ProtocolRules,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    next_epoch: EpochId,
    reserved: &BTreeSet<Address>,
) -> io::Result<()> {
    // `CR-17`: Promote cold-evicted legacy owners, reserved accounts, estate-escrow owners, and
    // direct heir destinations BEFORE `advance_legacy_policies_records` inspects `ledger.accounts`.
    if ledger.has_cold_evicted_accounts() {
        let mut cold: Vec<Address> = Vec::new();
        for &addr in reserved {
            if !ledger.accounts.contains_key(&addr) {
                cold.push(addr);
            }
        }
        for (&owner, st) in &ledger.legacy_states {
            if !ledger.accounts.contains_key(&owner) {
                cold.push(owner);
            }
            if let Some(policy) = &st.policy {
                for alloc in &policy.allocations {
                    if !ledger.accounts.contains_key(&alloc.destination) {
                        cold.push(alloc.destination);
                    }
                }
            }
        }
        for (&owner, escrow) in &ledger.estate_escrows {
            if !escrow.cascaded && !ledger.accounts.contains_key(&owner) {
                cold.push(owner);
            }
        }
        ledger.promote_cold_accounts(&cold)?;
    }
    let output = xcr_state_transition::legacy_distribution::advance_legacy_policies_records(
        chain, rules, ledger, next_epoch, reserved,
    );
    apply_estate_cascade_output(output, ledger, stealth_announcements, data_dir)?;
    Ok(())
}
