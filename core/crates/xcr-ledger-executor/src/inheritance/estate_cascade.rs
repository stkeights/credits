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

//! Heirs' claim windows (`docs/LONG_TERM_SUSTAINABILITY.md` #19): paying an estate through its
//! [`CascadingEstateEscrow`], and closing the window at the seal, when what was paid to heirs who
//! never claimed goes to those who did.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Estate claim-window payouts, proof-of-life tracking, and pro-rata
//!   redistribution at seal close mutate ledger balances identically on every node; unilateral
//!   edits fork Mainnet. Pure frozen consensus logic delegates to
//!   `xcr_state_transition::estate_cascade` and indivisible WAL batch commits delegate to
//!   `xcr_state::wal_engine::WalEngine` (`PersistentLedger::append_batch`); this module only
//!   persists emitted WAL batches and stealth announcements.
//!
//! While an estate's window is open, each heir's share waits where only that heir can take it:
//! - an heir named by a one-time stealth address finds it in that stealth output, as before;
//! - any other heir gets a held payment from the estate ([`heir_escrow_claim_id`], wave 0) that
//!   later payouts top up until the heir claims it, even if the heir already has an Account. After
//!   that, later payouts go to the next wave. No payout writes an Account's balance, so none can
//!   race a payment from it.
//!
//! Taking it is the heir's proof of life, and the ledger keeps it for good: the stealth claim's
//! first nullifier, or the claim of the first wave (`held_payment_claim_digest`). When the
//! window closes, the seal takes back from each heir who never claimed what the estate paid
//! them (only that: a stranger's payment into the same stealth output stays there), and splits
//! it between the heirs who did, pro rata to their shares. Everything the estate receives after
//! that goes to them alone. If nobody claimed, nothing moves and every share stays claimable.

use super::*;
use xcr_primitives::LegacySplitPolicy;
pub use xcr_state_transition::estate_cascade::heir_escrow_claim_id;
#[allow(unused_imports)]
use xcr_wal_store::CascadingEstateEscrow;

/// Small delta of stealth-announcement insertions/removals emitted by one estate cascade,
/// allowing callers (e.g., `pq_pool::execute_pq_pool_rpc_full`, `13 H-01`) to defer in-memory map
/// updates until conservation + WAL commit succeed without cloning the entire map.
#[derive(Clone, Debug, Default)]
pub(crate) struct StealthAnnouncementDelta {
    pub removed: Vec<Address>,
    pub added: Vec<(Address, StealthAnnouncement)>,
}

impl StealthAnnouncementDelta {
    pub(crate) fn apply_to_map(&self, map: &mut BTreeMap<Address, StealthAnnouncement>) {
        for removed in &self.removed {
            map.remove(removed);
        }
        for (addr, ann) in &self.added {
            map.insert(*addr, ann.clone());
        }
    }
}

/// Appends the WAL records of `output` to `ledger` and returns the stealth-announcement delta
/// without mutating external maps or writing `stealth_outputs_v2.bin`.
pub(crate) fn apply_estate_cascade_output_staged(
    output: xcr_state_transition::estate_cascade::EstateCascadeOutput,
    ledger: &mut PersistentLedger,
) -> io::Result<StealthAnnouncementDelta> {
    if !output.records.is_empty() {
        ledger.append_batch(output.records)?;
    }
    Ok(StealthAnnouncementDelta {
        removed: output.removed_announcements,
        added: output.new_announcements,
    })
}

/// Atomically appends all deterministic WAL records from an
/// [`xcr_state_transition::estate_cascade::EstateCascadeOutput`] to `ledger` and flushes all
/// emitted stealth announcements in a single batched write + `sync_data()` instead of calling
/// `fsync` per heir (WAL Audit H-1).
///
/// Never mutates `stealth_announcements` on WAL failure or during a staged dry-run
/// (`dry_run_operation`), and never writes `stealth_outputs_v2.bin` while an uncommitted WAL
/// stage or group is open (`13 M-01`).
pub(crate) fn apply_estate_cascade_output(
    output: xcr_state_transition::estate_cascade::EstateCascadeOutput,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
) -> io::Result<Vec<(Address, StealthAnnouncement)>> {
    let had_records = !output.records.is_empty();
    let records_before = ledger.record_count();
    let delta = apply_estate_cascade_output_staged(output, ledger)?;
    if ledger.engine().has_open_stage() {
        return Ok(delta.added);
    }
    let committed_to_live_wal = (!had_records || ledger.record_count() > records_before)
        && !ledger.engine().has_open_group();
    if committed_to_live_wal
        && let Some(dir) = data_dir
        && !delta.added.is_empty()
    {
        crate::append_stealth_announcements_batch(dir, &delta.added)?;
    }
    delta.apply_to_map(stealth_announcements);
    Ok(delta.added)
}

/// Pays `amount` of `owner`'s estate to the heirs of `policy`. An estate without a claim window
/// pays as it always has ([`distribute_amount_to_legacy_allocations`]). One with a window pays
/// each heir's share where only that heir can take it while the window is open, and after it
/// has closed pays only the heirs who claimed, pro rata (all heirs, if nobody did).
#[allow(clippy::too_many_arguments)]
pub fn pay_estate(
    tx_anchor: Hash32,
    owner: Address,
    policy: &LegacySplitPolicy,
    amount: Amount,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
) -> io::Result<Vec<(Address, StealthAnnouncement)>> {
    // `CR-17`: Promote cold-evicted estate owner and heir accounts before estate payout.
    if ledger.has_cold_evicted_accounts() {
        let mut cold: Vec<Address> = Vec::new();
        if !ledger.accounts.contains_key(&owner) {
            cold.push(owner);
        }
        for alloc in &policy.allocations {
            if !ledger.accounts.contains_key(&alloc.destination) {
                cold.push(alloc.destination);
            }
        }
        ledger.promote_cold_accounts(&cold)?;
    }
    let output = xcr_state_transition::estate_cascade::pay_estate_records(
        tx_anchor, owner, policy, amount, ledger,
    );
    apply_estate_cascade_output(output, ledger, stealth_announcements, data_dir)
}

/// Closes every heirs' claim window due at `epoch`: takes back what the estate paid each heir who
/// never claimed and pays it to those who did, pro rata to their shares. Run at every seal, after
/// the seal's operations, so a claim in the same seal counts.
pub fn close_due_estate_windows(
    chain: &ChainDomain,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    epoch: EpochId,
) -> io::Result<()> {
    // `CR-17`: Promote cold-evicted due estate-escrow owners and their heirs BEFORE
    // `close_due_estate_windows_records` inspects `ledger.accounts`.
    if ledger.has_cold_evicted_accounts() {
        let mut cold: Vec<Address> = Vec::new();
        for (&owner, escrow) in &ledger.estate_escrows {
            if !escrow.cascaded && escrow.window_closes_at() <= epoch.0 {
                if !ledger.accounts.contains_key(&owner) {
                    cold.push(owner);
                }
                if let Some(policy) = ledger
                    .legacy_states
                    .get(&owner)
                    .and_then(|s| s.policy.as_ref())
                {
                    for alloc in &policy.allocations {
                        if !ledger.accounts.contains_key(&alloc.destination) {
                            cold.push(alloc.destination);
                        }
                    }
                }
            }
        }
        ledger.promote_cold_accounts(&cold)?;
    }
    let output = xcr_state_transition::estate_cascade::close_due_estate_windows_records(
        chain, ledger, epoch,
    );
    apply_estate_cascade_output(output, ledger, stealth_announcements, data_dir)?;
    Ok(())
}
