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
//! The node's ledger: the requests a node applies to the ledger.
//!
//! Accounts, contracts, the exchange, pools, the shielded pool, cancellable sends,
//! guardians, vaults and legacy, and the Bitcoin genesis unlock. The rules of each
//! request live in `xcr-request-handlers`. This crate writes the records. It does not open a socket
//! to another node.

pub mod account_ops;
pub mod amm_pools;
pub mod btc_genesis_fetch;
pub mod burn_receipts;
pub mod cancellable_sends;
pub mod contracts;
pub mod cosigner_cancel;
pub mod deposit_filter;
pub mod drops;
pub mod exchange;
pub mod family;
pub mod free_transfers;
pub mod genesis_unlock;
pub mod guardian;
pub mod held_payments;
pub mod inheritance;
pub mod oracle_feeds;
pub mod polls;
pub mod pq_pool;
pub mod restricted_keys;
pub mod vault;

pub use held_payments::refund_expired_held_payments;
#[cfg(test)]
pub use polls::execute_polls_rpc;
pub use polls::{execute_polls_rpc_at, execute_polls_rpc_with_rules};

/// [`execute_pools_rpc_with_rules`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
pub fn execute_pools_rpc(
    req: &xcr_net_link::NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
) -> std::io::Result<(xcr_net_link::NodeRpcResponse, bool)> {
    execute_pools_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

pub fn execute_pools_rpc_with_rules(
    chain: &xcr_types::ChainDomain,
    req: &xcr_net_link::NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &xcr_consensus::ProtocolRules,
) -> std::io::Result<(xcr_net_link::NodeRpcResponse, bool)> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    execute_pools_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

/// Runs an AMM pool, swap or oracle price-feed request at `now_unix`, or hands it to onboarding.
pub fn execute_pools_rpc_at(
    chain: &xcr_types::ChainDomain,
    req: &xcr_net_link::NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &xcr_consensus::ProtocolRules,
    now_unix: u64,
) -> std::io::Result<(xcr_net_link::NodeRpcResponse, bool)> {
    if let Some(res) = amm_pools::execute_amm_pools_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    if let Some(res) = oracle_feeds::execute_oracle_feeds_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    execute_onboarding_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

pub(crate) fn is_pools_request(req: &xcr_net_link::NodeRpcRequest) -> bool {
    amm_pools::is_amm_pool_request(req) || oracle_feeds::is_oracle_feed_request(req)
}

/// [`execute_onboarding_rpc_with_rules`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
pub fn execute_onboarding_rpc(
    req: &xcr_net_link::NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
) -> std::io::Result<(xcr_net_link::NodeRpcResponse, bool)> {
    execute_onboarding_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

pub fn execute_onboarding_rpc_with_rules(
    chain: &xcr_types::ChainDomain,
    req: &xcr_net_link::NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &xcr_consensus::ProtocolRules,
) -> std::io::Result<(xcr_net_link::NodeRpcResponse, bool)> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    execute_onboarding_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

/// Runs an onboarding request (`free_transfers`, `held_payments`, `drops`, `burn_receipts`,
/// `restricted_keys`) at `now_unix`, or hands anything else to the quantum-safe pool.
pub fn execute_onboarding_rpc_at(
    chain: &xcr_types::ChainDomain,
    req: &xcr_net_link::NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &xcr_consensus::ProtocolRules,
    now_unix: u64,
) -> std::io::Result<(xcr_net_link::NodeRpcResponse, bool)> {
    if let Some(res) = free_transfers::execute_free_transfers_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    if let Some(res) = held_payments::execute_held_payments_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    if let Some(res) =
        drops::execute_drops_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)?
    {
        return Ok(res);
    }
    if let Some(res) = burn_receipts::execute_burn_receipts_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    if let Some(res) = restricted_keys::execute_restricted_keys_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    Ok(
        pq_pool::execute_pq_pool_rpc(chain, req, ledger, unsettled_fee_bits, rules)?.unwrap_or((
            xcr_net_link::NodeRpcResponse::Error("unsupported contract RPC".to_owned()),
            false,
        )),
    )
}

pub(crate) fn is_onboarding_request(req: &xcr_net_link::NodeRpcRequest) -> bool {
    free_transfers::is_free_transfer_request(req)
        || held_payments::is_held_payment_request(req)
        || drops::is_drop_request(req)
        || burn_receipts::is_burn_receipt_request(req)
        || restricted_keys::is_restricted_key_request(req)
}

// xcr-rename: keep-begin (deprecated module shims; docs/NAMING_MIGRATION.md)
#[deprecated(since = "0.5.8", note = "renamed to `cosigner_cancel`")]
pub mod cancel_copilot {
    pub use crate::cosigner_cancel::*;
}

#[deprecated(since = "0.5.8", note = "renamed to `inheritance`")]
pub mod legacy {
    pub use crate::inheritance::*;
}

#[deprecated(
    since = "0.5.8",
    note = "split into `free_transfers`, `held_payments`, `drops`, `burn_receipts`, and `restricted_keys`"
)]
pub mod onboarding {
    #[cfg(test)]
    pub use crate::execute_onboarding_rpc;
    pub use crate::{
        execute_onboarding_rpc_at, execute_onboarding_rpc_with_rules, refund_expired_held_payments,
    };
}

#[deprecated(since = "0.5.8", note = "split into `amm_pools` and `oracle_feeds`")]
pub mod pools {
    pub use crate::amm_pools::*;
    #[cfg(test)]
    pub use crate::execute_pools_rpc;
    pub use crate::oracle_feeds::*;
    pub use crate::{execute_pools_rpc_at, execute_pools_rpc_with_rules};
}
// xcr-rename: keep-end

use std::fs;
use std::io::Write;
use std::path::Path;

#[cfg(test)]
use xcr_consensus::{NetworkProfile, ProtocolRules, RuleSchedule};
use xcr_crypto::STEALTH_KEM_CT_BYTES;
use xcr_storage::PersistentLedger;

/// A stealth output announcement: `(ephemeral_pub, view_tag, kem_ciphertext)`.
pub type StealthAnnouncement = ([u8; 32], u8, Vec<u8>);

/// On-disk announcement record: `one_time_address (32) ‖ ephemeral_pub (32) ‖ view_tag (1) ‖
/// ML-KEM-768 ciphertext (1,088)`.
pub const STEALTH_RECORD_BYTES: usize = 65 + STEALTH_KEM_CT_BYTES;

/// Hybrid stealth announcements. Earlier builds wrote a shorter record to a different file.
pub const STEALTH_OUTPUTS_FILE: &str = "stealth_outputs_v2.bin";

/// Canonical low-order Curve25519 u-coordinates `< 2^255 - 19` (`NODE-03`).
const X25519_LOW_ORDER_POINTS: [[u8; 32]; 5] = [
    [0u8; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // `p - 1` (`2^255 - 20`):
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // Order-8 points `< p`:
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
];

/// Validates that `ephemeral_pub` is a canonical (`< 2^255 - 19`), non-low-order Curve25519
/// u-coordinate and `kem_ciphertext` has exact `ML-KEM-768` ciphertext length (`NODE-03`).
pub fn is_valid_stealth_announcement(ephemeral_pub: &[u8; 32], kem_ciphertext: &[u8]) -> bool {
    if kem_ciphertext.len() != STEALTH_KEM_CT_BYTES {
        return false;
    }
    if (ephemeral_pub[31] & 0x80) != 0 {
        return false;
    }
    // Reject non-canonical encodings `>= 2^255 - 19` (`ed ff .. ff 7f`):
    if ephemeral_pub[31] == 0x7f
        && ephemeral_pub[1..31].iter().all(|&b| b == 0xff)
        && ephemeral_pub[0] >= 0xed
    {
        return false;
    }
    !X25519_LOW_ORDER_POINTS.contains(ephemeral_pub)
}

/// Appends one announcement to the node's stealth file without a synchronous `fdatasync`, so the
/// node event loop can coalesce disk flushes via [`sync_stealth_announcements_file`] (`NODE-03`).
pub fn append_stealth_announcement_nosync(
    data_dir: &Path,
    one_time_address: &xcr_types::Address,
    ephemeral_pub: &[u8; 32],
    view_tag: u8,
    kem_ciphertext: &[u8],
) {
    if !is_valid_stealth_announcement(ephemeral_pub, kem_ciphertext) {
        return;
    }
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let mut buf = Vec::with_capacity(STEALTH_RECORD_BYTES);
        buf.extend_from_slice(one_time_address.as_bytes());
        buf.extend_from_slice(ephemeral_pub);
        buf.push(view_tag);
        buf.extend_from_slice(kem_ciphertext);
        let _ = f.write_all(&buf);
    }
}

/// Flushes pending OS page-cache writes on `stealth_outputs_v2.bin` to stable storage (`NODE-03`).
pub fn sync_stealth_announcements_file(data_dir: &Path) {
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
        let _ = f.sync_data();
    }
}

/// Appends one announcement to the node's stealth file and syncs it.
pub fn append_stealth_announcement(
    data_dir: &Path,
    one_time_address: &xcr_types::Address,
    ephemeral_pub: &[u8; 32],
    view_tag: u8,
    kem_ciphertext: &[u8],
) {
    if !is_valid_stealth_announcement(ephemeral_pub, kem_ciphertext) {
        return;
    }
    append_stealth_announcement_nosync(
        data_dir,
        one_time_address,
        ephemeral_pub,
        view_tag,
        kem_ciphertext,
    );
    sync_stealth_announcements_file(data_dir);
}

/// How a fee is split when it is charged: one rule for every handler, kept with the sealed
/// operations (`xcr_request_handlers::charge_split`).
pub use xcr_request_handlers::charge_split;

/// Counts a fee that a ledger record has just charged, split by [`charge_split`]. The record
/// burned the fee's burned share (its `fee_burned`, zero where the seal takes the burn); the
/// rest waits here until the epoch's seal settles it (`xcr_net_operator::seal::seal_outcome`). Every
/// fee a handler charges goes through here, so the seal settles exactly what the fees left
/// unburned and supply is conserved to the bit.
pub fn add_unsettled_fee(unsettled_fee_bits: &mut i64, split: &xcr_types::FeeSplit) {
    *unsettled_fee_bits = unsettled_fee_bits.saturating_add(split.unburned().bits() as i64);
}

/// Everything a node accounts for: the money in the ledger (Accounts, stealth outputs, money
/// locked in contracts, archived Accounts), every burned bit and the fees waiting for the seal.
/// An operation moves money among these and never changes their sum: a fee leaves an Account and
/// becomes part burned, part unsettled, to the bit.
fn conserved_bits(ledger: &PersistentLedger, unsettled_fee_bits: i64) -> u128 {
    ledger.total_live_accounted_bits()
        + ledger.total_burned.bits() as u128
        + unsettled_fee_bits.max(0) as u128
}

/// Runs the contract operation `op`, and makes sure the fees it charged are counted only if
/// it wrote something: a handler counts its fee before it appends its first record, so an
/// operation the ledger refused whole (a dry run's stop, an Account over its daily limit, a
/// spender its seal did not reserve) has its fee taken back here. In debug builds (every test)
/// it then checks that the operation conserved [`conserved_bits`] to the bit, so every
/// fee-charging operation every test runs is a conservation test.
pub fn conserving<T>(
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    op: impl FnOnce(&mut PersistentLedger, &mut i64) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let fees_before = *unsettled_fee_bits;
    let records_before = ledger.record_count();
    let before = conserved_bits(ledger, fees_before);
    let out = op(ledger, unsettled_fee_bits);
    if out.is_err() && ledger.record_count() == records_before {
        *unsettled_fee_bits = fees_before;
    }
    debug_assert_eq!(
        conserved_bits(ledger, *unsettled_fee_bits),
        before,
        "an operation created or destroyed money"
    );
    out
}

/// The local devnet's genesis rules, which unit tests run contract handlers under.
#[cfg(test)]
pub(crate) fn test_genesis_rules() -> ProtocolRules {
    *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(xcr_types::EpochId(0))
}

/// The network unit tests sign for: the local devnet's.
#[cfg(test)]
pub(crate) fn test_chain() -> xcr_types::ChainDomain {
    NetworkProfile::LocalDevnet.chain_domain()
}
