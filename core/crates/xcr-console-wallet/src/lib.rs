// SPDX-License-Identifier: Apache-2.0
//! Encrypted `wallet.xcr` & multi-profile wallet creation, 24-word / `RS(44,36)` recovery &
//! dry-run backup proof, compact `xcrsid1_...` stealth short codes, `@handle.xcr` auto-claim,
//! encrypted activity feed, `node.wallet` sweep, and miner reward-key binding.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`).

pub mod activity;
pub mod backup_verify;
pub mod ops;
pub mod passphrase;
pub mod policy_and_pairing;
pub mod profiles;
mod rpc_fast;
pub mod watch_only;

pub use activity::{recent_activity_lines, recent_activity_lines_with_seed};
pub use backup_verify::{BackupVerification, verify_backup_dry_run};
pub use ops::{
    ACCOUNT_LATER, DEFAULT_TX_FEE, MAINNET_ACCOUNT_NOTE, NewWallet, PassiveStealthScan,
    ReceiveInfo, account_identity, account_identity_with_role, balance_line, balance_line_passive,
    balance_line_passive_with_seed, balance_line_with_seed, create_profile_wallet, create_wallet,
    pay_this_wallet, pay_this_wallet_with_override, receive_address, receive_address_with_seed,
    restore_wallet, scan_and_claim_passive_with_seed, send_payment, sweep_node_wallet,
    unlock_active_wallet, watch_and_mine_handle,
};
pub use passphrase::{MIN_PASSPHRASE_CHARS, PIN_REFUSED, parse_pin, parse_unlock_secret};
pub use policy_and_pairing::{
    approve_device_pairing_for_active_wallet, cancel_stuck_nonce,
    complete_device_pairing_into_profile, parse_reward_split_spec, send_batch_payment_csv,
    send_direct_stealth_payment, set_reward_split_policy,
};
pub use profiles::{
    DEFAULT_PROFILE, active_handle_badge, active_handle_badge_for_role, active_profile_name,
    active_wallet_path, has_active_wallet, list_wallet_profiles, switch_wallet_profile,
};
pub use watch_only::{
    MAX_WATCH_HANDLE_BYTES, WATCH_ONLY_CHECKSUM_DOMAIN, WATCH_ONLY_FILE_MAGIC,
    WATCH_ONLY_URI_PREFIX, WATCH_ONLY_URI_VERSION, WatchOnlyDescriptor,
    export_active_watch_descriptor, export_watch_only_tax_csv, import_watch_only_profile,
    is_active_profile_watch_only, is_profile_watch_only, watch_only_audit_lines,
};
pub use xcr_console_sys::sanitize_terminal_text;
pub use xcr_sdk::{SlotRole, ZeroizingSeed};
