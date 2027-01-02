// SPDX-License-Identifier: AGPL-3.0-only
//! Encrypted `wallet.xcr` & multi-profile wallet creation, 24-word / `RS(44,36)` recovery &
//! dry-run backup proof, compact `xcrsid1_...` stealth short codes, `@handle.xcr` auto-claim,
//! encrypted activity feed, `node.wallet` sweep, and miner reward-key binding.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

pub mod activity;
pub mod backup_verify;
pub mod ops;
pub mod passphrase;
pub mod policy_and_pairing;
pub mod profiles;
pub mod protocols;
pub mod session_service;
pub mod tui_features;
pub mod watch_only;

pub use activity::{
    ActivityLogStats, activity_history_count, activity_history_count_with_seed,
    activity_history_stats_with_seed, recent_activity_lines, recent_activity_lines_with_seed,
};
pub use backup_verify::{BackupVerification, verify_backup_dry_run};
pub use ops::{
    ACCOUNT_LATER, DEFAULT_TX_FEE, GuardianStatusSummary, MAINNET_ACCOUNT_NOTE, NewWallet,
    PassiveStealthScan, ReceiveInfo, SPONSOR_VOUCHER_PREFIX, SponsoredFeeVoucherWire,
    account_identity, account_identity_with_role, approve_handle_pin, authorize_stateless_guardian,
    balance_line, balance_line_passive, balance_line_passive_with_seed, balance_line_with_seed,
    consolidate_shielded_notes_batched, corroborate_handle_peers, create_profile_wallet,
    create_wallet, current_pay_to_summary, emergency_exit_pool_note, export_presigned_heartbeats,
    fetch_light_client_checkpoint, format_exact_xcr, guardian_status_summary,
    guardian_status_summary_with_seed, issue_fee_sponsorship_voucher, list_handle_pins,
    pay_this_wallet, pay_this_wallet_with_override, reannounce_stealth_output,
    reannounce_stealth_output_at, receive_address, receive_address_with_seed,
    register_escape_key_shake256, register_stateless_guardian, replace_escape_key,
    reset_active_stealth_cursor, restore_wallet, revive_retired_era_note,
    rotate_account_to_slh_dsa_256s, rotate_account_with_escape_key,
    scan_and_claim_passive_with_seed, scan_and_claim_stealth_with_options,
    scan_shielded_pool_bits_with_seed, scan_shielded_pool_with_options,
    send_compact_payment_for_account, send_payment, send_payment_with_choice,
    set_active_wallet_birthday_epoch, sponsored_register_account, sponsored_register_handle,
    stealth_address_v4, stealth_address_v4_with_seed, stealth_view_key_v4,
    submit_due_presigned_heartbeat, summarize_guardian_status, sweep_node_wallet,
    sync_account_binding, sync_light_client_checkpoint, sync_light_client_checkpoint_at,
    unlock_active_wallet, verify_fee_sponsorship_voucher, wallet_birthday_epoch,
    wallet_cancel_daily_limit, wallet_daily_limit_status, wallet_set_daily_limit,
    watch_and_mine_handle, watch_and_mine_target,
};
pub use passphrase::{
    MIN_PASSPHRASE_CHARS, PIN_REFUSED, ct_eq_secret_str, parse_pin, parse_unlock_secret,
};
pub use policy_and_pairing::{
    ApprovedDevicePairing, DevicePairingReceiver, approve_device_pairing_for_active_wallet,
    approve_device_pairing_full_seed_for_active_wallet, cancel_stuck_nonce,
    complete_device_pairing_into_profile, parse_reward_split_spec, send_batch_payment_csv,
    send_direct_stealth_payment, set_reward_split_policy,
};
pub use profiles::{
    DEFAULT_PROFILE, active_account_binding, active_account_binding_for_role,
    active_account_scheme, active_account_scheme_badge, active_account_scheme_for_role,
    active_handle_badge, active_handle_badge_for_role, active_profile_name, active_wallet_path,
    any_wallet_exists, format_signature_scheme, has_active_wallet, list_wallet_profiles,
    switch_wallet_profile,
};
pub use protocols::{
    HolderTallySummary, accept_swap_offer, build_holder_signal, cancel_swap_offer,
    fiat_escrow_buyer_sign, fiat_escrow_inspect, fiat_escrow_lock,
    fiat_escrow_lock_with_buyer_address, fiat_escrow_release, get_fee_market,
    get_locality_bridge_status, get_state_commitment, get_transport_locators, get_work_credit_rate,
    holder_tally, offline_accept, offline_list, offline_pay, offline_refresh, offline_relay_sign,
    offline_relay_submit, offline_set_aside, parse_emergency_exit_request_text,
    parse_revival_request_text, parse_tagged_pubkey_hex, post_swap_offer,
    resolve_mediator_pubkey_for_network, submit_holder_signal, submit_locality_bridge_commit,
};
pub use session_service::WalletSessionService;
pub use tui_features::{
    CenturyPlateExport, DuressSetupResult, ShieldedPoolOverview, VaultOverview, VaultPendingEntry,
    build_innocent_payment_with_seed, cancellable_send_fee_bits, configure_duress_pin,
    enrol_silent_sos_guardian, export_century_plate_with_seed, format_bits_exact,
    format_cancel_window, parse_cancel_window, remove_duress_pin_for_active_wallet,
    send_cancellable_with_session, shield_to_pool_with_seed, shielded_pool_overview_with_seed,
    shielded_private_spend_with_seed, unshield_from_pool_with_seed,
    vault_cancel_withdrawal_with_session, vault_deposit_with_session, vault_overview_with_seed,
    vault_queue_withdrawal_with_session,
};
pub use watch_only::{
    MAX_WATCH_HANDLE_BYTES, WATCH_ONLY_CHECKSUM_DOMAIN, WATCH_ONLY_FILE_MAGIC,
    WATCH_ONLY_URI_PREFIX, WATCH_ONLY_URI_VERSION, WatchOnlyDescriptor, WatchOnlyProofSummary,
    export_active_watch_descriptor, export_watch_only_tax_csv,
    export_watch_only_tax_csv_with_options, import_watch_only_profile,
    is_active_profile_watch_only, is_profile_watch_only, watch_only_audit_lines,
    watch_only_audit_lines_with_options, watch_only_proof_summary_with_options,
};
pub use xcr_console_sys::sanitize_terminal_text;
pub use xcr_crypto::SignatureScheme;
pub use xcr_sdk::{
    MobileLightClient, RotatedAccountBinding, SlotRole, StealthMetaAddressV4, StealthViewKeyV4,
    ZeroizingSeed,
};
pub use xcr_wallet::daily_limit::{
    DAILY_LIMIT_COOLDOWN_SECS, DailyLimitPolicy, PendingDailyLimit, format_cooldown_remaining,
    format_daily_limit, format_utc_timestamp, is_unlimited_daily_limit, parse_daily_limit_spec,
};
pub use xcr_wallet::guardian::{
    GUARDIAN_LOW_SIGNATURES_WARNING, GuardianStatus, STATELESS_GUARDIAN_UNLIMITED_SIGNATURES,
};
pub use xcr_wallet::node_rpc::RecursiveCheckpointReply;
pub use xcr_wallet::pq_wallet::{
    ConsolidationBatchReport, EmergencyPoolExitRequest, EraMigrationRevivalRequest, PoolScanOptions,
};
pub use xcr_wallet::stealth::StealthScanOptions;
