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

//! Self-Custody `Account & Vault` Wallet SDK (`xcr-sdk`).
//!
//! Unifies `Spending Account` instant payments, X25519 Stealth Addresses, opt-in encrypted
//! ISO-20022 invoices, and wrench-attack-resistant `Savings Vault` controls. The zero-knowledge
//! Proof of Innocence for shielded-pool payments is `xcr_stark_circuits::association_set_proof`, which the
//! wallet library (`xcr-wallet`, `pq_wallet`) attaches and verifies.
//!
//! **Licence:** `Apache-2.0`. Brand and ticker marks remain governed by `TRADEMARK.md`.
//! See `LICENSE`, `LICENSING.md`, and `TRADEMARK.md` at the repository root.

pub mod address_check;
pub mod bolt11_swap;
pub mod bundle_plans;
pub mod cash_links;
pub mod cold_sign;
pub mod deeds;
pub mod device_pairing;
pub mod duress_policy;
pub mod endorsements;
pub mod estate_seal;
pub mod family_accounts;
pub mod group_tabs;
pub mod guardian_keys;
pub mod handles;
pub mod history;
pub mod http_client;
pub mod key_rotation;
pub mod keystore_legacy;
pub mod keystore_v6;
pub mod light_client;
pub mod merchant_checkout;
pub mod mnemonic;
pub mod multipart_qr;
pub mod multisig;
pub mod ownership;
pub mod payment_plans;
pub mod payment_receipts;
pub mod payment_uri;
pub mod presigned_transfers;
pub mod qr;
pub mod recipient;
pub mod recipient_shield;
pub mod reed_solomon_backup;
pub mod reserves;
pub mod restricted_keys;
pub mod seed_version;
pub mod shamir;
pub mod silent_sos;
pub mod subscription_schedules;
pub mod subscriptions;
pub mod vault_ledger;
pub mod wallet_keys;
pub mod wallet_notebook;
pub mod watch_only;
pub mod wots_leaf_store;

pub use xcr_codec::hex;
pub use xcr_contracts::{
    account_registration, amm_pools, atomic_swap_offers, bundles, burn_receipts, cancellable_sends,
    cheques, cosigner_cancel, credscript, deposit_filter, drops, fee_sponsorship, fiat_indexed_pay,
    free_transfers, group_pledges, held_payments, htlc, inheritance, lanes, metered_cheques,
    milestone_pledges, offline_allowance, oracle_feeds, order_book, paychan, polls,
    recurring_mandates, session_keys, smart_order_router, token_payments, tokens, vault,
};
pub use xcr_release::{desktop_update, node_update};
pub use xcr_secrets::admin_cookie;

/// Release authority, replacement policies, and signed download archive manifests.
pub mod release_authority {
    pub use xcr_release::archive_manifest::*;
    pub use xcr_release::release_authority::*;
    pub use xcr_release::release_succession::*;
}

mod release_probe;
pub use release_probe::release_probe;

pub use account_registration::{
    account_registration_digest, sign_account_registration, sign_account_registration_with_key,
    verify_account_registration,
};
pub use address_check::{
    CHECK_WORDS, KnownRecipient, RecipientCheck, canonical_address, check_recipient, check_words,
    check_words_match,
};
pub use admin_cookie::{
    ADMIN_COOKIE_ENV, ADMIN_COOKIE_FILE, load_or_create_admin_token, read_admin_token,
    register_local_admin_token, resolve_admin_token_for_node, set_explicit_admin_cookie_path,
};
pub use amm_pools::{
    CANONICAL_POOL_FEE_TIERS_BPS, POOL_FEE_TIER_STABLE_BPS, POOL_FEE_TIER_STANDARD_BPS,
    POOL_FEE_TIER_VOLATILE_BPS, is_canonical_pool_fee_tier, isqrt_u128, pool_key_for_tier,
    pool_liquidity_digest, pool_matching_units, pool_swap_out, pool_swap_out_with_fee_bps,
    resolve_base_asset_and_tier, sign_pool_liquidity, verify_pool_sig,
};
pub use atomic_swap_offers::{
    AtomicSwapOffer, EVM_SWAP_CONTRACT_AUDITED, EVM_SWAPS_CLOSED_ON_MAINNET,
    counter_asset_is_script_htlc, swap_offer_open_on_mainnet,
};
pub use bolt11_swap::{Bolt11Invoice, bech32_decode, bech32_encode, build_bitcoin_p2wsh_htlc};
pub use bundle_plans::{
    BUNDLE_ALL_OR_NOTHING_NOTE, BundleProblem, BundleStep, DraftToken, MAX_BUNDLE_STEPS, StepKind,
    bundle_review_lines, buy_price_limit, check_bundle, draft_step, sell_price_limit,
};
pub use bundles::{
    BundleOp, SignedBundle, bundle_digest, decode_bundle_ops, encode_bundle_ops, sign_bundle,
    verify_bundle_sig,
};
pub use burn_receipts::{
    BURN_RECEIPT_PREFIX, BurnReceipt, burn_receipt_digest, burn_receipt_signing_digest,
    sign_burn_receipt, sign_burn_receipt_with_fee,
};
pub use cash_links::{
    CASH_LINK_DEFAULT_EXPIRY_SECS, CASH_LINK_DEFAULT_HOST, CASH_LINK_DEFAULT_KDF_ROUNDS,
    CASH_LINK_KDF_MEMORY_KIB, CASH_LINK_MAX_KDF_ROUNDS, CASH_LINK_MAX_PIN_BYTES,
    CASH_LINK_MIN_PIN_CHARS, CASH_LINK_PREFIX, CASH_LINK_SWEEP_EXPIRY, CASH_LINK_URL_PATH,
    CASH_LINK_VERSION, CashLink, CashLinkError, SignedCashLink, SignedCashLinkClaim,
    SignedCashLinkSweep, cash_link_address, derive_cash_link_seed, normalize_cash_link_pin,
    sign_cash_link_claim, sign_cash_link_create, sign_cash_link_sweep,
};
pub use cheques::{
    CHECK_STATUS_CANCELLED, CHECK_STATUS_CASHED, CHECK_STATUS_OPEN, DigitalCheque,
    check_cancel_digest, check_cash_digest, cheque_cancelled_marker, cheque_status,
    sign_check_cancel, sign_check_cash,
};
pub use cold_sign::{
    ColdClaim, ColdClaimReplyCollector, ColdClaimReplyProgress, ColdClaimRequest,
    ColdPaymentOutput, ColdReplyCollector, ColdReplyProgress, ColdRequestCollector,
    ColdRequestProgress, ColdReview, ColdReviewRecipient, ColdSignError, ColdSignRequest,
    ColdSignature, ColdTransferRequest, MAX_COLD_CLAIMS, RECIPIENT_NOT_CHECKED, SignedColdClaims,
    SignedColdTransfer, UnsignedColdTransfer, VIEW_KEY_PREFIX, VerifiedColdClaim, cold_memo,
    derive_cold_payment_output, require_quantum_safe_account, view_key_from_uri, view_key_to_uri,
};
pub use credscript::{
    CredEvalContext, CredOp, CredScript, CredWitnessItem, decode_witness_stack,
    encode_witness_stack, script_vault_lock_digest, script_vault_spend_digest,
    sign_script_vault_lock,
};
pub use deeds::{
    DEED_ISSUED, DEED_RECEIVED, DEED_SENT, deed_content_hash, deed_issue_digest,
    deed_transfer_digest, journal_entries_for, journal_note_held, journal_record, sign_deed_issue,
    sign_deed_transfer, verify_deed_sig,
};
pub use deposit_filter::{deposit_filter_digest, sign_deposit_filter, verify_shield_sig};
pub use desktop_update::{
    DesktopUpdateManifest, ReleaseProtocol, UPDATE_MANIFEST_FORMAT, decode_hex_32, decode_hex_64,
    derive_hybrid_release_keypair, derive_release_signing_keypair,
};
pub use device_pairing::{
    DevicePairingReceiver, MAX_PAIRING_HANDLE_HINT_BYTES, PAIRING_BUNDLE_PREFIX,
    PAIRING_REQUEST_PREFIX, PAIRING_WORD_COUNT, approve_device_pairing,
    derive_pairing_verification_words, verify_pairing_words_ct,
};
pub use drops::{
    SignedDrop, SignedDropClaim, decode_drop_uri, drop_claim_digest, drop_claim_key_root,
    drop_claim_key_root_of_secret, drop_claim_keypair, drop_create_digest, drop_reclaim_digest,
    encode_drop_uri, sign_drop_claim, sign_drop_create, sign_drop_reclaim, verify_drop_claim,
};
pub use duress_policy::{
    DuressError, MIN_DURESS_PIN_LEN, clear_decoy, open_and_pair, reseal_slot, set_decoy,
};
pub use endorsements::{
    ENDORSEMENT_ISSUED, ENDORSEMENT_PROOF_PREFIX, EndorsementProof, EndorsementVerdict,
    MAX_CLAIM_BYTES, check_endorsement_proof, compute_claim_commitment, endorsement_issue_digest,
    endorsement_revoke_digest, sign_endorsement_issue, sign_endorsement_revoke,
    verify_endorsement_sig,
};
pub use estate_seal::{
    ESTATE_CARD_PREFIX, ESTATE_CARD_VERSION, EstateCard, EstateKit, EstateSealError,
    MAX_ESTATE_KEY_BYTES, MAX_ESTATE_LETTER_BYTES, combine_estate_cards, read_estate_cards,
    split_estate_kit,
};
pub use fee_sponsorship::{covered_fee_digest, sign_covered_fee};
pub use fiat_indexed_pay::{local_currency_pay_digest, sign_local_currency_payment};
pub use free_transfers::{
    FREE_TRANSFER_MIN_BALANCE_BITS, FREE_TRANSFERS_PER_DAY, free_transfer_digest,
    sign_free_transfer, verify_free_transfer_sig,
};
pub use group_pledges::{
    group_pledge_create_digest, group_pledge_join_digest, sign_group_pledge_create,
    sign_group_pledge_join,
};
pub use group_tabs::{
    Balance, BundleTerms, Countersignature, EXACT_SETTLEMENT_MAX_MEMBERS, Expense, ExpenseKind,
    ExpenseSignature, GROUP_EXPENSE_PREFIX, GROUP_INVITE_PREFIX, GROUP_SIGNATURE_PREFIX, Group,
    GroupMember, GroupTab, GroupTabBook, MAX_EXPENSE_MEMO_BYTES, MAX_GROUP_ENTRIES,
    MAX_GROUP_MEMBERS, Recorded, SettlementBundle, SettlementMethod, SettlementPlan,
    SettlementTransfer, SignedExpense, Split, TabError, TabLedger, settle_balances,
    settlement_bundles, sign_expense,
};
pub use guardian_keys::StatelessGuardianKey;
pub use handles::{
    DEFAULT_HANDLE_GRACE_EPOCHS, DEFAULT_HANDLE_LEASE_EPOCHS, LocalHandleBook,
    SignedHandleRegistration, SignedHandleRelease, format_well_known_pay_json, format_xcr_handle,
    handle_register_digest, handle_release_digest, handle_transfer_digest, normalize_xcr_handle,
    registration_fee_for_handle, resolve_remote_handle, resolve_remote_handle_for_network,
    sign_handle_register, sign_handle_release, sign_handle_transfer, verify_handle_sig,
};
pub use held_payments::{
    held_payment_claim_digest, held_payment_create_digest, sign_held_payment_claim,
    sign_held_payment_create, verify_gift_or_burn_sig,
};
pub use hex::{
    hex_decode, hex_decode_array, hex_decode_into, hex_encode, hex_encode_into,
    hex_encode_percent_upper, hex_nibble,
};
pub use history::{
    AccountBook, ActivityEntry, EncryptedActivityLog, KIND_FEE_OR_OTHER, KIND_MOVED_IN,
    KIND_MOVED_OUT, KIND_RECEIVED, KIND_SENT, KIND_TO_PRIVATE, MAX_HISTORY_ENTRIES,
    current_utc_year, format_utc_minute, kind_for_private_payment, tax_csv, utc_date_string,
};
pub use htlc::{
    generate_htlc_secret, htlc_lock_signing_digest, sign_htlc_lock, verify_htlc_preimage,
};
pub use inheritance::{
    DEFAULT_LEGACY_GRACE_EPOCHS, DEFAULT_LEGACY_INACTIVITY_EPOCHS, HEARTBEAT_FUTURE_SLACK_EPOCHS,
    HEARTBEAT_PAST_WINDOW_EPOCHS, MAX_LEGACY_NOTE_TEXT_BYTES, MAX_PRESIGNED_HEARTBEAT_BATCH,
    PreSignedHeartbeat, build_direct_legacy_allocation, build_presigned_heartbeat_batch,
    build_stealth_legacy_allocation, heartbeat_ping_digest, heir_escrow_claim_id,
    legacy_cancel_claim_digest, legacy_set_policy_digest, legacy_status_query_digest,
    open_legacy_note_512, policy_commitment_hash, scan_finalized_legacy_allocation,
    seal_legacy_note_512, sign_legacy_owner,
};
pub use keystore_legacy::{
    ENCRYPTED_WALLET_LEN, ENCRYPTED_WALLET_MAGIC, LEGACY_PAIRED_WALLET_LEN,
    PAIRED_HARDENED_WALLET_MAGIC, PAIRED_WALLET_MAGIC, PLAIN_WALLET_MAGIC, derive_passphrase_kek,
    encrypt_wallet_seed, is_one_slot_wallet_bytes, seal_legacy_xcrenc01, seal_legacy_xcrenc03,
};
pub use keystore_v6::{
    KEYSTORE_KDF, KeystoreError, ONE_SLOT_WALLET_LEN, ONE_SLOT_WALLET_MAGIC, OpenedWallet,
    PAIRED_ARGON2_WALLET_MAGIC, PAIRED_WALLET_LEN, SlotRole, ZeroizingPassphrase, ZeroizingSeed,
    is_encrypted_wallet_bytes, is_paired_wallet_bytes, is_wallet_file_bytes,
    keystore_needs_upgrade, newer_wallet_format, open_any_wallet, open_paired_wallet,
    open_wallet_bytes, seal_keystore, seal_paired_wallet,
};
pub use lanes::{
    LaneAdvanceError, LanePayTimeError, MAX_LANE_ADVANCE_SEQ, MAX_LANE_ID, check_lane_advance,
    check_lane_pay_not_before, lane_advance_digest, next_lane_seq, parallel_lane_pay_digest,
    parallel_lane_pay_v2_digest, sign_lane_advance, sign_parallel_lane_pay,
    sign_parallel_lane_pay_v2, verify_lane_sig,
};
pub use light_client::{LightClientError, MobileLightClient};
pub use metered_cheques::{
    MeterReading, MeteredCash, MeteredCheque, MeteredChequeError, check_metered_cancel,
    check_metered_cash, meter_keypair, meter_reading_digest, metered_cancel_digest,
    metered_cash_digest, sign_metered_cancel, sign_metered_cash,
};
pub use milestone_pledges::{
    MAX_PLEDGE_BACKERS, MAX_TRANCHE_HORIZON_SECS, MAX_TRANCHES, MIN_TRANCHES, MilestoneError,
    Tranche, group_pledge_veto_digest, group_pledge_veto_withdraw_digest,
    milestone_pledge_create_digest, pro_rata_refund, sign_group_pledge_veto,
    sign_milestone_pledge_create, tranche_amounts, validate_schedule, veto_passes,
};
pub use mnemonic::{
    MnemonicError, decode_mnemonic_24, encode_mnemonic_24, format_backup_card_24, lookup_word,
    word_at,
};
pub use multisig::{
    MultisigShare, multisig_combine_cold_transfer, multisig_sign_cold_request,
    multisig_sign_cold_transfer, policy_from_uri, policy_to_uri,
};
pub use node_update::{
    BinaryChunkTree, CanaryWave, ComputeAttestedRelease, FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
    MAX_NODE_RELEASE_BINARY_BYTES, MAX_NODE_RELEASE_MANIFEST_BYTES, NODE_RELEASE_CHUNK_BYTES,
    NODE_RELEASE_MANIFEST_FORMAT, NodeBinaryArtifact, NodeReleaseManifest, PlatformTarget,
    REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS, ReproducibleBuildAttestation, chunk_leaf_hash,
    verify_binary_chunk, verify_release_authority_at_epoch,
};
pub use oracle_feeds::{
    compute_trimmed_median_micros, fiat_cents_to_xcr, is_valid_feed_id, price_report_digest,
    sign_price_report, verify_price_sig,
};
pub use order_book::{LimitOrder, order_cancel_digest, sign_order_cancel};
pub use ownership::{
    OWNERSHIP_PROOF_PREFIX, OwnershipError, VerifiedOwnership, prove_account_ownership,
    prove_ownership, read_ownership_proof, verify_ownership,
};
pub use paychan::{
    ChannelCloseError, ChannelCloseProof, PAYCHAN_RECLAIM_GRACE_SECS, PICO_PER_BIT, PayChanVoucher,
    SubBitPayChanVoucher, paychan_open_signing_digest, paychan_reclaim_digest,
    paychan_reclaim_opens_at, paychan_subbit_tick_digest, paychan_tick_digest, sign_paychan_open,
    sign_paychan_reclaim, verify_paychan_reclaim,
};
pub use payment_plans::{
    CONVERTING_LIMITS_NOTE, ConvertingQuote, ask_cost, ask_fill_for_budget, bid_fill, bid_proceeds,
    quote_converting_payment, ratio_text, units_to_raise,
};
pub use payment_uri::{
    BearerVoucher, PaymentRequestUri, parse_decimal_xcr, url_decode, url_encode,
};
pub use polls::{
    check_poll_parameter, poll_create_digest, poll_delegate_digest, poll_vote_digest,
    sign_poll_create, sign_poll_delegate, sign_poll_vote, verify_gov_sig,
};
pub use presigned_transfers::{
    PresignedTransfer, PresignedTransferV2, SignedPresignedTransfer, SignedPresignedTransferV2,
};
pub use qr::{MAX_QR_PAYLOAD_BYTES, QrCode, QrError};
pub use recipient::{
    HandleLookup, ParsedRecipient, Recipient, RecipientError, ResolveError, StealthTarget,
    parse_recipient, resolve_stealth_target, resolve_stealth_target_for_network,
};
pub use recipient_shield::{
    ChangeOutcome, CoPilot, CoPilotBook, CoPilotMemo, DEFAULT_SHIELD_THRESHOLD_BITS,
    DEFAULT_SHIELD_WINDOW_SECS, InstantReason, KnownParty, ReceivedNote, ShieldDecision,
    ShieldPolicy, ShieldReason, ShieldedSend, ShieldedSendNote, UndoCode, Ward, clamp_window,
    network_window_limits, undo_token,
};
pub use recurring_mandates::{
    MANDATE_DEPOSIT_BOND_BITS, MAX_MANDATE_PERIOD_SECS, MAX_MANDATE_UNDO_WINDOW_SECS,
    MIN_MANDATE_PERIOD_SECS, RecurringMandateTerms, create_mandate_digest, pull_mandate_digest,
    sign_create_mandate, sign_pull_mandate, sign_undo_or_cancel_mandate,
    undo_or_cancel_mandate_digest, verify_mandate_sig, verify_mandate_sig_in,
};
pub use reed_solomon_backup::{
    CENTURY_BACKUP_DATA_GROUPS, CENTURY_BACKUP_PARITY_GROUPS, CENTURY_BACKUP_TOTAL_GROUPS,
    CENTURY_BACKUP_URI_PREFIX, CenturyBackupError, encode_century_backup_uri,
    encode_century_rs_codeword, format_century_backup_plate, recover_century_backup,
};
pub use release_authority::{
    ARCHIVE_MANIFEST_FORMAT, ArchiveCheckError, ArchiveExpectation, MAX_RELEASE_ARCHIVES,
    MAX_RELEASE_POLICY_THRESHOLD, OFFICIAL_RELEASE_AUTHORITY_KEY_HEX,
    OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX, RELEASE_POLICY_ROTATION_FORMAT, ReleaseArchive,
    ReleaseArchiveManifest, ReleaseAuthority, ReleaseAuthorityChain, ReleasePolicyRotation,
    release_approval_threshold, release_group_change_threshold,
};
pub use restricted_keys::{
    KEY_ROLE_POLL_ONLY, KEY_ROLE_REVOKE, KEY_ROLE_TRADE_ONLY, TRADE_KEY_DAY_SECS, TradeKeyBand,
    TradeKeyBandError, TradeKeyBindError, TradeKeyOrderError, TradeKeyUsage, check_trade_key_order,
    check_trade_key_order_with_caps, restricted_key_bind_digest, restricted_key_signing_digest,
    restricted_key_use_digest, sign_restricted_key_bind, sign_restricted_key_bind_with_fee,
    sign_restricted_key_use, sign_restricted_key_use_with_fee, sign_trade_key_bind,
    trade_key_bind_digest, verify_restricted_key_sig, verify_trade_key_bind,
};
pub use seed_version::{
    MOVE_TO_NEW_WALLET_MEMO, SEED_MARK, is_current_seed, keystore_leaks_seed, new_master_seed,
};
pub use session_keys::{
    LimitedKeyGrant, limited_key_revoke_digest, limited_key_spend_digest, sign_limited_key_revoke,
};
pub use shamir::{ShamirError, ShamirShare, combine_secret_shamir, split_secret_shamir};
pub use silent_sos::{
    AlertState, CancelTicket, DEFAULT_SOS_TICKETS, GuardianBook, GuardianPack, KitOpenError,
    MAX_SOS_GUARDIANS, MAX_SOS_TICKETS, SOS_KIT_FILE_LEN, SOS_MEMO_CHARS, SOS_PACK_PREFIX,
    SosAlert, SosError, SosGuardian, SosKit, SosMessage, SosReason, SosVerdict, Ward as SosWard,
    looks_like_sos_memo, sos_courier_seed, sos_cover_bytes, sos_vault_tag,
};
pub use smart_order_router::{
    BestPriceQuote, BookLevel, SwapVenue, best_price_swap_digest, quote_best_price_swap,
    reference_mid_price, sign_best_price_swap,
};
pub use subscription_schedules::{
    MAX_SCHEDULE_PAYMENTS, SubscriptionSchedule, SubscriptionTerms, format_pay_button_json,
    presign_subscription_schedule, verify_subscription_schedule,
};
pub use subscriptions::{SubscriptionBook, SubscriptionMandate};
pub use token_payments::{
    converting_payment_digest, sign_converting_payment, sign_token_fee_transfer,
    token_fee_transfer_digest,
};
pub use tokens::{TokenIssue, sign_token_send, token_send_digest};
pub use vault::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, sign_guardian_cancel, sign_vault_owner, vault_deposit_digest,
    vault_emergency_cancel_digest, vault_queue_withdrawal_digest, verify_guardian_sig,
    verify_owner_sig,
};
pub use vault_ledger::{
    VAULT_LEDGER_FILE, VAULT_LEDGER_PLAIN_LEN, VAULT_LEDGER_SEALED_LEN, VaultLedgerRead,
    apply_vault_ledger, format_vault_ledger, open_vault_ledger, seal_vault_ledger,
};
pub use wallet_keys::{
    ACCOUNT_KEY_TAG, ACCOUNT_SCHEME, NETWORK_SEED_TAG, PQ_GUARDIAN_TAG, STEALTH_KEY_TAG,
    UnlockedSeed, account_keypair, account_secret, legacy_account_keypair, network_seed,
    random_salt16, sign_fast_transfer, sign_self_contained, stealth_keypair, stealth_view_key,
    verify_address_sig,
};
pub use wallet_notebook::{
    AlertSettings, Contact, Envelope, LimitStatus, PaidTo, Spend, WalletNotebook, month_of,
};
pub use watch_only::{
    AnnouncedStealthRecord, MAX_WATCH_HANDLE_BYTES, WATCH_ONLY_CHECKSUM_TAG, WATCH_ONLY_FILE_MAGIC,
    WATCH_ONLY_URI_PREFIX, WATCH_ONLY_URI_VERSION, WatchOnlyDescriptor, WatchedStealthReceipt,
};
pub use wots_leaf_store::FileLeafStore;
pub use xcr_crypto::{
    OneTimeLeafStore, OneTimeSignError, WOTS_MAX_SIGNATURES, format_node_address,
    format_payable_address, format_private_address, format_shielded_address, is_node_address_text,
    parse_node_address, parse_payable_address,
};
/// A miner's signal for a reproducible build, which releases need once the release keys retire
/// (`docs/UPGRADES.md` §11).
pub use xcr_release::{RELEASE_SIGNAL_FORMAT, ReleaseBuildSignal};
/// Versioned key-file headers: refusing a newer version, migrating an older one with a backup.
pub use xcr_secrets::key_file;
/// Files and folders only the current OS user can open (owner-only on Unix and Windows), for
/// any secret a program keeps in a file.
pub use xcr_secrets::owner_only;
pub use xcr_secrets::{
    wipe_bytes, wipe_slice, wipe_vec, zeroize_bytes, zeroize_slice, zeroize_vec,
};

use std::sync::OnceLock;

use xcr_bulletproofs::{BlindedCommitment, EncryptedIso20022Receipt, Iso20022Memo};
use xcr_crypto::{
    Keypair, PublicKey, Signature, SignatureScheme, StealthKeypair, StealthMetaAddress,
    StealthOutput, derive_stealth_output_with_memo_key, domain_hash,
};
use xcr_primitives::{
    AccountError, AccountState, Address, Amount, ChainDomain, CredchipStatus, Hash32, Transaction,
    TransactionKind, VaultState,
};

/// Bundle returned when building a private or regulated-commerce 1-RTT payment.
///
/// A public fast-path payment carries no Proof of Innocence: its funds come from a public
/// Account, not from shielded notes, so there is no note whose clean origin a proof could be bound
/// to. Proofs of Innocence are for shielded-pool payments (`xcr_stark_circuits::association_set_proof`).
#[derive(Clone, Debug)]
pub struct PreparedPayment {
    pub transaction: Transaction,
    pub stealth_output: StealthOutput,
    pub commitment: BlindedCommitment,
    pub encrypted_receipt: Option<EncryptedIso20022Receipt>,
}

/// Sovereign `Account & Vault` client wallet.
pub struct CreditWallet {
    account_signer: Keypair,
    pq_seed: ZeroizingSeed,
    eph_hedge_key: ZeroizingSeed,
    pq_guardian_signer: OnceLock<Keypair>,
    stealth: StealthKeypair,
    pub account: AccountState,
    pub vault: VaultState,
    tx_counter: u64,
}

impl CreditWallet {
    /// Initializes a sovereign `Account & Vault` wallet from a 256-bit master seed.
    pub fn from_master_seed(
        mut master_seed: [u8; 32],
        initial_account: Amount,
        daily_tap_limit: Amount,
        initial_vault: Amount,
        vault_timelock_ms: u64,
    ) -> Self {
        let pq_seed =
            ZeroizingSeed::new(domain_hash(crate::wallet_keys::PQ_GUARDIAN_TAG, &[&master_seed]).0);
        let eph_hedge_key =
            ZeroizingSeed::new(domain_hash("XCR.WALLET.EPH_HEDGE.V1", &[&master_seed]).0);

        let account_signer = crate::wallet_keys::account_keypair(&master_seed);
        let pq_kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, *pq_seed.as_bytes());
        let stealth = crate::wallet_keys::stealth_keypair(&master_seed);
        xcr_secrets::wipe_bytes(&mut master_seed);

        let pq_root = pq_kp.public_key().merkle_root;
        let pq_guardian_signer = OnceLock::new();
        let _ = pq_guardian_signer.set(pq_kp);
        Self {
            account_signer,
            pq_seed,
            eph_hedge_key,
            pq_guardian_signer,
            stealth,
            account: AccountState::new(initial_account, daily_tap_limit),
            vault: VaultState::new(initial_vault, vault_timelock_ms, 2, pq_root),
            tx_counter: 0,
        }
    }

    /// Initializes a sovereign `Account & Vault` wallet using a known `pq_guardian_root`,
    /// deferring WOTS+ `WotsPlusMerkle` Merkle tree generation until `pq_guardian_public_key()`
    /// or `authorize_vault_recovery()` is called.
    pub fn from_master_seed_with_pq_root(
        mut master_seed: [u8; 32],
        initial_account: Amount,
        daily_tap_limit: Amount,
        initial_vault: Amount,
        vault_timelock_ms: u64,
        pq_guardian_root: Hash32,
    ) -> Self {
        let pq_seed =
            ZeroizingSeed::new(domain_hash(crate::wallet_keys::PQ_GUARDIAN_TAG, &[&master_seed]).0);
        let eph_hedge_key =
            ZeroizingSeed::new(domain_hash("XCR.WALLET.EPH_HEDGE.V1", &[&master_seed]).0);

        let account_signer = crate::wallet_keys::account_keypair(&master_seed);
        let stealth = crate::wallet_keys::stealth_keypair(&master_seed);
        xcr_secrets::wipe_bytes(&mut master_seed);

        Self {
            account_signer,
            pq_seed,
            eph_hedge_key,
            pq_guardian_signer: OnceLock::new(),
            stealth,
            account: AccountState::new(initial_account, daily_tap_limit),
            vault: VaultState::new(initial_vault, vault_timelock_ms, 2, pq_guardian_root),
            tx_counter: 0,
        }
    }

    #[inline]
    fn pq_signer(&self) -> &Keypair {
        self.pq_guardian_signer.get_or_init(|| {
            Keypair::from_seed(SignatureScheme::WotsPlusMerkle, *self.pq_seed.as_bytes())
        })
    }

    #[inline]
    pub fn account_public_key(&self) -> PublicKey {
        self.account_signer.public_key()
    }

    #[inline]
    pub fn account_address(&self) -> Address {
        self.account_signer.address()
    }

    #[inline]
    pub fn pq_guardian_public_key(&self) -> PublicKey {
        self.pq_signer().public_key()
    }

    /// Signs a hash-based WOTS+ vault recovery authorization, lazily deriving the WOTS+ tree if
    /// needed.
    ///
    /// The one-time key is reserved durably in `leaf_store` (normally a [`FileLeafStore`])
    /// before signing, so restarting the app or rebuilding the wallet from its seed can never
    /// reuse a one-time key. Returns an error, and no signature, if the store can't record the
    /// reservation or all [`WOTS_MAX_SIGNATURES`] signatures are used.
    pub fn authorize_vault_recovery<S: OneTimeLeafStore + ?Sized>(
        &mut self,
        message: &[u8],
        leaf_store: &mut S,
    ) -> Result<Signature, OneTimeSignError> {
        let _ = self.pq_signer();
        self.pq_guardian_signer
            .get_mut()
            .expect("initialized above")
            .sign_one_time(message, leaf_store)
    }

    #[inline]
    pub fn stealth_meta_address(&self) -> StealthMetaAddress {
        self.stealth.meta_address()
    }

    /// Computes the live 4-Dot Credchip status diamond for wallet UI / NFC hardware cards.
    pub fn credchip_status(&self, zk_synced: bool, node_earning: bool) -> CredchipStatus {
        CredchipStatus {
            account_active: !self.account.balance.is_zero(),
            vault_shielded: self.vault.timelock_ms > 0
                && self.vault.pq_guardian_root != Hash32::ZERO,
            zk_proof_synced: zk_synced,
            node_earning,
        }
    }

    /// Builds a 1-RTT `FastTransfer` to `recipient`, signed for the network `chain`, optionally
    /// attaching an end-to-end encrypted `Iso20022Memo` for regulated commerce.
    pub fn build_fast_payment(
        &mut self,
        chain: &ChainDomain,
        recipient: &StealthMetaAddress,
        amount: Amount,
        fee: Amount,
        commercial_memo: Option<Iso20022Memo>,
    ) -> PreparedPayment {
        let seq = self.tx_counter;
        self.tx_counter = self.tx_counter.saturating_add(1);

        let mut os_entropy = xcr_crypto::os_random_32();
        let mut eph_seed = domain_hash(
            "XCR.WALLET.EPH.V2",
            &[
                self.eph_hedge_key.as_bytes(),
                &os_entropy,
                self.account_address().as_bytes(),
                &seq.to_le_bytes(),
                &self.account.nonce.to_le_bytes(),
            ],
        )
        .0;
        xcr_secrets::wipe_bytes(&mut os_entropy);
        // Recipients come from `StealthMetaAddress::from_uri`/`from_bytes`, which check the
        // ML-KEM key.
        let (stealth_output, mut stealth_tweak, mut memo_key) =
            derive_stealth_output_with_memo_key(recipient, &eph_seed)
                .expect("recipient meta-address has a validated ML-KEM key");
        xcr_secrets::wipe_bytes(&mut stealth_tweak);

        // Every per-output secret comes from the memo key, never from `stealth_tweak`, which the recipient
        // publishes when claiming (XCR-07).
        let mut blinding = domain_hash("XCR.WALLET.BLIND.V2", &[&memo_key, &seq.to_le_bytes()]).0;
        let commitment = BlindedCommitment::commit(amount, &blinding);
        xcr_secrets::wipe_bytes(&mut blinding);

        let encrypted_receipt = commercial_memo.map(|memo| {
            let mut view_key = domain_hash("XCR.WALLET.VIEW_KEY.V2", &[&memo_key]).0;
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(&eph_seed[..16]);
            let receipt = EncryptedIso20022Receipt::encrypt(&memo, &view_key, nonce);
            xcr_secrets::wipe_bytes(&mut view_key);
            xcr_secrets::wipe_bytes(&mut nonce);
            receipt
        });
        xcr_secrets::wipe_bytes(&mut memo_key);
        xcr_secrets::wipe_bytes(&mut eph_seed);

        let tx_nonce = self.account.nonce;
        let kind = TransactionKind::FastTransfer {
            from: self.account_address(),
            to_stealth: stealth_output.one_time_address,
            stealth_view_tag: stealth_output.view_tag,
            amount,
            fee,
            nonce: tx_nonce,
            commitment: commitment.0,
            innocence_nullifier: None,
        };
        let (id, sig) = wallet_keys::sign_fast_transfer(chain, &mut self.account_signer, &kind);
        self.account.nonce = self.account.nonce.saturating_add(1);

        PreparedPayment {
            transaction: Transaction {
                id,
                kind,
                signature_bytes: sig,
            },
            stealth_output,
            commitment,
            encrypted_receipt,
        }
    }

    /// Scans an on-chain `StealthOutput` using the 1-byte `view_tag` fast filter.
    pub fn scan_stealth_output(&self, output: &StealthOutput) -> Option<[u8; 32]> {
        self.stealth.scan_output(output)
    }

    pub fn queue_vault_withdrawal(
        &mut self,
        destination: Address,
        amount: Amount,
        now_ms: u64,
    ) -> Result<u64, AccountError> {
        self.vault.queue_withdrawal(destination, amount, now_ms)
    }

    pub fn emergency_cancel_vault_withdrawal(
        &mut self,
        withdrawal_id: u64,
    ) -> Result<Amount, AccountError> {
        self.vault.emergency_cancel(withdrawal_id)
    }
}

/// Compile-time source corpus of SDK modules whose return/error text is shown in Desktop and
/// Mobile UIs, allowing `xcr-ui` font-glyph tests to verify glyph coverage across repositories
/// without relative `../../` file paths. `const` emits zero bytes into release binaries.
#[doc(hidden)]
pub const SDK_UI_MESSAGE_SOURCES: &[(&str, &str)] = &[
    ("payment_plans.rs", include_str!("payment_plans.rs")),
    ("bundle_plans.rs", include_str!("bundle_plans.rs")),
    ("key_rotation.rs", include_str!("key_rotation.rs")),
    ("wallet_notebook.rs", include_str!("wallet_notebook.rs")),
    ("keystore_v6.rs", include_str!("keystore_v6.rs")),
    ("keystore_legacy.rs", include_str!("keystore_legacy.rs")),
    ("duress_policy.rs", include_str!("duress_policy.rs")),
    ("reserves.rs", include_str!("reserves.rs")),
    ("payment_receipts.rs", include_str!("payment_receipts.rs")),
    ("recipient.rs", include_str!("recipient.rs")),
    ("group_tabs.rs", include_str!("group_tabs.rs")),
    (
        "group_tabs/text_codes.rs",
        include_str!("group_tabs/text_codes.rs"),
    ),
    ("group_tabs/group.rs", include_str!("group_tabs/group.rs")),
    (
        "group_tabs/expense.rs",
        include_str!("group_tabs/expense.rs"),
    ),
    (
        "group_tabs/signatures.rs",
        include_str!("group_tabs/signatures.rs"),
    ),
    ("group_tabs/ledger.rs", include_str!("group_tabs/ledger.rs")),
    (
        "group_tabs/settlement.rs",
        include_str!("group_tabs/settlement.rs"),
    ),
    (
        "group_tabs/bundles.rs",
        include_str!("group_tabs/bundles.rs"),
    ),
    ("group_tabs/book.rs", include_str!("group_tabs/book.rs")),
    ("silent_sos.rs", include_str!("silent_sos.rs")),
    (
        "silent_sos/message.rs",
        include_str!("silent_sos/message.rs"),
    ),
    ("silent_sos/pack.rs", include_str!("silent_sos/pack.rs")),
    ("silent_sos/kit.rs", include_str!("silent_sos/kit.rs")),
    (
        "silent_sos/guardian_book.rs",
        include_str!("silent_sos/guardian_book.rs"),
    ),
    (
        "silent_sos/encoding.rs",
        include_str!("silent_sos/encoding.rs"),
    ),
    ("cold_sign.rs", include_str!("cold_sign.rs")),
    ("cold_sign/checked.rs", include_str!("cold_sign/checked.rs")),
    ("cold_sign/signer.rs", include_str!("cold_sign/signer.rs")),
    ("cold_sign/claims.rs", include_str!("cold_sign/claims.rs")),
];

/// The network the SDK's unit tests sign for.
#[cfg(test)]
pub(crate) const TEST_CHAIN: ChainDomain = ChainDomain::new("xcr-sdk-test", Hash32([0x5d; 32]));

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `family_accounts` (docs/NAMING_MIGRATION.md)"
)]
pub mod family_pockets {
    pub use super::family_accounts::*;
}
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `account_registration` (docs/NAMING_MIGRATION.md)"
)]
pub mod pocket_registration {
    pub use super::account_registration::*;
}
#[allow(dead_code, clippy::too_many_arguments)]
impl CreditWallet {
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `account_public_key` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn pocket_public_key(&self) -> PublicKey {
        Self::account_public_key(self)
    }
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `account_address` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn pocket_address(&self) -> Address {
        Self::account_address(self)
    }
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `cheques` (docs/NAMING_MIGRATION.md)"
)]
pub mod checks {
    pub use super::cheques::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `metered_cheques` (docs/NAMING_MIGRATION.md)"
)]
pub mod metered_checks {
    pub use super::metered_cheques::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `cosigner_cancel` (docs/NAMING_MIGRATION.md)"
)]
pub mod cancel_copilot {
    pub use super::cosigner_cancel::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `inheritance` (docs/NAMING_MIGRATION.md)"
)]
pub mod legacy {
    pub use super::inheritance::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "split into `session_keys` and `fee_sponsorship` (docs/NAMING_MIGRATION.md)"
)]
pub mod limited_keys {
    pub use super::session_keys::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "split into `amm_pools` and `smart_order_router` (docs/NAMING_MIGRATION.md)"
)]
pub mod liquidity_pools {
    pub use super::amm_pools::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "merged into `handles` (docs/NAMING_MIGRATION.md)"
)]
pub mod onchain_names {
    pub use xcr_contracts::handles::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "split into `oracle_feeds` and `fiat_indexed_pay` (docs/NAMING_MIGRATION.md)"
)]
pub mod price_feeds {
    pub use super::oracle_feeds::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "split into `htlc` and `atomic_swap_offers` (docs/NAMING_MIGRATION.md)"
)]
pub mod htlc_offers {
    pub use super::htlc::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `reed_solomon_backup` (docs/NAMING_MIGRATION.md)"
)]
pub mod century_backup {
    pub use super::reed_solomon_backup::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `multipart_qr` (docs/NAMING_MIGRATION.md)"
)]
pub mod text_parts {
    pub use super::multipart_qr::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `recipient_shield` (docs/NAMING_MIGRATION.md)"
)]
pub mod co_pilot {
    pub use super::recipient_shield::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "split into `presigned_transfers` and `subscription_schedules` (docs/NAMING_MIGRATION.md)"
)]
pub mod presigned_keys {
    pub use super::presigned_transfers::*;
    pub use super::subscription_schedules::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "split into `merchant_checkout` and `http_client` (docs/NAMING_MIGRATION.md)"
)]
pub mod checkout {
    pub use super::http_client::*;
    pub use super::merchant_checkout::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "split into `keystore_v6` and `keystore_legacy` (docs/NAMING_MIGRATION.md)"
)]
pub mod keystore {
    pub use super::keystore_legacy::*;
    pub use super::keystore_v6::*;
}
#[allow(dead_code, deprecated, unused_imports, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "split into `duress_policy`, `keystore_v6`, and `keystore_legacy` (docs/NAMING_MIGRATION.md)"
)]
pub mod duress {
    pub use super::duress_policy::*;
    pub use super::keystore_legacy::{
        LEGACY_PAIRED_WALLET_LEN, LEGACY_SLOT_LEN, PAIRED_HARDENED_WALLET_MAGIC,
        PAIRED_WALLET_MAGIC,
    };
    pub use super::keystore_v6::{
        OpenedWallet, PAIRED_ARGON2_WALLET_MAGIC, PAIRED_WALLET_LEN, SlotRole,
        is_paired_wallet_bytes, is_wallet_file_bytes, open_any_wallet, open_paired_wallet,
        seal_paired_wallet,
    };
}
#[allow(deprecated)]
pub use account_registration::pocket_registration_digest;
#[allow(deprecated)]
pub use account_registration::sign_pocket_registration;
#[allow(deprecated)]
pub use account_registration::sign_pocket_registration_with_key;
#[allow(deprecated)]
pub use account_registration::verify_pocket_registration;
#[allow(deprecated)]
pub use cheques::DigitalCheck;
#[allow(deprecated)]
pub use cheques::check_cancelled_marker;
#[allow(deprecated)]
pub use cheques::check_status;
#[allow(deprecated)]
pub use history::PocketBook;
#[allow(deprecated)]
pub use metered_cheques::MeteredCheck;
#[allow(deprecated)]
pub use metered_cheques::MeteredCheckError;
#[allow(deprecated)]
pub use ownership::prove_pocket_ownership;
#[allow(deprecated)]
pub use reed_solomon_backup::encode_century_bytes;
#[allow(deprecated)]
pub use wallet_keys::POCKET_KEY_TAG;
#[allow(deprecated)]
pub use wallet_keys::legacy_pocket_keypair;
#[allow(deprecated)]
pub use wallet_keys::pocket_keypair;
#[allow(deprecated)]
pub use wallet_keys::pocket_secret;
#[allow(deprecated)]
pub use wallet_keys::verify_pocket_sig;
// xcr-rename: keep-end

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wallet_credchip_4dot_and_stealth_payment_flow() {
        let mut alice = CreditWallet::from_master_seed(
            [0x10; 32],
            Amount::from_credits(250).unwrap(),
            Amount::from_credits(100).unwrap(),
            Amount::from_credits(5_000).unwrap(),
            86_400_000,
        );
        let bob = CreditWallet::from_master_seed(
            [0x20; 32],
            Amount::ZERO,
            Amount::from_credits(100).unwrap(),
            Amount::ZERO,
            86_400_000,
        );

        let status = alice.credchip_status(true, true);
        assert_eq!(status.active_dots(), 4);

        let prepared = alice.build_fast_payment(
            &TEST_CHAIN,
            &bob.stealth_meta_address(),
            Amount::from_credits(15).unwrap(),
            Amount::from_bits(200),
            None,
        );
        assert!(prepared.transaction.is_single_owner_fast_path());
        assert_eq!(alice.account.nonce, 1);
        assert!(bob.scan_stealth_output(&prepared.stealth_output).is_some());
        assert!(
            alice
                .scan_stealth_output(&prepared.stealth_output)
                .is_none()
        );
    }

    #[test]
    fn fast_payment_uses_os_entropy_and_advances_nonce_across_fresh_wallets() {
        let mut w1 = CreditWallet::from_master_seed(
            [0x19; 32],
            Amount::from_credits(100).unwrap(),
            Amount::from_credits(100).unwrap(),
            Amount::ZERO,
            86_400_000,
        );
        let mut w2 = CreditWallet::from_master_seed(
            [0x19; 32],
            Amount::from_credits(100).unwrap(),
            Amount::from_credits(100).unwrap(),
            Amount::ZERO,
            86_400_000,
        );
        assert_eq!(w1.account_address(), w2.account_address());

        let bob = CreditWallet::from_master_seed(
            [0x29; 32],
            Amount::ZERO,
            Amount::from_credits(100).unwrap(),
            Amount::ZERO,
            86_400_000,
        );

        let p1 = w1.build_fast_payment(
            &TEST_CHAIN,
            &bob.stealth_meta_address(),
            Amount::from_credits(5).unwrap(),
            Amount::from_bits(200),
            None,
        );
        let p2 = w2.build_fast_payment(
            &TEST_CHAIN,
            &bob.stealth_meta_address(),
            Amount::from_credits(5).unwrap(),
            Amount::from_bits(200),
            None,
        );
        assert_ne!(
            p1.stealth_output.one_time_address, p2.stealth_output.one_time_address,
            "fresh wallets with identical seed must produce distinct unpredictable stealth outputs"
        );
        assert_ne!(p1.commitment, p2.commitment);
        assert_eq!(w1.account.nonce, 1);
        let p1_second = w1.build_fast_payment(
            &TEST_CHAIN,
            &bob.stealth_meta_address(),
            Amount::from_credits(5).unwrap(),
            Amount::from_bits(200),
            None,
        );
        assert_eq!(w1.account.nonce, 2);
        match p1_second.transaction.kind {
            TransactionKind::FastTransfer { nonce, .. } => assert_eq!(nonce, 1),
            _ => panic!("expected FastTransfer"),
        }
        assert!(bob.scan_stealth_output(&p1.stealth_output).is_some());
        assert!(bob.scan_stealth_output(&p2.stealth_output).is_some());
        assert!(bob.scan_stealth_output(&p1_second.stealth_output).is_some());
    }

    #[test]
    fn vault_recovery_signatures_never_reuse_a_one_time_key_after_restart() {
        let seed = [0x30; 32];
        let make_wallet = || {
            CreditWallet::from_master_seed(
                seed,
                Amount::ZERO,
                Amount::from_credits(100).unwrap(),
                Amount::from_credits(1_000).unwrap(),
                86_400_000,
            )
        };
        let mut wallet = make_wallet();
        let guardian = wallet.pq_guardian_public_key();
        assert_eq!(guardian.merkle_root, wallet.vault.pq_guardian_root);

        let mut store = EphemeralStoreForTest::default();
        let a = wallet
            .authorize_vault_recovery(b"recover #1", &mut store)
            .unwrap();

        // Rebuild the wallet from the same seed, as happens on every app start.
        let mut wallet = make_wallet();
        let b = wallet
            .authorize_vault_recovery(b"recover #2", &mut store)
            .unwrap();

        let leaf = |s: &Signature| match s {
            Signature::PqWots { leaf_index, .. } => *leaf_index,
            _ => unreachable!(),
        };
        assert_eq!((leaf(&a), leaf(&b)), (0, 1));
        assert!(guardian.verify(b"recover #1", &a));
        assert!(guardian.verify(b"recover #2", &b));
    }

    #[test]
    fn reexports_multi_tier_pool_and_recurring_mandate_helpers() {
        let base = Hash32([0x5a; 32]);
        assert_eq!(
            CANONICAL_POOL_FEE_TIERS_BPS,
            [
                POOL_FEE_TIER_STABLE_BPS,
                POOL_FEE_TIER_STANDARD_BPS,
                POOL_FEE_TIER_VOLATILE_BPS
            ]
        );
        assert!(is_canonical_pool_fee_tier(POOL_FEE_TIER_STABLE_BPS));
        let k5 = pool_key_for_tier(&base, POOL_FEE_TIER_STABLE_BPS).unwrap();
        assert_eq!(
            resolve_base_asset_and_tier(&k5, [&base]),
            Some((base, POOL_FEE_TIER_STABLE_BPS))
        );
        assert!(
            pool_swap_out_with_fee_bps(10_000_000, 10_000, 1_000_000, POOL_FEE_TIER_STABLE_BPS)
                > pool_swap_out_with_fee_bps(
                    10_000_000,
                    10_000,
                    1_000_000,
                    POOL_FEE_TIER_VOLATILE_BPS
                )
        );

        let payer_seed = [0x41; 32];
        let payee_seed = [0x42; 32];
        let payee = account_keypair(&payee_seed).address();
        let fee = Amount::from_bits(120);
        let (terms, mandate_id, sig) = sign_create_mandate(
            &TEST_CHAIN,
            &payer_seed,
            &payee,
            Amount::from_credits(10).unwrap(),
            MIN_MANDATE_PERIOD_SECS
                .max(86_400)
                .min(MAX_MANDATE_PERIOD_SECS),
            1_950_000_000,
            MAX_MANDATE_UNDO_WINDOW_SECS.min(86_400),
            fee,
            [3; 16],
        )
        .unwrap();
        assert_eq!(terms.deposit_bond.bits(), MANDATE_DEPOSIT_BOND_BITS);
        assert_eq!(create_mandate_digest(&TEST_CHAIN, &terms), mandate_id);
        assert!(verify_mandate_sig(
            &terms.payer_pubkey,
            &terms.payer,
            &mandate_id,
            &sig
        ));

        let (puller, puller_pk, pull_id, pull_sig) = sign_pull_mandate(
            &TEST_CHAIN,
            &payee_seed,
            &mandate_id,
            Amount::from_credits(5).unwrap(),
            fee,
            [4; 16],
        );
        assert_eq!(
            pull_mandate_digest(
                &TEST_CHAIN,
                &mandate_id,
                &puller,
                Amount::from_credits(5).unwrap(),
                fee,
                &[4; 16]
            ),
            pull_id
        );
        assert!(verify_mandate_sig_in(
            &xcr_contracts::key_rotation::NotRotated,
            &puller_pk,
            &puller,
            &pull_id,
            &pull_sig
        ));

        let (canceller, canceller_pk, cancel_id, cancel_sig) =
            sign_undo_or_cancel_mandate(&TEST_CHAIN, &payer_seed, &mandate_id, true, fee, [5; 16]);
        assert_eq!(
            undo_or_cancel_mandate_digest(
                &TEST_CHAIN,
                &mandate_id,
                true,
                &canceller,
                fee,
                &[5; 16]
            ),
            cancel_id
        );
        assert!(verify_mandate_sig(
            &canceller_pk,
            &canceller,
            &cancel_id,
            &cancel_sig
        ));
    }

    type EphemeralStoreForTest = xcr_crypto::EphemeralLeafStore;
}
