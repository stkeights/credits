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

mod cancellable_cmds;
mod cash_link_cli;
mod commands;
mod copilot_cmds;
mod group_tab_cmds;
mod innocence_cli;
mod merchant_cli;
mod passphrase_input;
mod session;
mod sos_cmds;

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_cli::audit_bench::{run_adversarial_attack_suite, run_tps_benchmark};
use xcr_cli::{
    cli_paychan_tick_offline, cli_paychan_tick_subbit_offline, cli_presigned_sign_offline,
    cli_release_keygen,
};
use xcr_primitives::Amount;
use xcr_sdk::parse_decimal_xcr;

use commands::{
    bolt11_swaps::*, bundles::*, burn_receipts::*, cheques::*, cold_signing::*, credscript::*,
    deeds::*, deposit_filter::*, drops::*, fiat_escrow::*, free_transfers::*, group_pledges::*,
    handles::*, held_payments::*, htlc::*, inheritance::*, key_change::*, lanes::*, multisig::*,
    node::*, offline::*, oracle_feeds::*, pay::*, paychan::*, payouts::*, polls::*, pools::*,
    presigned::*, raw_lane_export::*, records::*, release::*, restricted::*, session_keys::*,
    shielded_pool::*, stealth::*, subscriptions::*, tokens::*, trading::*, vault::*, wallet::*,
};

use passphrase_input::ZeroizingString;

/// Sanitizes untrusted single-line text before printing to stdout/stderr (`H6`).
pub(crate) fn clean_term(s: &str) -> String {
    xcr_sdk::sanitize_terminal_text(s)
}

/// Sanitizes multi-line text line-by-line before printing to stdout/stderr (`H6`).
pub(crate) fn clean_term_multiline(s: &str) -> String {
    s.lines()
        .map(xcr_sdk::sanitize_terminal_text)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Moves a secret argument out of `argv` into a [`ZeroizingString`] without copying, wiping the
/// original `argv` slot in memory (`H5`).
fn take_arg_secret(arg: &mut String) -> ZeroizingString {
    ZeroizingString::new(std::mem::take(arg))
}

/// Everything `main` parses from the command line, handed to each command.
#[derive(Clone)]
struct CliOpts {
    cmd: String,
    node_addr: SocketAddr,
    node_given: bool,
    explicit_nodes: Vec<SocketAddr>,
    node_list: Vec<SocketAddr>,
    /// The `--wallet` file, with how to get its passphrase.
    wallet_path: xcr_cli::WalletFile,
    /// Single-unlock in-memory session cache avoiding redundant Argon2id KDF runs (`[S5-H5]`).
    wallet_session: session::CliWalletSession,
    /// `--from-phrase`: derive the launch release-signing seed in memory from the operator phrase
    /// (byte-for-byte compatible with `xcr-operator-keys launch-key`, no wallet file read/written).
    from_phrase: bool,
    bundle_path: PathBuf,
    amount_override: Option<Amount>,
    chips: u128,
    chips_given: bool,
    recipient: String,
    recipient_given: bool,
    memo: String,
    viewing_key: ZeroizingString,
    invoice_id: String,
    voucher_uri: ZeroizingString,
    handle_arg: String,
    /// Where passphrases come from: the terminal, or `--password-stdin`.
    passphrases: passphrase_input::PassphraseInput,
    query_arg: String,
    challenge_arg: String,
    address_arg: String,
    out_path: Option<PathBuf>,
    new_wallet_path: Option<PathBuf>,
    tax_year: Option<i64>,
    threshold: u8,
    total_shares: u8,
    shares_list: ZeroizingString,
    pubkey_hex: String,
    unsigned_uri: String,
    signed_uri: String,
    batch_spec: String,
    split_ways: u64,
    sub_label: String,
    sub_interval: u64,
    sub_id: u64,
    multisig_policy_uri: String,
    /// `release-policy --replaces <classical>:<authority>`: the release authority to replace.
    replaces_authority: String,
    /// `node-release-signal --data-dir`: the data folder of the node whose key signs.
    node_data_dir: Option<PathBuf>,
    /// `node-release-signal --source-tree-root` and `--toolchain-digest` (64 hex each).
    source_tree_root_hex: String,
    toolchain_digest_hex: String,
    /// `node-release-signal --built-binary`: the binary this miner rebuilt, checked against the manifest.
    built_binary: Option<PathBuf>,
    multisig_members_csv: String,
    /// `release-key-create`, `release-key-update`, and `release-key-remove`: the key custodian
    /// authentication key to add, replace, or drop.
    custodian_key: String,
    /// `release-key-update --new-key`: the replacement key custodian authentication key.
    new_custodian_key: String,
    multisig_signatures_csv: ZeroizingString,
    hashlock_hex: String,
    preimage_hex: ZeroizingString,
    contract_id_hex: String,
    timelock_secs: u64,
    /// `htlc-lock --counter-lock`: this lock answers someone else's funding lock.
    counter_lock: bool,
    /// `htlc-lock --their-expiry`: unix time the initiator's lock can be refunded.
    their_expiry_unix: u64,
    /// `htlc-lock --confirmations`: confirmations the initiator's funding lock already has.
    their_confirmations: u32,
    check_uri: ZeroizingString,
    reading_uri: String,
    tranche_specs: Vec<String>,
    counter_asset: String,
    counter_amount: String,
    script_uri: String,
    limited_key_uri: ZeroizingString,
    sponsor_wallet: Option<PathBuf>,
    asset_ticker: String,
    asset_supply: u64,
    is_heir_role: bool,
    dex_sell: bool,
    dex_ioc: bool,
    price_bits: u128,
    fee_token_units: u64,
    out_asset_hex: String,
    min_out_units: u128,
    lane_id: u32,
    collection_name: String,
    schema_name: String,
    param_key: String,
    param_key_override: Option<String>,
    param_value: u64,
    param_value_override: Option<u64>,
    vote_choice: String,
    strict_shield: bool,
    /// `--public`: pay a public address publicly, an explicit choice (`docs/ZK_COMPLIANCE.md` §2).
    public_payment: bool,
    /// `escape-key-register --escape-only`: only the escape key may change the account's key.
    escape_only: bool,
    allowlist_csv: String,
    proof_arg: String,
    feed_id: String,
    fiat_cents: u64,
    role_arg: String,
    owner_arg: String,
    use_guardian: bool,
    inactivity_epochs: u64,
    grace_epochs: u64,
    grace_epochs_override: Option<u64>,
    deeds_recipient_index: u8,
    legacy_recipients: Vec<String>,
    genesis_headers_hex: String,
    genesis_headers_file: Option<PathBuf>,
    executor_key_uri: ZeroizingString,
    manifest_path: Option<PathBuf>,
    target_arg: String,
    /// `release-sign --artifact <target> <url> <file>`, once per extra platform.
    release_artifacts: Vec<(String, String, PathBuf)>,
    /// `release-archives-sign --tag <tag>`: the release tag.
    release_tag: String,
    /// `release-archives-sign --channel <channel>`: the channel the release goes out on.
    release_channel: String,
    /// `release-archives-sign --archive <target> <file>`, once per archive.
    release_archives: Vec<(String, PathBuf)>,
    protocol_version_arg: u16,
    required_by_epoch_arg: Option<u64>,
    admin_cookie_path: Option<PathBuf>,
    group_name: String,
    group_arg: String,
    member_name: String,
    code_arg: ZeroizingString,
    split_arg: String,
    duress_pin: ZeroizingString,
    sos_tickets: u16,
    sos_first_id: u64,
    sos_delay_secs: u64,
    now_unix: u64,
    /// `--not-before`: the earliest seal time of a pre-signed transfer.
    not_before_unix: Option<u64>,
    /// `--units` (or `--supply`) when it was given: how many units a trade-only key's order
    /// is for. That command takes no default.
    units_arg: Option<u64>,
    /// `--fee-bps <5|30|100>`: constant-product pool fee tier for `liquidity-add` / `liquidity-remove`.
    pool_fee_bps: u16,
    /// The limits of a trade-only key, as `restricted-key-bind --role trade` takes them.
    band_args: TradeBandArgs,
    /// `--auto-shield` / `--shield`: explicit opt-in for `balance` (read-only by default, `[S5-C7]`).
    auto_shield: bool,
    /// `--consolidate`: explicit opt-in for batched pool consolidation (`[S5-C2]`).
    consolidate: bool,
    /// `--scheme <hybrid65|hybrid87|slh-dsa|slh-dsa-256s|fors-shake256>`: agile PQ scheme (`[S5-E5]`).
    scheme_arg: Option<String>,
    /// `--use-escape`: rotate an account key (including `--escape-only`) with its escape key (`[S5-E5]`).
    use_escape: bool,
    /// `--shake256`: use century-hardened FORS-SHAKE256-32x8 escape keys (`[S5-E5]`).
    use_shake256: bool,
    /// `--v4`: derive/display Year-80/150 hardened V4 Stealth address (`ML-KEM-1024 + SHAKE256 + SLH-DSA-256s`, `[S5-E3]`).
    use_v4: bool,
    /// `--reset-cursor`: explicitly reset persisted stealth cursor before scanning (`[S5-H6]`).
    reset_cursor: bool,
    /// `--birthday-epoch` / `--epoch`: wallet birthday epoch skipping pre-creation history (`[S5-E2]`, `[S5-E3]`).
    birthday_epoch: Option<u64>,
    /// `--start-index`: pool note start index paired with `set-birthday-epoch` (`[S5-E2]`).
    start_index: u64,
    /// `--from-epoch`: starting anchor epoch for `light-sync` / `pool-omr-*` (`[S5-E6]`, `[S5-E2]`).
    from_epoch: Option<u64>,
    /// `--to-epoch`: target epoch for `light-sync` / `pool-omr-digest` (`[S5-E6]`, `[S5-E2]`).
    to_epoch: Option<u64>,
    /// `--committee-root`: pinned 64-hex committee root for `light-sync` (`[S5-E6]`).
    committee_root_hex: String,
    /// `--state-root`: pinned 64-hex state root for `light-sync` (`[S5-E6]`).
    state_root_hex: String,
    /// `--min-quorum`: minimum quorum weight floor for Suite `0x04` recursive checkpoint sync (`[S5-E6]`).
    min_quorum: u128,
    /// `--checkpoint-file`: path to persist/load light-client recursive checkpoint anchor (`[S5-E6]`).
    checkpoint_file: Option<PathBuf>,
    /// `--view-tag`: optional classical 1-byte view-tag filter for compact stealth scanning (`[S5-E3]`).
    view_tag_filter: Option<u8>,
    /// `--pq-view-tag`: optional PQ 1-byte view-tag filter for compact stealth scanning (`[S5-E3]`).
    pq_view_tag_filter: Option<u8>,
    /// `--output-hex`: serialized V3 stealth output bytes (hex or `@file`) for `reannounce-stealth` (`[S5-H6]`).
    output_hex: String,
    /// `--memo-hex`: encrypted stealth memo bytes (hex or `@file`) for `reannounce-stealth` (`[S5-H6]`).
    memo_hex: String,
    /// `--target-notes`: target maximum unspent note count for `consolidate-pool` (`[S5-C2]`).
    target_notes: usize,
    /// `--batch-size`: parallel merge batch size per epoch wave for `consolidate-pool` (`[S5-C2]`).
    batch_size: usize,
    /// `--position`: 64-bit global shielded note position (`[S5-E1]`).
    note_position: Option<u64>,
    /// `--active-era`: active shielded-pool era for retired-era note revival (`[S5-E1]`).
    active_era: Option<u32>,
    /// `--request-file`: serialized revival/emergency-exit request bundle path (`[S5-E1]`).
    request_file: Option<PathBuf>,
    /// `--max-matches`: maximum OMR digest matches for `pool-omr-hint` / `omr-register-chunked` (`[S5-E2]`, `CR-12`).
    omr_max_matches: u16,
    /// `--profile`: production OMR parameter profile (`production` | `production-low-fp`) for `omr-register-chunked` / `omr-fetch-chunked` (`CR-12`).
    omr_profile: Option<String>,
    /// `--locktime`: explicit Year-2106-safe `u64` CLTV locktime for `btc-htlc-script` (`[S5-M2]`).
    locktime_unix: Option<u64>,
    /// `--allow-unchecked`: explicitly opt into signing unchecked `xcrunsigned1_` bundles (`17 H-07`).
    allow_unchecked: bool,
    /// `--cross-target-attested`: confirms cross-OS release binary passed `--release-suite` natively (`17 M-04`).
    cross_target_attested: bool,
    /// `--schedule`: path to watch-only `XCRHBS01` pre-signed heartbeat schedule (`IFR-14`).
    schedule_path: Option<PathBuf>,
    /// `--first-epoch`: first target epoch for `heartbeat-schedule`.
    first_epoch: Option<u64>,
    /// `--interval-epochs`: spacing between pre-signed heartbeats.
    interval_epochs: Option<u64>,
    /// `--count`: count of pre-signed heartbeats (`1..=120`).
    count_arg: Option<usize>,
    /// `--signal-file`: path to sealed constitutional holder-consent signal bytes (`UPGRADES.md §12`).
    signal_file: Option<PathBuf>,
    /// `--signal-hex`: hex-encoded constitutional holder-consent signal bytes.
    signal_hex: String,
    /// `--proposal-id`: 64-hex constitutional holder-consent proposal ID.
    proposal_id_hex: String,
    /// `--days`: allowance duration in days (`1`, `3`, `7`, or `30`) for `offline-set-aside`.
    days_arg: Option<u64>,
    /// `--mediator-pubkey`: 66-hex explicit PQ mediator public key for `fiat-escrow-lock`.
    mediator_pubkey_hex: String,
    /// `--bond`: seller bond XCR amount for `fiat-escrow-lock`.
    bond_amount: Option<Amount>,
    /// `--fiat-label`: human-readable fiat leg terms (e.g. `"USD 100 via SEPA"`).
    fiat_label: String,
    /// `--ticket`: `xcrfiat1_...` escrow ticket for `fiat-escrow-*`.
    ticket_arg: String,
    /// `--pair-request`: `xcrpair2:...` request URI for `pair-approve` (`C-29a`).
    pair_request: String,
    /// `--pair-bundle`: `xcrpaired2:...` bundle URI for `pair-receive` (`C-29a`).
    pair_bundle: ZeroizingString,
    /// `--sas-words` / `--confirm-words`: 6-word mutual SAS for V2 device pairing (`C-29a`).
    words_sas: String,
    /// `--full-seed`: explicit opt-in for root master-seed migration in `pair-approve` (`C-29a`).
    full_seed: bool,
    /// `--sender-address`: optional 64-hex expected approving sender address pin in `pair-receive`.
    sender_address_hex: String,
    /// `--url`: target HTTP/HTTPS URL for `http402-pay`.
    url_arg: String,
    /// `--spent-nullifiers-file`: optional file listing spent 64-hex raw RPO pool nullifiers for `build-holder-signal`.
    spent_nullifiers_file: Option<PathBuf>,
    /// `--source-zone`: source locality zone ID (`u32`) for `submit-locality-bridge` (RPC 239).
    source_zone_id: Option<u32>,
    /// `--target-zone`: target locality zone ID (`u32`) for `submit-locality-bridge` (RPC 239).
    target_zone_id: Option<u32>,
    /// `--claimable`: claimable XCR amount on target zone for `submit-locality-bridge` (RPC 239).
    claimable_amount: Option<Amount>,
    /// `--locator-hex`: hex-encoded target transport locator bytes for `submit-locality-bridge` (RPC 239).
    locator_hex: String,
}

impl CliOpts {
    #[cfg(test)]
    pub(crate) fn test_fixture(wallet_path: xcr_cli::WalletFile, node_addr: SocketAddr) -> Self {
        let wallet_session = session::CliWalletSession::new(wallet_path.clone());
        Self {
            cmd: String::new(),
            node_addr,
            node_given: true,
            explicit_nodes: vec![node_addr],
            node_list: vec![node_addr],
            wallet_path,
            wallet_session,
            from_phrase: false,
            bundle_path: PathBuf::new(),
            amount_override: None,
            chips: 0,
            chips_given: false,
            recipient: String::new(),
            recipient_given: false,
            memo: String::new(),
            viewing_key: ZeroizingString::default(),
            invoice_id: String::new(),
            voucher_uri: ZeroizingString::default(),
            handle_arg: String::new(),
            passphrases: passphrase_input::PassphraseInput::Terminal,
            query_arg: String::new(),
            challenge_arg: String::new(),
            address_arg: String::new(),
            out_path: None,
            new_wallet_path: None,
            tax_year: None,
            threshold: 0,
            total_shares: 0,
            shares_list: ZeroizingString::default(),
            pubkey_hex: String::new(),
            unsigned_uri: String::new(),
            signed_uri: String::new(),
            batch_spec: String::new(),
            split_ways: 0,
            sub_label: String::new(),
            sub_interval: 0,
            sub_id: 0,
            multisig_policy_uri: String::new(),
            replaces_authority: String::new(),
            node_data_dir: None,
            source_tree_root_hex: String::new(),
            toolchain_digest_hex: String::new(),
            built_binary: None,
            multisig_members_csv: String::new(),
            custodian_key: String::new(),
            new_custodian_key: String::new(),
            multisig_signatures_csv: ZeroizingString::default(),
            hashlock_hex: String::new(),
            preimage_hex: ZeroizingString::default(),
            contract_id_hex: String::new(),
            timelock_secs: 0,
            counter_lock: false,
            their_expiry_unix: 0,
            their_confirmations: 0,
            check_uri: ZeroizingString::default(),
            reading_uri: String::new(),
            tranche_specs: Vec::new(),
            counter_asset: String::new(),
            counter_amount: String::new(),
            script_uri: String::new(),
            limited_key_uri: ZeroizingString::default(),
            sponsor_wallet: None,
            asset_ticker: String::new(),
            asset_supply: 0,
            is_heir_role: false,
            dex_sell: false,
            dex_ioc: false,
            price_bits: 0,
            fee_token_units: 0,
            out_asset_hex: String::new(),
            min_out_units: 0,
            lane_id: 0,
            collection_name: String::new(),
            schema_name: String::new(),
            param_key: String::new(),
            param_key_override: None,
            param_value: 0,
            param_value_override: None,
            vote_choice: String::new(),
            strict_shield: false,
            public_payment: false,
            escape_only: false,
            allowlist_csv: String::new(),
            proof_arg: String::new(),
            feed_id: String::new(),
            fiat_cents: 0,
            role_arg: String::new(),
            owner_arg: String::new(),
            use_guardian: false,
            inactivity_epochs: 0,
            grace_epochs: 0,
            grace_epochs_override: None,
            deeds_recipient_index: 0,
            legacy_recipients: Vec::new(),
            genesis_headers_hex: String::new(),
            genesis_headers_file: None,
            executor_key_uri: ZeroizingString::default(),
            manifest_path: None,
            target_arg: String::new(),
            release_artifacts: Vec::new(),
            release_tag: String::new(),
            release_channel: String::new(),
            release_archives: Vec::new(),
            protocol_version_arg: 0,
            required_by_epoch_arg: None,
            admin_cookie_path: None,
            group_name: String::new(),
            group_arg: String::new(),
            member_name: String::new(),
            code_arg: ZeroizingString::default(),
            split_arg: String::new(),
            duress_pin: ZeroizingString::default(),
            sos_tickets: 0,
            sos_first_id: 0,
            sos_delay_secs: 0,
            now_unix: 0,
            not_before_unix: None,
            units_arg: None,
            pool_fee_bps: 0,
            band_args: TradeBandArgs {
                min_sell_bits: None,
                max_buy_bits: None,
                max_units_day: None,
                max_units_order: None,
                max_fee_bits: None,
                max_fee_bits_day: None,
            },
            auto_shield: false,
            consolidate: false,
            scheme_arg: None,
            use_escape: false,
            use_shake256: false,
            use_v4: false,
            reset_cursor: false,
            birthday_epoch: None,
            start_index: 0,
            from_epoch: None,
            to_epoch: None,
            committee_root_hex: String::new(),
            state_root_hex: String::new(),
            min_quorum: 0,
            checkpoint_file: None,
            view_tag_filter: None,
            pq_view_tag_filter: None,
            output_hex: String::new(),
            memo_hex: String::new(),
            target_notes: 0,
            batch_size: 0,
            note_position: None,
            active_era: None,
            request_file: None,
            omr_max_matches: 0,
            omr_profile: None,
            locktime_unix: None,
            allow_unchecked: false,
            cross_target_attested: false,
            schedule_path: None,
            first_epoch: None,
            interval_epochs: None,
            count_arg: None,
            signal_file: None,
            signal_hex: String::new(),
            proposal_id_hex: String::new(),
            days_arg: None,
            mediator_pubkey_hex: String::new(),
            bond_amount: None,
            fiat_label: String::new(),
            ticket_arg: String::new(),
            pair_request: String::new(),
            pair_bundle: ZeroizingString::default(),
            words_sas: String::new(),
            full_seed: false,
            sender_address_hex: String::new(),
            url_arg: String::new(),
            spent_nullifiers_file: None,
            source_zone_id: None,
            target_zone_id: None,
            claimable_amount: None,
            locator_hex: String::new(),
        }
    }

    pub(crate) fn explicit_node(&self) -> Option<SocketAddr> {
        self.node_given.then_some(self.node_addr)
    }

    /// Resolves an explicit `--amount <XCR>` or `--chips <N>`, refusing omitted amounts so value-moving
    /// commands never silently spend a default `1.00 XCR` (`17 H-06`).
    pub(crate) fn require_amount(&self) -> Amount {
        if let Some(amt) = self.amount_override {
            return amt;
        }
        if self.chips_given {
            return Amount::from_chips(self.chips).unwrap_or_else(|| fail("amount overflow"));
        }
        fail(&format!(
            "{} requires an explicit `--amount <XCR>` (or `--chips <N>`)",
            self.cmd
        ))
    }

    /// Returns the explicit `--to <RECIPIENT>`, refusing omitted recipients instead of sending to
    /// a hardcoded placeholder (`17 H-06`).
    pub(crate) fn require_recipient(&self) -> &str {
        if self.recipient_given && !self.recipient.trim().is_empty() {
            return self.recipient.as_str();
        }
        fail(&format!(
            "{} requires an explicit `--to <RECIPIENT>`",
            self.cmd
        ))
    }

    pub(crate) fn call_with_failover<T, F>(&self, call: F) -> std::io::Result<(SocketAddr, T)>
    where
        F: FnMut(SocketAddr) -> std::io::Result<T>,
    {
        session::call_with_peer_failover(
            xcr_cli::cli_network(),
            self.wallet_path.path(),
            self.explicit_node(),
            &self.explicit_nodes,
            call,
        )
    }

    pub(crate) fn call_rpc<T, F>(&self, call: F) -> std::io::Result<T>
    where
        F: FnMut(SocketAddr) -> std::io::Result<T>,
    {
        self.call_with_failover(call).map(|(_, v)| v)
    }

    pub(crate) fn unlock_wallet(&self) -> std::io::Result<session::UnlockedWalletHandle> {
        self.wallet_session.unlock()
    }
}

/// The flags that set a trade-only key's limits. Each is `None` until its flag is given.
#[derive(Clone, Copy, Default)]
struct TradeBandArgs {
    min_sell_bits: Option<u64>,
    max_buy_bits: Option<u64>,
    max_units_day: Option<u64>,
    max_units_order: Option<u64>,
    max_fee_bits: Option<u64>,
    max_fee_bits_day: Option<u64>,
}

/// Strictly parses a numeric CLI flag value, returning a sanitized error string on typos instead
/// of falling back to a default (`17 H-06`, `17 M-05`).
pub(crate) fn parse_strict_flag<T: std::str::FromStr>(
    flag: &str,
    value: &str,
) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("{flag} takes a whole number, got `{}`", clean_term(value)))
}

/// The number after a flag. A value that is not a whole number stops the command: these flags
/// set limits and times, and a silently replaced typo would set the wrong one.
fn number_flag(flag: &str, value: &str) -> Option<u64> {
    match parse_strict_flag(flag, value) {
        Ok(n) => Some(n),
        Err(e) => fail(&e),
    }
}

/// Parses a required whole-number flag value. Typos must not become `0` or silent defaults (`17 H-06`).
fn parse_flag<T: std::str::FromStr>(flag: &str, value: &str) -> T {
    match parse_strict_flag(flag, value) {
        Ok(n) => n,
        Err(e) => fail(&e),
    }
}

/// Ensures background Silent-SOS workers finish cleanly before exiting (`17 H-04`).
fn exit_cli(code: i32) -> ! {
    xcr_cli::silent_sos::finish_background();
    process::exit(code);
}

/// The network a run is for: `--testnet` (or legacy `--practice`), `--devnet`, `--mainnet`, or
/// `--network <mainnet|testnet|practice|devnet>`; mainnet when none is given (`[S5-C7]`, `[S5-M5]`).
fn network_from_args(args: &[String]) -> Result<xcr_consensus::NetworkProfile, String> {
    use xcr_consensus::NetworkProfile;
    let mut found = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let n = match args[idx].as_str() {
            "--testnet" | "--practice" => {
                idx += 1;
                NetworkProfile::TestnetBeta
            }
            "--devnet" => {
                idx += 1;
                NetworkProfile::LocalDevnet
            }
            "--mainnet" => {
                idx += 1;
                NetworkProfile::Mainnet
            }
            "--network" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err(
                        "--network requires a value (mainnet, testnet, or devnet)".to_owned()
                    );
                };
                idx += 2;
                session::parse_network_name(val)?
            }
            _ => {
                idx += 1;
                continue;
            }
        };
        if found.is_some_and(|f| f != n) {
            return Err("choose one of --testnet, --devnet and --mainnet".to_owned());
        }
        found = Some(n);
    }
    Ok(found.unwrap_or(NetworkProfile::Mainnet))
}

/// Returns `false` for strictly local/offline commands so implicit Mainnet peer discovery never
/// stalls offline invocations (`check-seed`, `encrypt-wallet`, `backup`, `release-sign`, etc.).
fn command_needs_network(cmd: &str) -> bool {
    !matches!(
        cmd,
        "check-seed"
            | "encrypt-wallet"
            | "decrypt-wallet"
            | "backup"
            | "century-backup"
            | "recover"
            | "century-recover"
            | "split-backup"
            | "combine-backup"
            | "export-pubkey"
            | "export-view-key"
            | "cold-sign"
            | "prove-address"
            | "verify-address-proof"
            | "history"
            | "tax-export"
            | "pool-keys"
            | "pool-target"
            | "daily-limit"
            | "set-birthday-epoch"
            | "birthday-epoch"
            | "stealth-address"
            | "pocket-id"
            | "release-keygen"
            | "release-sign"
            | "release-archives-sign"
            | "release-authority"
            | "release-policy"
            | "release-key-create"
            | "release-key-update"
            | "release-key-remove"
            | "release-cosign"
            | "release-combine"
            | "node-release-sign"
            | "node-release-signal"
            | "estate-seal-inspect"
            | "estate-seal-combine"
            | "presigned-sign"
            | "channel-tick"
            | "htlc-secret"
            | "btc-htlc-script"
            | "ln-gen-invoice"
            | "ln-decode"
            | "multisig-create"
            | "multisig-sign"
            | "multisig-combine"
            | "escape-policy-plan"
            | "copilot-key"
            | "copilot-undo-code"
            | "shield-set"
            | "shield-off"
            | "shield-keep"
            | "shield-status"
            | "shield-trust"
            | "shield-untrust"
            | "copilot-clear"
            | "group-tab-create"
            | "group-tab-join"
            | "group-tab-invite"
            | "group-tab-list"
            | "group-tab-add"
            | "group-tab-sign"
            | "group-tab-import"
            | "group-tab-export"
            | "group-tab-balances"
            | "legacy-export-executor-card"
            | "raw-lane-hex"
            | "agent-key"
            | "sos-guard-list"
            | "sos-guard-remove"
            | "sos-threshold"
            | "sos-remove"
            | "sos-status"
            | "verify-backup"
            | "heartbeat-schedule"
            | "handle-pins"
            | "pair-approve"
            | "pair-receive"
            | "offline-pay"
            | "offline-list"
            | "offline-relay-sign"
            | "fiat-escrow-inspect"
            | "fiat-escrow-buyer-sign"
    )
}

fn main() {
    // Dispatch CLI execution onto a dedicated 16 MiB stack thread so Windows's 1 MiB default
    // main-thread stack never overflows during STARK proving, `SLH-DSA-256s`, or `ML-KEM-1024`
    // (`[S5-H5]`).
    if let Err(e) = session::run_on_large_stack(run_cli_main) {
        eprintln!("error: failed to start 16 MiB worker thread: {e}");
        process::exit(1);
    }
}

/// Installs the bit-exact-verified SIMD crypto backend once at CLI startup, logging loudly if
/// parity verification ever fails instead of silently swallowing errors (`Q-05`).
fn install_cli_simd_backend() {
    match xcr_crypto_simd::install_simd_backend() {
        Ok(_) | Err(xcr_crypto::backend::BackendParityError::AlreadyRegistered) => {}
        Err(e) => {
            eprintln!(
                "warning: verified SIMD crypto backend parity check failed ({e:?}); continuing with ScalarBackend"
            );
        }
    }
}

/// On Windows, double-clicking `xcr-cli.exe` in File Explorer passes zero arguments and closes
/// the console window immediately on exit. When attached to an interactive terminal (outside CI),
/// pause with a helpful prompt — and offer to launch sibling `xcr-console.exe` on Enter.
#[cfg(windows)]
fn handle_windows_no_args_launch() -> ! {
    use std::io::{self, IsTerminal, Write};
    if io::stdin().is_terminal() && io::stdout().is_terminal() && env::var_os("CI").is_none() {
        let sibling_console = env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|dir| dir.join("xcr-console.exe")))
            .filter(|p| p.is_file());

        eprintln!();
        eprintln!("----------------------------------------------------------------------");
        eprintln!("Tip: xcr-cli.exe is the command-line tool (run from PowerShell/Terminal).");
        if let Some(console_exe) = sibling_console {
            eprint!(
                "Press Enter to open Credits Console (xcr-console.exe), or type 'q' + Enter to close: "
            );
            let _ = io::stderr().flush();
            let mut line = String::new();
            if io::stdin().read_line(&mut line).is_ok()
                && line.trim().is_empty()
                && let Ok(status) = process::Command::new(&console_exe).status()
            {
                exit_cli(status.code().unwrap_or(0));
            }
        } else {
            eprintln!("For the interactive Wallet & Miner app, open xcr-console.exe instead.");
            eprint!("Press Enter to close...");
            let _ = io::stderr().flush();
            let mut line = String::new();
            let _ = io::stdin().read_line(&mut line);
        }
    }
    exit_cli(2);
}

fn run_cli_main() {
    install_cli_simd_backend();
    let mut args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd_owned) = args.first().cloned() else {
        print_usage();
        #[cfg(windows)]
        handle_windows_no_args_launch();
        #[cfg(not(windows))]
        exit_cli(2);
    };
    let cmd = cmd_owned.as_str();
    if matches!(cmd, "--help" | "-h" | "help") {
        print_usage();
        return;
    }
    if matches!(cmd, "--version" | "-V" | "version") {
        println!("xcr-cli {}", xcr_primitives::FULL_VERSION);
        return;
    }
    // One network per run, chosen before anything opens a wallet: it decides which of the
    // wallet's keys every command uses.
    match network_from_args(&args) {
        Ok(n) => xcr_cli::set_cli_network(n),
        Err(e) => {
            eprintln!("{}", clean_term_multiline(&e));
            exit_cli(2);
        }
    }
    // Proof of reserves, receipts and refunds read their own options (`merchant_cli.rs`).
    if let Some(code) = merchant_cli::main_command(&args) {
        exit_cli(code);
    }
    // PIN cash links read their own options too (`cash_link_cli.rs`).
    if let Some(code) = cash_link_cli::main_command(&args) {
        exit_cli(code);
    }
    // Proofs of Innocence on pool payments read their own options (`innocence_cli.rs`).
    if let Some(code) = innocence_cli::main_command(&args) {
        exit_cli(code);
    }
    // Watch-only audit descriptors (`IFR-19`), non-custodial swap-maker (`IFR-15`), and bounded
    // recurring mandates (`IFR-18`) read their own positional arguments and dedicated flags.
    if let Some(code) = commands::main_command(&args) {
        exit_cli(code);
    }
    if matches!(cmd, "release-verify" | "node-release-verify") {
        exit_cli(run_release_verify_cli(cmd, &args[1..]));
    }

    let mut node_addr = SocketAddr::from(([127, 0, 0, 1], 9400));
    let mut node_list: Vec<SocketAddr> = Vec::new();
    let mut node_given = false;
    let mut wallet_path = PathBuf::from("./credit.wallet");
    let mut from_phrase = false;
    let mut bundle_path = PathBuf::from("./cold_tx.bundle");
    let mut amount_override: Option<Amount> = None;
    let mut chips: u128 = 100;
    let mut chips_given = false;
    let mut recipient = String::from("merchant-default");
    let mut recipient_given = false;
    let mut memo = String::new();
    let mut viewing_key = ZeroizingString::default();
    let mut invoice_id = String::new();
    let mut voucher_uri = ZeroizingString::default();
    let mut pico_total: Option<u128> = None;
    let mut handle_arg = String::new();
    let mut password_stdin = false;
    let mut query_arg = String::new();
    let mut challenge_arg = String::new();
    let mut address_arg = String::new();
    let mut out_path: Option<PathBuf> = None;
    let mut new_wallet_path: Option<PathBuf> = None;
    let mut tax_year: Option<i64> = None;
    let mut threshold: u8 = 2;
    let mut total_shares: u8 = 3;
    let mut shares_list = ZeroizingString::default();
    let mut pubkey_hex = String::new();
    let mut unsigned_uri = String::new();
    let mut signed_uri = String::new();
    let mut batch_spec = String::new();
    let mut split_ways: u64 = 2;
    let mut sub_label = String::from("Subscription");
    let mut sub_interval: u64 = 2_592_000;
    let mut sub_id: u64 = 1;
    let mut bench_txs: usize = 300;
    let mut bench_streams: usize = 24;
    let mut multisig_policy_uri = String::new();
    let mut replaces_authority = String::new();
    let mut node_data_dir: Option<PathBuf> = None;
    let mut source_tree_root_hex = String::new();
    let mut built_binary = None;
    let mut toolchain_digest_hex = String::new();
    let mut multisig_members_csv = String::new();
    let mut custodian_key = String::new();
    let mut new_custodian_key = String::new();
    let mut multisig_signatures_csv = ZeroizingString::default();
    let mut hashlock_hex = String::new();
    let mut preimage_hex = ZeroizingString::default();
    let mut contract_id_hex = String::new();
    let mut timelock_secs: u64 = 3_600;
    let mut counter_lock = false;
    let mut their_expiry_unix: u64 = 0;
    let mut their_confirmations: u32 = 0;
    let mut check_uri = ZeroizingString::default();
    let mut reading_uri = String::new();
    let mut tranche_specs: Vec<String> = Vec::new();
    let mut counter_asset = String::from("BTC-LN");
    let mut counter_amount = String::from("0.00100000");
    let mut script_uri = String::new();
    let mut limited_key_uri = ZeroizingString::default();
    let mut sponsor_wallet: Option<PathBuf> = None;
    let mut asset_ticker = String::from("VIP2027");
    let mut asset_supply: u64 = 1_000;
    let mut is_heir_role = false;
    let mut dex_sell = true;
    let mut dex_ioc = false;
    let mut price_bits: u128 = 10_000;
    let mut fee_token_units: u64 = 1;
    let mut out_asset_hex = String::new();
    let mut min_out_units: u128 = 1;
    let mut lane_id: u32 = 1;
    let mut collection_name = String::from("CREDITS-GENESIS");
    let mut schema_name = String::from("ISO-AUDIT-V1");
    let mut param_key = String::from("min_relay_fee_bits");
    let mut param_key_override: Option<String> = None;
    let mut param_value: u64 = 500;
    let mut param_value_override: Option<u64> = None;
    let mut vote_choice = String::from("yes");
    let mut strict_shield = false;
    let mut public_payment = false;
    let mut escape_only = false;
    let mut allowlist_csv = String::new();
    let mut proof_arg = String::new();
    let mut feed_id = String::from("USD/XCR");
    let mut fiat_cents: u64 = 500;
    let mut role_arg = String::from("gov");
    let mut owner_arg = String::new();
    let mut use_guardian = false;
    let mut inactivity_epochs: u64 = xcr_sdk::DEFAULT_LEGACY_INACTIVITY_EPOCHS;
    let mut grace_epochs: u64 = xcr_sdk::DEFAULT_LEGACY_GRACE_EPOCHS;
    let mut grace_epochs_override: Option<u64> = None;
    let mut deeds_recipient_index: u8 = 0;
    let mut legacy_recipients: Vec<String> = Vec::new();
    let mut genesis_headers_hex = String::new();
    let mut genesis_headers_file: Option<PathBuf> = None;
    let mut executor_key_uri = ZeroizingString::default();
    let mut manifest_path: Option<PathBuf> = None;
    let mut target_arg = String::new();
    let mut release_artifacts: Vec<(String, String, PathBuf)> = Vec::new();
    let mut release_tag = String::new();
    let mut release_channel = String::new();
    let mut release_archives: Vec<(String, PathBuf)> = Vec::new();
    let mut protocol_version_arg: u16 = 0;
    let mut required_by_epoch_arg: Option<u64> = None;
    let mut admin_cookie_path: Option<PathBuf> = None;
    let mut group_name = String::new();
    let mut group_arg = String::new();
    let mut member_name = String::new();
    let mut code_arg = ZeroizingString::default();
    let mut split_arg = String::new();
    let mut duress_pin = ZeroizingString::default();
    let mut sos_tickets: u16 = xcr_sdk::DEFAULT_SOS_TICKETS;
    let mut sos_first_id: u64 = 0;
    let mut sos_delay_secs: u64 = 0;
    let mut not_before_unix: Option<u64> = None;
    let mut units_arg: Option<u64> = None;
    let mut pool_fee_bps: u16 = xcr_sdk::POOL_FEE_TIER_STANDARD_BPS;
    let mut band_min_sell_bits: Option<u64> = None;
    let mut band_max_buy_bits: Option<u64> = None;
    let mut band_max_units_day: Option<u64> = None;
    let mut band_max_units_order: Option<u64> = None;
    let mut band_max_fee_bits: Option<u64> = None;
    let mut band_max_fee_bits_day: Option<u64> = None;
    let mut auto_shield = false;
    let mut consolidate = false;
    let mut scheme_arg: Option<String> = None;
    let mut use_escape = false;
    let mut use_shake256 = false;
    let mut use_v4 = false;
    let mut reset_cursor = false;
    let mut birthday_epoch: Option<u64> = None;
    let mut start_index: u64 = 0;
    let mut from_epoch: Option<u64> = None;
    let mut to_epoch: Option<u64> = None;
    let mut committee_root_hex = String::new();
    let mut state_root_hex = String::new();
    let mut min_quorum: u128 = 1;
    let mut checkpoint_file: Option<PathBuf> = None;
    let mut view_tag_filter: Option<u8> = None;
    let mut pq_view_tag_filter: Option<u8> = None;
    let mut output_hex = String::new();
    let mut memo_hex = String::new();
    let mut target_notes: usize = 1;
    let mut batch_size: usize = 16;
    let mut note_position: Option<u64> = None;
    let mut active_era: Option<u32> = None;
    let mut request_file: Option<PathBuf> = None;
    let mut omr_max_matches: u16 = 64;
    let mut omr_profile: Option<String> = None;
    let mut locktime_unix: Option<u64> = None;
    let mut allow_unchecked = false;
    let mut cross_target_attested = false;
    let mut schedule_path: Option<PathBuf> = None;
    let mut first_epoch: Option<u64> = None;
    let mut interval_epochs: Option<u64> = None;
    let mut count_arg: Option<usize> = None;
    let mut signal_file: Option<PathBuf> = None;
    let mut signal_hex = String::new();
    let mut proposal_id_hex = String::new();
    let mut days_arg: Option<u64> = None;
    let mut mediator_pubkey_hex = String::new();
    let mut bond_amount: Option<Amount> = None;
    let mut fiat_label = String::new();
    let mut ticket_arg = String::new();
    let mut pair_request = String::new();
    let mut pair_bundle = ZeroizingString::default();
    let mut words_sas = String::new();
    let mut full_seed = false;
    let mut sender_address_hex = String::new();
    let mut url_arg = String::new();
    let mut spent_nullifiers_file: Option<PathBuf> = None;
    let mut source_zone_id: Option<u32> = None;
    let mut target_zone_id: Option<u32> = None;
    let mut claimable_amount: Option<Amount> = None;
    let mut locator_hex = String::new();

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            // The network itself was read before this loop (`network_from_args`).
            "--testnet" | "--practice" | "--devnet" | "--mainnet" => {
                i += 1;
            }
            "--network" if i + 1 < args.len() => {
                i += 2;
            }
            "--node" if i + 1 < args.len() => {
                node_given = true;
                node_addr = args[i + 1].parse().unwrap_or_else(|e| {
                    eprintln!("invalid --node socket address: {e}");
                    process::exit(2);
                });
                i += 2;
            }
            "--nodes" if i + 1 < args.len() => {
                for item in args[i + 1]
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let parsed: SocketAddr = item.parse().unwrap_or_else(|e| {
                        eprintln!("invalid address '{}' in --nodes: {e}", clean_term(item));
                        process::exit(2);
                    });
                    node_list.push(parsed);
                }
                i += 2;
            }
            "--wallet" if i + 1 < args.len() => {
                wallet_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--from-phrase" => {
                from_phrase = true;
                i += 1;
            }
            "--bundle" if i + 1 < args.len() => {
                bundle_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--amount" if i + 1 < args.len() => {
                amount_override = Some(parse_decimal_xcr(&args[i + 1]).unwrap_or_else(|| {
                    eprintln!(
                        "invalid decimal XCR --amount '{}'",
                        clean_term(&args[i + 1])
                    );
                    process::exit(2);
                }));
                i += 2;
            }
            "--chips" if i + 1 < args.len() => {
                chips = args[i + 1].parse().unwrap_or_else(|e| {
                    eprintln!("invalid --chips integer: {e}");
                    process::exit(2);
                });
                chips_given = true;
                i += 2;
            }
            "--to" if i + 1 < args.len() => {
                recipient = args[i + 1].clone();
                recipient_given = true;
                legacy_recipients.push(args[i + 1].clone());
                i += 2;
            }
            "--memo" if i + 1 < args.len() => {
                memo = args[i + 1].clone();
                i += 2;
            }
            "--viewing-key" if i + 1 < args.len() => {
                viewing_key = take_arg_secret(&mut args[i + 1]);
                i += 2;
            }
            "--invoice" if i + 1 < args.len() => {
                invoice_id = args[i + 1].clone();
                i += 2;
            }
            "--voucher" if i + 1 < args.len() => {
                voucher_uri = take_arg_secret(&mut args[i + 1]);
                i += 2;
            }
            "--pico" if i + 1 < args.len() => {
                pico_total = Some(args[i + 1].replace('_', "").parse().unwrap_or_else(|_| {
                    fail("--pico must be a whole number of pico-XCR (1,000,000 to the bit)")
                }));
                i += 2;
            }
            // Recovery words rebuild the whole wallet: they are typed at a hidden prompt or
            // piped in (`--password-stdin`), never given on the command line, where every user
            // of the computer can read them in the process list.
            "--words" => fail(
                "--words is not accepted: recovery words on the command line can be read by every user of this computer. Run the command without it and type them at the prompt, or pipe them in with --password-stdin (the wallet's passphrase on the first line, the words on the second).",
            ),
            "--handle" if i + 1 < args.len() => {
                handle_arg = args[i + 1].clone();
                i += 2;
            }
            "--password-stdin" => {
                password_stdin = true;
                i += 1;
            }
            "--challenge" if i + 1 < args.len() => {
                challenge_arg = args[i + 1].clone();
                i += 2;
            }
            "--address" if i + 1 < args.len() => {
                address_arg = args[i + 1].clone();
                i += 2;
            }
            "--new-wallet" if i + 1 < args.len() => {
                new_wallet_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--year" if i + 1 < args.len() => {
                match args[i + 1].parse::<i64>() {
                    Ok(y) => tax_year = Some(y),
                    Err(_) => fail("--year takes a year such as 2027"),
                }
                i += 2;
            }
            "--query" if i + 1 < args.len() => {
                query_arg = args[i + 1].clone();
                i += 2;
            }
            "--threshold" if i + 1 < args.len() => {
                threshold = parse_flag("--threshold", &args[i + 1]);
                i += 2;
            }
            "--shares" if i + 1 < args.len() => {
                total_shares = parse_flag("--shares", &args[i + 1]);
                i += 2;
            }
            "--shares-list" if i + 1 < args.len() => {
                shares_list = take_arg_secret(&mut args[i + 1]);
                i += 2;
            }
            "--cards" if i + 1 < args.len() => {
                shares_list = take_arg_secret(&mut args[i + 1]);
                i += 2;
            }
            "--pubkey" if i + 1 < args.len() => {
                pubkey_hex = args[i + 1].clone();
                i += 2;
            }
            "--unsigned" if i + 1 < args.len() => {
                unsigned_uri = args[i + 1].clone();
                i += 2;
            }
            "--signed" if i + 1 < args.len() => {
                signed_uri = args[i + 1].clone();
                i += 2;
            }
            "--batch" if i + 1 < args.len() => {
                batch_spec = args[i + 1].clone();
                i += 2;
            }
            "--ways" if i + 1 < args.len() => {
                split_ways = parse_flag("--ways", &args[i + 1]);
                i += 2;
            }
            "--label" if i + 1 < args.len() => {
                sub_label = args[i + 1].clone();
                i += 2;
            }
            "--interval-secs" if i + 1 < args.len() => {
                sub_interval = parse_flag("--interval-secs", &args[i + 1]);
                i += 2;
            }
            "--id" if i + 1 < args.len() => {
                sub_id = parse_flag("--id", &args[i + 1]);
                i += 2;
            }
            "--txs" if i + 1 < args.len() => {
                bench_txs = parse_flag("--txs", &args[i + 1]);
                i += 2;
            }
            "--streams" if i + 1 < args.len() => {
                bench_streams = parse_flag("--streams", &args[i + 1]);
                i += 2;
            }
            "--policy" if i + 1 < args.len() => {
                multisig_policy_uri = args[i + 1].clone();
                i += 2;
            }
            "--replaces" if i + 1 < args.len() => {
                replaces_authority = args[i + 1].clone();
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                node_data_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--source-tree-root" if i + 1 < args.len() => {
                source_tree_root_hex = args[i + 1].clone();
                i += 2;
            }
            "--toolchain-digest" if i + 1 < args.len() => {
                toolchain_digest_hex = args[i + 1].clone();
                i += 2;
            }
            "--built-binary" if i + 1 < args.len() => {
                built_binary = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--members" if i + 1 < args.len() => {
                multisig_members_csv = args[i + 1].clone();
                i += 2;
            }
            "--key" if i + 1 < args.len() => {
                custodian_key = args[i + 1].clone();
                i += 2;
            }
            "--new-key" if i + 1 < args.len() => {
                new_custodian_key = args[i + 1].clone();
                i += 2;
            }
            "--signatures" if i + 1 < args.len() => {
                multisig_signatures_csv = take_arg_secret(&mut args[i + 1]);
                i += 2;
            }
            "--hashlock" | "--beacon" if i + 1 < args.len() => {
                hashlock_hex = args[i + 1].clone();
                i += 2;
            }
            "--preimage" if i + 1 < args.len() => {
                preimage_hex = take_arg_secret(&mut args[i + 1]);
                i += 2;
            }
            "--escrow-id" | "--channel-id" | "--contract-id" | "--offer-id"
                if i + 1 < args.len() =>
            {
                contract_id_hex = args[i + 1].clone();
                i += 2;
            }
            "--vault-id" | "--asset-id" | "--group-pledge-id" | "--order-id" | "--deed-id"
            | "--endorsement-id" | "--poll-id" | "--claim-id" | "--note-id" | "--send-id"
                if i + 1 < args.len() =>
            {
                contract_id_hex = args[i + 1].clone();
                i += 2;
            }
            "--check-id" if i + 1 < args.len() => {
                contract_id_hex = args[i + 1].clone();
                i += 2;
            }
            "--script" if i + 1 < args.len() => {
                script_uri = args[i + 1].clone();
                i += 2;
            }
            "--session-key" if i + 1 < args.len() => {
                limited_key_uri = take_arg_secret(&mut args[i + 1]);
                i += 2;
            }
            "--sponsor-wallet" if i + 1 < args.len() => {
                sponsor_wallet = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--ticker" if i + 1 < args.len() => {
                asset_ticker = args[i + 1].clone();
                i += 2;
            }
            "--supply" | "--units" if i + 1 < args.len() => {
                let parsed: u64 = parse_flag(&args[i], &args[i + 1]);
                units_arg = Some(parsed);
                asset_supply = parsed;
                i += 2;
            }
            "--heir" => {
                is_heir_role = true;
                i += 1;
            }
            "--window" if i + 1 < args.len() => {
                timelock_secs =
                    xcr_cli::cancellable::parse_window(&args[i + 1]).unwrap_or_else(|| {
                        eprintln!(
                            "invalid --window '{}' (try 10m, 1h or 24h)",
                            clean_term(&args[i + 1])
                        );
                        process::exit(2);
                    });
                i += 2;
            }
            "--timelock-secs" if i + 1 < args.len() => {
                timelock_secs = parse_flag("--timelock-secs", &args[i + 1]);
                i += 2;
            }
            "--counter-lock" => {
                counter_lock = true;
                i += 1;
            }
            "--their-expiry" if i + 1 < args.len() => {
                their_expiry_unix = parse_flag("--their-expiry", &args[i + 1]);
                i += 2;
            }
            "--confirmations" if i + 1 < args.len() => {
                their_confirmations = parse_flag("--confirmations", &args[i + 1]);
                i += 2;
            }
            "--check" if i + 1 < args.len() => {
                check_uri = take_arg_secret(&mut args[i + 1]);
                i += 2;
            }
            "--reading" if i + 1 < args.len() => {
                reading_uri = args[i + 1].clone();
                i += 2;
            }
            "--tranche" if i + 1 < args.len() => {
                tranche_specs.push(args[i + 1].clone());
                i += 2;
            }
            "--asset" if i + 1 < args.len() => {
                counter_asset = args[i + 1].clone();
                i += 2;
            }
            "--counter-amount" if i + 1 < args.len() => {
                counter_amount = args[i + 1].clone();
                i += 2;
            }
            "--sell" => {
                dex_sell = true;
                i += 1;
            }
            "--buy" => {
                dex_sell = false;
                i += 1;
            }
            "--ioc" => {
                dex_ioc = true;
                i += 1;
            }
            "--price-bits" if i + 1 < args.len() => {
                price_bits = parse_flag("--price-bits", &args[i + 1]);
                i += 2;
            }
            "--fee-token-units" if i + 1 < args.len() => {
                fee_token_units = parse_flag("--fee-token-units", &args[i + 1]);
                i += 2;
            }
            "--fee-bps" => {
                let Some(raw) = args.get(i + 1) else {
                    fail("--fee-bps requires a fee tier (5, 30, or 100)");
                };
                pool_fee_bps =
                    commands::pools::parse_pool_fee_bps(raw).unwrap_or_else(|e| fail(&e));
                i += 2;
            }
            "--out-asset" if i + 1 < args.len() => {
                out_asset_hex = args[i + 1].clone();
                i += 2;
            }
            "--min-units" if i + 1 < args.len() => {
                min_out_units = parse_flag("--min-units", &args[i + 1]);
                i += 2;
            }
            "--lane" if i + 1 < args.len() => {
                lane_id = parse_flag("--lane", &args[i + 1]);
                i += 2;
            }
            "--collection" if i + 1 < args.len() => {
                collection_name = args[i + 1].clone();
                i += 2;
            }
            "--schema" if i + 1 < args.len() => {
                schema_name = args[i + 1].clone();
                i += 2;
            }
            "--param" if i + 1 < args.len() => {
                param_key = args[i + 1].clone();
                param_key_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--value" if i + 1 < args.len() => {
                let v: u64 = parse_flag("--value", &args[i + 1]);
                param_value = v;
                param_value_override = Some(v);
                i += 2;
            }
            "--choice" if i + 1 < args.len() => {
                vote_choice = args[i + 1].clone();
                i += 2;
            }
            "--strict" => {
                strict_shield = true;
                i += 1;
            }
            "--public" => {
                public_payment = true;
                i += 1;
            }
            "--escape-only" => {
                escape_only = true;
                i += 1;
            }
            "--allowlist" if i + 1 < args.len() => {
                allowlist_csv = args[i + 1].clone();
                i += 2;
            }
            "--proof" if i + 1 < args.len() => {
                proof_arg = args[i + 1].clone();
                i += 2;
            }
            "--feed" if i + 1 < args.len() => {
                feed_id = args[i + 1].clone();
                i += 2;
            }
            "--cents" if i + 1 < args.len() => {
                fiat_cents = parse_flag("--cents", &args[i + 1]);
                i += 2;
            }
            "--role" if i + 1 < args.len() => {
                role_arg = args[i + 1].clone();
                i += 2;
            }
            "--owner" if i + 1 < args.len() => {
                owner_arg = args[i + 1].clone();
                i += 2;
            }
            "--guardian" => {
                use_guardian = true;
                i += 1;
            }
            "--inactivity-days" if i + 1 < args.len() => {
                let days: u64 = parse_flag("--inactivity-days", &args[i + 1]);
                inactivity_epochs = days.saturating_mul(1_440);
                i += 2;
            }
            "--inactivity-epochs" if i + 1 < args.len() => {
                inactivity_epochs = parse_flag("--inactivity-epochs", &args[i + 1]);
                i += 2;
            }
            "--grace-days" if i + 1 < args.len() => {
                let days: u64 = parse_flag("--grace-days", &args[i + 1]);
                grace_epochs = days.saturating_mul(1_440);
                grace_epochs_override = Some(grace_epochs);
                i += 2;
            }
            "--grace-epochs" if i + 1 < args.len() => {
                grace_epochs = parse_flag("--grace-epochs", &args[i + 1]);
                grace_epochs_override = Some(grace_epochs);
                i += 2;
            }
            "--deeds-index" if i + 1 < args.len() => {
                deeds_recipient_index = parse_flag("--deeds-index", &args[i + 1]);
                i += 2;
            }
            "--headers" if i + 1 < args.len() => {
                genesis_headers_hex = args[i + 1].clone();
                i += 2;
            }
            "--name" if i + 1 < args.len() => {
                group_name = args[i + 1].clone();
                i += 2;
            }
            "--group" if i + 1 < args.len() => {
                group_arg = args[i + 1].clone();
                i += 2;
            }
            "--as" if i + 1 < args.len() => {
                member_name = args[i + 1].clone();
                i += 2;
            }
            "--code" if i + 1 < args.len() => {
                code_arg = take_arg_secret(&mut args[i + 1]);
                i += 2;
            }
            "--split" if i + 1 < args.len() => {
                split_arg = args[i + 1].clone();
                i += 2;
            }
            "--duress-pin" if i + 1 < args.len() => {
                duress_pin = take_arg_secret(&mut args[i + 1]);
                i += 2;
            }
            "--tickets" if i + 1 < args.len() => {
                sos_tickets = parse_flag("--tickets", &args[i + 1]);
                i += 2;
            }
            "--first-id" if i + 1 < args.len() => {
                sos_first_id = parse_flag("--first-id", &args[i + 1]);
                i += 2;
            }
            "--delay-secs" if i + 1 < args.len() => {
                sos_delay_secs = parse_flag("--delay-secs", &args[i + 1]);
                i += 2;
            }
            "--not-before" if i + 1 < args.len() => {
                not_before_unix = number_flag("--not-before", &args[i + 1]);
                i += 2;
            }
            "--min-sell-bits" if i + 1 < args.len() => {
                band_min_sell_bits = number_flag("--min-sell-bits", &args[i + 1]);
                i += 2;
            }
            "--max-buy-bits" if i + 1 < args.len() => {
                band_max_buy_bits = number_flag("--max-buy-bits", &args[i + 1]);
                i += 2;
            }
            "--max-units-day" if i + 1 < args.len() => {
                band_max_units_day = number_flag("--max-units-day", &args[i + 1]);
                i += 2;
            }
            "--max-units-order" if i + 1 < args.len() => {
                band_max_units_order = number_flag("--max-units-order", &args[i + 1]);
                i += 2;
            }
            "--max-fee-bits" if i + 1 < args.len() => {
                band_max_fee_bits = number_flag("--max-fee-bits", &args[i + 1]);
                i += 2;
            }
            "--max-fee-bits-day" if i + 1 < args.len() => {
                band_max_fee_bits_day = number_flag("--max-fee-bits-day", &args[i + 1]);
                i += 2;
            }
            "--headers-file" if i + 1 < args.len() => {
                genesis_headers_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            flag @ ("--parent-header" | "--child-header") => {
                eprintln!(
                    "{flag} was removed: two Bitcoin headers no longer unlock Mainnet. Pass the whole header chain from the block after the pinned checkpoint with --headers or --headers-file."
                );
                process::exit(2);
            }
            "--executor-key" if i + 1 < args.len() => {
                executor_key_uri = take_arg_secret(&mut args[i + 1]);
                i += 2;
            }
            "--manifest" if i + 1 < args.len() => {
                manifest_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--target" if i + 1 < args.len() => {
                target_arg = args[i + 1].clone();
                i += 2;
            }
            "--artifact" if i + 3 < args.len() => {
                release_artifacts.push((
                    args[i + 1].clone(),
                    args[i + 2].clone(),
                    PathBuf::from(&args[i + 3]),
                ));
                i += 4;
            }
            "--tag" if i + 1 < args.len() => {
                release_tag = args[i + 1].clone();
                i += 2;
            }
            "--channel" if i + 1 < args.len() => {
                release_channel = args[i + 1].clone();
                i += 2;
            }
            "--archive" if i + 2 < args.len() => {
                release_archives.push((args[i + 1].clone(), PathBuf::from(&args[i + 2])));
                i += 3;
            }
            "--protocol-version" if i + 1 < args.len() => {
                protocol_version_arg = parse_flag("--protocol-version", &args[i + 1]);
                i += 2;
            }
            "--required-by-epoch" if i + 1 < args.len() => {
                required_by_epoch_arg = Some(parse_flag("--required-by-epoch", &args[i + 1]));
                i += 2;
            }
            "--admin-cookie" if i + 1 < args.len() => {
                admin_cookie_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--auto-shield" | "--shield" => {
                auto_shield = true;
                i += 1;
            }
            "--consolidate" => {
                consolidate = true;
                i += 1;
            }
            "--scheme" if i + 1 < args.len() => {
                scheme_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--use-escape" => {
                use_escape = true;
                i += 1;
            }
            "--shake256" => {
                use_shake256 = true;
                i += 1;
            }
            "--v4" => {
                use_v4 = true;
                i += 1;
            }
            "--reset-cursor" => {
                reset_cursor = true;
                i += 1;
            }
            "--birthday-epoch" | "--epoch" if i + 1 < args.len() => {
                birthday_epoch = Some(parse_flag(&args[i], &args[i + 1]));
                i += 2;
            }
            "--start-index" if i + 1 < args.len() => {
                start_index = parse_flag("--start-index", &args[i + 1]);
                i += 2;
            }
            "--from-epoch" if i + 1 < args.len() => {
                from_epoch = Some(parse_flag("--from-epoch", &args[i + 1]));
                i += 2;
            }
            "--to-epoch" if i + 1 < args.len() => {
                to_epoch = Some(parse_flag("--to-epoch", &args[i + 1]));
                i += 2;
            }
            "--committee-root" if i + 1 < args.len() => {
                committee_root_hex = args[i + 1].clone();
                i += 2;
            }
            "--state-root" if i + 1 < args.len() => {
                state_root_hex = args[i + 1].clone();
                i += 2;
            }
            "--min-quorum" if i + 1 < args.len() => {
                min_quorum = parse_flag("--min-quorum", &args[i + 1]);
                i += 2;
            }
            "--checkpoint-file" if i + 1 < args.len() => {
                checkpoint_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--view-tag" if i + 1 < args.len() => {
                view_tag_filter = Some(parse_flag("--view-tag", &args[i + 1]));
                i += 2;
            }
            "--pq-view-tag" if i + 1 < args.len() => {
                pq_view_tag_filter = Some(parse_flag("--pq-view-tag", &args[i + 1]));
                i += 2;
            }
            "--output-hex" if i + 1 < args.len() => {
                output_hex = args[i + 1].clone();
                i += 2;
            }
            "--memo-hex" if i + 1 < args.len() => {
                memo_hex = args[i + 1].clone();
                i += 2;
            }
            "--target-notes" if i + 1 < args.len() => {
                target_notes = parse_flag("--target-notes", &args[i + 1]);
                i += 2;
            }
            "--batch-size" if i + 1 < args.len() => {
                batch_size = parse_flag("--batch-size", &args[i + 1]);
                i += 2;
            }
            "--position" if i + 1 < args.len() => {
                note_position = Some(parse_flag("--position", &args[i + 1]));
                i += 2;
            }
            "--active-era" if i + 1 < args.len() => {
                active_era = Some(parse_flag("--active-era", &args[i + 1]));
                i += 2;
            }
            "--request-file" if i + 1 < args.len() => {
                request_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--max-matches" if i + 1 < args.len() => {
                omr_max_matches = parse_flag("--max-matches", &args[i + 1]);
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                omr_profile = Some(args[i + 1].clone());
                i += 2;
            }
            "--locktime" if i + 1 < args.len() => {
                locktime_unix = Some(parse_flag("--locktime", &args[i + 1]));
                i += 2;
            }
            "--allow-unchecked" => {
                allow_unchecked = true;
                i += 1;
            }
            "--cross-target-attested" => {
                cross_target_attested = true;
                i += 1;
            }
            "--schedule" if i + 1 < args.len() => {
                schedule_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--first-epoch" if i + 1 < args.len() => {
                first_epoch = Some(parse_flag("--first-epoch", &args[i + 1]));
                i += 2;
            }
            "--interval-epochs" if i + 1 < args.len() => {
                interval_epochs = Some(parse_flag("--interval-epochs", &args[i + 1]));
                i += 2;
            }
            "--count" if i + 1 < args.len() => {
                count_arg = Some(parse_flag("--count", &args[i + 1]));
                i += 2;
            }
            "--signal-file" if i + 1 < args.len() => {
                signal_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--signal-hex" if i + 1 < args.len() => {
                signal_hex = args[i + 1].clone();
                i += 2;
            }
            "--proposal-id" if i + 1 < args.len() => {
                proposal_id_hex = args[i + 1].clone();
                i += 2;
            }
            "--days" if i + 1 < args.len() => {
                days_arg = Some(parse_flag("--days", &args[i + 1]));
                i += 2;
            }
            "--mediator-pubkey" if i + 1 < args.len() => {
                mediator_pubkey_hex = args[i + 1].clone();
                i += 2;
            }
            "--bond" if i + 1 < args.len() => {
                bond_amount = Some(parse_decimal_xcr(&args[i + 1]).unwrap_or_else(|| {
                    fail(&format!(
                        "invalid decimal XCR --bond '{}'",
                        clean_term(&args[i + 1])
                    ))
                }));
                i += 2;
            }
            "--fiat-label" if i + 1 < args.len() => {
                fiat_label = args[i + 1].clone();
                i += 2;
            }
            "--ticket" if i + 1 < args.len() => {
                ticket_arg = args[i + 1].clone();
                i += 2;
            }
            "--pair-request" if i + 1 < args.len() => {
                pair_request = args[i + 1].clone();
                i += 2;
            }
            "--pair-bundle" if i + 1 < args.len() => {
                pair_bundle = take_arg_secret(&mut args[i + 1]);
                i += 2;
            }
            "--sas-words" | "--confirm-words" if i + 1 < args.len() => {
                words_sas = args[i + 1].clone();
                i += 2;
            }
            "--full-seed" => {
                full_seed = true;
                i += 1;
            }
            "--sender-address" if i + 1 < args.len() => {
                sender_address_hex = args[i + 1].clone();
                i += 2;
            }
            "--url" if i + 1 < args.len() => {
                url_arg = args[i + 1].clone();
                i += 2;
            }
            "--spent-nullifiers-file" if i + 1 < args.len() => {
                spent_nullifiers_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--source-zone" if i + 1 < args.len() => {
                source_zone_id = Some(parse_flag("--source-zone", &args[i + 1]));
                i += 2;
            }
            "--target-zone" if i + 1 < args.len() => {
                target_zone_id = Some(parse_flag("--target-zone", &args[i + 1]));
                i += 2;
            }
            "--claimable" if i + 1 < args.len() => {
                claimable_amount = Some(parse_decimal_xcr(&args[i + 1]).unwrap_or_else(|| {
                    fail(&format!(
                        "invalid decimal XCR --claimable '{}'",
                        clean_term(&args[i + 1])
                    ))
                }));
                i += 2;
            }
            "--locator-hex" if i + 1 < args.len() => {
                locator_hex = args[i + 1].clone();
                i += 2;
            }
            other => {
                eprintln!("unknown option: {}", clean_term(other));
                print_usage();
                exit_cli(2);
            }
        }
    }

    let explicit_nodes = node_list.clone();
    let active_network = xcr_cli::cli_network();
    // On any public network (implicit Mainnet, explicit `--mainnet`, or `--testnet`/`--practice`)
    // without `--node`/`--nodes`, resolve a live peer from `PeerBook` + LAN/DHT discovery ONLY for
    // online commands (`[S5-C7]`).
    if command_needs_network(cmd) {
        node_addr = session::resolve_node_addr_for_network(
            active_network,
            &wallet_path,
            node_given.then_some(node_addr),
            &explicit_nodes,
        );
    }

    // Passphrases come from standard input (`--password-stdin`) or a no-echo prompt, never from
    // the command line or the environment (`passphrase_input`).
    // When `--from-phrase` is set, do NOT consume the first `--password-stdin` line for `--wallet`
    // because the release command reads the launch phrase directly instead of opening any wallet.
    let passphrases = if password_stdin {
        passphrase_input::PassphraseInput::from_stdin().unwrap_or_else(|e| fail(&format!("{e}")))
    } else {
        passphrase_input::PassphraseInput::Terminal
    };
    let wallet = if from_phrase {
        xcr_cli::WalletFile::new(wallet_path.clone())
    } else {
        passphrases
            .wallet(wallet_path.clone())
            .unwrap_or_else(|e| fail(&format!("{e}")))
    };

    // `MD-19`: Resolve sensitive secrets strictly via `-` (stdin) or `@<owner-only-file>`,
    // FAILING CLOSED whenever a raw inline secret literal is passed directly on `argv`!
    let resolve_secret = |flag: &str,
                          slot: &mut ZeroizingString,
                          forbid_raw_argv: bool,
                          resolve_at_file: bool,
                          allow_estate_at_passthrough: bool| {
        if slot.is_empty() {
            return;
        }
        if forbid_raw_argv
            && let Err(msg) = validate_secret_argv_spec(
                flag,
                slot.as_str(),
                flag == "--shares-list" || allow_estate_at_passthrough,
            )
        {
            fail(&msg);
        }
        let raw = slot.as_str();
        if raw == "-" {
            *slot = passphrases
                .resolve_secret_arg(flag, "-")
                .unwrap_or_else(|e| fail(&format!("{e}")));
        } else if allow_estate_at_passthrough
            && raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .all(|item| item.starts_with('@'))
        {
            // `estate-seal-* --cards @card1.txt,@card2.txt`: paths only, read owner-only by `estate_seal`.
        } else if resolve_at_file && raw.starts_with('@') {
            *slot = passphrases
                .resolve_secret_arg(flag, raw)
                .unwrap_or_else(|e| fail(&format!("{e}")));
        }
    };
    let is_estate_cmd = cmd.starts_with("estate-seal-");
    resolve_secret("--viewing-key", &mut viewing_key, true, true, false);
    // `RB2-M1` / `RB3-M3` / `MD-19`: `voucher-claim` (`xcrv1_...`) and `drop-claim`
    // (`xcrdrop1_...`) carry bearer secrets on `--voucher` and must pass `-` or `@<owner-file>`;
    // `sponsor-register-account`, `sponsor-register-handle`, `channel-close` / `paychan-close`,
    // and `drop-reclaim` remain usable inline while still supporting `-` / `@file`.
    resolve_secret(
        "--voucher",
        &mut voucher_uri,
        voucher_flag_forbids_raw_argv(cmd),
        true,
        false,
    );
    resolve_secret("--shares-list", &mut shares_list, true, true, is_estate_cmd);
    resolve_secret(
        "--signatures",
        &mut multisig_signatures_csv,
        false,
        true,
        false,
    );
    resolve_secret("--preimage", &mut preimage_hex, true, true, false);
    resolve_secret("--session-key", &mut limited_key_uri, true, true, false);
    resolve_secret("--check", &mut check_uri, false, true, false);
    // `--code` is shared by public keys (`copilot-register`), group tabs (`@file` via `read_code_argument`),
    // and undo codes, so only `-` stdin resolution is applied here while still zeroizing `code_arg`.
    resolve_secret("--code", &mut code_arg, false, false, false);
    resolve_secret("--duress-pin", &mut duress_pin, true, true, false);
    resolve_secret("--executor-key", &mut executor_key_uri, true, true, false);
    resolve_secret("--pair-bundle", &mut pair_bundle, false, true, false);

    if node_list.is_empty() {
        if matches!(cmd, "bench" | "attack-audit") {
            node_list = session::discover_network_peers(
                active_network,
                &wallet_path,
                node_given.then_some(node_addr),
                &explicit_nodes,
            );
        } else {
            node_list.push(node_addr);
        }
    }

    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let wallet_session = session::CliWalletSession::new(wallet.clone());

    let opts = CliOpts {
        cmd: cmd.to_owned(),
        node_addr,
        node_given,
        explicit_nodes,
        node_list: node_list.clone(),
        wallet_path: wallet.clone(),
        wallet_session: wallet_session.clone(),
        from_phrase,
        bundle_path: bundle_path.clone(),
        amount_override,
        chips,
        chips_given,
        recipient: recipient.clone(),
        recipient_given,
        memo: memo.clone(),
        viewing_key,
        invoice_id: invoice_id.clone(),
        voucher_uri,
        handle_arg: handle_arg.clone(),
        passphrases: passphrases.clone(),
        query_arg: query_arg.clone(),
        challenge_arg: challenge_arg.clone(),
        address_arg: address_arg.clone(),
        out_path: out_path.clone(),
        new_wallet_path: new_wallet_path.clone(),
        tax_year,
        threshold,
        total_shares,
        shares_list,
        pubkey_hex: pubkey_hex.clone(),
        unsigned_uri: unsigned_uri.clone(),
        signed_uri: signed_uri.clone(),
        batch_spec: batch_spec.clone(),
        split_ways,
        sub_label: sub_label.clone(),
        sub_interval,
        sub_id,
        multisig_policy_uri: multisig_policy_uri.clone(),
        replaces_authority: replaces_authority.clone(),
        node_data_dir: node_data_dir.clone(),
        source_tree_root_hex: source_tree_root_hex.clone(),
        toolchain_digest_hex: toolchain_digest_hex.clone(),
        built_binary: built_binary.clone(),
        multisig_members_csv: multisig_members_csv.clone(),
        custodian_key: custodian_key.clone(),
        new_custodian_key: new_custodian_key.clone(),
        multisig_signatures_csv,
        hashlock_hex: hashlock_hex.clone(),
        preimage_hex,
        contract_id_hex: contract_id_hex.clone(),
        timelock_secs,
        counter_lock,
        their_expiry_unix,
        their_confirmations,
        check_uri,
        reading_uri: reading_uri.clone(),
        tranche_specs: tranche_specs.clone(),
        counter_asset: counter_asset.clone(),
        counter_amount: counter_amount.clone(),
        script_uri: script_uri.clone(),
        limited_key_uri,
        sponsor_wallet: sponsor_wallet.clone(),
        asset_ticker: asset_ticker.clone(),
        asset_supply,
        is_heir_role,
        dex_sell,
        dex_ioc,
        price_bits,
        fee_token_units,
        out_asset_hex: out_asset_hex.clone(),
        min_out_units,
        lane_id,
        collection_name: collection_name.clone(),
        schema_name: schema_name.clone(),
        param_key: param_key.clone(),
        param_key_override: param_key_override.clone(),
        param_value,
        param_value_override,
        vote_choice: vote_choice.clone(),
        strict_shield,
        public_payment,
        escape_only,
        allowlist_csv: allowlist_csv.clone(),
        proof_arg: proof_arg.clone(),
        feed_id: feed_id.clone(),
        fiat_cents,
        role_arg: role_arg.clone(),
        owner_arg: owner_arg.clone(),
        use_guardian,
        inactivity_epochs,
        grace_epochs,
        grace_epochs_override,
        deeds_recipient_index,
        legacy_recipients: legacy_recipients.clone(),
        genesis_headers_hex: genesis_headers_hex.clone(),
        genesis_headers_file: genesis_headers_file.clone(),
        executor_key_uri,
        manifest_path: manifest_path.clone(),
        target_arg: target_arg.clone(),
        release_artifacts: release_artifacts.clone(),
        release_tag: release_tag.clone(),
        release_channel: release_channel.clone(),
        release_archives: release_archives.clone(),
        protocol_version_arg,
        required_by_epoch_arg,
        admin_cookie_path: admin_cookie_path.clone(),
        group_name: group_name.clone(),
        group_arg: group_arg.clone(),
        member_name: member_name.clone(),
        code_arg,
        split_arg: split_arg.clone(),
        duress_pin,
        sos_tickets,
        sos_first_id,
        sos_delay_secs,
        now_unix,
        not_before_unix,
        units_arg,
        pool_fee_bps,
        band_args: TradeBandArgs {
            min_sell_bits: band_min_sell_bits,
            max_buy_bits: band_max_buy_bits,
            max_units_day: band_max_units_day,
            max_units_order: band_max_units_order,
            max_fee_bits: band_max_fee_bits,
            max_fee_bits_day: band_max_fee_bits_day,
        },
        auto_shield,
        consolidate,
        scheme_arg,
        use_escape,
        use_shake256,
        use_v4,
        reset_cursor,
        birthday_epoch,
        start_index,
        from_epoch,
        to_epoch,
        committee_root_hex,
        state_root_hex,
        min_quorum,
        checkpoint_file,
        view_tag_filter,
        pq_view_tag_filter,
        output_hex,
        memo_hex,
        target_notes,
        batch_size,
        note_position,
        active_era,
        request_file,
        omr_max_matches,
        omr_profile,
        locktime_unix,
        allow_unchecked,
        cross_target_attested,
        schedule_path,
        first_epoch,
        interval_epochs,
        count_arg,
        signal_file,
        signal_hex,
        proposal_id_hex,
        days_arg,
        mediator_pubkey_hex,
        bond_amount,
        fiat_label,
        ticket_arg,
        pair_request,
        pair_bundle,
        words_sas,
        full_seed,
        sender_address_hex,
        url_arg,
        spent_nullifiers_file,
        source_zone_id,
        target_zone_id,
        claimable_amount,
        locator_hex,
    };
    xcr_sdk::set_explicit_admin_cookie_path(admin_cookie_path);
    // On Mainnet, refuse spending/signing with pre-rotation clock-seeded wallets (`!is_current_seed`),
    // while still permitting inspection, backup, and `move-wallet` migration. Uses the single-unlock
    // `wallet_session` cache so downstream commands never re-run Argon2id (`[S5-H5]`).
    if xcr_cli::cli_network() == xcr_consensus::NetworkProfile::Mainnet
        && !from_phrase
        && wallet_path.exists()
        && !matches!(
            cmd,
            "check-seed"
                | "move-wallet"
                | "backup"
                | "century-backup"
                | "split-backup"
                | "encrypt-wallet"
                | "decrypt-wallet"
                | "init-wallet"
                | "recover"
                | "century-recover"
                | "combine-backup"
                | "status"
                | "inspect"
                | "resolve"
                | "light-sync"
                | "reannounce-stealth"
                | "pool-omr-digest"
                | "omr-fetch-chunked"
                | "pool-omr-digest-chunked"
                | "pool-target"
                | "daily-limit"
                | "escape-policy-plan"
                | "bench"
                | "attack-audit"
                | "shutdown"
                | "verify-address-proof"
                | "cold-prepare"
                | "cold-broadcast"
                | "cold-claim-prepare"
                | "cold-claim-broadcast"
                | "presigned-broadcast"
                | "pool-audit"
                | "unlock-genesis"
                | "unlock-genesis-headers"
                | "legacy-sweep-pool"
                | "estate-seal-inspect"
                | "estate-seal-combine"
                | "estate-seal-claim"
                | "node-release-seed"
                | "node-release-signal"
                | "node-update-status"
                | "verify-backup"
                | "heartbeat-submit"
                | "fee-market"
                | "work-credit-rate"
                | "state-commitment"
                | "transport-locators"
                | "submit-locality-bridge"
                | "locality-bridge-status"
                | "holder-tally"
                | "submit-holder-signal"
                | "offline-relay-submit"
                | "fiat-escrow-inspect"
                | "pair-receive"
        )
        && let Ok(chk) = wallet_session.seed_check()
        && (!chk.current || chk.file_leaks_seed)
    {
        fail(&format!(
            "{} was created by an earlier build whose seed or salt may be unsafe on Mainnet; migrate first with `xcr-cli move-wallet --wallet {} --new-wallet <NEW_PATH>`",
            wallet_path.display(),
            wallet_path.display()
        ));
    }
    match cmd {
        "status" => cmd_status(&opts),
        "init-wallet" => cmd_init_wallet(&opts),
        "split-backup" => cmd_split_backup(&opts),
        "combine-backup" => cmd_combine_backup(&opts),
        "export-pubkey" => cmd_export_pubkey(&opts),
        "cold-prepare" => cmd_cold_prepare(&opts),
        "cold-sign" => cmd_cold_sign(&opts),
        "cold-broadcast" => cmd_cold_broadcast(&opts),
        "export-view-key" => cmd_export_view_key(&opts),
        "cold-claim-prepare" => cmd_cold_claim_prepare(&opts),
        "cold-claim-broadcast" => cmd_cold_claim_broadcast(&opts),
        "pay-multi" | "batch-pay" => cmd_pay_multi(&opts),
        "split-bill" => cmd_split_bill(&opts),
        "sub-add" => cmd_sub_add(&opts),
        "sub-list" => cmd_sub_list(&opts),
        "sub-cancel" => cmd_sub_cancel(&opts),
        "sub-run" => cmd_sub_run(&opts),
        "encrypt-wallet" => cmd_encrypt_wallet(&opts),
        "decrypt-wallet" => cmd_decrypt_wallet(&opts),
        "check-seed" => cmd_check_seed(&opts),
        "move-wallet" => cmd_move_wallet(&opts),
        "prove-address" => cmd_prove_address(&opts),
        "verify-address-proof" => cmd_verify_address_proof(&opts),
        "tax-export" => cmd_tax_export(&opts),
        "history" => cmd_history(&opts),
        "inspect" => cmd_inspect(&opts),
        "watch" => cmd_watch(&opts),
        // Quantum-safe shielded pool (docs/QUANTUM_READINESS.md item 14).
        "pool-keys" => cmd_pool_keys(&opts),
        "pool-balance" | "pool-audit" => cmd_pool_balance(&opts),
        "pool-shield" | "pool-send" | "pool-unshield" => cmd_pool_shield(&opts),
        "pool-status" => cmd_pool_status(&opts),
        "pool-target" => cmd_pool_target(&opts),
        "set-birthday-epoch" | "birthday-epoch" => cmd_set_birthday_epoch(&opts),
        "consolidate-pool" | "pool-consolidate" => cmd_consolidate_pool(&opts),
        "revive-retired-note" | "pool-revive" => cmd_revive_retired_note(&opts),
        "emergency-exit-pool" | "pool-emergency-exit" => cmd_emergency_exit_pool(&opts),
        "pool-omr-hint" => cmd_pool_omr_hint(&opts),
        "pool-omr-digest" => cmd_pool_omr_digest(&opts),
        "omr-register-chunked" | "pool-omr-hint-chunked" => cmd_omr_register_chunked(&opts),
        "omr-fetch-chunked" | "pool-omr-digest-chunked" => cmd_omr_fetch_chunked(&opts),
        "balance" => cmd_balance(&opts),
        "pay" => cmd_pay(&opts),
        "http402-pay" => cmd_http402_pay(&opts),
        "cancel-pending-nonce" | "cancel-nonce" => cmd_cancel_pending_nonce(&opts),
        "direct-stealth" | "stealth-pay" => cmd_direct_stealth(&opts),
        "sweep-node-wallet" => cmd_sweep_node_wallet(&opts),
        "verify-backup" => cmd_verify_backup(&opts),
        "pair-approve" => cmd_pair_approve(&opts),
        "pair-receive" | "pair-complete" => cmd_pair_receive(&opts),
        "fee-market" => cmd_fee_market(&opts),
        "work-credit-rate" => cmd_work_credit_rate(&opts),
        "state-commitment" => cmd_state_commitment(&opts),
        "transport-locators" => cmd_transport_locators(&opts),
        "submit-locality-bridge" => cmd_submit_locality_bridge(&opts),
        "locality-bridge-status" => cmd_locality_bridge_status(&opts),
        "heartbeat-schedule" => cmd_heartbeat_schedule(&opts),
        "heartbeat-submit" => cmd_heartbeat_submit(&opts),
        "handle-pins" => cmd_handle_pins(&opts),
        "approve-handle-pin" | "handle-approve-change" => cmd_approve_handle_pin(&opts),
        "sponsor-voucher" => cmd_sponsor_voucher(&opts),
        "sponsor-register-account" => cmd_sponsor_register_account(&opts),
        "sponsor-register-handle" => cmd_sponsor_register_handle(&opts),
        "replace-escape-key" | "escape-key-replace" => cmd_replace_escape_key(&opts),
        "accept-swap-offer" => cmd_accept_swap_offer(&opts),
        "cancel-swap-offer" => cmd_cancel_swap_offer(&opts),
        "build-holder-signal" => cmd_build_holder_signal(&opts),
        "submit-holder-signal" | "holder-signal" => cmd_submit_holder_signal(&opts),
        "holder-tally" => cmd_holder_tally(&opts),
        "offline-set-aside" => cmd_offline_set_aside(&opts),
        "offline-pay" => cmd_offline_pay(&opts),
        "offline-accept" => cmd_offline_accept(&opts),
        "offline-list" => cmd_offline_list(&opts),
        "offline-refresh" => cmd_offline_refresh(&opts),
        "offline-relay-sign" => cmd_offline_relay_sign(&opts),
        "offline-relay-submit" => cmd_offline_relay_submit(&opts),
        "fiat-escrow-lock" => cmd_fiat_escrow_lock(&opts),
        "fiat-escrow-inspect" => cmd_fiat_escrow_inspect(&opts),
        "fiat-escrow-buyer-sign" => cmd_fiat_escrow_buyer_sign(&opts),
        "fiat-escrow-release" => cmd_fiat_escrow_release(&opts),
        "invoice" => cmd_invoice(&opts),
        "voucher-create" => cmd_voucher_create(&opts),
        "voucher-claim" => cmd_voucher_claim(&opts),
        "backup" => cmd_backup(&opts),
        "century-backup" => cmd_century_backup(&opts),
        "recover" => cmd_recover(&opts),
        "century-recover" => cmd_century_recover(&opts),
        "alias-set" => cmd_alias_set(&opts),
        "resolve" => cmd_resolve(&opts),
        "light-verify" => cmd_light_verify(&opts),
        "light-sync" => cmd_light_sync(&opts),
        "shutdown" => cmd_shutdown(&opts),
        "bench" => {
            if let Err(e) = run_tps_benchmark(&node_list, bench_txs, bench_streams) {
                fail(&format!("bench failed: {e}"));
            }
        }
        "attack-audit" => match run_adversarial_attack_suite(&node_list) {
            Ok(true) => {}
            Ok(false) => process::exit(1),
            Err(e) => fail(&format!("attack-audit failed: {e}")),
        },
        "stealth-address" => cmd_stealth_address(&opts),
        "scan" | "claim-stealth" => cmd_scan(&opts),
        "reannounce-stealth" => cmd_reannounce_stealth(&opts),
        "multisig-create" => cmd_multisig_create(&opts),
        "multisig-sign" => cmd_multisig_sign(&opts),
        "multisig-combine" => cmd_multisig_combine(&opts),
        "htlc-secret" => cmd_htlc_secret(&opts),
        "htlc-lock" => cmd_htlc_lock(&opts),
        "htlc-claim" => cmd_htlc_claim(&opts),
        "htlc-refund" => cmd_htlc_refund(&opts),
        "htlc-list" => cmd_htlc_list(&opts),
        "channel-open" => cmd_channel_open(&opts),
        "channel-tick" => {
            // With `--pico <N>` the voucher is a sub-bit one: its total is N pico-XCR
            // (1,000,000 to the bit). The payee closes the channel with either kind.
            let signed = match pico_total {
                Some(pico) => cli_paychan_tick_subbit_offline(&wallet, &contract_id_hex, pico),
                None => cli_paychan_tick_offline(&wallet, &contract_id_hex, resolved_amount()),
            };
            match signed {
                Ok(uri) => println!("Off-Chain Streaming Voucher: {uri}"),
                Err(e) => fail(&format!("channel-tick failed: {e}")),
            }
        }
        "channel-close" => cmd_channel_close(&opts),
        "channel-reclaim" => cmd_channel_reclaim(&opts),
        "channel-list" => cmd_channel_list(&opts),
        "check-issue" => cmd_check_issue(&opts),
        "check-cash" => cmd_check_cash(&opts),
        "check-cancel" => cmd_check_cancel(&opts),
        "check-status" => cmd_check_status(&opts),
        "metered-check-issue" => commands::metered_cheques::cmd_metered_check_issue(&opts),
        "metered-check-reading" => commands::metered_cheques::cmd_metered_check_reading(&opts),
        "metered-check-cash" => commands::metered_cheques::cmd_metered_check_cash(&opts),
        "metered-check-cancel" => commands::metered_cheques::cmd_metered_check_cancel(&opts),
        "milestone-pledge-create" => {
            commands::milestone_pledges::cmd_milestone_pledge_create(&opts)
        }
        "milestone-pledge-show" => commands::milestone_pledges::cmd_milestone_pledge_show(&opts),
        "milestone-pledge-list" => commands::milestone_pledges::cmd_milestone_pledge_list(&opts),
        "milestone-pledge-veto" => commands::milestone_pledges::cmd_milestone_pledge_veto(&opts),
        "milestone-pledge-unveto" => {
            commands::milestone_pledges::cmd_milestone_pledge_unveto(&opts)
        }
        "offer-post" => cmd_offer_post(&opts),
        "offer-list" => cmd_offer_list(&opts),
        "script-inheritance" => cmd_script_inheritance(&opts),
        "script-lock" => cmd_script_lock(&opts),
        "script-spend" => cmd_script_spend(&opts),
        "limited-key-issue" => cmd_limited_key_issue(&opts),
        "limited-key-pay" => cmd_limited_key_pay(&opts),
        "limited-key-revoke" => cmd_limited_key_revoke(&opts),
        "token-issue" => cmd_token_issue(&opts),
        "token-send" => cmd_token_send(&opts),
        "token-list" => cmd_token_list(&opts),
        "group-pledge-create" => cmd_group_pledge_create(&opts),
        "group-pledge-join" => cmd_group_pledge_join(&opts),
        "group-pledge-finalize" => cmd_group_pledge_finalize(&opts),
        "supply-check" => cmd_supply_check(&opts),
        "order-place" => cmd_order_place(&opts),
        "order-cancel" => cmd_order_cancel(&opts),
        "order-book" => cmd_order_book(&opts),
        "pay-converting" => cmd_pay_converting(&opts),
        "token-send-fee-in-token" => cmd_token_send_fee_in_token(&opts),
        "handle-register" => cmd_handle_register(&opts),
        "handle-transfer" => cmd_handle_transfer(&opts),
        "handle-release" => cmd_handle_release(&opts),
        "handle-resolve" => cmd_handle_resolve(&opts),
        "lane-pay" => cmd_lane_pay(&opts),
        "lane-advance" => cmd_lane_advance(&opts),
        "bundle" => cmd_bundle(&opts),
        "deed-issue" => cmd_deed_issue(&opts),
        "deed-send" => cmd_deed_send(&opts),
        "endorse" => cmd_endorse(&opts),
        "endorse-revoke" => cmd_endorse_revoke(&opts),
        "deed-list" => cmd_deed_list(&opts),
        "deed-show" => cmd_deed_show(&opts),
        "endorse-verify" => cmd_endorse_verify(&opts),
        "poll-create" => cmd_poll_create(&opts),
        "poll-delegate" => cmd_poll_delegate(&opts),
        "poll-vote" => cmd_poll_vote(&opts),
        "poll-list" => cmd_poll_list(&opts),
        "deposit-filter" => cmd_deposit_filter(&opts),
        "deposit-filter-show" => cmd_deposit_filter_show(&opts),
        "deposit-filter-clear" => cmd_deposit_filter_clear(&opts),
        "key-change" | "rotate-key" | "escape-rotate-key" => cmd_key_change(&opts),
        "escape-key-register" | "register-escape-key" => cmd_escape_key_register(&opts),
        "escape-policy-plan" => cmd_escape_policy_plan(&opts),
        "key-record" => cmd_key_record(&opts),
        "ln-gen-invoice" => cmd_ln_gen_invoice(&opts),
        "ln-decode" => cmd_ln_decode(&opts),
        "ln-swap-lock" => cmd_ln_swap_lock(&opts),
        "btc-htlc-script" => cmd_btc_htlc_script(&opts),
        "raw-lane-hex" => cmd_raw_lane_hex(&opts),
        "unlock-genesis" => cmd_unlock_genesis(&opts),
        "pocket-id" => cmd_account_id(&opts),
        "release-keygen" => {
            let scheme = opts
                .scheme_arg
                .as_deref()
                .map(|raw| session::parse_pq_scheme(raw).unwrap_or_else(|e| fail(&e)));
            let res = cli_release_keygen(&wallet).and_then(|_| match scheme {
                Some(s) => xcr_cli::release_cli::cli_release_authority_with_scheme(&wallet, s),
                None => xcr_cli::release_cli::cli_release_authority(&wallet),
            });
            match res {
                Ok(authority) => {
                    println!("Authentication key : {}", authority.classical_pubkey_hex());
                    println!(
                        "Key custodian authentication key : {}",
                        authority.authority_key_hex()
                    );
                    if scheme.is_none()
                        && let Ok(slh_auth) =
                            xcr_cli::release_cli::cli_release_authority_with_scheme(
                                &wallet,
                                xcr_crypto::SignatureScheme::SlhDsa256s,
                            )
                    {
                        println!(
                            "SLH-DSA-256s post-lattice key    : {}",
                            slh_auth.authority_key_hex()
                        );
                    }
                    println!(
                        "Give the key custodian authentication key to `release-policy --members`."
                    );
                }
                Err(e) => fail(&format!("release-keygen failed: {e}")),
            }
        }
        "release-sign" => cmd_release_sign(&opts),
        "release-archives-sign" => cmd_release_archives_sign(&opts),
        "release-authority" => {
            let authority = xcr_sdk::ReleaseAuthority::official();
            println!("Authentication key : {}", authority.classical_pubkey_hex());
            println!("Release key : {}", authority.authority_key_hex());
        }
        "release-policy" => cmd_release_policy(&opts),
        "release-key-create" => {
            cmd_release_key_change(&opts, xcr_cli::release_cli::CustodianKeyAction::Create)
        }
        "release-key-update" => {
            cmd_release_key_change(&opts, xcr_cli::release_cli::CustodianKeyAction::Update)
        }
        "release-key-remove" => {
            cmd_release_key_change(&opts, xcr_cli::release_cli::CustodianKeyAction::Remove)
        }
        "release-cosign" => cmd_release_cosign(&opts),
        "release-combine" => cmd_release_combine(&opts),
        "liquidity-add" | "liquidity-remove" => cmd_liquidity_add(&opts),
        "swap" => cmd_swap(&opts),
        "liquidity-list" | "price-list" => cmd_liquidity_list(&opts),
        "price-report" => cmd_price_report(&opts),
        "pay-local-currency" => cmd_pay_local_currency(&opts),
        "pay-free" => cmd_pay_free(&opts),
        "held-payment-create" => cmd_held_payment_create(&opts),
        "send-cancellable" => cancellable_cmds::cmd_send_cancellable(&opts),
        "cancel-send" => cancellable_cmds::cmd_cancel_send(&opts),
        "pending-sends" => cancellable_cmds::cmd_pending_sends(&opts),
        "shield-set" => copilot_cmds::cmd_shield_set(&opts),
        "shield-off" => copilot_cmds::cmd_shield_off(&opts),
        "shield-keep" => copilot_cmds::cmd_shield_keep(&opts),
        "shield-status" => copilot_cmds::cmd_shield_status(&opts),
        "shield-trust" => copilot_cmds::cmd_shield_trust(&opts),
        "shield-untrust" => copilot_cmds::cmd_shield_untrust(&opts),
        "copilot-set" => copilot_cmds::cmd_copilot_set(&opts),
        "copilot-clear" => copilot_cmds::cmd_copilot_clear(&opts),
        "copilot-watch" => copilot_cmds::cmd_copilot_watch(&opts),
        "copilot-check" => copilot_cmds::cmd_copilot_check(&opts),
        "copilot-ask-undo" => copilot_cmds::cmd_copilot_ask_undo(&opts),
        "copilot-undo-code" => copilot_cmds::cmd_copilot_undo_code(&opts),
        "copilot-undo" => copilot_cmds::cmd_copilot_undo(&opts),
        "copilot-key" => copilot_cmds::cmd_copilot_key(&opts),
        "copilot-register" => copilot_cmds::cmd_copilot_register(&opts),
        "copilot-unregister" => copilot_cmds::cmd_copilot_unregister(&opts),
        "copilot-status" => copilot_cmds::cmd_copilot_status(&opts),
        "copilot-cancel" => copilot_cmds::cmd_copilot_cancel(&opts),
        "group-tab-create" => group_tab_cmds::cmd_group_tab_create(&opts),
        "group-tab-join" => group_tab_cmds::cmd_group_tab_join(&opts),
        "group-tab-invite" => group_tab_cmds::cmd_group_tab_invite(&opts),
        "group-tab-list" => group_tab_cmds::cmd_group_tab_list(&opts),
        "group-tab-add" => group_tab_cmds::cmd_group_tab_add(&opts),
        "group-tab-sign" => group_tab_cmds::cmd_group_tab_sign(&opts),
        "group-tab-import" => group_tab_cmds::cmd_group_tab_import(&opts),
        "group-tab-export" => group_tab_cmds::cmd_group_tab_export(&opts),
        "group-tab-balances" => group_tab_cmds::cmd_group_tab_balances(&opts),
        "group-tab-settle" => group_tab_cmds::cmd_group_tab_settle(&opts),
        "sos-enrol" => sos_cmds::cmd_sos_enrol(&opts),
        "sos-fund" => sos_cmds::cmd_sos_fund(&opts),
        "sos-sweep" => sos_cmds::cmd_sos_sweep(&opts),
        "sos-status" => sos_cmds::cmd_sos_status(&opts),
        "sos-threshold" => sos_cmds::cmd_sos_threshold(&opts),
        "sos-remove" => sos_cmds::cmd_sos_remove(&opts),
        "sos-drill" => sos_cmds::cmd_sos_drill(&opts),
        "sos-guard-add" => sos_cmds::cmd_sos_guard_add(&opts),
        "sos-guard-list" => sos_cmds::cmd_sos_guard_list(&opts),
        "sos-guard-remove" => sos_cmds::cmd_sos_guard_remove(&opts),
        "sos-watch" => sos_cmds::cmd_sos_watch(&opts),
        "held-payment-claim" => cmd_held_payment_claim(&opts),
        "drop-create" => cmd_drop_create(&opts),
        "drop-claim" => cmd_drop_claim(&opts),
        "drop-reclaim" => cmd_drop_reclaim(&opts),
        "burn-xcr" | "burn-token" => cmd_burn_xcr(&opts),
        "presigned-prepare" => cmd_presigned_prepare(&opts),
        "presigned-sign" => match cli_presigned_sign_offline(&wallet, &unsigned_uri) {
            Ok(sig_bundle) => println!("Signed pre-signed transfer: {sig_bundle}"),
            Err(e) => fail(&format!("presigned-sign failed: {e}")),
        },
        "presigned-broadcast" => cmd_presigned_broadcast(&opts),
        "restricted-key-bind" => cmd_restricted_key_bind(&opts),
        "restricted-key-poll-vote" => cmd_restricted_key_poll_vote(&opts),
        "restricted-key-trade" => cmd_restricted_key_trade(&opts),
        "restricted-key-show" => cmd_restricted_key_show(&opts),
        "vault-deposit" => cmd_vault_deposit(&opts),
        "vault-withdraw" => cmd_vault_withdraw(&opts),
        "vault-cancel" => cmd_vault_cancel(&opts),
        "vault-status" => cmd_vault_status(&opts),
        "legacy-set" => cmd_legacy_set(&opts),
        "legacy-clear" => cmd_legacy_clear(&opts),
        "legacy-ping" => cmd_legacy_ping(&opts),
        "legacy-cancel-claim" => cmd_legacy_cancel_claim(&opts),
        "legacy-status" => cmd_legacy_status(&opts),
        "legacy-export-executor-card" => cmd_legacy_export_executor_card(&opts),
        "legacy-sweep-pool" => cmd_legacy_sweep_pool(&opts),
        "legacy-scan" => cmd_legacy_scan(&opts),
        "estate-seal-split" => cmd_estate_seal_split(&opts),
        "estate-seal-inspect" => cmd_estate_seal_inspect(&opts),
        "estate-seal-combine" => cmd_estate_seal_combine(&opts),
        "estate-seal-claim" => cmd_estate_seal_claim(&opts),
        "unlock-genesis-headers" => cmd_unlock_genesis_headers(&opts),
        "node-release-sign" => cmd_node_release_sign(&opts),
        "node-release-seed" => cmd_node_release_seed(&opts),
        "node-release-signal" => cmd_node_release_signal(&opts),
        "node-update-status" => cmd_node_update_status(&opts),
        "agent-key" => cmd_agent_key(&opts),
        _ => {
            print_usage();
            process::exit(2);
        }
    }
    // Lets anything still being sent in the background finish. Nothing is, for almost every
    // command.
    xcr_cli::silent_sos::finish_background();
}

fn print_usage() {
    eprintln!(
        "Usage: xcr-cli <status|daily-limit|fee-market|fee-market-4d|work-credit-rate|state-commitment|transport-locators|submit-locality-bridge|locality-bridge-status|revive-account|stableswap-pool|pool-liquidity-curve|stableswap|batch-auction|atomic-bundle|agent-quota|dtn-voucher|htlc-claim-spv|multisig-escape|claim-cross-shard-receipt|legacy-revive|register-extension-rollup|submit-extension-batch-da|release-keygen|release-authority|release-sign|release-archives-sign|release-policy|release-cosign|release-combine|release-verify|node-release-verify|agent-key|node-update-status|node-release-sign|node-release-seed|node-release-signal|init-wallet|encrypt-wallet|decrypt-wallet|sweep-node-wallet|verify-backup|pair-approve|pair-receive|split-backup|combine-backup|export-pubkey|export-view-key|export-watch-key|import-watch-key|watch-balance|watch-tax-export|cold-prepare|cold-sign|cold-broadcast|cold-claim-prepare|cold-claim-broadcast|pay|http402-pay|batch-pay|pay-multi|direct-stealth|cancel-pending-nonce|split-bill|sub-add|sub-list|sub-cancel|sub-run|mandate-create|mandate-pull|mandate-undo|mandate-cancel|mandate-list|liquidity-add|liquidity-remove|liquidity-list|swap|swap-maker|accept-swap-offer|cancel-swap-offer|fiat-escrow-lock|fiat-escrow-inspect|fiat-escrow-buyer-sign|fiat-escrow-release|offline-set-aside|offline-pay|offline-accept|offline-list|offline-refresh|offline-relay-sign|offline-relay-submit|balance|history|tax-export|prove-address|check-seed|move-wallet|verify-address-proof|watch|inspect|stealth-address|reannounce-stealth|invoice|scan|claim-stealth|voucher-create|voucher-claim|backup|recover|alias-set|resolve|handle-pins|approve-handle-pin|sponsor-voucher|sponsor-register-account|sponsor-register-handle|light-verify|light-sync|set-birthday-epoch|consolidate-pool|revive-retired-note|emergency-exit-pool|pool-omr-hint|pool-omr-digest|omr-register-chunked|omr-fetch-chunked|guardian|vault-deposit|vault-withdraw|vault-cancel|vault-status|legacy-set|legacy-clear|legacy-ping|legacy-cancel-claim|legacy-status|heartbeat-schedule|heartbeat-submit|legacy-export-executor-card|legacy-sweep-pool|pool-pay-clean|pool-accept-clean|pool-carry-forward|legacy-scan|estate-seal-split|estate-seal-inspect|estate-seal-combine|estate-seal-claim|build-holder-signal|holder-signal|submit-holder-signal|holder-tally|unlock-genesis-headers|bench|attack-audit|shutdown|reserves-build|reserves-verify|pay-with-receipt|receipt-accept|receipts|refund|send-cancellable|cancel-send|pending-sends|cash-link-create|cash-link-show|cash-link-claim|cash-link-list|cash-link-take-back|group-tab-create|group-tab-join|group-tab-invite|group-tab-list|group-tab-add|group-tab-sign|group-tab-import|group-tab-export|group-tab-balances|group-tab-settle|shield-set|shield-off|shield-keep|shield-status|shield-trust|shield-untrust|copilot-set|copilot-clear|copilot-watch|copilot-check|copilot-ask-undo|copilot-undo-code|copilot-undo|copilot-key|copilot-register|copilot-unregister|copilot-status|copilot-cancel|sos-enrol|sos-fund|sos-sweep|sos-status|sos-threshold|sos-remove|sos-drill|sos-guard-add|sos-guard-list|sos-guard-remove|sos-watch|metered-check-issue|metered-check-reading|metered-check-cash|metered-check-cancel|milestone-pledge-create|milestone-pledge-show|milestone-pledge-list|milestone-pledge-veto|milestone-pledge-unveto|key-change|rotate-key|escape-rotate-key|escape-key-register|register-escape-key|replace-escape-key|escape-policy-plan|key-record> [options]"
    );
    eprintln!(
        "Graceful daemon/service options: `swap-maker` accepts `--shutdown-file <PATH>` (clean drain when sentinel file appears) and `--shutdown-on-eof` (clean drain when stdin closes)."
    );
}

/// Returns `true` iff `--voucher` carries a bearer secret for `cmd` and must reject raw inline
/// command-line literals (`RB2-M1`, `RB3-M3`, `MD-19`). Bearer secrets (`voucher-claim`,
/// `drop-claim`) must be passed via `-` (stdin) or `@<owner-only-file>`; public signed vouchers
/// and creator-only reclaim identifiers (`sponsor-register-account`, `sponsor-register-handle`,
/// `channel-close` / `paychan-close`, `drop-reclaim`) remain usable inline while still supporting
/// `-` and `@<owner-only-file>`.
pub(crate) fn voucher_flag_forbids_raw_argv(cmd: &str) -> bool {
    matches!(cmd, "voucher-claim" | "drop-claim")
}

/// Validates that a sensitive CLI secret flag (`--viewing-key`, `--voucher`, `--shares-list`,
/// `--cards`, `--preimage`, `--session-key`, `--duress-pin`, `--executor-key`) was passed via
/// stdin (`-`) or `@<owner-only-file>` (or comma-separated `@<file1>,@<file2>` when
/// `allow_comma_at_files` is set), failing closed on raw inline literals (`MD-19`).
pub(crate) fn validate_secret_argv_spec(
    flag: &str,
    raw: &str,
    allow_comma_at_files: bool,
) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed == "-" {
        return Ok(());
    }
    if allow_comma_at_files && trimmed.contains(',') {
        let items: Vec<&str> = trimmed
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !items.is_empty()
            && items
                .iter()
                .all(|item| item.starts_with('@') && item.len() > 1)
        {
            return Ok(());
        }
    } else if let Some(path) = trimmed.strip_prefix('@')
        && !path.trim().is_empty()
    {
        return Ok(());
    }
    Err(format!(
        "refusing raw inline secret on {flag}: command-line arguments are visible in process listings. Pass `{flag} -` (stdin) or `{flag} @<owner-only-file>` instead."
    ))
}

fn fail(msg: &str) -> ! {
    eprintln!("error: {}", clean_term_multiline(msg));
    exit_cli(1);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use xcr_consensus::NetworkProfile;

    #[test]
    fn strict_numeric_flag_parser_rejects_typos_and_sanitizes_errors() {
        assert_eq!(parse_strict_flag::<u64>("--min-units", "42"), Ok(42));
        assert_eq!(
            parse_strict_flag::<u64>("--price-bits", "10000"),
            Ok(10_000)
        );
        assert_eq!(
            parse_strict_flag::<u64>("--required-by-epoch", "120"),
            Ok(120)
        );
        for (flag, bad) in [
            ("--min-units", "100k"),
            ("--min-units", ""),
            ("--price-bits", "1.5"),
            ("--fee-token-units", "one"),
            ("--id", "abc"),
            ("--required-by-epoch", "soon"),
            ("--epoch", "-5"),
            ("--from-epoch", "10x"),
            ("--to-epoch", "latest"),
            ("--timelock-secs", "1h"),
            ("--locktime", "never"),
            ("--max-matches", "9999999"),
            ("--threshold", "-1"),
            ("--ways", "two"),
        ] {
            let err = parse_strict_flag::<u16>(flag, bad).unwrap_err();
            assert!(err.contains(flag), "error must name {flag}: {err}");
        }
        // Terminal escape codes in bad flag values are sanitized out of error messages.
        let esc_err = parse_strict_flag::<u64>("--min-units", "\x1b[31mbad\x1b[0m").unwrap_err();
        assert!(!esc_err.contains('\x1b'));
    }

    #[test]
    fn cli_simd_backend_installer_is_idempotent_and_active() {
        install_cli_simd_backend();
        install_cli_simd_backend();
        assert_eq!(
            xcr_crypto::verify_backend_bit_exact(xcr_crypto::active_crypto_backend()),
            Ok(())
        );
    }

    #[test]
    fn explicit_node_is_never_overwritten_by_testnet_profile() {
        let pinned: SocketAddr = "127.0.0.1:19455".parse().unwrap();
        let resolved = session::resolve_node_addr_for_network(
            NetworkProfile::TestnetBeta,
            Path::new("./credit.wallet"),
            Some(pinned),
            &[],
        );
        assert_eq!(resolved, pinned);
    }

    #[test]
    fn offline_commands_do_not_trigger_network_discovery() {
        for cmd in [
            "daily-limit",
            "verify-backup",
            "heartbeat-schedule",
            "handle-pins",
            "pair-approve",
            "pair-receive",
            "offline-pay",
            "offline-list",
            "offline-relay-sign",
            "fiat-escrow-inspect",
            "fiat-escrow-buyer-sign",
        ] {
            assert!(
                !command_needs_network(cmd),
                "{cmd} must be offline and skip peer discovery"
            );
        }
        for cmd in [
            "fee-market",
            "holder-tally",
            "accept-swap-offer",
            "direct-stealth",
            "omr-register-chunked",
            "omr-fetch-chunked",
        ] {
            assert!(
                command_needs_network(cmd),
                "{cmd} must enable peer discovery"
            );
        }
    }

    #[test]
    fn md19_validate_secret_argv_spec_fails_closed_on_raw_inline_literals() {
        for flag in [
            "--viewing-key",
            "--voucher",
            "--shares-list",
            "--preimage",
            "--session-key",
            "--duress-pin",
            "--executor-key",
        ] {
            assert!(
                validate_secret_argv_spec(flag, "raw-secret-literal", false).is_err(),
                "{flag} must reject raw inline secret"
            );
            assert!(
                validate_secret_argv_spec(flag, "@", false).is_err(),
                "{flag} must reject bare `@` without path"
            );
            assert!(validate_secret_argv_spec(flag, "-", false).is_ok());
            assert!(validate_secret_argv_spec(flag, "@./secret.txt", false).is_ok());
        }
        // Comma-separated `@file` lists pass for `--shares-list` / `--cards`, while mixed raw
        // entries fail closed!
        assert!(validate_secret_argv_spec("--shares-list", "@c1.txt,@c2.txt", true).is_ok());
        assert!(validate_secret_argv_spec("--shares-list", "@c1.txt,xcrshare1_raw", true).is_err());

        // RB2-M1 / RB3-M3: `--voucher` forbids raw inline argv on bearer-secret commands
        // (`voucher-claim`, `drop-claim`), leaving non-secret voucher / reclaim commands working
        // cleanly while still accepting `-`/`@file`.
        assert!(validate_secret_argv_spec("--voucher", "xcrdrop1_bearer_secret", false).is_err());
        for bearer_cmd in ["voucher-claim", "drop-claim"] {
            assert!(
                voucher_flag_forbids_raw_argv(bearer_cmd),
                "{bearer_cmd} carries a bearer secret and must reject raw inline --voucher"
            );
        }
        for public_cmd in [
            "sponsor-register-account",
            "sponsor-register-handle",
            "channel-close",
            "paychan-close",
            "drop-reclaim",
        ] {
            assert!(
                !voucher_flag_forbids_raw_argv(public_cmd),
                "{public_cmd} takes a non-secret voucher/reclaim arg and must not reject inline --voucher"
            );
        }
    }
}
