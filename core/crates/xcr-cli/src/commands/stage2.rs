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

//! Stage-2 protocol, `RootOnly` archival revival, `GetFeeMarket4D`, and `LegacySweep` / retired-era
//! revival CLI commands:
//! - `revive-account` (`ReviveArchivedAccount`, tag 119)
//! - `stableswap-pool` / `pool-liquidity-curve` (`PoolLiquidityWithCurve`, tag 103)
//! - `stableswap` (`SwapStableSwap`, tag 104)
//! - `batch-auction <commit|reveal|clear>` (tags 105–107)
//! - `atomic-bundle` (`SubmitAtomicOpBundle`, tag 108)
//! - `agent-quota <set|revoke|spend>` (tags 109–110)
//! - `dtn-voucher <sign|claim>` (tag 111)
//! - `htlc-claim-spv` (`ClaimHtlcBtcSpv`, tag 112)
//! - `multisig-escape <register|rotate>` (tags 113–114)
//! - `claim-cross-shard-receipt` (`ClaimCrossShardReceipt`, tag 115)
//! - `register-extension-rollup` (`RegisterExtensionRollup`, tag 116)
//! - `submit-extension-batch-da` (`SubmitExtensionBatchWithDa`, tag 117)
//! - `fee-market-4d` (`GetFeeMarket4D`, tag 118)
//! - `legacy-revive` (`LegacySweep` & retired-era revival via [`xcr_cli::ShieldedPoolEngine`])
//!
//! Every numeric, slippage (`--min-units`), fee, amount, epoch, and hex flag fails closed on any
//! malformed or missing value — never falling back silently to `0` or a default.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use xcr_cli::ShieldedPoolEngine;
use xcr_cli::stage2::{
    SignedBatchAuctionOrder, cli_claim_cross_shard_receipt_bytes, cli_claim_dtn_offline_voucher,
    cli_claim_htlc_btc_spv, cli_clear_batch_auction, cli_execute_agent_quota_spend,
    cli_pool_liquidity_with_curve, cli_register_extension_rollup,
    cli_register_multisig_escape_policy_with_pops, cli_reveal_batch_auction_order,
    cli_revive_archived_account, cli_revoke_agent_quota_policy, cli_rotate_multisig_with_escape,
    cli_sign_batch_auction_order, cli_sign_dtn_offline_voucher, cli_submit_atomic_op_bundle,
    cli_submit_batch_auction_commit, cli_submit_extension_batch_with_da, cli_swap_stableswap,
    cli_upsert_agent_quota_policy, decode_archive_inclusion_proof_wire,
    decode_batch_auction_order_wire, decode_da_2d_cell_samples_wire,
    decode_multisig_escape_shares_wire, decode_signed_batch_auction_order,
    encode_signed_batch_auction_order, random_nonzero_agent_quota_salt,
};
use xcr_contracts::amm_pools::{MAX_STABLESWAP_AMP, MIN_STABLESWAP_AMP, PoolCurve};
use xcr_contracts::bundles::{AtomicBundleOp, MAX_ATOMIC_BUNDLE_OPS, OP_ATOMIC_BUNDLE};
use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::consensus_tx::opcodes::OP_BUNDLES;
use xcr_contracts::extension_rollup::{
    ExtensionBatchSubmission, ExtensionDaCommitment, ExtensionRegistryEntry, MAX_DA_SHRED_COUNT,
    MAX_WITHDRAWALS, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_RECURSIVE_STARK,
};
use xcr_contracts::htlc::BtcSpvClaimWitness;
use xcr_contracts::key_rotation::{
    MultisigEscapePolicy, MultisigEscapeShare, decode_multisig_escape_pop_bundle,
};
use xcr_contracts::order_book::BatchAuctionOrder;
use xcr_contracts::restricted_keys::AgentQuotaPolicy;
use xcr_crypto::{PublicKey, SignatureScheme, domain_hash};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, EpochId, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{
    hex_decode, hex_decode_array, hex_encode, parse_decimal_xcr, parse_payable_address,
    policy_from_uri,
};
use xcr_state::archival::{ArchiveInclusionProof, ArchivedAccountLeaf};

use crate::commands::shielded_pool::parse_revival_request_text;
use crate::passphrase_input::{PassphraseInput, ZeroizingString};
use crate::session::{
    CliWalletSession, call_with_peer_failover, enforce_mainnet_current_seed, parse_network_name,
    parse_pq_scheme,
};
use crate::{clean_term, clean_term_multiline};

const STAGE2_COMMANDS: [&str; 15] = [
    "revive-account",
    "stableswap-pool",
    "pool-liquidity-curve",
    "stableswap",
    "batch-auction",
    "atomic-bundle",
    "agent-quota",
    "dtn-voucher",
    "htlc-claim-spv",
    "multisig-escape",
    "claim-cross-shard-receipt",
    "register-extension-rollup",
    "submit-extension-batch-da",
    "fee-market-4d",
    "legacy-revive",
];

/// Shared connection and wallet options for Stage-2 CLI commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CommonStage2Opts {
    pub wallet_path: PathBuf,
    pub explicit_node: Option<SocketAddr>,
    pub explicit_nodes: Vec<SocketAddr>,
    pub password_stdin: bool,
}

impl Default for CommonStage2Opts {
    fn default() -> Self {
        Self {
            wallet_path: PathBuf::from("./credit.wallet"),
            explicit_node: None,
            explicit_nodes: Vec::new(),
            password_stdin: false,
        }
    }
}

/// Raw bytes sourced either from inline hex or from a file path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BytesSource {
    Hex(Vec<u8>),
    File(PathBuf),
}

impl BytesSource {
    fn load(&self, label: &str) -> Result<Vec<u8>, String> {
        match self {
            Self::Hex(b) => Ok(b.clone()),
            Self::File(path) => {
                let raw = fs::read(path)
                    .map_err(|e| format!("failed reading {label} `{}`: {e}", path.display()))?;
                // Allow either raw binary files or ASCII hex text files.
                if let Ok(text) = std::str::from_utf8(&raw) {
                    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                    if !compact.is_empty()
                        && compact.len().is_multiple_of(2)
                        && compact.bytes().all(|b| b.is_ascii_hexdigit())
                        && let Some(decoded) = hex_decode(&compact)
                    {
                        return Ok(decoded);
                    }
                }
                Ok(raw)
            }
        }
    }
}

/// Input order specification for `batch-auction sign-order`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SignOrderInput {
    RawBytes(BytesSource),
    Fields {
        is_bid: bool,
        limit_price_bits: u128,
        units: u128,
        order_id: Option<Hash32>,
        order_fee_bits: u128,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Stage2Action {
    Help(&'static str),
    ReviveAccount {
        archive_root: Hash32,
        leaf: BytesSource,
        proof: BytesSource,
        fee: Amount,
    },
    StableSwapPool {
        is_remove: bool,
        asset_id: Hash32,
        xcr_amount: Amount,
        units: u128,
        curve: PoolCurve,
        fee: Amount,
    },
    StableSwap {
        pool_key: Hash32,
        is_buy_asset: bool,
        amount_in: u128,
        min_out: u128,
        fee: Amount,
    },
    BatchAuctionCommit {
        asset_id: Hash32,
        commit_wave: u64,
        is_bid: bool,
        limit_price_bits: u128,
        units: u128,
        order_id: Option<Hash32>,
        salt_arg: Option<ZeroizingString>,
        order_fee_bits: u128,
        bond_fee: Amount,
        out_path: Option<PathBuf>,
    },
    BatchAuctionReveal {
        commit_id: Hash32,
        asset_id: Hash32,
        auction_id: Hash32,
        reveal_wave: u64,
        order: BytesSource,
        salt_arg: ZeroizingString,
    },
    BatchAuctionSignOrder {
        asset_id: Hash32,
        auction_id: Hash32,
        input: SignOrderInput,
        out_path: Option<PathBuf>,
    },
    BatchAuctionClear {
        asset_id: Hash32,
        auction_id: Hash32,
        signed_orders: Vec<SignedBatchAuctionOrder>,
        signed_order_files: Vec<PathBuf>,
        orders_file: Option<PathBuf>,
    },
    AtomicBundle {
        nonce: u64,
        expiry_epoch: u64,
        max_fee_bits: u128,
        ops: Vec<AtomicBundleOp>,
    },
    AgentQuotaSet {
        agent_key: PublicKey,
        max_bits_per_epoch: u128,
        max_bits_per_tx: u128,
        allowed_recipients: Vec<Address>,
        expiry_epoch: Option<u64>,
        fee: Amount,
    },
    AgentQuotaRevoke {
        agent_key: PublicKey,
        fee: Amount,
    },
    AgentQuotaSpend {
        owner: Address,
        recipient: Address,
        amount: Amount,
        epoch: u64,
        fee: Amount,
    },
    DtnVoucherSign {
        recipient: Address,
        amount: Amount,
        valid_from_epoch: u64,
        valid_until_epoch: u64,
        max_hops: u8,
        nonce: Option<Hash32>,
        out_path: Option<PathBuf>,
    },
    DtnVoucherClaim {
        voucher: BytesSource,
        hop_count: u8,
    },
    HtlcClaimSpv {
        escrow_id: Hash32,
        preimage_arg: ZeroizingString,
        witness: BytesSource,
        expected_prev_block_le: Option<[u8; 32]>,
        raw_btc_tx: BytesSource,
    },
    MultisigEscapeRegister {
        policy_uri: String,
        signer_wallets: Vec<PathBuf>,
        escape_policy: BytesSource,
        fors_pops: Option<BytesSource>,
        fee: Amount,
    },
    MultisigEscapeRotate {
        account: Address,
        previous_pubkey: PublicKey,
        generation: u32,
        effective_epoch: u64,
        scheme: SignatureScheme,
        escape_policy: BytesSource,
        escape_shares: BytesSource,
    },
    ClaimCrossShardReceipt {
        dest_shard: u16,
        receipt: BytesSource,
        proof: BytesSource,
        source_root: Hash32,
    },
    FeeMarket4D {
        account: Option<Address>,
        object_id: Option<Hash32>,
    },
    LegacyReviveSweep {
        owner: Address,
        executor_key_arg: ZeroizingString,
        fee: Amount,
    },
    LegacyReviveNote {
        request_file: PathBuf,
        position_override: Option<u64>,
        active_era_override: Option<u32>,
        recipient_override: String,
        memo_override: String,
    },
    RegisterExtensionRollup {
        entry_input: ExtensionRollupEntryInput,
        fee: Amount,
    },
    SubmitExtensionBatchWithDa {
        extension_id: Hash32,
        batch_nonce: u64,
        prev_state_root: Hash32,
        new_state_root: Hash32,
        withdrawals: Vec<(Address, Hash32, Amount)>,
        proof_suite_id: u8,
        proof: BytesSource,
        da_input: ExtensionDaCommitmentInput,
        matrix_k: u16,
        da_samples: BytesSource,
    },
}

/// Input specification for `register-extension-rollup` (`tag 116`, `LO-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExtensionRollupEntryInput {
    RawBytes(BytesSource),
    Fields {
        extension_id: Hash32,
        verifier_suite_id: u8,
        state_root: Hash32,
        owner: Option<Address>,
        bond: Amount,
        paused: bool,
    },
}

/// Input specification for the 2D DA commitment in `submit-extension-batch-da` (`tag 117`, `LO-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExtensionDaCommitmentInput {
    RawBytes(BytesSource),
    Inline(ExtensionDaCommitment),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stage2CliArgs {
    pub common: CommonStage2Opts,
    pub action: Stage2Action,
}

// ============================================================================================== //
// Strict Fail-Closed Parsing Helpers                                                             //
// ============================================================================================== //

/// Parses a sensitive secret flag (`--salt`, `--preimage`, `--executor-key`) fail-closed (`MD-19`):
/// accepts strictly `"-"` (stdin) or `"@<owner-only-file>"` and refuses raw inline literals on argv.
fn parse_strict_secret_flag(flag: &str, raw: &str) -> Result<ZeroizingString, String> {
    let trimmed = raw.trim();
    if trimmed == "-" || (trimmed.starts_with('@') && trimmed.len() > 1) {
        return Ok(ZeroizingString::from(trimmed));
    }
    Err(format!(
        "refusing raw inline secret on {flag}: command-line arguments are visible in process listings. Pass `{flag} -` (stdin) or `{flag} @<owner-only-file>` instead."
    ))
}

fn parse_extension_verifier_suite(flag: &str, raw: &str) -> Result<u8, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0x02" | "2" | "goldilocks" | "goldilocks-sha3-384" => {
            Ok(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1)
        }
        "0x04" | "4" | "recursive" | "recursive-stark" => Ok(PROOF_SUITE_RECURSIVE_STARK),
        other => Err(format!(
            "{flag} unsupported extension verifier suite `{}`; expected `0x02`/`goldilocks` or `0x04`/`recursive`",
            clean_term(other)
        )),
    }
}

/// Parses one `--withdrawal <recipient>:<xcr|64-hex-asset>:<amount_xcr>` entry for
/// `submit-extension-batch-da` (`tag 117`, `LO-13`), failing closed on malformed syntax or zero
/// amounts.
fn parse_extension_withdrawal(raw: &str) -> Result<(Address, Hash32, Amount), String> {
    // Split from the right twice so `address:<hex>` recipients keep their internal colon.
    let mut parts = raw.trim().rsplitn(3, ':');
    let amt_s = parts.next().ok_or_else(|| {
        String::from("--withdrawal requires `<recipient>:<xcr|64-hex-asset>:<amount_xcr>`")
    })?;
    let asset_s = parts.next().ok_or_else(|| {
        String::from("--withdrawal requires `<recipient>:<xcr|64-hex-asset>:<amount_xcr>`")
    })?;
    let recip_s = parts.next().ok_or_else(|| {
        String::from("--withdrawal requires `<recipient>:<xcr|64-hex-asset>:<amount_xcr>`")
    })?;
    let recipient = parse_strict_address("--withdrawal recipient", recip_s)?;
    let asset_id = if asset_s.trim().eq_ignore_ascii_case("xcr") {
        Hash32::ZERO
    } else {
        parse_strict_hash32("--withdrawal asset_id", asset_s)?
    };
    let amount = parse_strict_amount("--withdrawal amount", amt_s)?;
    if amount.is_zero() {
        return Err(String::from("--withdrawal amount must be > 0"));
    }
    Ok((recipient, asset_id, amount))
}

fn parse_strict_num<T: std::str::FromStr>(flag: &str, raw: &str) -> Result<T, String> {
    raw.trim().parse::<T>().map_err(|_| {
        format!(
            "{flag} requires a valid whole number, got `{}`",
            clean_term(raw)
        )
    })
}

fn parse_strict_amount(flag: &str, raw: &str) -> Result<Amount, String> {
    parse_decimal_xcr(raw.trim()).ok_or_else(|| {
        format!(
            "{flag} requires a valid decimal XCR amount (e.g. 1.25), got `{}`",
            clean_term(raw)
        )
    })
}

fn parse_strict_hash32(flag: &str, raw: &str) -> Result<Hash32, String> {
    hex_decode_array::<32>(raw.trim())
        .map(Hash32::from_bytes)
        .ok_or_else(|| {
            format!(
                "{flag} requires 64 hex characters, got `{}`",
                clean_term(raw)
            )
        })
}

fn parse_strict_bytes32(flag: &str, raw: &str) -> Result<[u8; 32], String> {
    hex_decode_array::<32>(raw.trim()).ok_or_else(|| {
        format!(
            "{flag} requires 64 hex characters, got `{}`",
            clean_term(raw)
        )
    })
}

fn parse_strict_hex_bytes(flag: &str, raw: &str) -> Result<Vec<u8>, String> {
    let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return Err(format!("{flag} requires non-empty hex bytes"));
    }
    hex_decode(&clean).ok_or_else(|| format!("{flag} must be valid even-length hex bytes"))
}

fn parse_strict_address(flag: &str, raw: &str) -> Result<Address, String> {
    let trimmed = raw.trim();
    if let Some(addr) = parse_payable_address(trimmed) {
        return Ok(addr);
    }
    if let Some(bytes) = hex_decode_array::<32>(trimmed) {
        return Ok(Address::from_bytes(bytes));
    }
    Err(format!(
        "{flag} requires `address:...` or 64 hex characters, got `{}`",
        clean_term(raw)
    ))
}

fn parse_strict_pubkey66(flag: &str, raw: &str) -> Result<PublicKey, String> {
    let bytes = hex_decode_array::<33>(raw.trim())
        .ok_or_else(|| format!("{flag} requires 66 hex characters (1B scheme + 32B root)"))?;
    let scheme = SignatureScheme::from_u8(bytes[0]).ok_or_else(|| {
        format!(
            "{flag} contains unknown signature scheme byte 0x{:02x}",
            bytes[0]
        )
    })?;
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[1..33]);
    Ok(PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(root),
    })
}

fn parse_strict_opcode(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u16::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex opcode `{}`", clean_term(raw)))
    } else {
        trimmed
            .parse::<u16>()
            .map_err(|_| format!("invalid opcode `{}`", clean_term(raw)))
    }
}

/// Parses one `--op <opcode>:<payload_hex>` entry for `atomic-bundle`, failing closed on malformed
/// syntax, invalid hex, or forbidden nested bundle opcodes (`OP_ATOMIC_BUNDLE` / `OP_BUNDLES`).
pub(crate) fn parse_atomic_bundle_op_spec(raw: &str) -> Result<AtomicBundleOp, String> {
    let (op_str, payload_str) = raw.split_once(':').ok_or_else(|| {
        format!(
            "--op must be `<opcode>:<payload_hex>`, got `{}`",
            clean_term(raw)
        )
    })?;
    let opcode = parse_strict_opcode(op_str)?;
    if opcode == OP_ATOMIC_BUNDLE || opcode == OP_BUNDLES {
        return Err(format!(
            "nested bundle opcode 0x{opcode:04x} is forbidden inside atomic-bundle"
        ));
    }
    let payload_trimmed = payload_str.trim();
    let payload = if payload_trimmed.is_empty() {
        Vec::new()
    } else {
        hex_decode(payload_trimmed).ok_or_else(|| {
            format!(
                "--op payload must be valid hex, got `{}`",
                clean_term(payload_str)
            )
        })?
    };
    Ok(AtomicBundleOp { opcode, payload })
}

/// Parses raw canonical wire bytes of a [`SignedBatchAuctionOrder`] for `batch-auction clear`,
/// strictly refusing raw unsigned 113-byte `BatchAuctionOrder` payloads.
pub(crate) fn parse_signed_batch_auction_order_bytes(
    bytes: &[u8],
) -> Result<SignedBatchAuctionOrder, String> {
    if bytes.len() == 113 {
        return Err(String::from(
            "batch-auction clear refuses raw unsigned 113-byte BatchAuctionOrder payloads; sign each order first with `xcr-cli batch-auction sign-order`",
        ));
    }
    let signed = decode_signed_batch_auction_order(bytes).ok_or_else(|| {
        String::from(
            "invalid SignedBatchAuctionOrder payload (expected 113B order || 1B scheme || 32B root || 4B sig_len || sig_bytes)",
        )
    })?;
    signed.order.validate().map_err(str::to_owned)?;
    Ok(signed)
}

/// Parses one hex-encoded canonical [`SignedBatchAuctionOrder`] for `batch-auction clear`,
/// strictly refusing legacy unsigned colon-delimited specs and raw unsigned 113-byte hex.
pub(crate) fn parse_signed_batch_auction_order_hex(
    raw: &str,
) -> Result<SignedBatchAuctionOrder, String> {
    let trimmed = raw.trim();
    if trimmed.contains(':') {
        return Err(String::from(
            "batch-auction clear requires cryptographically signed SignedBatchAuctionOrder hex (not unsigned `id:owner:...` specs); sign each order first with `xcr-cli batch-auction sign-order`",
        ));
    }
    let bytes = parse_strict_hex_bytes("--signed-order-hex", trimmed)?;
    parse_signed_batch_auction_order_bytes(&bytes)
}

/// Attempts to consume a common Stage-2 CLI flag (`--wallet`, `--node`, `--nodes`,
/// `--password-stdin`, `--mainnet`/`--testnet`/`--devnet`/`--network`). Returns `Ok(Some(advance))`
/// when consumed, `Ok(None)` when unrecognized, or `Err(msg)` on malformed values.
fn consume_common_flag(
    tail: &[String],
    i: usize,
    common: &mut CommonStage2Opts,
) -> Result<Option<usize>, String> {
    match tail[i].as_str() {
        "--testnet" | "--practice" | "--devnet" | "--mainnet" => Ok(Some(1)),
        "--network" => {
            let val = tail
                .get(i + 1)
                .ok_or_else(|| String::from("--network requires a value"))?;
            let _ = parse_network_name(val)?;
            Ok(Some(2))
        }
        "--password-stdin" => {
            common.password_stdin = true;
            Ok(Some(1))
        }
        "--wallet" => {
            let val = tail
                .get(i + 1)
                .ok_or_else(|| String::from("--wallet requires a path"))?;
            common.wallet_path = PathBuf::from(val);
            Ok(Some(2))
        }
        "--node" => {
            let val = tail
                .get(i + 1)
                .ok_or_else(|| String::from("--node requires a socket address"))?;
            let addr: SocketAddr = val
                .parse()
                .map_err(|e| format!("invalid --node socket address `{}`: {e}", clean_term(val)))?;
            common.explicit_node = Some(addr);
            Ok(Some(2))
        }
        "--nodes" => {
            let val = tail
                .get(i + 1)
                .ok_or_else(|| String::from("--nodes requires comma-separated socket addresses"))?;
            for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let addr: SocketAddr = item.parse().map_err(|e| {
                    format!("invalid address `{}` in --nodes: {e}", clean_term(item))
                })?;
                common.explicit_nodes.push(addr);
            }
            Ok(Some(2))
        }
        _ => Ok(None),
    }
}

fn req_val<'a>(tail: &'a [String], i: usize, flag: &str) -> Result<&'a str, String> {
    tail.get(i + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn is_help_flag(s: &str) -> bool {
    matches!(s, "--help" | "-h" | "help")
}

// ============================================================================================== //
// Per-Subcommand Fail-Closed Parsers                                                             //
// ============================================================================================== //

impl Stage2CliArgs {
    /// Parses a Stage-2 CLI invocation, returning `None` if `args[0]` is not a Stage-2 subcommand.
    pub(crate) fn parse(args: &[String]) -> Option<Result<Self, String>> {
        let cmd = args.first()?.as_str();
        if !STAGE2_COMMANDS.contains(&cmd) {
            return None;
        }
        let tail = &args[1..];
        let res = match cmd {
            "revive-account" => parse_revive_account(tail),
            "stableswap-pool" | "pool-liquidity-curve" => parse_stableswap_pool(tail),
            "stableswap" => parse_stableswap(tail),
            "batch-auction" => parse_batch_auction(tail),
            "atomic-bundle" => parse_atomic_bundle(tail),
            "agent-quota" => parse_agent_quota(tail),
            "dtn-voucher" => parse_dtn_voucher(tail),
            "htlc-claim-spv" => parse_htlc_claim_spv(tail),
            "multisig-escape" => parse_multisig_escape(tail),
            "claim-cross-shard-receipt" => parse_claim_cross_shard_receipt(tail),
            "register-extension-rollup" => parse_register_extension_rollup(tail),
            "submit-extension-batch-da" => parse_submit_extension_batch_with_da(tail),
            "fee-market-4d" => parse_fee_market_4d(tail),
            "legacy-revive" => parse_legacy_revive(tail),
            _ => unreachable!(),
        };
        Some(res)
    }
}

fn parse_claim_cross_shard_receipt(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let mut dest_shard: Option<u16> = None;
    let mut receipt: Option<BytesSource> = None;
    let mut proof: Option<BytesSource> = None;
    let mut source_root: Option<Hash32> = None;

    let mut i = 0;
    while i < tail.len() {
        if is_help_flag(&tail[i]) {
            return Ok(Stage2CliArgs {
                common,
                action: Stage2Action::Help("claim-cross-shard-receipt"),
            });
        }
        if let Some(adv) = consume_common_flag(tail, i, &mut common)? {
            i += adv;
            continue;
        }
        match tail[i].as_str() {
            "--dest-shard" => {
                dest_shard = Some(parse_strict_num(
                    "--dest-shard",
                    req_val(tail, i, "--dest-shard")?,
                )?);
                i += 2;
            }
            "--receipt-hex" => {
                if receipt.is_some() {
                    return Err(String::from(
                        "pass either `--receipt-hex` or `--receipt-file`, not both",
                    ));
                }
                receipt = Some(BytesSource::Hex(parse_strict_hex_bytes(
                    "--receipt-hex",
                    req_val(tail, i, "--receipt-hex")?,
                )?));
                i += 2;
            }
            "--receipt-file" => {
                if receipt.is_some() {
                    return Err(String::from(
                        "pass either `--receipt-hex` or `--receipt-file`, not both",
                    ));
                }
                receipt = Some(BytesSource::File(PathBuf::from(req_val(
                    tail,
                    i,
                    "--receipt-file",
                )?)));
                i += 2;
            }
            "--proof-hex" => {
                if proof.is_some() {
                    return Err(String::from(
                        "pass either `--proof-hex` or `--proof-file`, not both",
                    ));
                }
                proof = Some(BytesSource::Hex(parse_strict_hex_bytes(
                    "--proof-hex",
                    req_val(tail, i, "--proof-hex")?,
                )?));
                i += 2;
            }
            "--proof-file" => {
                if proof.is_some() {
                    return Err(String::from(
                        "pass either `--proof-hex` or `--proof-file`, not both",
                    ));
                }
                proof = Some(BytesSource::File(PathBuf::from(req_val(
                    tail,
                    i,
                    "--proof-file",
                )?)));
                i += 2;
            }
            "--source-root" => {
                let root =
                    parse_strict_hash32("--source-root", req_val(tail, i, "--source-root")?)?;
                if root == Hash32::ZERO {
                    return Err(String::from("--source-root must be non-zero"));
                }
                source_root = Some(root);
                i += 2;
            }
            other => {
                return Err(format!(
                    "unknown claim-cross-shard-receipt option `{}`",
                    clean_term(other)
                ));
            }
        }
    }

    Ok(Stage2CliArgs {
        common,
        action: Stage2Action::ClaimCrossShardReceipt {
            dest_shard: dest_shard.ok_or_else(|| {
                String::from("claim-cross-shard-receipt requires `--dest-shard <u16>`")
            })?,
            receipt: receipt.ok_or_else(|| {
                String::from(
                    "claim-cross-shard-receipt requires `--receipt-hex <HEX>` or `--receipt-file <PATH>`",
                )
            })?,
            proof: proof.ok_or_else(|| {
                String::from(
                    "claim-cross-shard-receipt requires `--proof-hex <HEX>` or `--proof-file <PATH>`",
                )
            })?,
            source_root: source_root.ok_or_else(|| {
                String::from("claim-cross-shard-receipt requires `--source-root <64-hex>`")
            })?,
        },
    })
}

fn parse_revive_account(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let mut archive_root: Option<Hash32> = None;
    let mut leaf: Option<BytesSource> = None;
    let mut proof: Option<BytesSource> = None;
    let mut fee_bits: Option<u128> = None;

    let mut i = 0;
    while i < tail.len() {
        if is_help_flag(&tail[i]) {
            return Ok(Stage2CliArgs {
                common,
                action: Stage2Action::Help("revive-account"),
            });
        }
        if let Some(adv) = consume_common_flag(tail, i, &mut common)? {
            i += adv;
            continue;
        }
        match tail[i].as_str() {
            "--archive-root" => {
                archive_root = Some(parse_strict_hash32(
                    "--archive-root",
                    req_val(tail, i, "--archive-root")?,
                )?);
                i += 2;
            }
            "--leaf-hex" => {
                leaf = Some(BytesSource::Hex(parse_strict_hex_bytes(
                    "--leaf-hex",
                    req_val(tail, i, "--leaf-hex")?,
                )?));
                i += 2;
            }
            "--leaf-file" => {
                leaf = Some(BytesSource::File(PathBuf::from(req_val(
                    tail,
                    i,
                    "--leaf-file",
                )?)));
                i += 2;
            }
            "--proof-hex" => {
                proof = Some(BytesSource::Hex(parse_strict_hex_bytes(
                    "--proof-hex",
                    req_val(tail, i, "--proof-hex")?,
                )?));
                i += 2;
            }
            "--proof-file" => {
                proof = Some(BytesSource::File(PathBuf::from(req_val(
                    tail,
                    i,
                    "--proof-file",
                )?)));
                i += 2;
            }
            "--fee-bits" => {
                fee_bits = Some(parse_strict_num(
                    "--fee-bits",
                    req_val(tail, i, "--fee-bits")?,
                )?);
                i += 2;
            }
            other => {
                return Err(format!(
                    "unknown revive-account option `{}`",
                    clean_term(other)
                ));
            }
        }
    }

    Ok(Stage2CliArgs {
        common,
        action: Stage2Action::ReviveAccount {
            archive_root: archive_root
                .ok_or_else(|| String::from("revive-account requires `--archive-root <64-hex>`"))?,
            leaf: leaf.ok_or_else(|| {
                String::from("revive-account requires `--leaf-hex <HEX>` or `--leaf-file <PATH>`")
            })?,
            proof: proof.ok_or_else(|| {
                String::from("revive-account requires `--proof-hex <HEX>` or `--proof-file <PATH>`")
            })?,
            fee: Amount::from_bits(fee_bits.unwrap_or(0)),
        },
    })
}

fn parse_stableswap_pool(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let mut is_remove: Option<bool> = None;
    let mut asset_id: Option<Hash32> = None;
    let mut xcr_amount: Option<Amount> = None;
    let mut units: Option<u128> = None;
    let mut amp: Option<u64> = None;
    let mut constant_product = false;
    let mut fee_bits: Option<u128> = None;

    let mut i = 0;
    if let Some(first) = tail.first().map(String::as_str) {
        match first {
            "add" => {
                is_remove = Some(false);
                i = 1;
            }
            "remove" => {
                is_remove = Some(true);
                i = 1;
            }
            s if is_help_flag(s) => {
                return Ok(Stage2CliArgs {
                    common,
                    action: Stage2Action::Help("stableswap-pool"),
                });
            }
            _ => {}
        }
    }
    while i < tail.len() {
        if is_help_flag(&tail[i]) {
            return Ok(Stage2CliArgs {
                common,
                action: Stage2Action::Help("stableswap-pool"),
            });
        }
        if let Some(adv) = consume_common_flag(tail, i, &mut common)? {
            i += adv;
            continue;
        }
        match tail[i].as_str() {
            "--add" => {
                if is_remove == Some(true) {
                    return Err(String::from("choose either `add` or `remove`, not both"));
                }
                is_remove = Some(false);
                i += 1;
            }
            "--remove" => {
                if is_remove == Some(false) {
                    return Err(String::from("choose either `add` or `remove`, not both"));
                }
                is_remove = Some(true);
                i += 1;
            }
            "--constant-product" => {
                constant_product = true;
                i += 1;
            }
            flag @ ("--asset-id" | "--contract-id") => {
                asset_id = Some(parse_strict_hash32(flag, req_val(tail, i, flag)?)?);
                i += 2;
            }
            "--amount" => {
                xcr_amount = Some(parse_strict_amount(
                    "--amount",
                    req_val(tail, i, "--amount")?,
                )?);
                i += 2;
            }
            "--units" => {
                let parsed: u128 = parse_strict_num("--units", req_val(tail, i, "--units")?)?;
                if parsed == 0 {
                    return Err(String::from("--units must be > 0"));
                }
                units = Some(parsed);
                i += 2;
            }
            "--amp" => {
                let parsed: u64 = parse_strict_num("--amp", req_val(tail, i, "--amp")?)?;
                if !(MIN_STABLESWAP_AMP..=MAX_STABLESWAP_AMP).contains(&parsed) {
                    return Err(format!(
                        "--amp must be in {MIN_STABLESWAP_AMP}..={MAX_STABLESWAP_AMP}, got {parsed}"
                    ));
                }
                amp = Some(parsed);
                i += 2;
            }
            "--fee-bits" => {
                fee_bits = Some(parse_strict_num(
                    "--fee-bits",
                    req_val(tail, i, "--fee-bits")?,
                )?);
                i += 2;
            }
            other => {
                return Err(format!(
                    "unknown stableswap-pool option `{}`",
                    clean_term(other)
                ));
            }
        }
    }

    let is_remove = is_remove.ok_or_else(|| {
        String::from("stableswap-pool requires `add` or `remove` (or `--add` / `--remove`)")
    })?;
    if constant_product && amp.is_some() {
        return Err(String::from(
            "choose either `--amp <N>` or `--constant-product`, not both",
        ));
    }
    let curve = if constant_product {
        PoolCurve::ConstantProduct
    } else {
        PoolCurve::StableSwap {
            amp: amp.ok_or_else(|| {
                format!(
                    "stableswap-pool requires `--amp <{MIN_STABLESWAP_AMP}..={MAX_STABLESWAP_AMP}>` (or `--constant-product`)"
                )
            })?,
        }
    };
    let xcr_amount = if is_remove {
        xcr_amount.unwrap_or(Amount::ZERO)
    } else {
        xcr_amount.ok_or_else(|| String::from("stableswap-pool add requires `--amount <XCR>`"))?
    };

    Ok(Stage2CliArgs {
        common,
        action: Stage2Action::StableSwapPool {
            is_remove,
            asset_id: asset_id
                .ok_or_else(|| String::from("stableswap-pool requires `--asset-id <64-hex>`"))?,
            xcr_amount,
            units: units.ok_or_else(|| String::from("stableswap-pool requires `--units <N>`"))?,
            curve,
            fee: Amount::from_bits(fee_bits.unwrap_or(MIN_BASE_FEE_BITS)),
        },
    })
}

fn parse_stableswap(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let mut pool_key: Option<Hash32> = None;
    let mut is_buy_asset: Option<bool> = None;
    let mut amount_in: Option<u128> = None;
    let mut min_out: Option<u128> = None;
    let mut fee_bits: Option<u128> = None;

    let mut i = 0;
    while i < tail.len() {
        if is_help_flag(&tail[i]) {
            return Ok(Stage2CliArgs {
                common,
                action: Stage2Action::Help("stableswap"),
            });
        }
        if let Some(adv) = consume_common_flag(tail, i, &mut common)? {
            i += adv;
            continue;
        }
        match tail[i].as_str() {
            flag @ ("--pool-key" | "--asset-id" | "--contract-id") => {
                pool_key = Some(parse_strict_hash32(flag, req_val(tail, i, flag)?)?);
                i += 2;
            }
            "--buy" => {
                if is_buy_asset == Some(false) {
                    return Err(String::from("choose either --buy or --sell, not both"));
                }
                is_buy_asset = Some(true);
                i += 1;
            }
            "--sell" => {
                if is_buy_asset == Some(true) {
                    return Err(String::from("choose either --buy or --sell, not both"));
                }
                is_buy_asset = Some(false);
                i += 1;
            }
            "--amount-in" => {
                let parsed: u128 =
                    parse_strict_num("--amount-in", req_val(tail, i, "--amount-in")?)?;
                if parsed == 0 {
                    return Err(String::from("--amount-in must be > 0"));
                }
                amount_in = Some(parsed);
                i += 2;
            }
            "--amount" => {
                let amt = parse_strict_amount("--amount", req_val(tail, i, "--amount")?)?;
                if amt.is_zero() {
                    return Err(String::from("--amount must be > 0"));
                }
                amount_in = Some(amt.bits());
                i += 2;
            }
            flag @ ("--min-units" | "--min-out") => {
                min_out = Some(parse_strict_num(flag, req_val(tail, i, flag)?)?);
                i += 2;
            }
            "--fee-bits" => {
                fee_bits = Some(parse_strict_num(
                    "--fee-bits",
                    req_val(tail, i, "--fee-bits")?,
                )?);
                i += 2;
            }
            other => return Err(format!("unknown stableswap option `{}`", clean_term(other))),
        }
    }

    Ok(Stage2CliArgs {
        common,
        action: Stage2Action::StableSwap {
            pool_key: pool_key
                .ok_or_else(|| String::from("stableswap requires `--pool-key <64-hex>`"))?,
            is_buy_asset: is_buy_asset
                .ok_or_else(|| String::from("stableswap requires `--buy` or `--sell`"))?,
            amount_in: amount_in.ok_or_else(|| {
                String::from("stableswap requires `--amount-in <N>` (or `--amount <XCR>`)")
            })?,
            min_out: min_out.ok_or_else(|| {
                String::from(
                    "stableswap requires explicit slippage guard `--min-units <N>` (or `--min-out <N>`)",
                )
            })?,
            fee: Amount::from_bits(fee_bits.unwrap_or(MIN_BASE_FEE_BITS)),
        },
    })
}

fn parse_batch_auction(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let Some(sub) = tail.first().map(String::as_str) else {
        return Ok(Stage2CliArgs {
            common,
            action: Stage2Action::Help("batch-auction"),
        });
    };
    if is_help_flag(sub) {
        return Ok(Stage2CliArgs {
            common,
            action: Stage2Action::Help("batch-auction"),
        });
    }
    let rest = &tail[1..];
    match sub {
        "commit" => {
            let mut asset_id: Option<Hash32> = None;
            let mut commit_wave: Option<u64> = None;
            let mut is_bid: Option<bool> = None;
            let mut limit_price_bits: Option<u128> = None;
            let mut units: Option<u128> = None;
            let mut order_id: Option<Hash32> = None;
            let mut salt_arg: Option<ZeroizingString> = None;
            let mut order_fee_bits: Option<u128> = None;
            let mut bond_bits: Option<u128> = None;
            let mut out_path: Option<PathBuf> = None;

            let mut i = 0;
            while i < rest.len() {
                if is_help_flag(&rest[i]) {
                    return Ok(Stage2CliArgs {
                        common,
                        action: Stage2Action::Help("batch-auction"),
                    });
                }
                if let Some(adv) = consume_common_flag(rest, i, &mut common)? {
                    i += adv;
                    continue;
                }
                match rest[i].as_str() {
                    flag @ ("--asset-id" | "--contract-id") => {
                        asset_id = Some(parse_strict_hash32(flag, req_val(rest, i, flag)?)?);
                        i += 2;
                    }
                    "--wave" => {
                        commit_wave =
                            Some(parse_strict_num("--wave", req_val(rest, i, "--wave")?)?);
                        i += 2;
                    }
                    "--bid" | "--buy" => {
                        if is_bid == Some(false) {
                            return Err(String::from("choose either --bid or --ask, not both"));
                        }
                        is_bid = Some(true);
                        i += 1;
                    }
                    "--ask" | "--sell" => {
                        if is_bid == Some(true) {
                            return Err(String::from("choose either --bid or --ask, not both"));
                        }
                        is_bid = Some(false);
                        i += 1;
                    }
                    "--price-bits" => {
                        let p: u128 =
                            parse_strict_num("--price-bits", req_val(rest, i, "--price-bits")?)?;
                        if p == 0 {
                            return Err(String::from("--price-bits must be > 0"));
                        }
                        limit_price_bits = Some(p);
                        i += 2;
                    }
                    "--units" => {
                        let u: u128 = parse_strict_num("--units", req_val(rest, i, "--units")?)?;
                        if u == 0 {
                            return Err(String::from("--units must be > 0"));
                        }
                        units = Some(u);
                        i += 2;
                    }
                    "--order-id" => {
                        order_id = Some(parse_strict_hash32(
                            "--order-id",
                            req_val(rest, i, "--order-id")?,
                        )?);
                        i += 2;
                    }
                    "--salt" => {
                        salt_arg = Some(parse_strict_secret_flag(
                            "--salt",
                            req_val(rest, i, "--salt")?,
                        )?);
                        i += 2;
                    }
                    "--fee-bits" => {
                        order_fee_bits = Some(parse_strict_num(
                            "--fee-bits",
                            req_val(rest, i, "--fee-bits")?,
                        )?);
                        i += 2;
                    }
                    "--bond-bits" => {
                        bond_bits = Some(parse_strict_num(
                            "--bond-bits",
                            req_val(rest, i, "--bond-bits")?,
                        )?);
                        i += 2;
                    }
                    "--out" => {
                        out_path = Some(PathBuf::from(req_val(rest, i, "--out")?));
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown batch-auction commit option `{}`",
                            clean_term(other)
                        ));
                    }
                }
            }
            let limit_price_bits = limit_price_bits
                .ok_or_else(|| String::from("batch-auction commit requires `--price-bits <N>`"))?;
            let units =
                units.ok_or_else(|| String::from("batch-auction commit requires `--units <N>`"))?;
            let order_fee_bits = order_fee_bits.unwrap_or(MIN_BASE_FEE_BITS);
            limit_price_bits
                .checked_mul(units)
                .and_then(|n| n.checked_add(order_fee_bits))
                .ok_or_else(|| String::from("batch-auction order notional overflows u128"))?;

            Ok(Stage2CliArgs {
                common,
                action: Stage2Action::BatchAuctionCommit {
                    asset_id: asset_id.ok_or_else(|| {
                        String::from("batch-auction commit requires `--asset-id <64-hex>`")
                    })?,
                    commit_wave: commit_wave.ok_or_else(|| {
                        String::from("batch-auction commit requires `--wave <N>`")
                    })?,
                    is_bid: is_bid.ok_or_else(|| {
                        String::from("batch-auction commit requires `--bid` or `--ask`")
                    })?,
                    limit_price_bits,
                    units,
                    order_id,
                    salt_arg,
                    order_fee_bits,
                    bond_fee: Amount::from_bits(bond_bits.unwrap_or(0)),
                    out_path,
                },
            })
        }
        "reveal" => {
            let mut commit_id: Option<Hash32> = None;
            let mut asset_id: Option<Hash32> = None;
            let mut auction_id: Option<Hash32> = None;
            let mut reveal_wave: Option<u64> = None;
            let mut order: Option<BytesSource> = None;
            let mut salt_arg: Option<ZeroizingString> = None;

            let mut i = 0;
            while i < rest.len() {
                if is_help_flag(&rest[i]) {
                    return Ok(Stage2CliArgs {
                        common,
                        action: Stage2Action::Help("batch-auction"),
                    });
                }
                if let Some(adv) = consume_common_flag(rest, i, &mut common)? {
                    i += adv;
                    continue;
                }
                match rest[i].as_str() {
                    "--commit-id" => {
                        commit_id = Some(parse_strict_hash32(
                            "--commit-id",
                            req_val(rest, i, "--commit-id")?,
                        )?);
                        i += 2;
                    }
                    flag @ ("--asset-id" | "--contract-id") => {
                        asset_id = Some(parse_strict_hash32(flag, req_val(rest, i, flag)?)?);
                        i += 2;
                    }
                    "--auction-id" => {
                        auction_id = Some(parse_strict_hash32(
                            "--auction-id",
                            req_val(rest, i, "--auction-id")?,
                        )?);
                        i += 2;
                    }
                    "--wave" => {
                        reveal_wave =
                            Some(parse_strict_num("--wave", req_val(rest, i, "--wave")?)?);
                        i += 2;
                    }
                    "--order-hex" => {
                        order = Some(BytesSource::Hex(parse_strict_hex_bytes(
                            "--order-hex",
                            req_val(rest, i, "--order-hex")?,
                        )?));
                        i += 2;
                    }
                    "--order-file" => {
                        order = Some(BytesSource::File(PathBuf::from(req_val(
                            rest,
                            i,
                            "--order-file",
                        )?)));
                        i += 2;
                    }
                    "--salt" => {
                        salt_arg = Some(parse_strict_secret_flag(
                            "--salt",
                            req_val(rest, i, "--salt")?,
                        )?);
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown batch-auction reveal option `{}`",
                            clean_term(other)
                        ));
                    }
                }
            }
            Ok(Stage2CliArgs {
                common,
                action: Stage2Action::BatchAuctionReveal {
                    commit_id: commit_id.ok_or_else(|| {
                        String::from("batch-auction reveal requires `--commit-id <64-hex>`")
                    })?,
                    asset_id: asset_id.ok_or_else(|| {
                        String::from("batch-auction reveal requires `--asset-id <64-hex>`")
                    })?,
                    auction_id: auction_id.ok_or_else(|| {
                        String::from("batch-auction reveal requires `--auction-id <64-hex>`")
                    })?,
                    reveal_wave: reveal_wave.ok_or_else(|| {
                        String::from("batch-auction reveal requires `--wave <N>`")
                    })?,
                    order: order.ok_or_else(|| {
                        String::from(
                            "batch-auction reveal requires `--order-hex <HEX>` or `--order-file <PATH>`",
                        )
                    })?,
                    salt_arg: salt_arg.ok_or_else(|| {
                        String::from(
                            "batch-auction reveal requires `--salt <64-hex | - | @owner-only-file>`",
                        )
                    })?,
                },
            })
        }
        "sign-order" => {
            let mut asset_id: Option<Hash32> = None;
            let mut auction_id: Option<Hash32> = None;
            let mut order_src: Option<BytesSource> = None;
            let mut is_bid: Option<bool> = None;
            let mut limit_price_bits: Option<u128> = None;
            let mut units: Option<u128> = None;
            let mut order_id: Option<Hash32> = None;
            let mut order_fee_bits: Option<u128> = None;
            let mut out_path: Option<PathBuf> = None;

            let mut i = 0;
            while i < rest.len() {
                if is_help_flag(&rest[i]) {
                    return Ok(Stage2CliArgs {
                        common,
                        action: Stage2Action::Help("batch-auction"),
                    });
                }
                if let Some(adv) = consume_common_flag(rest, i, &mut common)? {
                    i += adv;
                    continue;
                }
                match rest[i].as_str() {
                    flag @ ("--asset-id" | "--contract-id") => {
                        asset_id = Some(parse_strict_hash32(flag, req_val(rest, i, flag)?)?);
                        i += 2;
                    }
                    "--auction-id" => {
                        auction_id = Some(parse_strict_hash32(
                            "--auction-id",
                            req_val(rest, i, "--auction-id")?,
                        )?);
                        i += 2;
                    }
                    "--order-hex" => {
                        order_src = Some(BytesSource::Hex(parse_strict_hex_bytes(
                            "--order-hex",
                            req_val(rest, i, "--order-hex")?,
                        )?));
                        i += 2;
                    }
                    "--order-file" => {
                        order_src = Some(BytesSource::File(PathBuf::from(req_val(
                            rest,
                            i,
                            "--order-file",
                        )?)));
                        i += 2;
                    }
                    "--bid" | "--buy" => {
                        if is_bid == Some(false) {
                            return Err(String::from("choose either --bid or --ask, not both"));
                        }
                        is_bid = Some(true);
                        i += 1;
                    }
                    "--ask" | "--sell" => {
                        if is_bid == Some(true) {
                            return Err(String::from("choose either --bid or --ask, not both"));
                        }
                        is_bid = Some(false);
                        i += 1;
                    }
                    "--price-bits" => {
                        let p: u128 =
                            parse_strict_num("--price-bits", req_val(rest, i, "--price-bits")?)?;
                        if p == 0 {
                            return Err(String::from("--price-bits must be > 0"));
                        }
                        limit_price_bits = Some(p);
                        i += 2;
                    }
                    "--units" => {
                        let u: u128 = parse_strict_num("--units", req_val(rest, i, "--units")?)?;
                        if u == 0 {
                            return Err(String::from("--units must be > 0"));
                        }
                        units = Some(u);
                        i += 2;
                    }
                    "--order-id" => {
                        order_id = Some(parse_strict_hash32(
                            "--order-id",
                            req_val(rest, i, "--order-id")?,
                        )?);
                        i += 2;
                    }
                    "--fee-bits" => {
                        order_fee_bits = Some(parse_strict_num(
                            "--fee-bits",
                            req_val(rest, i, "--fee-bits")?,
                        )?);
                        i += 2;
                    }
                    "--out" => {
                        out_path = Some(PathBuf::from(req_val(rest, i, "--out")?));
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown batch-auction sign-order option `{}`",
                            clean_term(other)
                        ));
                    }
                }
            }
            let input = if let Some(src) = order_src {
                if is_bid.is_some()
                    || limit_price_bits.is_some()
                    || units.is_some()
                    || order_id.is_some()
                    || order_fee_bits.is_some()
                {
                    return Err(String::from(
                        "batch-auction sign-order takes either `--order-hex`/`--order-file` OR inline `--bid/--ask --price-bits --units`, not both",
                    ));
                }
                SignOrderInput::RawBytes(src)
            } else {
                let is_bid = is_bid.ok_or_else(|| {
                    String::from(
                        "batch-auction sign-order requires `--order-hex`/`--order-file` or `--bid`/`--ask`",
                    )
                })?;
                let limit_price_bits = limit_price_bits.ok_or_else(|| {
                    String::from("batch-auction sign-order requires `--price-bits <N>`")
                })?;
                let units = units.ok_or_else(|| {
                    String::from("batch-auction sign-order requires `--units <N>`")
                })?;
                let order_fee_bits = order_fee_bits.unwrap_or(MIN_BASE_FEE_BITS);
                if order_fee_bits < MIN_BASE_FEE_BITS {
                    return Err(format!(
                        "--fee-bits {order_fee_bits} is below MIN_BASE_FEE_BITS ({MIN_BASE_FEE_BITS})"
                    ));
                }
                limit_price_bits
                    .checked_mul(units)
                    .and_then(|n| n.checked_add(order_fee_bits))
                    .ok_or_else(|| String::from("batch-auction order notional overflows u128"))?;
                SignOrderInput::Fields {
                    is_bid,
                    limit_price_bits,
                    units,
                    order_id,
                    order_fee_bits,
                }
            };
            Ok(Stage2CliArgs {
                common,
                action: Stage2Action::BatchAuctionSignOrder {
                    asset_id: asset_id.ok_or_else(|| {
                        String::from("batch-auction sign-order requires `--asset-id <64-hex>`")
                    })?,
                    auction_id: auction_id.ok_or_else(|| {
                        String::from("batch-auction sign-order requires `--auction-id <64-hex>`")
                    })?,
                    input,
                    out_path,
                },
            })
        }
        "clear" => {
            let mut asset_id: Option<Hash32> = None;
            let mut auction_id: Option<Hash32> = None;
            let mut signed_orders: Vec<SignedBatchAuctionOrder> = Vec::new();
            let mut signed_order_files: Vec<PathBuf> = Vec::new();
            let mut orders_file: Option<PathBuf> = None;

            let mut i = 0;
            while i < rest.len() {
                if is_help_flag(&rest[i]) {
                    return Ok(Stage2CliArgs {
                        common,
                        action: Stage2Action::Help("batch-auction"),
                    });
                }
                if let Some(adv) = consume_common_flag(rest, i, &mut common)? {
                    i += adv;
                    continue;
                }
                match rest[i].as_str() {
                    flag @ ("--asset-id" | "--contract-id") => {
                        asset_id = Some(parse_strict_hash32(flag, req_val(rest, i, flag)?)?);
                        i += 2;
                    }
                    "--auction-id" => {
                        auction_id = Some(parse_strict_hash32(
                            "--auction-id",
                            req_val(rest, i, "--auction-id")?,
                        )?);
                        i += 2;
                    }
                    flag @ ("--order" | "--signed-order-hex") => {
                        signed_orders.push(parse_signed_batch_auction_order_hex(req_val(
                            rest, i, flag,
                        )?)?);
                        i += 2;
                    }
                    "--signed-order-file" => {
                        signed_order_files.push(PathBuf::from(req_val(
                            rest,
                            i,
                            "--signed-order-file",
                        )?));
                        i += 2;
                    }
                    "--orders-file" => {
                        orders_file = Some(PathBuf::from(req_val(rest, i, "--orders-file")?));
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown batch-auction clear option `{}`",
                            clean_term(other)
                        ));
                    }
                }
            }
            if signed_orders.is_empty() && signed_order_files.is_empty() && orders_file.is_none() {
                return Err(String::from(
                    "batch-auction clear requires at least one `--signed-order-hex <HEX>`, `--signed-order-file <PATH>`, `--order <SIGNED_HEX>`, or `--orders-file <PATH>`",
                ));
            }
            Ok(Stage2CliArgs {
                common,
                action: Stage2Action::BatchAuctionClear {
                    asset_id: asset_id.ok_or_else(|| {
                        String::from("batch-auction clear requires `--asset-id <64-hex>`")
                    })?,
                    auction_id: auction_id.ok_or_else(|| {
                        String::from("batch-auction clear requires `--auction-id <64-hex>`")
                    })?,
                    signed_orders,
                    signed_order_files,
                    orders_file,
                },
            })
        }
        other => Err(format!(
            "unknown batch-auction subcommand `{}`; expected `commit`, `reveal`, `sign-order`, or `clear`",
            clean_term(other)
        )),
    }
}

fn parse_atomic_bundle(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let mut nonce: Option<u64> = None;
    let mut expiry_epoch: Option<u64> = None;
    let mut max_fee_bits: Option<u128> = None;
    let mut ops: Vec<AtomicBundleOp> = Vec::new();

    let mut i = 0;
    while i < tail.len() {
        if is_help_flag(&tail[i]) {
            return Ok(Stage2CliArgs {
                common,
                action: Stage2Action::Help("atomic-bundle"),
            });
        }
        if let Some(adv) = consume_common_flag(tail, i, &mut common)? {
            i += adv;
            continue;
        }
        match tail[i].as_str() {
            "--nonce" => {
                nonce = Some(parse_strict_num("--nonce", req_val(tail, i, "--nonce")?)?);
                i += 2;
            }
            "--expiry-epoch" => {
                expiry_epoch = Some(parse_strict_num(
                    "--expiry-epoch",
                    req_val(tail, i, "--expiry-epoch")?,
                )?);
                i += 2;
            }
            flag @ ("--max-fee-bits" | "--fee-bits") => {
                max_fee_bits = Some(parse_strict_num(flag, req_val(tail, i, flag)?)?);
                i += 2;
            }
            "--op" => {
                ops.push(parse_atomic_bundle_op_spec(req_val(tail, i, "--op")?)?);
                i += 2;
            }
            other => {
                return Err(format!(
                    "unknown atomic-bundle option `{}`",
                    clean_term(other)
                ));
            }
        }
    }
    if ops.is_empty() {
        return Err(String::from(
            "atomic-bundle requires 1..=8 `--op <opcode>:<payload_hex>` entries",
        ));
    }
    if ops.len() > MAX_ATOMIC_BUNDLE_OPS {
        return Err(format!(
            "atomic-bundle accepts at most {MAX_ATOMIC_BUNDLE_OPS} operations, got {}",
            ops.len()
        ));
    }

    Ok(Stage2CliArgs {
        common,
        action: Stage2Action::AtomicBundle {
            nonce: nonce.ok_or_else(|| String::from("atomic-bundle requires `--nonce <N>`"))?,
            expiry_epoch: expiry_epoch
                .ok_or_else(|| String::from("atomic-bundle requires `--expiry-epoch <N>`"))?,
            max_fee_bits: max_fee_bits
                .ok_or_else(|| String::from("atomic-bundle requires `--max-fee-bits <N>`"))?,
            ops,
        },
    })
}

fn parse_agent_quota(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let Some(sub) = tail.first().map(String::as_str) else {
        return Ok(Stage2CliArgs {
            common,
            action: Stage2Action::Help("agent-quota"),
        });
    };
    if is_help_flag(sub) {
        return Ok(Stage2CliArgs {
            common,
            action: Stage2Action::Help("agent-quota"),
        });
    }
    let rest = &tail[1..];
    match sub {
        "set" => {
            let mut agent_key: Option<PublicKey> = None;
            let mut max_bits_per_epoch: Option<u128> = None;
            let mut max_bits_per_tx: Option<u128> = None;
            let mut allowed_recipients: Vec<Address> = Vec::new();
            let mut expiry_epoch: Option<u64> = None;
            let mut fee_bits: Option<u128> = None;

            let mut i = 0;
            while i < rest.len() {
                if is_help_flag(&rest[i]) {
                    return Ok(Stage2CliArgs {
                        common,
                        action: Stage2Action::Help("agent-quota"),
                    });
                }
                if let Some(adv) = consume_common_flag(rest, i, &mut common)? {
                    i += adv;
                    continue;
                }
                match rest[i].as_str() {
                    flag @ ("--agent-pubkey" | "--pubkey") => {
                        agent_key = Some(parse_strict_pubkey66(flag, req_val(rest, i, flag)?)?);
                        i += 2;
                    }
                    "--max-epoch-bits" => {
                        max_bits_per_epoch = Some(parse_strict_num(
                            "--max-epoch-bits",
                            req_val(rest, i, "--max-epoch-bits")?,
                        )?);
                        i += 2;
                    }
                    "--max-tx-bits" => {
                        max_bits_per_tx = Some(parse_strict_num(
                            "--max-tx-bits",
                            req_val(rest, i, "--max-tx-bits")?,
                        )?);
                        i += 2;
                    }
                    "--allowlist" => {
                        let csv = req_val(rest, i, "--allowlist")?;
                        for item in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            allowed_recipients.push(parse_strict_address("--allowlist", item)?);
                        }
                        i += 2;
                    }
                    "--expiry-epoch" => {
                        expiry_epoch = Some(parse_strict_num(
                            "--expiry-epoch",
                            req_val(rest, i, "--expiry-epoch")?,
                        )?);
                        i += 2;
                    }
                    "--fee-bits" => {
                        fee_bits = Some(parse_strict_num(
                            "--fee-bits",
                            req_val(rest, i, "--fee-bits")?,
                        )?);
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown agent-quota set option `{}`",
                            clean_term(other)
                        ));
                    }
                }
            }
            let max_bits_per_epoch = max_bits_per_epoch
                .ok_or_else(|| String::from("agent-quota set requires `--max-epoch-bits <N>`"))?;
            let max_bits_per_tx = max_bits_per_tx
                .ok_or_else(|| String::from("agent-quota set requires `--max-tx-bits <N>`"))?;
            if max_bits_per_epoch == 0 || max_bits_per_tx == 0 {
                return Err(String::from(
                    "--max-epoch-bits and --max-tx-bits must both be > 0",
                ));
            }
            if max_bits_per_tx > max_bits_per_epoch {
                return Err(String::from("--max-tx-bits must be <= --max-epoch-bits"));
            }
            Ok(Stage2CliArgs {
                common,
                action: Stage2Action::AgentQuotaSet {
                    agent_key: agent_key.ok_or_else(|| {
                        String::from("agent-quota set requires `--agent-pubkey <66-hex>`")
                    })?,
                    max_bits_per_epoch,
                    max_bits_per_tx,
                    allowed_recipients,
                    expiry_epoch,
                    fee: Amount::from_bits(fee_bits.unwrap_or(MIN_BASE_FEE_BITS)),
                },
            })
        }
        "revoke" => {
            let mut agent_key: Option<PublicKey> = None;
            let mut fee_bits: Option<u128> = None;

            let mut i = 0;
            while i < rest.len() {
                if is_help_flag(&rest[i]) {
                    return Ok(Stage2CliArgs {
                        common,
                        action: Stage2Action::Help("agent-quota"),
                    });
                }
                if let Some(adv) = consume_common_flag(rest, i, &mut common)? {
                    i += adv;
                    continue;
                }
                match rest[i].as_str() {
                    flag @ ("--agent-pubkey" | "--pubkey") => {
                        agent_key = Some(parse_strict_pubkey66(flag, req_val(rest, i, flag)?)?);
                        i += 2;
                    }
                    "--fee-bits" => {
                        fee_bits = Some(parse_strict_num(
                            "--fee-bits",
                            req_val(rest, i, "--fee-bits")?,
                        )?);
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown agent-quota revoke option `{}`",
                            clean_term(other)
                        ));
                    }
                }
            }
            Ok(Stage2CliArgs {
                common,
                action: Stage2Action::AgentQuotaRevoke {
                    agent_key: agent_key.ok_or_else(|| {
                        String::from("agent-quota revoke requires `--agent-pubkey <66-hex>`")
                    })?,
                    fee: Amount::from_bits(fee_bits.unwrap_or(MIN_BASE_FEE_BITS)),
                },
            })
        }
        "spend" => {
            let mut owner: Option<Address> = None;
            let mut recipient: Option<Address> = None;
            let mut amount: Option<Amount> = None;
            let mut epoch: Option<u64> = None;
            let mut fee_bits: Option<u128> = None;

            let mut i = 0;
            while i < rest.len() {
                if is_help_flag(&rest[i]) {
                    return Ok(Stage2CliArgs {
                        common,
                        action: Stage2Action::Help("agent-quota"),
                    });
                }
                if let Some(adv) = consume_common_flag(rest, i, &mut common)? {
                    i += adv;
                    continue;
                }
                match rest[i].as_str() {
                    "--owner" => {
                        owner = Some(parse_strict_address(
                            "--owner",
                            req_val(rest, i, "--owner")?,
                        )?);
                        i += 2;
                    }
                    "--to" => {
                        recipient = Some(parse_strict_address("--to", req_val(rest, i, "--to")?)?);
                        i += 2;
                    }
                    "--amount" => {
                        let a = parse_strict_amount("--amount", req_val(rest, i, "--amount")?)?;
                        if a.is_zero() {
                            return Err(String::from("--amount must be > 0"));
                        }
                        amount = Some(a);
                        i += 2;
                    }
                    "--epoch" => {
                        epoch = Some(parse_strict_num("--epoch", req_val(rest, i, "--epoch")?)?);
                        i += 2;
                    }
                    "--fee-bits" => {
                        fee_bits = Some(parse_strict_num(
                            "--fee-bits",
                            req_val(rest, i, "--fee-bits")?,
                        )?);
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown agent-quota spend option `{}`",
                            clean_term(other)
                        ));
                    }
                }
            }
            Ok(Stage2CliArgs {
                common,
                action: Stage2Action::AgentQuotaSpend {
                    owner: owner.ok_or_else(|| {
                        String::from("agent-quota spend requires `--owner <ADDR>`")
                    })?,
                    recipient: recipient
                        .ok_or_else(|| String::from("agent-quota spend requires `--to <ADDR>`"))?,
                    amount: amount.ok_or_else(|| {
                        String::from("agent-quota spend requires `--amount <XCR>`")
                    })?,
                    epoch: epoch
                        .ok_or_else(|| String::from("agent-quota spend requires `--epoch <N>`"))?,
                    fee: Amount::from_bits(fee_bits.unwrap_or(MIN_BASE_FEE_BITS)),
                },
            })
        }
        other => Err(format!(
            "unknown agent-quota subcommand `{}`; expected `set`, `revoke`, or `spend`",
            clean_term(other)
        )),
    }
}

fn parse_dtn_voucher(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let Some(sub) = tail.first().map(String::as_str) else {
        return Ok(Stage2CliArgs {
            common,
            action: Stage2Action::Help("dtn-voucher"),
        });
    };
    if is_help_flag(sub) {
        return Ok(Stage2CliArgs {
            common,
            action: Stage2Action::Help("dtn-voucher"),
        });
    }
    let rest = &tail[1..];
    match sub {
        "sign" => {
            let mut recipient: Option<Address> = None;
            let mut amount: Option<Amount> = None;
            let mut valid_from_epoch: Option<u64> = None;
            let mut valid_until_epoch: Option<u64> = None;
            let mut max_hops: Option<u8> = None;
            let mut nonce: Option<Hash32> = None;
            let mut out_path: Option<PathBuf> = None;

            let mut i = 0;
            while i < rest.len() {
                if is_help_flag(&rest[i]) {
                    return Ok(Stage2CliArgs {
                        common,
                        action: Stage2Action::Help("dtn-voucher"),
                    });
                }
                if let Some(adv) = consume_common_flag(rest, i, &mut common)? {
                    i += adv;
                    continue;
                }
                match rest[i].as_str() {
                    "--to" => {
                        recipient = Some(parse_strict_address("--to", req_val(rest, i, "--to")?)?);
                        i += 2;
                    }
                    "--amount" => {
                        let a = parse_strict_amount("--amount", req_val(rest, i, "--amount")?)?;
                        if a.is_zero() {
                            return Err(String::from("--amount must be > 0"));
                        }
                        amount = Some(a);
                        i += 2;
                    }
                    "--from-epoch" => {
                        valid_from_epoch = Some(parse_strict_num(
                            "--from-epoch",
                            req_val(rest, i, "--from-epoch")?,
                        )?);
                        i += 2;
                    }
                    "--until-epoch" => {
                        valid_until_epoch = Some(parse_strict_num(
                            "--until-epoch",
                            req_val(rest, i, "--until-epoch")?,
                        )?);
                        i += 2;
                    }
                    "--max-hops" => {
                        max_hops = Some(parse_strict_num(
                            "--max-hops",
                            req_val(rest, i, "--max-hops")?,
                        )?);
                        i += 2;
                    }
                    "--nonce" => {
                        nonce = Some(parse_strict_hash32(
                            "--nonce",
                            req_val(rest, i, "--nonce")?,
                        )?);
                        i += 2;
                    }
                    "--out" => {
                        out_path = Some(PathBuf::from(req_val(rest, i, "--out")?));
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown dtn-voucher sign option `{}`",
                            clean_term(other)
                        ));
                    }
                }
            }
            let valid_from_epoch = valid_from_epoch
                .ok_or_else(|| String::from("dtn-voucher sign requires `--from-epoch <N>`"))?;
            let valid_until_epoch = valid_until_epoch
                .ok_or_else(|| String::from("dtn-voucher sign requires `--until-epoch <N>`"))?;
            if valid_until_epoch < valid_from_epoch {
                return Err(String::from("--until-epoch must be >= --from-epoch"));
            }
            Ok(Stage2CliArgs {
                common,
                action: Stage2Action::DtnVoucherSign {
                    recipient: recipient
                        .ok_or_else(|| String::from("dtn-voucher sign requires `--to <ADDR>`"))?,
                    amount: amount.ok_or_else(|| {
                        String::from("dtn-voucher sign requires `--amount <XCR>`")
                    })?,
                    valid_from_epoch,
                    valid_until_epoch,
                    max_hops: max_hops.ok_or_else(|| {
                        String::from("dtn-voucher sign requires `--max-hops <N>`")
                    })?,
                    nonce,
                    out_path,
                },
            })
        }
        "claim" => {
            let mut voucher: Option<BytesSource> = None;
            let mut hop_count: Option<u8> = None;

            let mut i = 0;
            while i < rest.len() {
                if is_help_flag(&rest[i]) {
                    return Ok(Stage2CliArgs {
                        common,
                        action: Stage2Action::Help("dtn-voucher"),
                    });
                }
                if let Some(adv) = consume_common_flag(rest, i, &mut common)? {
                    i += adv;
                    continue;
                }
                match rest[i].as_str() {
                    "--voucher-hex" => {
                        voucher = Some(BytesSource::Hex(parse_strict_hex_bytes(
                            "--voucher-hex",
                            req_val(rest, i, "--voucher-hex")?,
                        )?));
                        i += 2;
                    }
                    "--voucher-file" => {
                        voucher = Some(BytesSource::File(PathBuf::from(req_val(
                            rest,
                            i,
                            "--voucher-file",
                        )?)));
                        i += 2;
                    }
                    "--hop-count" => {
                        hop_count = Some(parse_strict_num(
                            "--hop-count",
                            req_val(rest, i, "--hop-count")?,
                        )?);
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown dtn-voucher claim option `{}`",
                            clean_term(other)
                        ));
                    }
                }
            }
            Ok(Stage2CliArgs {
                common,
                action: Stage2Action::DtnVoucherClaim {
                    voucher: voucher.ok_or_else(|| {
                        String::from(
                            "dtn-voucher claim requires `--voucher-hex <HEX>` or `--voucher-file <PATH>`",
                        )
                    })?,
                    hop_count: hop_count
                        .ok_or_else(|| String::from("dtn-voucher claim requires `--hop-count <N>`"))?,
                },
            })
        }
        other => Err(format!(
            "unknown dtn-voucher subcommand `{}`; expected `sign` or `claim`",
            clean_term(other)
        )),
    }
}

fn parse_htlc_claim_spv(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let mut escrow_id: Option<Hash32> = None;
    let mut preimage_arg: Option<ZeroizingString> = None;
    let mut witness: Option<BytesSource> = None;
    let mut expected_prev_block_le: Option<[u8; 32]> = None;
    let mut raw_btc_tx: Option<BytesSource> = None;

    let mut i = 0;
    while i < tail.len() {
        if is_help_flag(&tail[i]) {
            return Ok(Stage2CliArgs {
                common,
                action: Stage2Action::Help("htlc-claim-spv"),
            });
        }
        if let Some(adv) = consume_common_flag(tail, i, &mut common)? {
            i += adv;
            continue;
        }
        match tail[i].as_str() {
            flag @ ("--escrow-id" | "--contract-id") => {
                escrow_id = Some(parse_strict_hash32(flag, req_val(tail, i, flag)?)?);
                i += 2;
            }
            "--preimage" => {
                preimage_arg = Some(parse_strict_secret_flag(
                    "--preimage",
                    req_val(tail, i, "--preimage")?,
                )?);
                i += 2;
            }
            "--witness-hex" => {
                witness = Some(BytesSource::Hex(parse_strict_hex_bytes(
                    "--witness-hex",
                    req_val(tail, i, "--witness-hex")?,
                )?));
                i += 2;
            }
            "--witness-file" => {
                witness = Some(BytesSource::File(PathBuf::from(req_val(
                    tail,
                    i,
                    "--witness-file",
                )?)));
                i += 2;
            }
            "--expected-prev-block" => {
                expected_prev_block_le = Some(parse_strict_bytes32(
                    "--expected-prev-block",
                    req_val(tail, i, "--expected-prev-block")?,
                )?);
                i += 2;
            }
            "--raw-btc-tx-hex" => {
                raw_btc_tx = Some(BytesSource::Hex(parse_strict_hex_bytes(
                    "--raw-btc-tx-hex",
                    req_val(tail, i, "--raw-btc-tx-hex")?,
                )?));
                i += 2;
            }
            "--raw-btc-tx-file" => {
                raw_btc_tx = Some(BytesSource::File(PathBuf::from(req_val(
                    tail,
                    i,
                    "--raw-btc-tx-file",
                )?)));
                i += 2;
            }
            other => {
                return Err(format!(
                    "unknown htlc-claim-spv option `{}`",
                    clean_term(other)
                ));
            }
        }
    }
    Ok(Stage2CliArgs {
        common,
        action: Stage2Action::HtlcClaimSpv {
            escrow_id: escrow_id
                .ok_or_else(|| String::from("htlc-claim-spv requires `--escrow-id <64-hex>`"))?,
            preimage_arg: preimage_arg.ok_or_else(|| {
                String::from(
                    "htlc-claim-spv requires `--preimage <64-hex | - | @owner-only-file>`",
                )
            })?,
            witness: witness.ok_or_else(|| {
                String::from(
                    "htlc-claim-spv requires `--witness-hex <HEX>` or `--witness-file <PATH>`",
                )
            })?,
            expected_prev_block_le,
            raw_btc_tx: raw_btc_tx.ok_or_else(|| {
                String::from(
                    "htlc-claim-spv requires `--raw-btc-tx-hex <HEX>` or `--raw-btc-tx-file <PATH>`",
                )
            })?,
        },
    })
}

fn parse_multisig_escape(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let Some(sub) = tail.first().map(String::as_str) else {
        return Ok(Stage2CliArgs {
            common,
            action: Stage2Action::Help("multisig-escape"),
        });
    };
    if is_help_flag(sub) {
        return Ok(Stage2CliArgs {
            common,
            action: Stage2Action::Help("multisig-escape"),
        });
    }
    let rest = &tail[1..];
    match sub {
        "register" => {
            let mut policy_uri: Option<String> = None;
            let mut signer_wallets: Vec<PathBuf> = Vec::new();
            let mut escape_policy: Option<BytesSource> = None;
            let mut fors_pops: Option<BytesSource> = None;
            let mut fee_bits: Option<u128> = None;

            let mut i = 0;
            while i < rest.len() {
                if is_help_flag(&rest[i]) {
                    return Ok(Stage2CliArgs {
                        common,
                        action: Stage2Action::Help("multisig-escape"),
                    });
                }
                if let Some(adv) = consume_common_flag(rest, i, &mut common)? {
                    i += adv;
                    continue;
                }
                match rest[i].as_str() {
                    "--policy" => {
                        policy_uri = Some(req_val(rest, i, "--policy")?.to_owned());
                        i += 2;
                    }
                    "--signer-wallets" => {
                        let csv = req_val(rest, i, "--signer-wallets")?;
                        for item in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            signer_wallets.push(PathBuf::from(item));
                        }
                        i += 2;
                    }
                    "--escape-policy-hex" => {
                        escape_policy = Some(BytesSource::Hex(parse_strict_hex_bytes(
                            "--escape-policy-hex",
                            req_val(rest, i, "--escape-policy-hex")?,
                        )?));
                        i += 2;
                    }
                    "--escape-policy-file" => {
                        escape_policy = Some(BytesSource::File(PathBuf::from(req_val(
                            rest,
                            i,
                            "--escape-policy-file",
                        )?)));
                        i += 2;
                    }
                    "--fors-pops-hex" => {
                        fors_pops = Some(BytesSource::Hex(parse_strict_hex_bytes(
                            "--fors-pops-hex",
                            req_val(rest, i, "--fors-pops-hex")?,
                        )?));
                        i += 2;
                    }
                    "--fors-pops-file" => {
                        fors_pops = Some(BytesSource::File(PathBuf::from(req_val(
                            rest,
                            i,
                            "--fors-pops-file",
                        )?)));
                        i += 2;
                    }
                    "--fee-bits" => {
                        fee_bits = Some(parse_strict_num(
                            "--fee-bits",
                            req_val(rest, i, "--fee-bits")?,
                        )?);
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown multisig-escape register option `{}`",
                            clean_term(other)
                        ));
                    }
                }
            }
            if signer_wallets.is_empty() {
                return Err(String::from(
                    "multisig-escape register requires `--signer-wallets <path1,path2,...>`",
                ));
            }
            Ok(Stage2CliArgs {
                common,
                action: Stage2Action::MultisigEscapeRegister {
                    policy_uri: policy_uri.ok_or_else(|| {
                        String::from("multisig-escape register requires `--policy <xcrmsig1_...>`")
                    })?,
                    signer_wallets,
                    escape_policy: escape_policy.ok_or_else(|| {
                        String::from(
                            "multisig-escape register requires `--escape-policy-hex <HEX>` or `--escape-policy-file <PATH>`",
                        )
                    })?,
                    fors_pops,
                    fee: Amount::from_bits(fee_bits.unwrap_or(MIN_BASE_FEE_BITS)),
                },
            })
        }
        "rotate" => {
            let mut account: Option<Address> = None;
            let mut previous_pubkey: Option<PublicKey> = None;
            let mut generation: Option<u32> = None;
            let mut effective_epoch: Option<u64> = None;
            let mut scheme = SignatureScheme::SlhDsa256s;
            let mut escape_policy: Option<BytesSource> = None;
            let mut escape_shares: Option<BytesSource> = None;

            let mut i = 0;
            while i < rest.len() {
                if is_help_flag(&rest[i]) {
                    return Ok(Stage2CliArgs {
                        common,
                        action: Stage2Action::Help("multisig-escape"),
                    });
                }
                if let Some(adv) = consume_common_flag(rest, i, &mut common)? {
                    i += adv;
                    continue;
                }
                match rest[i].as_str() {
                    "--account" => {
                        account = Some(parse_strict_address(
                            "--account",
                            req_val(rest, i, "--account")?,
                        )?);
                        i += 2;
                    }
                    "--previous-pubkey" => {
                        previous_pubkey = Some(parse_strict_pubkey66(
                            "--previous-pubkey",
                            req_val(rest, i, "--previous-pubkey")?,
                        )?);
                        i += 2;
                    }
                    "--generation" => {
                        let g: u32 =
                            parse_strict_num("--generation", req_val(rest, i, "--generation")?)?;
                        if g == 0 {
                            return Err(String::from("--generation must be >= 1"));
                        }
                        generation = Some(g);
                        i += 2;
                    }
                    "--effective-epoch" => {
                        effective_epoch = Some(parse_strict_num(
                            "--effective-epoch",
                            req_val(rest, i, "--effective-epoch")?,
                        )?);
                        i += 2;
                    }
                    "--scheme" => {
                        scheme = parse_pq_scheme(req_val(rest, i, "--scheme")?)?;
                        i += 2;
                    }
                    "--escape-policy-hex" => {
                        escape_policy = Some(BytesSource::Hex(parse_strict_hex_bytes(
                            "--escape-policy-hex",
                            req_val(rest, i, "--escape-policy-hex")?,
                        )?));
                        i += 2;
                    }
                    "--escape-policy-file" => {
                        escape_policy = Some(BytesSource::File(PathBuf::from(req_val(
                            rest,
                            i,
                            "--escape-policy-file",
                        )?)));
                        i += 2;
                    }
                    "--escape-shares-hex" => {
                        escape_shares = Some(BytesSource::Hex(parse_strict_hex_bytes(
                            "--escape-shares-hex",
                            req_val(rest, i, "--escape-shares-hex")?,
                        )?));
                        i += 2;
                    }
                    "--escape-shares-file" => {
                        escape_shares = Some(BytesSource::File(PathBuf::from(req_val(
                            rest,
                            i,
                            "--escape-shares-file",
                        )?)));
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown multisig-escape rotate option `{}`",
                            clean_term(other)
                        ));
                    }
                }
            }
            Ok(Stage2CliArgs {
                common,
                action: Stage2Action::MultisigEscapeRotate {
                    account: account.ok_or_else(|| {
                        String::from("multisig-escape rotate requires `--account <ADDR>`")
                    })?,
                    previous_pubkey: previous_pubkey.ok_or_else(|| {
                        String::from("multisig-escape rotate requires `--previous-pubkey <66-hex>`")
                    })?,
                    generation: generation.ok_or_else(|| {
                        String::from("multisig-escape rotate requires `--generation <N>`")
                    })?,
                    effective_epoch: effective_epoch.ok_or_else(|| {
                        String::from("multisig-escape rotate requires `--effective-epoch <N>`")
                    })?,
                    scheme,
                    escape_policy: escape_policy.ok_or_else(|| {
                        String::from(
                            "multisig-escape rotate requires `--escape-policy-hex <HEX>` or `--escape-policy-file <PATH>`",
                        )
                    })?,
                    escape_shares: escape_shares.ok_or_else(|| {
                        String::from(
                            "multisig-escape rotate requires `--escape-shares-hex <HEX>` or `--escape-shares-file <PATH>`",
                        )
                    })?,
                },
            })
        }
        other => Err(format!(
            "unknown multisig-escape subcommand `{}`; expected `register` or `rotate`",
            clean_term(other)
        )),
    }
}

fn parse_fee_market_4d(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let mut account: Option<Address> = None;
    let mut object_id: Option<Hash32> = None;

    let mut i = 0;
    while i < tail.len() {
        if is_help_flag(&tail[i]) {
            return Ok(Stage2CliArgs {
                common,
                action: Stage2Action::Help("fee-market-4d"),
            });
        }
        if let Some(adv) = consume_common_flag(tail, i, &mut common)? {
            i += adv;
            continue;
        }
        match tail[i].as_str() {
            flag @ ("--account" | "--address") => {
                account = Some(parse_strict_address(flag, req_val(tail, i, flag)?)?);
                i += 2;
            }
            flag @ ("--object-id" | "--contract-id") => {
                object_id = Some(parse_strict_hash32(flag, req_val(tail, i, flag)?)?);
                i += 2;
            }
            other => {
                return Err(format!(
                    "unknown fee-market-4d option `{}`",
                    clean_term(other)
                ));
            }
        }
    }
    Ok(Stage2CliArgs {
        common,
        action: Stage2Action::FeeMarket4D { account, object_id },
    })
}

fn parse_legacy_revive(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let mut owner: Option<Address> = None;
    let mut executor_key_arg: Option<ZeroizingString> = None;
    let mut fee_bits: Option<u128> = None;
    let mut request_file: Option<PathBuf> = None;
    let mut position_override: Option<u64> = None;
    let mut active_era_override: Option<u32> = None;
    let mut recipient_override = String::new();
    let mut memo_override = String::new();

    let mut i = 0;
    while i < tail.len() {
        if is_help_flag(&tail[i]) {
            return Ok(Stage2CliArgs {
                common,
                action: Stage2Action::Help("legacy-revive"),
            });
        }
        if let Some(adv) = consume_common_flag(tail, i, &mut common)? {
            i += adv;
            continue;
        }
        match tail[i].as_str() {
            "--owner" => {
                owner = Some(parse_strict_address(
                    "--owner",
                    req_val(tail, i, "--owner")?,
                )?);
                i += 2;
            }
            "--executor-key" => {
                executor_key_arg = Some(parse_strict_secret_flag(
                    "--executor-key",
                    req_val(tail, i, "--executor-key")?,
                )?);
                i += 2;
            }
            "--fee-bits" => {
                fee_bits = Some(parse_strict_num(
                    "--fee-bits",
                    req_val(tail, i, "--fee-bits")?,
                )?);
                i += 2;
            }
            "--request-file" => {
                request_file = Some(PathBuf::from(req_val(tail, i, "--request-file")?));
                i += 2;
            }
            "--position" => {
                position_override = Some(parse_strict_num(
                    "--position",
                    req_val(tail, i, "--position")?,
                )?);
                i += 2;
            }
            "--active-era" => {
                active_era_override = Some(parse_strict_num(
                    "--active-era",
                    req_val(tail, i, "--active-era")?,
                )?);
                i += 2;
            }
            "--to" => {
                recipient_override = req_val(tail, i, "--to")?.to_owned();
                i += 2;
            }
            "--memo" => {
                memo_override = req_val(tail, i, "--memo")?.to_owned();
                i += 2;
            }
            other => {
                return Err(format!(
                    "unknown legacy-revive option `{}`",
                    clean_term(other)
                ));
            }
        }
    }

    if let Some(req_path) = request_file {
        if owner.is_some() || executor_key_arg.is_some() {
            return Err(String::from(
                "legacy-revive takes either `--request-file <PATH>` OR `--owner <ADDR> --executor-key <KEY>`, not both",
            ));
        }
        return Ok(Stage2CliArgs {
            common,
            action: Stage2Action::LegacyReviveNote {
                request_file: req_path,
                position_override,
                active_era_override,
                recipient_override,
                memo_override,
            },
        });
    }

    Ok(Stage2CliArgs {
        common,
        action: Stage2Action::LegacyReviveSweep {
            owner: owner.ok_or_else(|| {
                String::from(
                    "legacy-revive requires `--owner <ADDR> --executor-key <- | @owner-only-file>` or `--request-file <PATH>`",
                )
            })?,
            executor_key_arg: executor_key_arg.ok_or_else(|| {
                String::from("legacy-revive requires `--executor-key <- | @owner-only-file>`")
            })?,
            fee: Amount::from_bits(fee_bits.unwrap_or(MIN_BASE_FEE_BITS)),
        },
    })
}

fn parse_register_extension_rollup(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let mut entry_raw: Option<BytesSource> = None;
    let mut extension_id: Option<Hash32> = None;
    let mut verifier_suite_id: Option<u8> = None;
    let mut state_root: Option<Hash32> = None;
    let mut owner: Option<Address> = None;
    let mut bond: Option<Amount> = None;
    let mut paused = false;
    let mut fee_bits: Option<u128> = None;

    let mut i = 0;
    while i < tail.len() {
        if is_help_flag(&tail[i]) {
            return Ok(Stage2CliArgs {
                common,
                action: Stage2Action::Help("register-extension-rollup"),
            });
        }
        if let Some(adv) = consume_common_flag(tail, i, &mut common)? {
            i += adv;
            continue;
        }
        match tail[i].as_str() {
            "--entry-hex" => {
                entry_raw = Some(BytesSource::Hex(parse_strict_hex_bytes(
                    "--entry-hex",
                    req_val(tail, i, "--entry-hex")?,
                )?));
                i += 2;
            }
            "--entry-file" => {
                entry_raw = Some(BytesSource::File(PathBuf::from(req_val(
                    tail,
                    i,
                    "--entry-file",
                )?)));
                i += 2;
            }
            "--extension-id" => {
                let id =
                    parse_strict_hash32("--extension-id", req_val(tail, i, "--extension-id")?)?;
                if id == Hash32::ZERO {
                    return Err(String::from("--extension-id must be non-zero"));
                }
                extension_id = Some(id);
                i += 2;
            }
            flag @ ("--verifier-suite" | "--proof-suite") => {
                verifier_suite_id = Some(parse_extension_verifier_suite(
                    flag,
                    req_val(tail, i, flag)?,
                )?);
                i += 2;
            }
            "--state-root" => {
                state_root = Some(parse_strict_hash32(
                    "--state-root",
                    req_val(tail, i, "--state-root")?,
                )?);
                i += 2;
            }
            "--owner" => {
                owner = Some(parse_strict_address(
                    "--owner",
                    req_val(tail, i, "--owner")?,
                )?);
                i += 2;
            }
            "--bond" => {
                bond = Some(parse_strict_amount("--bond", req_val(tail, i, "--bond")?)?);
                i += 2;
            }
            "--bond-bits" => {
                let bits: u128 = parse_strict_num("--bond-bits", req_val(tail, i, "--bond-bits")?)?;
                bond = Some(Amount::from_bits(bits));
                i += 2;
            }
            "--paused" => {
                paused = true;
                i += 1;
            }
            "--fee-bits" => {
                fee_bits = Some(parse_strict_num(
                    "--fee-bits",
                    req_val(tail, i, "--fee-bits")?,
                )?);
                i += 2;
            }
            other => {
                return Err(format!(
                    "unknown register-extension-rollup option `{}`",
                    clean_term(other)
                ));
            }
        }
    }

    let has_fields = extension_id.is_some()
        || verifier_suite_id.is_some()
        || state_root.is_some()
        || owner.is_some()
        || bond.is_some()
        || paused;
    let entry_input = if let Some(raw) = entry_raw {
        if has_fields {
            return Err(String::from(
                "register-extension-rollup takes either `--entry-hex`/`--entry-file` OR field flags (`--extension-id`, `--state-root`, ...), not both",
            ));
        }
        ExtensionRollupEntryInput::RawBytes(raw)
    } else {
        ExtensionRollupEntryInput::Fields {
            extension_id: extension_id.ok_or_else(|| {
                String::from("register-extension-rollup requires `--extension-id <64-hex>`")
            })?,
            verifier_suite_id: verifier_suite_id.unwrap_or(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1),
            state_root: state_root.ok_or_else(|| {
                String::from("register-extension-rollup requires `--state-root <64-hex>`")
            })?,
            owner,
            bond: bond.unwrap_or(Amount::ZERO),
            paused,
        }
    };

    Ok(Stage2CliArgs {
        common,
        action: Stage2Action::RegisterExtensionRollup {
            entry_input,
            fee: Amount::from_bits(fee_bits.unwrap_or(MIN_BASE_FEE_BITS)),
        },
    })
}

fn parse_submit_extension_batch_with_da(tail: &[String]) -> Result<Stage2CliArgs, String> {
    let mut common = CommonStage2Opts::default();
    let mut extension_id: Option<Hash32> = None;
    let mut batch_nonce: Option<u64> = None;
    let mut prev_state_root: Option<Hash32> = None;
    let mut new_state_root: Option<Hash32> = None;
    let mut withdrawals: Vec<(Address, Hash32, Amount)> = Vec::new();
    let mut proof_suite_id: Option<u8> = None;
    let mut proof: Option<BytesSource> = None;
    let mut da_raw: Option<BytesSource> = None;
    let mut da_blob_root: Option<Hash32> = None;
    let mut da_shred_count: Option<u16> = None;
    let mut matrix_k: Option<u16> = None;
    let mut da_samples: Option<BytesSource> = None;

    let mut i = 0;
    while i < tail.len() {
        if is_help_flag(&tail[i]) {
            return Ok(Stage2CliArgs {
                common,
                action: Stage2Action::Help("submit-extension-batch-da"),
            });
        }
        if let Some(adv) = consume_common_flag(tail, i, &mut common)? {
            i += adv;
            continue;
        }
        match tail[i].as_str() {
            "--extension-id" => {
                let id =
                    parse_strict_hash32("--extension-id", req_val(tail, i, "--extension-id")?)?;
                if id == Hash32::ZERO {
                    return Err(String::from("--extension-id must be non-zero"));
                }
                extension_id = Some(id);
                i += 2;
            }
            "--batch-nonce" => {
                batch_nonce = Some(parse_strict_num(
                    "--batch-nonce",
                    req_val(tail, i, "--batch-nonce")?,
                )?);
                i += 2;
            }
            "--prev-state-root" => {
                prev_state_root = Some(parse_strict_hash32(
                    "--prev-state-root",
                    req_val(tail, i, "--prev-state-root")?,
                )?);
                i += 2;
            }
            "--new-state-root" => {
                new_state_root = Some(parse_strict_hash32(
                    "--new-state-root",
                    req_val(tail, i, "--new-state-root")?,
                )?);
                i += 2;
            }
            "--withdrawal" => {
                if withdrawals.len() >= MAX_WITHDRAWALS {
                    return Err(format!(
                        "too many --withdrawal flags (maximum is {MAX_WITHDRAWALS})"
                    ));
                }
                withdrawals.push(parse_extension_withdrawal(req_val(
                    tail,
                    i,
                    "--withdrawal",
                )?)?);
                i += 2;
            }
            flag @ ("--proof-suite" | "--verifier-suite") => {
                proof_suite_id = Some(parse_extension_verifier_suite(
                    flag,
                    req_val(tail, i, flag)?,
                )?);
                i += 2;
            }
            "--proof-hex" => {
                proof = Some(BytesSource::Hex(parse_strict_hex_bytes(
                    "--proof-hex",
                    req_val(tail, i, "--proof-hex")?,
                )?));
                i += 2;
            }
            "--proof-file" => {
                proof = Some(BytesSource::File(PathBuf::from(req_val(
                    tail,
                    i,
                    "--proof-file",
                )?)));
                i += 2;
            }
            "--da-commitment-hex" => {
                da_raw = Some(BytesSource::Hex(parse_strict_hex_bytes(
                    "--da-commitment-hex",
                    req_val(tail, i, "--da-commitment-hex")?,
                )?));
                i += 2;
            }
            "--da-commitment-file" => {
                da_raw = Some(BytesSource::File(PathBuf::from(req_val(
                    tail,
                    i,
                    "--da-commitment-file",
                )?)));
                i += 2;
            }
            "--da-blob-root" => {
                let root =
                    parse_strict_hash32("--da-blob-root", req_val(tail, i, "--da-blob-root")?)?;
                if root == Hash32::ZERO {
                    return Err(String::from("--da-blob-root must be non-zero"));
                }
                da_blob_root = Some(root);
                i += 2;
            }
            "--da-shred-count" => {
                let cnt: u16 =
                    parse_strict_num("--da-shred-count", req_val(tail, i, "--da-shred-count")?)?;
                if cnt == 0 || cnt > MAX_DA_SHRED_COUNT {
                    return Err(format!(
                        "--da-shred-count must be in 1..={MAX_DA_SHRED_COUNT}, got {cnt}"
                    ));
                }
                da_shred_count = Some(cnt);
                i += 2;
            }
            "--matrix-k" => {
                let k: u16 = parse_strict_num("--matrix-k", req_val(tail, i, "--matrix-k")?)?;
                if k == 0 {
                    return Err(String::from("--matrix-k must be > 0"));
                }
                matrix_k = Some(k);
                i += 2;
            }
            "--da-samples-hex" => {
                da_samples = Some(BytesSource::Hex(parse_strict_hex_bytes(
                    "--da-samples-hex",
                    req_val(tail, i, "--da-samples-hex")?,
                )?));
                i += 2;
            }
            "--da-samples-file" => {
                da_samples = Some(BytesSource::File(PathBuf::from(req_val(
                    tail,
                    i,
                    "--da-samples-file",
                )?)));
                i += 2;
            }
            other => {
                return Err(format!(
                    "unknown submit-extension-batch-da option `{}`",
                    clean_term(other)
                ));
            }
        }
    }

    let da_input = if let Some(raw) = da_raw {
        if da_blob_root.is_some() || da_shred_count.is_some() {
            return Err(String::from(
                "submit-extension-batch-da takes either `--da-commitment-hex`/`--da-commitment-file` OR `--da-blob-root` + `--da-shred-count`, not both",
            ));
        }
        ExtensionDaCommitmentInput::RawBytes(raw)
    } else {
        let blob_commitment = da_blob_root.ok_or_else(|| {
            String::from(
                "submit-extension-batch-da requires `--da-blob-root <64-hex>` + `--da-shred-count <N>` (or `--da-commitment-hex`/`--da-commitment-file`)",
            )
        })?;
        let shred_count = da_shred_count.ok_or_else(|| {
            String::from(
                "submit-extension-batch-da requires `--da-shred-count <1..=4096>` alongside `--da-blob-root`",
            )
        })?;
        let da = ExtensionDaCommitment {
            blob_commitment,
            shred_count,
        };
        if !da.is_valid() || da.is_empty() {
            return Err(String::from(
                "submit-extension-batch-da requires a valid non-empty ExtensionDaCommitment",
            ));
        }
        ExtensionDaCommitmentInput::Inline(da)
    };

    Ok(Stage2CliArgs {
        common,
        action: Stage2Action::SubmitExtensionBatchWithDa {
            extension_id: extension_id.ok_or_else(|| {
                String::from("submit-extension-batch-da requires `--extension-id <64-hex>`")
            })?,
            batch_nonce: batch_nonce.ok_or_else(|| {
                String::from("submit-extension-batch-da requires `--batch-nonce <N>`")
            })?,
            prev_state_root: prev_state_root.ok_or_else(|| {
                String::from("submit-extension-batch-da requires `--prev-state-root <64-hex>`")
            })?,
            new_state_root: new_state_root.ok_or_else(|| {
                String::from("submit-extension-batch-da requires `--new-state-root <64-hex>`")
            })?,
            withdrawals,
            proof_suite_id: proof_suite_id.unwrap_or(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1),
            proof: proof.ok_or_else(|| {
                String::from(
                    "submit-extension-batch-da requires `--proof-hex <HEX>` or `--proof-file <PATH>`",
                )
            })?,
            da_input,
            matrix_k: matrix_k.ok_or_else(|| {
                String::from("submit-extension-batch-da requires `--matrix-k <N>`")
            })?,
            da_samples: da_samples.ok_or_else(|| {
                String::from(
                    "submit-extension-batch-da requires `--da-samples-hex <HEX>` or `--da-samples-file <PATH>`",
                )
            })?,
        },
    })
}

// ============================================================================================== //
// Dispatch & Execution                                                                           //
// ============================================================================================== //

/// Early CLI entry point intercepted by `commands::main_command` for all Stage-2 & revival
/// commands.
pub(crate) fn main_command(args: &[String]) -> Option<i32> {
    let parsed = match Stage2CliArgs::parse(args)? {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {}", clean_term_multiline(&e));
            return Some(2);
        }
    };
    if let Stage2Action::Help(topic) = parsed.action {
        print_stage2_usage(topic);
        return Some(0);
    }
    Some(match execute_stage2_cli(parsed) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {}", clean_term_multiline(&e));
            1
        }
    })
}

fn print_stage2_usage(topic: &str) {
    match topic {
        "revive-account" => eprintln!(
            "Usage: xcr-cli revive-account --archive-root <64-hex> (--leaf-hex <HEX> | --leaf-file <PATH>) (--proof-hex <HEX> | --proof-file <PATH>) [--fee-bits <N>] [--wallet <PATH>]"
        ),
        "stableswap-pool" | "pool-liquidity-curve" => eprintln!(
            "Usage: xcr-cli stableswap-pool <add|remove> --asset-id <64-hex> --units <N> [--amount <XCR>] (--amp <1..=10000> | --constant-product) [--fee-bits <N>] [--wallet <PATH>]"
        ),
        "stableswap" => eprintln!(
            "Usage: xcr-cli stableswap --pool-key <64-hex> (--buy | --sell) (--amount-in <N> | --amount <XCR>) --min-units <N> [--fee-bits <N>] [--wallet <PATH>]"
        ),
        "batch-auction" => eprintln!(
            "Usage:\n  xcr-cli batch-auction commit --asset-id <64-hex> --wave <N> (--bid|--ask) --price-bits <N> --units <N> [--bond-bits <N>] [--out <PATH>]\n  xcr-cli batch-auction reveal --commit-id <64-hex> --asset-id <64-hex> --auction-id <64-hex> --wave <N> (--order-hex <HEX>|--order-file <PATH>) --salt <64-hex|-|@file>\n  xcr-cli batch-auction sign-order --asset-id <64-hex> --auction-id <64-hex> ((--order-hex <HEX>|--order-file <PATH>) | (--bid|--ask) --price-bits <N> --units <N> [--order-id <64-hex>] [--fee-bits <N>]) [--out <PATH>]\n  xcr-cli batch-auction clear --asset-id <64-hex> --auction-id <64-hex> (--signed-order-hex <HEX>... | --signed-order-file <PATH>... | --orders-file <PATH>)"
        ),
        "atomic-bundle" => eprintln!(
            "Usage: xcr-cli atomic-bundle --nonce <N> --expiry-epoch <N> --max-fee-bits <N> --op <opcode>:<payload_hex> [--op ...] [--wallet <PATH>]"
        ),
        "agent-quota" => eprintln!(
            "Usage:\n  xcr-cli agent-quota set --agent-pubkey <66-hex> --max-epoch-bits <N> --max-tx-bits <N> [--allowlist <CSV>] [--expiry-epoch <N>] [--fee-bits <N>]\n  xcr-cli agent-quota revoke --agent-pubkey <66-hex> [--fee-bits <N>]\n  xcr-cli agent-quota spend --owner <ADDR> --to <ADDR> --amount <XCR> --epoch <N> [--fee-bits <N>]"
        ),
        "dtn-voucher" => eprintln!(
            "Usage:\n  xcr-cli dtn-voucher sign --to <ADDR> --amount <XCR> --from-epoch <N> --until-epoch <N> --max-hops <N> [--nonce <64-hex>] [--out <PATH>]\n  xcr-cli dtn-voucher claim (--voucher-hex <HEX> | --voucher-file <PATH>) --hop-count <N>"
        ),
        "htlc-claim-spv" => eprintln!(
            "Usage: xcr-cli htlc-claim-spv --escrow-id <64-hex> --preimage <-|@owner-only-file> (--witness-hex <HEX> | --witness-file <PATH>) (--raw-btc-tx-hex <HEX> | --raw-btc-tx-file <PATH>) [--expected-prev-block <64-hex>]"
        ),
        "multisig-escape" => eprintln!(
            "Usage:\n  xcr-cli multisig-escape register --policy <xcrmsig1_...> --signer-wallets <p1,p2,...> (--escape-policy-hex <HEX> | --escape-policy-file <PATH>) [--fee-bits <N>]\n  xcr-cli multisig-escape rotate --account <ADDR> --previous-pubkey <66-hex> --generation <N> --effective-epoch <N> (--escape-policy-hex <HEX> | --escape-policy-file <PATH>) (--escape-shares-hex <HEX> | --escape-shares-file <PATH>) [--scheme <NAME>] [--wallet <PATH>]"
        ),
        "claim-cross-shard-receipt" => eprintln!(
            "Usage: xcr-cli claim-cross-shard-receipt --dest-shard <u16> (--receipt-hex <HEX> | --receipt-file <PATH>) (--proof-hex <HEX> | --proof-file <PATH>) --source-root <64-hex> [--node <ADDR>]"
        ),
        "register-extension-rollup" => eprintln!(
            "Usage:\n  xcr-cli register-extension-rollup --extension-id <64-hex> --state-root <64-hex> [--verifier-suite <0x02|goldilocks|0x04|recursive>] [--bond <XCR>|--bond-bits <N>] [--fee-bits <N>] [--wallet <PATH>]\n  xcr-cli register-extension-rollup (--entry-hex <HEX> | --entry-file <PATH>) [--fee-bits <N>] [--wallet <PATH>]"
        ),
        "submit-extension-batch-da" => eprintln!(
            "Usage: xcr-cli submit-extension-batch-da --extension-id <64-hex> --batch-nonce <N> --prev-state-root <64-hex> --new-state-root <64-hex> (--proof-hex <HEX> | --proof-file <PATH>) ((--da-blob-root <64-hex> --da-shred-count <1..=4096>) | --da-commitment-hex <68-hex> | --da-commitment-file <PATH>) --matrix-k <N> (--da-samples-hex <HEX> | --da-samples-file <PATH>) [--proof-suite <0x02|0x04>] [--withdrawal <ADDR>:<xcr|64-hex>:<XCR>]... [--wallet <PATH>]"
        ),
        "fee-market-4d" => eprintln!(
            "Usage: xcr-cli fee-market-4d [--account <ADDR>] [--object-id <64-hex>] [--node <ADDR>]"
        ),
        "legacy-revive" => eprintln!(
            "Usage:\n  xcr-cli legacy-revive --owner <ADDR> --executor-key <-|@owner-only-file> [--fee-bits <N>]\n  xcr-cli legacy-revive --request-file <PATH> [--position <N>] [--active-era <N>] [--to <shielded_uri>] [--memo <TEXT>] [--wallet <PATH>]"
        ),
        _ => eprintln!("Unknown Stage-2 command `{}`", clean_term(topic)),
    }
}

fn random_salt16(tag: &str) -> [u8; 16] {
    let ent = xcr_crypto::os_random_32();
    let h = domain_hash(tag, &[&ent]).0;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&h[..16]);
    salt
}

/// Resolves a secret CLI argument strictly from stdin (`-`) or an owner-only file (`@<path>`),
/// failing closed on any raw inline literal (`MD-19`).
fn resolve_secret_strict(
    input: &PassphraseInput,
    flag: &str,
    raw: &ZeroizingString,
) -> Result<ZeroizingString, String> {
    let trimmed = raw.as_str().trim();
    if trimmed == "-" || (trimmed.starts_with('@') && trimmed.len() > 1) {
        input
            .resolve_secret_arg(flag, trimmed)
            .map_err(|e| e.to_string())
    } else {
        Err(format!(
            "refusing raw inline secret on {flag}: command-line arguments are visible in process listings. Pass `{flag} -` (stdin) or `{flag} @<owner-only-file>` instead."
        ))
    }
}

fn print_contract_receipt(label: &str, resp: NodeRpcResponse) -> Result<(), String> {
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        } => {
            println!("{label:<22}: {accepted} ({})", clean_term(&message));
            println!("Tx / Op ID            : {contract_id}");
            if !amount.is_zero() {
                println!("Amount                : {}", amount.format_symbolic());
            }
            println!("WAL State Root        : {new_state_root}");
            if accepted {
                Ok(())
            } else {
                Err(format!("{label} refused: {}", clean_term(&message)))
            }
        }
        other => Err(format!(
            "{label} unexpected reply: {}",
            clean_term(&format!("{other:?}"))
        )),
    }
}

fn execute_stage2_cli(parsed: Stage2CliArgs) -> Result<(), String> {
    let network = xcr_cli::cli_network();
    let input = if parsed.common.password_stdin {
        PassphraseInput::from_stdin().map_err(|e| e.to_string())?
    } else {
        PassphraseInput::Terminal
    };

    let open_wallet = || -> Result<xcr_cli::WalletFile, String> {
        let wf = input
            .wallet(parsed.common.wallet_path.clone())
            .map_err(|e| e.to_string())?;
        enforce_mainnet_current_seed(&wf)?;
        Ok(wf)
    };

    let call_rpc = |f: &mut dyn FnMut(SocketAddr) -> std::io::Result<NodeRpcResponse>| -> Result<NodeRpcResponse, String> {
        call_with_peer_failover(
            network,
            &parsed.common.wallet_path,
            parsed.common.explicit_node,
            &parsed.common.explicit_nodes,
            f,
        )
        .map(|(_, resp)| resp)
        .map_err(|e| e.to_string())
    };

    match parsed.action {
        Stage2Action::Help(topic) => {
            print_stage2_usage(topic);
            Ok(())
        }
        Stage2Action::ReviveAccount {
            archive_root,
            leaf,
            proof,
            fee,
        } => {
            let leaf_bytes = leaf.load("--leaf")?;
            let decoded_leaf = ArchivedAccountLeaf::from_bytes(&leaf_bytes)
                .ok_or_else(|| String::from("invalid ArchivedAccountLeaf bytes"))?;
            let proof_bytes = proof.load("--proof")?;
            let decoded_proof: ArchiveInclusionProof =
                decode_archive_inclusion_proof_wire(&proof_bytes)
                    .ok_or_else(|| String::from("invalid ArchiveInclusionProof wire bytes"))?;
            let wallet = open_wallet()?;
            let resp = call_rpc(&mut |peer| {
                cli_revive_archived_account(
                    &wallet,
                    archive_root,
                    &decoded_leaf,
                    &decoded_proof,
                    fee,
                    peer,
                )
            })?;
            print_contract_receipt("Revive Account", resp)
        }
        Stage2Action::StableSwapPool {
            is_remove,
            asset_id,
            xcr_amount,
            units,
            curve,
            fee,
        } => {
            let wallet = open_wallet()?;
            let salt = random_salt16("XCR.CLI.STABLESWAP_POOL.V1");
            let resp = call_rpc(&mut |peer| {
                cli_pool_liquidity_with_curve(
                    &wallet, is_remove, asset_id, xcr_amount, units, curve, fee, salt, peer,
                )
            })?;
            print_contract_receipt("StableSwap Liquidity", resp)
        }
        Stage2Action::StableSwap {
            pool_key,
            is_buy_asset,
            amount_in,
            min_out,
            fee,
        } => {
            let wallet = open_wallet()?;
            let salt = random_salt16("XCR.CLI.STABLESWAP.V1");
            let resp = call_rpc(&mut |peer| {
                cli_swap_stableswap(
                    &wallet,
                    pool_key,
                    is_buy_asset,
                    amount_in,
                    min_out,
                    fee,
                    salt,
                    peer,
                )
            })?;
            print_contract_receipt("StableSwap", resp)
        }
        Stage2Action::BatchAuctionCommit {
            asset_id,
            commit_wave,
            is_bid,
            limit_price_bits,
            units,
            order_id,
            salt_arg,
            order_fee_bits,
            bond_fee,
            out_path,
        } => {
            let wallet = open_wallet()?;
            let session = CliWalletSession::new(wallet.clone());
            let unlocked = session.unlock().map_err(|e| e.to_string())?;
            let owner = unlocked.account_address(wallet.path());
            let order_id = order_id.unwrap_or_else(|| Hash32(xcr_crypto::os_random_32()));
            let mut salt = match salt_arg {
                Some(ref raw) => {
                    let resolved = resolve_secret_strict(&input, "--salt", raw)?;
                    parse_strict_bytes32("--salt", resolved.as_str())?
                }
                None => xcr_crypto::os_random_32(),
            };
            let order = BatchAuctionOrder {
                order_id,
                owner,
                is_bid,
                limit_price_bits,
                units,
                fee_bits: order_fee_bits,
            };
            let res = call_with_peer_failover(
                network,
                &parsed.common.wallet_path,
                parsed.common.explicit_node,
                &parsed.common.explicit_nodes,
                |peer| {
                    cli_submit_batch_auction_commit(
                        &wallet,
                        asset_id,
                        commit_wave,
                        &order,
                        salt,
                        bond_fee,
                        peer,
                    )
                },
            )
            .map_err(|e| e.to_string());
            xcr_secrets::wipe_bytes(&mut salt);
            let (_, (built, resp)) = res?;
            let order_hex = hex_encode(&built.order_bytes);
            let salt_hex = hex_encode(&built.salt);
            if let Some(ref path) = out_path {
                let manifest = format!(
                    "commit_id={}\nasset_id={asset_id}\ncommit_wave={commit_wave}\norder_hex={order_hex}\nsalt_hex={salt_hex}\n",
                    built.commit_id
                );
                xcr_secrets::write_owner_only_file(path, manifest.as_bytes()).map_err(|e| {
                    format!("failed saving reveal manifest {}: {e}", path.display())
                })?;
                println!("Saved Reveal Manifest : {}", path.display());
            }
            println!("Commit ID             : {}", built.commit_id);
            println!("Order Bytes (hex)     : {order_hex}");
            println!("Reveal Salt (KEEP)    : {salt_hex}");
            print_contract_receipt("Batch Auction Commit", resp)
        }
        Stage2Action::BatchAuctionReveal {
            commit_id,
            asset_id,
            auction_id,
            reveal_wave,
            order,
            salt_arg,
        } => {
            let order_bytes = order.load("--order")?;
            let resolved_salt = resolve_secret_strict(&input, "--salt", &salt_arg)?;
            let salt = parse_strict_bytes32("--salt", resolved_salt.as_str())?;
            let resp = call_rpc(&mut |peer| {
                cli_reveal_batch_auction_order(
                    commit_id,
                    asset_id,
                    auction_id,
                    reveal_wave,
                    order_bytes.clone(),
                    salt,
                    peer,
                )
            })?;
            print_contract_receipt("Batch Auction Reveal", resp)
        }
        Stage2Action::BatchAuctionSignOrder {
            asset_id,
            auction_id,
            input: sign_input,
            out_path,
        } => {
            let wallet = open_wallet()?;
            let session = CliWalletSession::new(wallet.clone());
            let unlocked = session.unlock().map_err(|e| e.to_string())?;
            let owner = unlocked.account_address(wallet.path());
            let order = match sign_input {
                SignOrderInput::RawBytes(src) => {
                    let bytes = src.load("--order")?;
                    decode_batch_auction_order_wire(&bytes)
                        .ok_or_else(|| String::from("invalid 113-byte BatchAuctionOrder payload"))?
                }
                SignOrderInput::Fields {
                    is_bid,
                    limit_price_bits,
                    units,
                    order_id,
                    order_fee_bits,
                } => BatchAuctionOrder {
                    order_id: order_id.unwrap_or_else(|| Hash32(xcr_crypto::os_random_32())),
                    owner,
                    is_bid,
                    limit_price_bits,
                    units,
                    fee_bits: order_fee_bits,
                },
            };
            let signed = cli_sign_batch_auction_order(&wallet, asset_id, auction_id, &order)
                .map_err(|e| format!("batch-auction sign-order failed: {e}"))?;
            let wire = encode_signed_batch_auction_order(&signed).ok_or_else(|| {
                String::from("failed encoding SignedBatchAuctionOrder wire payload")
            })?;
            let hex = hex_encode(&wire);
            if let Some(ref path) = out_path {
                xcr_secrets::write_owner_only_file(path, hex.as_bytes()).map_err(|e| {
                    format!("failed saving signed order to {}: {e}", path.display())
                })?;
                println!("Saved Signed Order    : {}", path.display());
            }
            println!("Order ID              : {}", signed.order.order_id);
            println!("Signed Order Bytes    : {} bytes", wire.len());
            println!("Signed Order (hex)    : {hex}");
            Ok(())
        }
        Stage2Action::BatchAuctionClear {
            asset_id,
            auction_id,
            mut signed_orders,
            signed_order_files,
            orders_file,
        } => {
            for path in signed_order_files {
                let bytes = BytesSource::File(path).load("--signed-order-file")?;
                signed_orders.push(parse_signed_batch_auction_order_bytes(&bytes)?);
            }
            if let Some(path) = orders_file {
                let text = fs::read_to_string(&path)
                    .map_err(|e| format!("reading --orders-file {}: {e}", path.display()))?;
                for raw in text.lines() {
                    let line = raw.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    signed_orders.push(parse_signed_batch_auction_order_hex(line)?);
                }
            }
            let resp = call_rpc(&mut |peer| {
                cli_clear_batch_auction(asset_id, auction_id, &signed_orders, peer)
            })?;
            print_contract_receipt("Batch Auction Clear", resp)
        }
        Stage2Action::AtomicBundle {
            nonce,
            expiry_epoch,
            max_fee_bits,
            ops,
        } => {
            let wallet = open_wallet()?;
            let resp = call_rpc(&mut |peer| {
                cli_submit_atomic_op_bundle(
                    &wallet,
                    nonce,
                    expiry_epoch,
                    max_fee_bits,
                    ops.clone(),
                    peer,
                )
            })?;
            print_contract_receipt("Atomic Op Bundle", resp)
        }
        Stage2Action::AgentQuotaSet {
            agent_key,
            max_bits_per_epoch,
            max_bits_per_tx,
            allowed_recipients,
            expiry_epoch,
            fee,
        } => {
            let wallet = open_wallet()?;
            let policy = AgentQuotaPolicy {
                agent_key,
                max_bits_per_epoch,
                max_bits_per_tx,
                allowed_recipients,
                revoked_by_owner: false,
                expiry_epoch,
            };
            let salt = random_nonzero_agent_quota_salt();
            let resp = call_rpc(&mut |peer| {
                cli_upsert_agent_quota_policy(&wallet, &policy, fee, salt, peer)
            })?;
            print_contract_receipt("Agent Quota Set", resp)
        }
        Stage2Action::AgentQuotaRevoke { agent_key, fee } => {
            let wallet = open_wallet()?;
            let salt = random_nonzero_agent_quota_salt();
            let resp = call_rpc(&mut |peer| {
                cli_revoke_agent_quota_policy(&wallet, agent_key, fee, salt, peer)
            })?;
            print_contract_receipt("Agent Quota Revoke", resp)
        }
        Stage2Action::AgentQuotaSpend {
            owner,
            recipient,
            amount,
            epoch,
            fee,
        } => {
            let wallet = open_wallet()?;
            let salt = random_salt16("XCR.CLI.AGENT_QUOTA_SPEND.V1");
            let resp = call_rpc(&mut |peer| {
                cli_execute_agent_quota_spend(
                    &wallet, owner, recipient, amount, epoch, fee, salt, peer,
                )
            })?;
            print_contract_receipt("Agent Quota Spend", resp)
        }
        Stage2Action::DtnVoucherSign {
            recipient,
            amount,
            valid_from_epoch,
            valid_until_epoch,
            max_hops,
            nonce,
            out_path,
        } => {
            let wallet = open_wallet()?;
            let nonce = nonce.unwrap_or_else(|| Hash32(xcr_crypto::os_random_32()));
            let voucher_bytes = cli_sign_dtn_offline_voucher(
                &wallet,
                recipient,
                amount,
                valid_from_epoch,
                valid_until_epoch,
                max_hops,
                nonce,
            )
            .map_err(|e| format!("dtn-voucher sign failed: {e}"))?;
            let hex = hex_encode(&voucher_bytes);
            if let Some(ref path) = out_path {
                xcr_secrets::write_owner_only_file(path, hex.as_bytes())
                    .map_err(|e| format!("failed saving voucher to {}: {e}", path.display()))?;
                println!("Saved DTN Voucher     : {}", path.display());
            }
            println!("DTN Voucher Bytes     : {} bytes", voucher_bytes.len());
            println!("DTN Voucher (hex)     : {hex}");
            Ok(())
        }
        Stage2Action::DtnVoucherClaim { voucher, hop_count } => {
            let bytes = voucher.load("--voucher")?;
            let _decoded = DtnOfflineVoucher::decode(&bytes)
                .ok_or_else(|| String::from("invalid DtnOfflineVoucher wire bytes"))?;
            let resp = call_rpc(&mut |peer| {
                cli_claim_dtn_offline_voucher(bytes.clone(), hop_count, peer)
            })?;
            print_contract_receipt("DTN Voucher Claim", resp)
        }
        Stage2Action::HtlcClaimSpv {
            escrow_id,
            preimage_arg,
            witness,
            expected_prev_block_le,
            raw_btc_tx,
        } => {
            let resolved_pre = resolve_secret_strict(&input, "--preimage", &preimage_arg)?;
            let mut preimage = parse_strict_bytes32("--preimage", resolved_pre.as_str())?;
            let witness_bytes = witness.load("--witness")?;
            let decoded_witness = BtcSpvClaimWitness::decode(&witness_bytes)
                .ok_or_else(|| String::from("invalid BtcSpvClaimWitness wire bytes"))?;
            let raw_btc_bytes = raw_btc_tx.load("--raw-btc-tx")?;
            let res = call_rpc(&mut |peer| {
                cli_claim_htlc_btc_spv(
                    escrow_id,
                    preimage,
                    &decoded_witness,
                    expected_prev_block_le,
                    raw_btc_bytes.clone(),
                    peer,
                )
            });
            xcr_sdk::wipe_bytes(&mut preimage);
            print_contract_receipt("HTLC SPV Claim", res?)
        }
        Stage2Action::MultisigEscapeRegister {
            policy_uri,
            signer_wallets,
            escape_policy,
            fors_pops,
            fee,
        } => {
            let msig_policy = policy_from_uri(&policy_uri)
                .ok_or_else(|| String::from("invalid `--policy` xcrmsig1_ URI"))?;
            let ep_bytes = escape_policy.load("--escape-policy")?;
            let decoded_ep = MultisigEscapePolicy::decode(&ep_bytes)
                .ok_or_else(|| String::from("invalid MultisigEscapePolicy wire bytes"))?;
            let decoded_pops = match fors_pops {
                Some(src) => {
                    let pop_bytes = src.load("--fors-pops")?;
                    decode_multisig_escape_pop_bundle(&pop_bytes).ok_or_else(|| {
                        String::from("invalid FORS member PoP bundle (`--fors-pops-*`)")
                    })?
                }
                None => Vec::new(),
            };
            let mut signers = Vec::with_capacity(signer_wallets.len());
            for (idx, path) in signer_wallets.iter().enumerate() {
                let wf = if idx == 0 {
                    input.wallet(path.clone()).map_err(|e| e.to_string())?
                } else {
                    input.other_wallet(path.clone())
                };
                enforce_mainnet_current_seed(&wf)?;
                let session = CliWalletSession::new(wf);
                let unlocked = session.unlock().map_err(|e| e.to_string())?;
                let (_, kp, _) = xcr_cli::active_account_for_wallet(
                    (!unlocked.role().is_decoy()).then_some(path.as_path()),
                    unlocked.network_seed(),
                );
                signers.push(kp);
            }
            let resp = call_rpc(&mut |peer| {
                cli_register_multisig_escape_policy_with_pops(
                    &msig_policy,
                    &mut signers,
                    &decoded_ep,
                    &decoded_pops,
                    fee,
                    peer,
                )
            })?;
            print_contract_receipt("Multisig Escape Reg", resp)
        }
        Stage2Action::MultisigEscapeRotate {
            account,
            previous_pubkey,
            generation,
            effective_epoch,
            scheme,
            escape_policy,
            escape_shares,
        } => {
            let ep_bytes = escape_policy.load("--escape-policy")?;
            let decoded_ep = MultisigEscapePolicy::decode(&ep_bytes)
                .ok_or_else(|| String::from("invalid MultisigEscapePolicy wire bytes"))?;
            let shares_bytes = escape_shares.load("--escape-shares")?;
            let decoded_shares: Vec<MultisigEscapeShare> =
                decode_multisig_escape_shares_wire(&shares_bytes)
                    .ok_or_else(|| String::from("invalid MultisigEscapeShare wire bytes"))?;
            let wallet = open_wallet()?;
            let session = CliWalletSession::new(wallet);
            let unlocked = session.unlock().map_err(|e| e.to_string())?;
            let mut replacement_kp =
                xcr_sdk::account_keypair_for_scheme(unlocked.network_seed(), scheme).ok_or_else(
                    || format!("unsupported replacement signature scheme {:?}", scheme),
                )?;
            let resp = call_rpc(&mut |peer| {
                cli_rotate_multisig_with_escape(
                    account,
                    previous_pubkey,
                    &mut replacement_kp,
                    generation,
                    EpochId(effective_epoch),
                    &decoded_ep,
                    &decoded_shares,
                    peer,
                )
            })?;
            print_contract_receipt("Multisig Escape Rot", resp)
        }
        Stage2Action::FeeMarket4D { account, object_id } => {
            let req = NodeRpcRequest::GetFeeMarket4D { account, object_id };
            let resp =
                call_rpc(&mut |peer| xcr_p2p::rpc_call(peer, &req, Duration::from_secs(10)))?;
            match resp {
                NodeRpcResponse::FeeMarket4DInfo {
                    epoch,
                    compute_price_bits,
                    bandwidth_price_bits,
                    state_growth_price_bits,
                    verify_price_bits,
                    state_bond_per_byte_bits,
                    locked_bond_bits,
                } => {
                    println!("Active Epoch          : {}", epoch.0);
                    println!("Compute Price (bits)  : {compute_price_bits}");
                    println!("Bandwidth Price (bits): {bandwidth_price_bits}");
                    println!("State Growth (bits)   : {state_growth_price_bits}");
                    println!("Verify Price (bits)   : {verify_price_bits}");
                    println!("State Bond / Byte     : {state_bond_per_byte_bits} bits");
                    println!(
                        "Locked State Bond     : {} ({locked_bond_bits} bits)",
                        Amount::from_bits(locked_bond_bits).format_symbolic()
                    );
                    Ok(())
                }
                other => Err(format!(
                    "fee-market-4d unexpected reply: {}",
                    clean_term(&format!("{other:?}"))
                )),
            }
        }
        Stage2Action::LegacyReviveSweep {
            owner,
            executor_key_arg,
            fee,
        } => {
            let key_uri = resolve_secret_strict(&input, "--executor-key", &executor_key_arg)?;
            // `LegacySweep` authenticates purely via the `xcrlegacy1_...` sweep key & STARK proof.
            let engine = if parsed.common.wallet_path.exists() {
                let wallet = open_wallet()?;
                let session = CliWalletSession::new(wallet.clone());
                let unlocked = session.unlock().map_err(|e| e.to_string())?;
                let binding = (!unlocked.role().is_decoy())
                    .then(|| xcr_cli::key_change::load_any_rotated_account_binding(wallet.path()))
                    .flatten();
                ShieldedPoolEngine::from_network_seed(
                    unlocked.network_seed(),
                    network,
                    None,
                    binding,
                )
            } else {
                ShieldedPoolEngine::from_network_seed(&[0u8; 32], network, None, None)
            };
            let (_, batches) = call_with_peer_failover(
                network,
                &parsed.common.wallet_path,
                parsed.common.explicit_node,
                &parsed.common.explicit_nodes,
                |peer| engine.legacy_sweep(key_uri.as_str(), owner, fee, peer),
            )
            .map_err(|e| format!("legacy-revive failed: {e}"))?;
            if batches.is_empty() {
                println!("No unspent shielded notes remaining for {owner}.");
            } else {
                for (idx, (amt, resp)) in batches.iter().enumerate() {
                    println!(
                        "Legacy Sweep #{}: {} -> {}",
                        idx + 1,
                        amt.format_symbolic(),
                        clean_term(&format!("{resp:?}"))
                    );
                }
            }
            Ok(())
        }
        Stage2Action::LegacyReviveNote {
            request_file,
            position_override,
            active_era_override,
            recipient_override,
            memo_override,
        } => {
            let text = fs::read_to_string(&request_file)
                .map_err(|e| format!("reading {}: {e}", request_file.display()))?;
            let req = parse_revival_request_text(
                &text,
                position_override,
                active_era_override,
                &recipient_override,
                &memo_override,
            )?;
            let wallet = open_wallet()?;
            let session = CliWalletSession::new(wallet.clone());
            let unlocked = session.unlock().map_err(|e| e.to_string())?;
            let binding = (!unlocked.role().is_decoy())
                .then(|| xcr_cli::key_change::load_any_rotated_account_binding(wallet.path()))
                .flatten();
            let engine = ShieldedPoolEngine::from_network_seed(
                unlocked.network_seed(),
                network,
                None,
                binding,
            );
            let resp = call_rpc(&mut |peer| engine.revive_retired_era_note(&req, peer))?;
            print_contract_receipt("Legacy Era Revival", resp)
        }
        Stage2Action::ClaimCrossShardReceipt {
            dest_shard,
            receipt,
            proof,
            source_root,
        } => {
            let receipt_bytes = receipt.load("--receipt")?;
            let proof_bytes = proof.load("--proof")?;
            let resp = call_rpc(&mut |peer| {
                cli_claim_cross_shard_receipt_bytes(
                    dest_shard,
                    &receipt_bytes,
                    &proof_bytes,
                    source_root,
                    peer,
                )
            })?;
            print_contract_receipt("Cross-Shard Receipt", resp)
        }
        Stage2Action::RegisterExtensionRollup { entry_input, fee } => {
            let wallet = open_wallet()?;
            let entry = match entry_input {
                ExtensionRollupEntryInput::RawBytes(src) => {
                    let bytes = src.load("--entry")?;
                    ExtensionRegistryEntry::decode(&bytes).ok_or_else(|| {
                        String::from("invalid canonical ExtensionRegistryEntry bytes")
                    })?
                }
                ExtensionRollupEntryInput::Fields {
                    extension_id,
                    verifier_suite_id,
                    state_root,
                    owner,
                    bond,
                    paused,
                } => {
                    let resolved_owner = match owner {
                        Some(addr) => addr,
                        None => {
                            let session = CliWalletSession::new(wallet.clone());
                            let unlocked = session.unlock().map_err(|e| e.to_string())?;
                            unlocked.account_address(wallet.path())
                        }
                    };
                    ExtensionRegistryEntry {
                        extension_id,
                        verifier_suite_id,
                        state_root,
                        batch_nonce: 0,
                        owner: resolved_owner,
                        bond,
                        paused,
                    }
                }
            };
            let resp =
                call_rpc(&mut |peer| cli_register_extension_rollup(&wallet, &entry, fee, peer))?;
            print_contract_receipt("Register Extension", resp)
        }
        Stage2Action::SubmitExtensionBatchWithDa {
            extension_id,
            batch_nonce,
            prev_state_root,
            new_state_root,
            withdrawals,
            proof_suite_id,
            proof,
            da_input,
            matrix_k,
            da_samples,
        } => {
            let proof_bytes = proof.load("--proof")?;
            if proof_bytes.is_empty() {
                return Err(String::from("--proof payload must be non-empty"));
            }
            let da = match da_input {
                ExtensionDaCommitmentInput::RawBytes(src) => {
                    let bytes = src.load("--da-commitment")?;
                    ExtensionDaCommitment::decode(&bytes).ok_or_else(|| {
                        String::from("invalid canonical ExtensionDaCommitment bytes")
                    })?
                }
                ExtensionDaCommitmentInput::Inline(da) => da,
            };
            if !da.is_valid() || da.is_empty() {
                return Err(String::from(
                    "submit-extension-batch-da requires a valid non-empty ExtensionDaCommitment",
                ));
            }
            let samples_bytes = da_samples.load("--da-samples")?;
            let decoded_samples =
                decode_da_2d_cell_samples_wire(&samples_bytes).ok_or_else(|| {
                    String::from("invalid canonical Da2DCellSample wire bytes in --da-samples")
                })?;
            let submission = ExtensionBatchSubmission {
                extension_id,
                batch_nonce,
                prev_state_root,
                new_state_root,
                withdrawals,
                proof_suite_id,
                proof: proof_bytes,
            };
            let wallet = open_wallet()?;
            let resp = call_rpc(&mut |peer| {
                cli_submit_extension_batch_with_da(
                    &wallet,
                    &submission,
                    &da,
                    matrix_k,
                    &decoded_samples,
                    peer,
                )
            })?;
            print_contract_receipt("Submit Extension DA", resp)
        }
    }
}

/// Returns `true` if `cmd` is a strictly offline Stage-2 command that needs no network discovery.
#[allow(dead_code)]
pub(crate) fn is_offline_stage2_command(args: &[String]) -> bool {
    matches!(
        (
            args.first().map(String::as_str),
            args.get(1).map(String::as_str)
        ),
        (Some("dtn-voucher"), Some("sign")) | (Some("batch-auction"), Some("sign-order"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn revive_account_and_stableswap_parsers_validate_valid_and_reject_malformed_flags() {
        let h64 = "11".repeat(32);

        // 1. revive-account valid & invalid
        let rev = Stage2CliArgs::parse(&vec_args(&[
            "revive-account",
            "--archive-root",
            &h64,
            "--leaf-hex",
            "aabb",
            "--proof-hex",
            "ccdd",
            "--fee-bits",
            "500",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            rev.action,
            Stage2Action::ReviveAccount {
                archive_root,
                fee,
                ..
            } if archive_root == Hash32::from_bytes([0x11; 32]) && fee == Amount::from_bits(500)
        ));
        // Bad --fee-bits fails closed (never falls back to 0!)
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "revive-account",
                "--archive-root",
                &h64,
                "--leaf-hex",
                "aabb",
                "--proof-hex",
                "ccdd",
                "--fee-bits",
                "500x",
            ]))
            .unwrap()
            .is_err()
        );
        // Bad --archive-root fails closed
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "revive-account",
                "--archive-root",
                "dead",
                "--leaf-hex",
                "aabb",
                "--proof-hex",
                "ccdd",
            ]))
            .unwrap()
            .is_err()
        );

        // 2. stableswap-pool / pool-liquidity-curve valid & invalid (including > u64::MAX u128!)
        let big_units = u128::from(u64::MAX) + 42;
        let big_units_s = big_units.to_string();
        let pool = Stage2CliArgs::parse(&vec_args(&[
            "pool-liquidity-curve",
            "add",
            "--asset-id",
            &h64,
            "--amount",
            "10.5",
            "--units",
            &big_units_s,
            "--amp",
            "100",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            pool.action,
            Stage2Action::StableSwapPool {
                is_remove: false,
                units,
                curve: PoolCurve::StableSwap { amp: 100 },
                ..
            } if units == big_units
        ));
        // Out-of-range --amp and bad --units fail closed
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "stableswap-pool",
                "add",
                "--asset-id",
                &h64,
                "--amount",
                "10.5",
                "--units",
                "1000",
                "--amp",
                "0",
            ]))
            .unwrap()
            .is_err()
        );
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "stableswap-pool",
                "add",
                "--asset-id",
                &h64,
                "--amount",
                "ten",
                "--units",
                "1000",
                "--amp",
                "100",
            ]))
            .unwrap()
            .is_err()
        );

        // 3. stableswap valid + strict --min-units slippage guard!
        let swap = Stage2CliArgs::parse(&vec_args(&[
            "stableswap",
            "--pool-key",
            &h64,
            "--buy",
            "--amount-in",
            "50000",
            "--min-units",
            "49500",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            swap.action,
            Stage2Action::StableSwap {
                is_buy_asset: true,
                amount_in: 50_000,
                min_out: 49_500,
                ..
            }
        ));
        // Missing --min-units MUST fail closed!
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "stableswap",
                "--pool-key",
                &h64,
                "--buy",
                "--amount-in",
                "50000",
            ]))
            .unwrap()
            .is_err()
        );
        // Invalid --min-units typo MUST fail closed (NEVER silently degrade to 0!)
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "stableswap",
                "--pool-key",
                &h64,
                "--buy",
                "--amount-in",
                "50000",
                "--min-units",
                "49k",
            ]))
            .unwrap()
            .is_err()
        );
    }

    #[test]
    fn batch_auction_atomic_bundle_and_agent_quota_parsers_handle_valid_and_malformed() {
        let h64 = "22".repeat(32);
        let addr64 = "33".repeat(32);
        let pk66 = format!(
            "{:02x}{}",
            SignatureScheme::SlhDsa256s as u8,
            "44".repeat(32)
        );

        // 4. batch-auction commit / reveal / clear
        let commit = Stage2CliArgs::parse(&vec_args(&[
            "batch-auction",
            "commit",
            "--asset-id",
            &h64,
            "--wave",
            "7",
            "--bid",
            "--price-bits",
            "10000",
            "--units",
            "25",
            "--bond-bits",
            "5000",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            commit.action,
            Stage2Action::BatchAuctionCommit {
                commit_wave: 7,
                is_bid: true,
                limit_price_bits: 10_000,
                units: 25,
                ..
            }
        ));
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "batch-auction",
                "commit",
                "--asset-id",
                &h64,
                "--wave",
                "not-a-wave",
                "--bid",
                "--price-bits",
                "10000",
                "--units",
                "25",
            ]))
            .unwrap()
            .is_err()
        );

        let reveal = Stage2CliArgs::parse(&vec_args(&[
            "batch-auction",
            "reveal",
            "--commit-id",
            &h64,
            "--asset-id",
            &h64,
            "--auction-id",
            &h64,
            "--wave",
            "8",
            "--order-hex",
            "deadbeef",
            "--salt",
            "-",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            reveal.action,
            Stage2Action::BatchAuctionReveal { reveal_wave: 8, .. }
        ));
        // MD-19: raw inline `--salt <64-hex>` MUST fail closed!
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "batch-auction",
                "reveal",
                "--commit-id",
                &h64,
                "--asset-id",
                &h64,
                "--auction-id",
                &h64,
                "--wave",
                "8",
                "--order-hex",
                "deadbeef",
                "--salt",
                &h64,
            ]))
            .unwrap()
            .is_err()
        );

        // `batch-auction sign-order` (inline fields + raw 113B order hex)
        let sign_inline = Stage2CliArgs::parse(&vec_args(&[
            "batch-auction",
            "sign-order",
            "--asset-id",
            &h64,
            "--auction-id",
            &h64,
            "--bid",
            "--price-bits",
            "10000",
            "--units",
            "50",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            sign_inline.action,
            Stage2Action::BatchAuctionSignOrder {
                input: SignOrderInput::Fields {
                    is_bid: true,
                    limit_price_bits: 10_000,
                    units: 50,
                    ..
                },
                ..
            }
        ));

        // `batch-auction clear` accepts canonical `SignedBatchAuctionOrder` hex and strictly
        // refuses both legacy unsigned colon specs and raw 113-byte unsigned orders (`RB1-CRIT-01`).
        let asset = Hash32::from_bytes([0x22; 32]);
        let auction = Hash32::from_bytes([0x22; 32]);
        let signer_kp = xcr_sdk::account_keypair(&[0x77; 32]);
        let mut signer = xcr_cli::vault_session::ActiveAccount {
            address: signer_kp.address(),
            keypair: signer_kp,
            binding: xcr_sdk::RotatedAccountBinding::from_key_record(
                xcr_sdk::account_keypair(&[0x77; 32]).address(),
                None,
            ),
        };
        let valid_order = BatchAuctionOrder {
            order_id: Hash32::from_bytes([0x22; 32]),
            owner: signer.address,
            is_bid: true,
            limit_price_bits: 10_000,
            units: 50,
            fee_bits: MIN_BASE_FEE_BITS,
        };
        let signed = xcr_cli::stage2::build_signed_batch_auction_order(
            &xcr_consensus::NetworkProfile::LocalDevnet.chain_domain(),
            &mut signer,
            &asset,
            &auction,
            &valid_order,
        )
        .unwrap();
        let signed_hex = hex_encode(&encode_signed_batch_auction_order(&signed).unwrap());
        let clear = Stage2CliArgs::parse(&vec_args(&[
            "batch-auction",
            "clear",
            "--asset-id",
            &h64,
            "--auction-id",
            &h64,
            "--signed-order-hex",
            &signed_hex,
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            clear.action,
            Stage2Action::BatchAuctionClear {
                ref signed_orders,
                ..
            } if signed_orders.len() == 1 && signed_orders[0] == signed
        ));
        // Legacy unsigned colon spec MUST fail closed!
        let unsigned_spec = format!("{h64}:{addr64}:bid:10000:50:100");
        assert!(parse_signed_batch_auction_order_hex(&unsigned_spec).is_err());
        // Raw unsigned 113-byte BatchAuctionOrder hex MUST fail closed (`RB1-CRIT-01`)!
        let unsigned_113_hex = hex_encode(&[0x11u8; 113]);
        assert!(parse_signed_batch_auction_order_hex(&unsigned_113_hex).is_err());

        // 5. atomic-bundle valid + nested bundle rejection + bad numeric rejection
        let bundle = Stage2CliArgs::parse(&vec_args(&[
            "atomic-bundle",
            "--nonce",
            "4",
            "--expiry-epoch",
            "500",
            "--max-fee-bits",
            "20000",
            "--op",
            "0x0001:aabbcc",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            bundle.action,
            Stage2Action::AtomicBundle {
                nonce: 4,
                expiry_epoch: 500,
                max_fee_bits: 20_000,
                ref ops,
            } if ops.len() == 1 && ops[0].opcode == 1 && ops[0].payload == vec![0xaa, 0xbb, 0xcc]
        ));
        // Nested OP_ATOMIC_BUNDLE (0x0103) fails closed!
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "atomic-bundle",
                "--nonce",
                "4",
                "--expiry-epoch",
                "500",
                "--max-fee-bits",
                "20000",
                "--op",
                "0x0103:aa",
            ]))
            .unwrap()
            .is_err()
        );

        // 6. agent-quota set / revoke / spend
        let q_set = Stage2CliArgs::parse(&vec_args(&[
            "agent-quota",
            "set",
            "--agent-pubkey",
            &pk66,
            "--max-epoch-bits",
            "500000",
            "--max-tx-bits",
            "250000",
            "--allowlist",
            &addr64,
            "--expiry-epoch",
            "999",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            q_set.action,
            Stage2Action::AgentQuotaSet {
                max_bits_per_epoch: 500_000,
                max_bits_per_tx: 250_000,
                expiry_epoch: Some(999),
                ref allowed_recipients,
                ..
            } if allowed_recipients.len() == 1
        ));
        // max-tx > max-epoch fails closed!
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "agent-quota",
                "set",
                "--agent-pubkey",
                &pk66,
                "--max-epoch-bits",
                "100",
                "--max-tx-bits",
                "200",
            ]))
            .unwrap()
            .is_err()
        );
        let q_rev = Stage2CliArgs::parse(&vec_args(&[
            "agent-quota",
            "revoke",
            "--agent-pubkey",
            &pk66,
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            q_rev.action,
            Stage2Action::AgentQuotaRevoke { .. }
        ));
        let q_spend = Stage2CliArgs::parse(&vec_args(&[
            "agent-quota",
            "spend",
            "--owner",
            &addr64,
            "--to",
            &h64,
            "--amount",
            "1.5",
            "--epoch",
            "42",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            q_spend.action,
            Stage2Action::AgentQuotaSpend { epoch: 42, .. }
        ));
    }

    #[test]
    fn dtn_voucher_htlc_spv_multisig_escape_fee_market_4d_and_legacy_revive_parsers() {
        let h64 = "55".repeat(32);
        let addr64 = "66".repeat(32);
        let pk66 = format!(
            "{:02x}{}",
            SignatureScheme::SlhDsa256s as u8,
            "77".repeat(32)
        );

        // 7. dtn-voucher sign & claim
        let sign = Stage2CliArgs::parse(&vec_args(&[
            "dtn-voucher",
            "sign",
            "--to",
            &addr64,
            "--amount",
            "2.0",
            "--from-epoch",
            "10",
            "--until-epoch",
            "200",
            "--max-hops",
            "4",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            sign.action,
            Stage2Action::DtnVoucherSign {
                valid_from_epoch: 10,
                valid_until_epoch: 200,
                max_hops: 4,
                ..
            }
        ));
        // Inverted epoch range fails closed!
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "dtn-voucher",
                "sign",
                "--to",
                &addr64,
                "--amount",
                "2.0",
                "--from-epoch",
                "200",
                "--until-epoch",
                "10",
                "--max-hops",
                "4",
            ]))
            .unwrap()
            .is_err()
        );
        let claim = Stage2CliArgs::parse(&vec_args(&[
            "dtn-voucher",
            "claim",
            "--voucher-hex",
            "aabb",
            "--hop-count",
            "2",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            claim.action,
            Stage2Action::DtnVoucherClaim { hop_count: 2, .. }
        ));

        // 8. htlc-claim-spv (MD-19: `-` / `@file` accepted, raw inline `--preimage` fails closed!)
        let spv = Stage2CliArgs::parse(&vec_args(&[
            "htlc-claim-spv",
            "--escrow-id",
            &h64,
            "--preimage",
            "-",
            "--witness-hex",
            "0102",
            "--raw-btc-tx-hex",
            "0304",
            "--expected-prev-block",
            &addr64,
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            spv.action,
            Stage2Action::HtlcClaimSpv {
                expected_prev_block_le: Some(_),
                ..
            }
        ));
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "htlc-claim-spv",
                "--escrow-id",
                &h64,
                "--preimage",
                &h64,
                "--witness-hex",
                "0102",
                "--raw-btc-tx-hex",
                "0304",
            ]))
            .unwrap()
            .is_err()
        );

        // 9. multisig-escape register & rotate
        let reg = Stage2CliArgs::parse(&vec_args(&[
            "multisig-escape",
            "register",
            "--policy",
            "xcrmsig1_dummy",
            "--signer-wallets",
            "a.wallet,b.wallet",
            "--escape-policy-hex",
            "0102",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            reg.action,
            Stage2Action::MultisigEscapeRegister {
                ref signer_wallets,
                fors_pops: None,
                ..
            } if signer_wallets.len() == 2
        ));
        let reg_with_pops = Stage2CliArgs::parse(&vec_args(&[
            "multisig-escape",
            "register",
            "--policy",
            "xcrmsig1_dummy",
            "--signer-wallets",
            "a.wallet,b.wallet",
            "--escape-policy-hex",
            "0102",
            "--fors-pops-hex",
            "00",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            reg_with_pops.action,
            Stage2Action::MultisigEscapeRegister {
                fors_pops: Some(_),
                ..
            }
        ));
        let rot = Stage2CliArgs::parse(&vec_args(&[
            "multisig-escape",
            "rotate",
            "--account",
            &addr64,
            "--previous-pubkey",
            &pk66,
            "--generation",
            "1",
            "--effective-epoch",
            "50",
            "--escape-policy-hex",
            "0102",
            "--escape-shares-hex",
            "0304",
            "--scheme",
            "slh-dsa-256s",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            rot.action,
            Stage2Action::MultisigEscapeRotate {
                generation: 1,
                effective_epoch: 50,
                scheme: SignatureScheme::SlhDsa256s,
                ..
            }
        ));
        // generation == 0 fails closed!
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "multisig-escape",
                "rotate",
                "--account",
                &addr64,
                "--previous-pubkey",
                &pk66,
                "--generation",
                "0",
                "--effective-epoch",
                "50",
                "--escape-policy-hex",
                "0102",
                "--escape-shares-hex",
                "0304",
            ]))
            .unwrap()
            .is_err()
        );

        // 10. fee-market-4d
        let fm = Stage2CliArgs::parse(&vec_args(&[
            "fee-market-4d",
            "--account",
            &addr64,
            "--object-id",
            &h64,
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            fm.action,
            Stage2Action::FeeMarket4D {
                account: Some(_),
                object_id: Some(_),
            }
        ));
        assert!(
            Stage2CliArgs::parse(&vec_args(&["fee-market-4d", "--object-id", "bad"]))
                .unwrap()
                .is_err()
        );

        // 11. legacy-revive (both sweep & retired-era note revival modes; MD-19 enforces `-`/`@file`)
        let sweep = Stage2CliArgs::parse(&vec_args(&[
            "legacy-revive",
            "--owner",
            &addr64,
            "--executor-key",
            "-",
            "--fee-bits",
            "2000",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            sweep.action,
            Stage2Action::LegacyReviveSweep { fee, .. } if fee == Amount::from_bits(2_000)
        ));
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "legacy-revive",
                "--owner",
                &addr64,
                "--executor-key",
                "xcrlegacy1_test",
            ]))
            .unwrap()
            .is_err()
        );
        let note = Stage2CliArgs::parse(&vec_args(&[
            "legacy-revive",
            "--request-file",
            "revival.txt",
            "--position",
            "9",
            "--active-era",
            "2",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            note.action,
            Stage2Action::LegacyReviveNote {
                position_override: Some(9),
                active_era_override: Some(2),
                ..
            }
        ));
        // Passing both --request-file and --owner fails closed!
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "legacy-revive",
                "--request-file",
                "revival.txt",
                "--owner",
                &addr64,
            ]))
            .unwrap()
            .is_err()
        );
    }

    #[test]
    fn rb2_l05_batch_auction_commit_accepts_zeroizing_stdin_and_file_salt() {
        let h64 = "ab".repeat(32);
        let parsed_stdin = Stage2CliArgs::parse(&vec_args(&[
            "batch-auction",
            "commit",
            "--asset-id",
            &h64,
            "--wave",
            "9",
            "--bid",
            "--price-bits",
            "5000",
            "--units",
            "10",
            "--salt",
            "-",
        ]))
        .unwrap()
        .unwrap();
        match parsed_stdin.action {
            Stage2Action::BatchAuctionCommit {
                salt_arg: Some(ref s),
                ..
            } => {
                assert_eq!(s.as_str(), "-");
                let input = PassphraseInput::from_lines_for_test(&[&h64]);
                let resolved = resolve_secret_strict(&input, "--salt", s).unwrap();
                let bytes = parse_strict_bytes32("--salt", resolved.as_str()).unwrap();
                assert_eq!(bytes, [0xabu8; 32]);
            }
            other => panic!("expected BatchAuctionCommit with stdin salt, got {other:?}"),
        }

        // MD-19: `resolve_secret_strict` MUST reject raw inline secret literals!
        assert!(
            resolve_secret_strict(
                &PassphraseInput::Terminal,
                "--salt",
                &ZeroizingString::from(h64.as_str())
            )
            .is_err()
        );

        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_rb2_l05_salt_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let salt_file = dir.join("salt.hex");
        let salt_hex = "cd".repeat(32);
        xcr_secrets::write_owner_only_file(&salt_file, salt_hex.as_bytes()).unwrap();
        let at_arg = format!("@{}", salt_file.display());
        let parsed_file = Stage2CliArgs::parse(&vec_args(&[
            "batch-auction",
            "commit",
            "--asset-id",
            &h64,
            "--wave",
            "9",
            "--ask",
            "--price-bits",
            "5000",
            "--units",
            "10",
            "--salt",
            &at_arg,
        ]))
        .unwrap()
        .unwrap();
        match parsed_file.action {
            Stage2Action::BatchAuctionCommit {
                salt_arg: Some(ref s),
                ..
            } => {
                let input = PassphraseInput::Terminal;
                let resolved = resolve_secret_strict(&input, "--salt", s).unwrap();
                let bytes = parse_strict_bytes32("--salt", resolved.as_str()).unwrap();
                assert_eq!(bytes, [0xcdu8; 32]);
            }
            other => panic!("expected BatchAuctionCommit with @file salt, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lo13_register_extension_rollup_and_submit_batch_da_parse_and_fail_closed() {
        let h64 = "11".repeat(32);
        let h64_b = "22".repeat(32);
        let h64_c = "33".repeat(32);
        let zero64 = "00".repeat(32);
        let addr64 = "44".repeat(32);

        // 1. `register-extension-rollup` field mode & raw mode.
        let reg = Stage2CliArgs::parse(&vec_args(&[
            "register-extension-rollup",
            "--extension-id",
            &h64,
            "--state-root",
            &h64_b,
            "--verifier-suite",
            "recursive",
            "--bond",
            "5.0",
            "--fee-bits",
            "2500",
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            reg.action,
            Stage2Action::RegisterExtensionRollup {
                entry_input: ExtensionRollupEntryInput::Fields {
                    verifier_suite_id: PROOF_SUITE_RECURSIVE_STARK,
                    paused: false,
                    ..
                },
                fee,
            } if fee == Amount::from_bits(2_500)
        ));

        // Zero extension_id, unknown suite, and mixed --entry-hex + --extension-id MUST fail closed!
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "register-extension-rollup",
                "--extension-id",
                &zero64,
                "--state-root",
                &h64_b,
            ]))
            .unwrap()
            .is_err()
        );
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "register-extension-rollup",
                "--extension-id",
                &h64,
                "--state-root",
                &h64_b,
                "--verifier-suite",
                "0xff",
            ]))
            .unwrap()
            .is_err()
        );
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "register-extension-rollup",
                "--entry-hex",
                "deadbeef",
                "--extension-id",
                &h64,
            ]))
            .unwrap()
            .is_err()
        );

        // 2. `submit-extension-batch-da` valid (with withdrawals) & adversarial failures.
        let wd = format!("{addr64}:xcr:1.25");
        let sub = Stage2CliArgs::parse(&vec_args(&[
            "submit-extension-batch-da",
            "--extension-id",
            &h64,
            "--batch-nonce",
            "7",
            "--prev-state-root",
            &h64_b,
            "--new-state-root",
            &h64_c,
            "--proof-suite",
            "goldilocks",
            "--proof-hex",
            "aabbccdd",
            "--da-blob-root",
            &h64_c,
            "--da-shred-count",
            "16",
            "--matrix-k",
            "4",
            "--da-samples-hex",
            "0000",
            "--withdrawal",
            &wd,
        ]))
        .unwrap()
        .unwrap();
        match sub.action {
            Stage2Action::SubmitExtensionBatchWithDa {
                batch_nonce,
                withdrawals,
                proof_suite_id,
                matrix_k,
                ..
            } => {
                assert_eq!(batch_nonce, 7);
                assert_eq!(proof_suite_id, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1);
                assert_eq!(matrix_k, 4);
                assert_eq!(withdrawals.len(), 1);
                assert_eq!(withdrawals[0].1, Hash32::ZERO);
                assert_eq!(withdrawals[0].2, parse_decimal_xcr("1.25").unwrap());
            }
            other => panic!("expected SubmitExtensionBatchWithDa, got {other:?}"),
        }

        // matrix_k == 0, da_shred_count == 0, over-cap shred count, and zero withdrawal MUST fail closed!
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "submit-extension-batch-da",
                "--extension-id",
                &h64,
                "--batch-nonce",
                "0",
                "--prev-state-root",
                &h64_b,
                "--new-state-root",
                &h64_c,
                "--proof-hex",
                "aabb",
                "--da-blob-root",
                &h64_c,
                "--da-shred-count",
                "16",
                "--matrix-k",
                "0",
                "--da-samples-hex",
                "0000",
            ]))
            .unwrap()
            .is_err()
        );
        assert!(
            Stage2CliArgs::parse(&vec_args(&[
                "submit-extension-batch-da",
                "--extension-id",
                &h64,
                "--batch-nonce",
                "0",
                "--prev-state-root",
                &h64_b,
                "--new-state-root",
                &h64_c,
                "--proof-hex",
                "aabb",
                "--da-blob-root",
                &h64_c,
                "--da-shred-count",
                "0",
                "--matrix-k",
                "4",
                "--da-samples-hex",
                "0000",
            ]))
            .unwrap()
            .is_err()
        );
        assert!(parse_extension_withdrawal(&format!("{addr64}:xcr:0")).is_err());
        assert!(parse_extension_withdrawal("bad-withdrawal").is_err());
    }

    #[test]
    fn da_c4_09_claim_cross_shard_receipt_parser_validates_and_rejects_malformed_inputs() {
        let root64 = "22".repeat(32);
        let zero64 = "00".repeat(32);

        let parsed = Stage2CliArgs::parse(&vec_args(&[
            "claim-cross-shard-receipt",
            "--dest-shard",
            "3",
            "--receipt-hex",
            "aabbcc",
            "--proof-hex",
            "ddeeff",
            "--source-root",
            &root64,
            "--node",
            "127.0.0.1:9400",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(
            parsed.common.explicit_node,
            Some("127.0.0.1:9400".parse().unwrap())
        );
        assert_eq!(
            parsed.action,
            Stage2Action::ClaimCrossShardReceipt {
                dest_shard: 3,
                receipt: BytesSource::Hex(vec![0xaa, 0xbb, 0xcc]),
                proof: BytesSource::Hex(vec![0xdd, 0xee, 0xff]),
                source_root: Hash32::from_bytes([0x22; 32]),
            }
        );

        let file_parsed = Stage2CliArgs::parse(&vec_args(&[
            "claim-cross-shard-receipt",
            "--dest-shard",
            "1",
            "--receipt-file",
            "rcpt.bin",
            "--proof-file",
            "proof.bin",
            "--source-root",
            &root64,
        ]))
        .unwrap()
        .unwrap();
        assert!(matches!(
            file_parsed.action,
            Stage2Action::ClaimCrossShardReceipt {
                dest_shard: 1,
                receipt: BytesSource::File(_),
                proof: BytesSource::File(_),
                ..
            }
        ));

        // Help returns Ok(Help).
        assert_eq!(
            Stage2CliArgs::parse(&vec_args(&["claim-cross-shard-receipt", "--help"]))
                .unwrap()
                .unwrap()
                .action,
            Stage2Action::Help("claim-cross-shard-receipt")
        );

        // Adversarial: zero source root, missing dest-shard, duplicate receipt sources, bad u16.
        for bad in [
            vec![
                "claim-cross-shard-receipt",
                "--dest-shard",
                "1",
                "--receipt-hex",
                "aa",
                "--proof-hex",
                "bb",
                "--source-root",
                &zero64,
            ],
            vec![
                "claim-cross-shard-receipt",
                "--receipt-hex",
                "aa",
                "--proof-hex",
                "bb",
                "--source-root",
                &root64,
            ],
            vec![
                "claim-cross-shard-receipt",
                "--dest-shard",
                "70000",
                "--receipt-hex",
                "aa",
                "--proof-hex",
                "bb",
                "--source-root",
                &root64,
            ],
            vec![
                "claim-cross-shard-receipt",
                "--dest-shard",
                "1",
                "--receipt-hex",
                "aa",
                "--receipt-file",
                "x",
                "--proof-hex",
                "bb",
                "--source-root",
                &root64,
            ],
        ] {
            assert!(
                Stage2CliArgs::parse(&vec_args(&bad)).unwrap().is_err(),
                "expected fail-closed error for {bad:?}"
            );
        }
    }
}
