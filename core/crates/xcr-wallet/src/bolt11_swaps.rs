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

//! Bitcoin & Lightning swaps: BOLT-11 invoices, SegWit v0 P2WSH HTLC scripts, and the
//! non-custodial automated `XCR <-> BTC (Lightning)` quote & settlement responder (`swap-maker`).

use core::fmt;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_crypto::{ct_eq_slice, domain_hash, sha256};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, BITS_PER_CREDIT, Hash32};
use xcr_sdk::bolt11_swap::{bech32_encode, convert_bits};
use xcr_sdk::htlc::btc_ntime_to_unix_u64;
use xcr_sdk::http_client::{
    dechunk, json_bool_field, json_escape, json_string_field, require_https_for_non_loopback,
    resolve_socket_addrs_timeout,
};
use xcr_sdk::{
    Bolt11Invoice, build_bitcoin_p2wsh_htlc, decode_hex_32, generate_htlc_secret, hex_encode,
    parse_decimal_xcr, url_decode,
};

use crate::atomic_swaps::{HtlcView, StoredSwapSecret, persist_swap_secret};
use crate::helpers::{decode_hex32_cli, decode_hex33_cli};
use crate::htlc::{cli_htlc_claim, cli_htlc_lock, cli_htlc_refund};
use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::wallet_file::{WalletFile, load_wallet_seed_zeroizing};

/// Minimum required asymmetric timelock safety margin (`120` seconds):
/// - When Maker locks `XCR` for `LN -> XCR`, the BOLT-11 invoice expiry must exceed the on-chain
///   `XCR` HTLC lock window by `>= 120s`.
/// - When Maker pays a Taker's BOLT-11 invoice for `XCR -> LN`, at least `120s` must remain on
///   the on-chain `XCR` HTLC before expiry so Maker can safely claim `XCR` with the revealed preimage.
pub const MIN_SWAP_CLAIM_MARGIN_SECS: u64 = 120;

/// Maximum configurable maker spread (`2,500` bps = `25.00%`).
pub const MAX_SWAP_SPREAD_BPS: u16 = 2_500;

/// Strict maximum HTTP request body accepted by the swap-maker JSON responder (`8 KiB`).
pub const MAX_SWAP_HTTP_BODY_BYTES: usize = 8 * 1024;

/// Maximum concurrent HTTP worker threads allowed by the swap-maker responder (`M4`).
pub const MAX_SWAP_HTTP_WORKERS: usize = 16;

const MAX_SWAP_HTTP_HEADER_BYTES: usize = 8 * 1024;
const MAX_LND_REST_RESPONSE_BYTES: usize = 64 * 1024;
const SWAP_HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const SWAP_HTTP_REJECT_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
const SWAP_HTTP_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const SWAP_HTTP_RATE_LIMIT_MAX_REQS_PER_IP: u32 = 60;
const SWAP_HTTP_RATE_LIMIT_MAX_IPS: usize = 4_096;

/// Generates a fresh `(preimage_hex, payment_hash_hex, bolt11_invoice)` tuple for testing or
/// coordinating an instant Lightning <-> `XCR` atomic swap.
pub fn cli_generate_bolt11_swap_invoice(
    network_prefix: &str,
    amount_sats: u64,
    description: &str,
    expiry_secs: u64,
    now_unix: u64,
    mut entropy: [u8; 32],
) -> io::Result<(String, String, String)> {
    let (mut preimage, hashlock) = generate_htlc_secret(&entropy);
    xcr_sdk::wipe_bytes(&mut entropy);
    let dummy_sig = [0x5a; 65];
    let inv = Bolt11Invoice::encode_with_sig(
        network_prefix,
        (amount_sats > 0).then_some(amount_sats),
        now_unix,
        &hashlock,
        description,
        expiry_secs,
        &dummy_sig,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e));
    let preimage_hex = Hash32(preimage).to_hex();
    xcr_sdk::wipe_bytes(&mut preimage);
    Ok((preimage_hex, hashlock.to_hex(), inv?))
}

/// Decodes and verifies a `BOLT-11` Lightning invoice (`lnbc...`, `lntb...`, `lnbcrt...`).
pub fn cli_decode_bolt11(invoice_str: &str) -> io::Result<Bolt11Invoice> {
    Bolt11Invoice::parse(invoice_str).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// Extracts `payment_hash` from a `BOLT-11` Lightning invoice, enforces a safe shorter Credit
/// `HTLC` timelock (`< invoice_expiry`), and locks `XCR` on-chain so paying the Lightning invoice
/// atomically reveals the `preimage` needed to claim `XCR`!
#[allow(clippy::too_many_arguments)]
pub fn cli_lock_xcr_to_bolt11(
    wallet_path: &WalletFile,
    recipient_str: &str,
    amount: Amount,
    bolt11_str: &str,
    max_timelock_secs: u64,
    now_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(Bolt11Invoice, NodeRpcResponse)> {
    let parsed = cli_decode_bolt11(bolt11_str)?;
    let ln_deadline = parsed.timestamp_unix.saturating_add(parsed.expiry_secs);
    let gap = crate::swap_schedule::SwapChain::Lightning.min_timeout_gap_secs();
    if ln_deadline <= now_unix.saturating_add(gap) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Lightning invoice expires inside the chain's safe inclusion gap; refusing the counter-lock",
        ));
    }
    let safe_xcr_window = (ln_deadline - now_unix)
        .saturating_sub(gap)
        .min(max_timelock_secs);
    let xcr_expiry = now_unix.saturating_add(safe_xcr_window);
    crate::refuse_unsafe_counter_lock(
        crate::SwapChain::Lightning,
        crate::CounterLock {
            our_expiry_unix: xcr_expiry,
            their_expiry_unix: ln_deadline,
            their_confirmations: 0,
        },
    )
    .map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?;
    let resp = cli_htlc_lock(
        wallet_path,
        recipient_str,
        amount,
        &parsed.payment_hash.to_hex(),
        xcr_expiry,
        salt,
        node_addr,
    )?;
    Ok((parsed, resp))
}

/// Builds a canonical Bitcoin `OP_SHA256` `P2WSH` witness script hex and SegWit v0 `bc1q...`
/// deposit address matching a Credit `HTLC` hashlock.
pub fn cli_build_btc_p2wsh_swap_address(
    mainnet: bool,
    hashlock_hex: &str,
    claim_pub33_hex: &str,
    refund_pub33_hex: &str,
    refund_unix_locktime: u32,
) -> io::Result<(String, String)> {
    cli_build_btc_p2wsh_swap_address_u64(
        mainnet,
        hashlock_hex,
        claim_pub33_hex,
        refund_pub33_hex,
        u64::from(refund_unix_locktime),
    )
}

/// Unwraps a 32-bit Bitcoin header/CLTV timestamp into a Year-2106-safe `u64` Unix timestamp
/// relative to `reference_unix_u64` using [`xcr_sdk::htlc::btc_ntime_to_unix_u64`] (`[S5-M2]`).
#[inline]
pub const fn btc_cltv_locktime_to_unix_u64(locktime_u32: u32, reference_unix_u64: u64) -> u64 {
    btc_ntime_to_unix_u64(locktime_u32, reference_unix_u64)
}

/// Year-2106-safe `u64` variant of [`cli_build_btc_p2wsh_swap_address`] supporting BIP-65 minimal
/// 5-byte positive `CScriptNum` CLTV locktimes up to `0x7fff_ffff_ff` (Year 19,391; `[S5-M2]`).
pub fn cli_build_btc_p2wsh_swap_address_u64(
    mainnet: bool,
    hashlock_hex: &str,
    claim_pub33_hex: &str,
    refund_pub33_hex: &str,
    refund_unix_locktime: u64,
) -> io::Result<(String, String)> {
    /// Maximum positive 5-byte BIP-65 `CScriptNum` (`2^39 - 1`, Year 19,391).
    const MAX_BIP65_CSCRIPTNUM_U64: u64 = 0x007f_ffff_ffff;

    let hl = Hash32::from_bytes(decode_hex32_cli(hashlock_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "hashlock must be 64 hex chars")
    })?);
    let claim33 = decode_hex33_cli(claim_pub33_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "claim pubkey must be 66-hex compressed SEC1 key (02.../03...)",
        )
    })?;
    let refund33 = decode_hex33_cli(refund_pub33_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "refund pubkey must be 66-hex compressed SEC1 key (02.../03...)",
        )
    })?;
    if let Ok(lt32) = u32::try_from(refund_unix_locktime) {
        let (script, addr) = build_bitcoin_p2wsh_htlc(mainnet, &hl, &claim33, &refund33, lt32)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        return Ok((hex_encode(&script), addr));
    }
    if refund_unix_locktime > MAX_BIP65_CSCRIPTNUM_U64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refund_unix_locktime exceeds 5-byte BIP-65 CScriptNum maximum (0x7fffffffff)",
        ));
    }
    if claim33[0] != 0x02 && claim33[0] != 0x03 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "claim pubkey must be a 33-byte SEC1 compressed key (0x02 / 0x03)",
        ));
    }
    if refund33[0] != 0x02 && refund33[0] != 0x03 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refund pubkey must be a 33-byte SEC1 compressed key (0x02 / 0x03)",
        ));
    }
    let le = refund_unix_locktime.to_le_bytes();
    let mut script = Vec::with_capacity(116);
    script.push(0x63); // OP_IF
    script.push(0xa8); // OP_SHA256
    script.push(0x20); // PUSH 32
    script.extend_from_slice(hl.as_bytes());
    script.push(0x88); // OP_EQUALVERIFY
    script.push(0x21); // PUSH 33
    script.extend_from_slice(&claim33);
    script.push(0xac); // OP_CHECKSIG
    script.push(0x67); // OP_ELSE
    script.push(0x05); // Minimal 5-byte positive LE CScriptNum (bit 39 == 0)
    script.extend_from_slice(&le[..5]);
    script.push(0xb1); // OP_CHECKLOCKTIMEVERIFY
    script.push(0x75); // OP_DROP
    script.push(0x21); // PUSH 33
    script.extend_from_slice(&refund33);
    script.push(0xac); // OP_CHECKSIG
    script.push(0x68); // OP_ENDIF

    let wsh = sha256(&script);
    let mut prog_5bit = Vec::with_capacity(53);
    prog_5bit.push(0u8);
    prog_5bit.extend_from_slice(
        &convert_bits(&wsh, 8, 5, true)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
    );
    let hrp = if mainnet { "bc" } else { "tb" };
    let address = bech32_encode(hrp, &prog_5bit)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok((hex_encode(&script), address))
}

// ============================================================================================== //
// IFR-15: Automated Non-Custodial XCR <-> BTC (Lightning) Quote & Settlement Responder           //
// ============================================================================================== //

/// Risk, spread, rate, and asymmetric timelock parameters for a non-custodial Lightning swap maker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapMakerConfig {
    /// Maximum `XCR` notional permitted per individual swap (default `500.000000 XCR`).
    pub max_per_swap_xcr: Amount,
    /// Maximum cumulative `XCR` inventory committed across active swaps (default `5,000.000000 XCR`).
    pub max_total_inventory_xcr: Amount,
    /// Maker spread in basis points (`0..=2_500`, default `50` bps = `0.50%`).
    pub min_spread_bps: u16,
    /// Reference exchange rate in satoshis per `1.000000000000 XCR` (`BITS_PER_CREDIT` bits).
    pub sats_per_xcr: u64,
    /// On-chain Credits HTLC lock duration in seconds when Maker locks `XCR` (default `900`).
    pub htlc_timelock_secs: u64,
    /// Credits node UDP RPC endpoint.
    pub node_addr: SocketAddr,
}

impl Default for SwapMakerConfig {
    fn default() -> Self {
        Self {
            max_per_swap_xcr: Amount::from_credits(500).expect("500 XCR fits u64"),
            max_total_inventory_xcr: Amount::from_credits(5_000).expect("5_000 XCR fits u64"),
            min_spread_bps: 50,
            sats_per_xcr: 1_000,
            htlc_timelock_secs: 900,
            node_addr: SocketAddr::from(([127, 0, 0, 1], 9400)),
        }
    }
}

impl SwapMakerConfig {
    /// Validates maker bounds before quoting or settling any swap.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.sats_per_xcr == 0 {
            return Err("sats_per_xcr must be greater than zero");
        }
        if self.min_spread_bps > MAX_SWAP_SPREAD_BPS {
            return Err("min_spread_bps exceeds maximum 2500 bps (25.00%)");
        }
        if self.max_per_swap_xcr.is_zero() {
            return Err("max_per_swap_xcr must be greater than zero");
        }
        if self.max_total_inventory_xcr < self.max_per_swap_xcr {
            return Err("max_total_inventory_xcr must be >= max_per_swap_xcr");
        }
        if self.htlc_timelock_secs < MIN_SWAP_CLAIM_MARGIN_SECS {
            return Err("htlc_timelock_secs must be >= 120 seconds");
        }
        Ok(())
    }
}

/// BOLT-11 invoice created by a [`LightningSwapBackend`] for an `LN -> XCR` swap.
#[derive(Clone, PartialEq, Eq)]
pub struct MakerLnInvoice {
    pub bolt11: String,
    pub payment_hash: Hash32,
    pub preimage: Option<[u8; 32]>,
}

impl fmt::Debug for MakerLnInvoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MakerLnInvoice")
            .field("bolt11", &self.bolt11)
            .field("payment_hash", &self.payment_hash)
            .field(
                "preimage",
                &self.preimage.as_ref().map(|_| "<redacted-32B>"),
            )
            .finish()
    }
}

impl Drop for MakerLnInvoice {
    fn drop(&mut self) {
        if let Some(ref mut pre) = self.preimage {
            xcr_sdk::wipe_bytes(pre);
        }
    }
}

/// Pluggable Lightning Network node adapter used by [`SwapMakerEngine`].
pub trait LightningSwapBackend {
    /// Creates a standard or HOLD BOLT-11 invoice for `amount_sats` expiring in `expiry_secs`.
    fn create_hold_or_standard_invoice(
        &mut self,
        amount_sats: u64,
        memo: &str,
        expiry_secs: u64,
        now_unix: u64,
    ) -> io::Result<MakerLnInvoice>;

    /// Polls whether `payment_hash` has settled and returns its cryptographically verified 32-byte
    /// preimage when settled.
    fn check_invoice_settled_preimage(
        &mut self,
        payment_hash: &Hash32,
    ) -> io::Result<Option<[u8; 32]>>;

    /// Pays a Taker's BOLT-11 invoice with fee ceiling `max_fee_sats` and returns the revealed
    /// 32-byte preimage after verifying `SHA-256(preimage) == parsed_bolt11.payment_hash`.
    fn pay_bolt11_invoice(&mut self, bolt11: &str, max_fee_sats: u64) -> io::Result<[u8; 32]>;
}

/// Decodes a 32-byte LND field encoded as either 64-char hexadecimal or standard/URL-safe Base64.
pub fn decode_lnd_bytes32(encoded: &str) -> Option<[u8; 32]> {
    let s = encoded.trim();
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return decode_hex_32(s);
    }
    let unpadded = s.trim_end_matches('=');
    if unpadded.len() != 43 {
        return None;
    }
    let mut out = [0u8; 32];
    let mut out_idx = 0usize;
    let mut acc = 0u32;
    let mut bits = 0u32;
    for b in unpadded.bytes() {
        let sextet: u32 = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | sextet;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out_idx >= 32 {
                return None;
            }
            out[out_idx] = ((acc >> bits) & 0xff) as u8;
            out_idx += 1;
        }
    }
    if out_idx != 32 || (bits > 0 && (acc & ((1u32 << bits) - 1)) != 0) {
        return None;
    }
    Some(out)
}

/// Pure-`std` HTTP/1.1 LND REST adapter (`POST /v1/invoices`, `GET /v1/invoice/<r_hash_hex>`,
/// `POST /v1/channels/transactions` authenticated via `Grpc-Metadata-macaroon`).
///
/// Always verifies `SHA-256(preimage) == expected_payment_hash` locally so a compromised or buggy
/// LND REST proxy can never trick the maker into accepting a false settlement.
#[derive(Clone)]
pub struct LndRestBackend {
    pub host_port: String,
    pub macaroon_hex: String,
    pub timeout: Duration,
}

impl fmt::Debug for LndRestBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LndRestBackend")
            .field("host_port", &self.host_port)
            .field("macaroon_hex", &"<redacted>")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Drop for LndRestBackend {
    fn drop(&mut self) {
        // Best-effort scrub of in-memory macaroon hex characters on drop.
        let mut bytes = std::mem::take(&mut self.macaroon_hex).into_bytes();
        xcr_sdk::wipe_vec(&mut bytes);
    }
}

impl LndRestBackend {
    pub fn new(
        host_port: impl Into<String>,
        macaroon_hex: impl Into<String>,
        timeout: Duration,
    ) -> io::Result<Self> {
        let raw_host = host_port.into();
        let trimmed_host = raw_host.trim();
        if trimmed_host.starts_with("https://") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "pure-std LndRestBackend speaks plain HTTP/1.1 over local loopback or an SSH/WireGuard/reverse-proxy tunnel; strip https:// or terminate TLS locally",
            ));
        }
        let clean_host = trimmed_host
            .strip_prefix("http://")
            .unwrap_or(trimmed_host)
            .trim_end_matches('/')
            .to_owned();
        if clean_host.is_empty()
            || clean_host.contains([' ', '\r', '\n', '@', '/'])
            || !clean_host.contains(':')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "LND REST endpoint must be host:port (e.g. 127.0.0.1:8080)",
            ));
        }
        // Cleartext HTTP carrying an LND macaroon is ONLY allowed over literal loopback (`H10`).
        require_https_for_non_loopback(&format!("http://{clean_host}/"))?;
        let mac = macaroon_hex.into().trim().to_ascii_lowercase();
        if mac.is_empty()
            || !mac.len().is_multiple_of(2)
            || !mac.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "LND macaroon must be non-empty even-length hexadecimal",
            ));
        }
        Ok(Self {
            host_port: clean_host,
            macaroon_hex: mac,
            timeout,
        })
    }

    fn rest_json(&self, method: &str, path: &str, body: Option<&str>) -> io::Result<(u16, String)> {
        if path.contains([' ', '\r', '\n']) || !path.starts_with('/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "malformed LND REST path",
            ));
        }
        let addrs = resolve_socket_addrs_timeout(&self.host_port, self.timeout)?;
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "could not resolve LND host",
            ));
        }
        if addrs.iter().any(|sa| !sa.ip().is_loopback()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cleartext LND REST backend only connects to loopback addresses",
            ));
        }
        let sock = addrs[0];
        let mut stream = TcpStream::connect_timeout(&sock, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let payload = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nGrpc-Metadata-macaroon: {}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            self.host_port,
            self.macaroon_hex,
            payload.len()
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let mut raw = Vec::new();
        stream
            .take(MAX_LND_REST_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_LND_REST_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "LND REST response exceeded 64 KiB bound",
            ));
        }
        let text = String::from_utf8_lossy(&raw);
        let (head, resp_body) = text.split_once("\r\n\r\n").ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed LND HTTP response")
        })?;
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "malformed LND HTTP status")
            })?;
        let chunked = head.lines().any(|l| {
            l.to_ascii_lowercase()
                .replace(' ', "")
                .starts_with("transfer-encoding:chunked")
        });
        let decoded_body = if chunked {
            dechunk(resp_body).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "malformed chunked LND body")
            })?
        } else {
            resp_body.to_owned()
        };
        Ok((status, decoded_body))
    }
}

impl LightningSwapBackend for LndRestBackend {
    fn create_hold_or_standard_invoice(
        &mut self,
        amount_sats: u64,
        memo: &str,
        expiry_secs: u64,
        _now_unix: u64,
    ) -> io::Result<MakerLnInvoice> {
        if amount_sats == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invoice amount_sats must be > 0",
            ));
        }
        let body = format!(
            "{{\"value\":\"{amount_sats}\",\"memo\":\"{}\",\"expiry\":\"{expiry_secs}\"}}",
            json_escape(memo)
        );
        let (status, resp) = self.rest_json("POST", "/v1/invoices", Some(&body))?;
        if !(200..300).contains(&status) {
            return Err(io::Error::other(format!(
                "LND POST /v1/invoices failed with HTTP {status}: {resp}"
            )));
        }
        let bolt11 = json_string_field(&resp, "payment_request").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "LND /v1/invoices response missing payment_request",
            )
        })?;
        let parsed = Bolt11Invoice::parse(&bolt11)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let expected_msat = amount_sats.checked_mul(1_000).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invoice msat amount overflow")
        })?;
        if parsed.amount_msat != Some(expected_msat) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SECURITY ALERT: LND returned BOLT-11 invoice whose amount does not match requested sats",
            ));
        }
        if let Some(r_hash_raw) =
            json_string_field(&resp, "r_hash").or_else(|| json_string_field(&resp, "r_hash_str"))
        {
            let r_hash = decode_lnd_bytes32(&r_hash_raw).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "LND /v1/invoices returned malformed r_hash",
                )
            })?;
            if !ct_eq_slice(&r_hash, parsed.payment_hash.as_bytes()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SECURITY ALERT: LND r_hash does not match BOLT-11 payment_hash",
                ));
            }
        }
        Ok(MakerLnInvoice {
            bolt11,
            payment_hash: parsed.payment_hash,
            preimage: None,
        })
    }

    fn check_invoice_settled_preimage(
        &mut self,
        payment_hash: &Hash32,
    ) -> io::Result<Option<[u8; 32]>> {
        let path = format!("/v1/invoice/{}", payment_hash.to_hex());
        let (status, resp) = self.rest_json("GET", &path, None)?;
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(io::Error::other(format!(
                "LND GET {path} failed with HTTP {status}: {resp}"
            )));
        }
        let settled = json_string_field(&resp, "state")
            .is_some_and(|st| st.eq_ignore_ascii_case("SETTLED"))
            || json_bool_field(&resp, "settled") == Some(true);
        if !settled {
            return Ok(None);
        }
        let pre_str = json_string_field(&resp, "r_preimage").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "LND settled invoice response missing r_preimage",
            )
        })?;
        let preimage = decode_lnd_bytes32(&pre_str).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "LND settled invoice returned malformed 32-byte r_preimage",
            )
        })?;
        let digest = sha256(&preimage);
        if !ct_eq_slice(&digest, payment_hash.as_bytes()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SECURITY ALERT: LND r_preimage SHA-256 does not match expected payment_hash",
            ));
        }
        Ok(Some(preimage))
    }

    fn pay_bolt11_invoice(&mut self, bolt11: &str, max_fee_sats: u64) -> io::Result<[u8; 32]> {
        let parsed = Bolt11Invoice::parse(bolt11)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let body = format!(
            "{{\"payment_request\":\"{}\",\"fee_limit\":{{\"fixed\":\"{max_fee_sats}\"}}}}",
            json_escape(bolt11.trim())
        );
        let (status, resp) = self.rest_json("POST", "/v1/channels/transactions", Some(&body))?;
        if !(200..300).contains(&status) {
            return Err(io::Error::other(format!(
                "LND POST /v1/channels/transactions failed with HTTP {status}: {resp}"
            )));
        }
        if let Some(pay_err) = json_string_field(&resp, "payment_error")
            && !pay_err.trim().is_empty()
        {
            return Err(io::Error::other(format!("LND payment failed: {pay_err}")));
        }
        let pre_str = json_string_field(&resp, "payment_preimage").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "LND payment response missing payment_preimage",
            )
        })?;
        let preimage = decode_lnd_bytes32(&pre_str).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "LND payment response returned malformed 32-byte payment_preimage",
            )
        })?;
        if !parsed.verify_preimage(&preimage) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SECURITY ALERT: LND payment_preimage failed SHA-256 == BOLT-11 payment_hash verification!",
            ));
        }
        Ok(preimage)
    }
}

#[derive(Clone)]
struct LoopbackInvoiceEntry {
    payment_hash: Hash32,
    preimage: [u8; 32],
    settled: bool,
}

impl Drop for LoopbackInvoiceEntry {
    fn drop(&mut self) {
        xcr_sdk::wipe_bytes(&mut self.preimage);
    }
}

/// Deterministic pure-Rust BOLT-11 Lightning backend using [`Bolt11Invoice`] and
/// [`generate_htlc_secret`] for offline testing, devnet rehearsals, and self-contained swap
/// simulations (`0` external processes or crates).
#[derive(Clone)]
pub struct LoopbackSelfCustodyLnBackend {
    seed: [u8; 32],
    network_prefix: String,
    next_seq: u64,
    invoices: Vec<LoopbackInvoiceEntry>,
    payable_preimages: Vec<(Hash32, [u8; 32])>,
}

impl fmt::Debug for LoopbackSelfCustodyLnBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackSelfCustodyLnBackend")
            .field("network_prefix", &self.network_prefix)
            .field("next_seq", &self.next_seq)
            .field("invoices_count", &self.invoices.len())
            .field("payable_routes_count", &self.payable_preimages.len())
            .finish()
    }
}

impl Drop for LoopbackSelfCustodyLnBackend {
    fn drop(&mut self) {
        xcr_sdk::wipe_bytes(&mut self.seed);
        for (_, pre) in &mut self.payable_preimages {
            xcr_sdk::wipe_bytes(pre);
        }
    }
}

impl LoopbackSelfCustodyLnBackend {
    /// Creates a deterministic loopback Lightning backend on `"lnbc"` seeded by `seed`.
    pub fn new(seed: [u8; 32]) -> Self {
        Self::with_network(seed, "lnbc")
    }

    /// Creates a deterministic loopback Lightning backend with a chosen BOLT-11 HRP
    /// (`"lnbc"`, `"lntb"`, `"lntbs"`, or `"lnbcrt"`).
    pub fn with_network(seed: [u8; 32], network_prefix: &str) -> Self {
        Self {
            seed,
            network_prefix: network_prefix.to_owned(),
            next_seq: 0,
            invoices: Vec::new(),
            payable_preimages: Vec::new(),
        }
    }

    /// Registers a Taker invoice preimage so [`Self::pay_bolt11_invoice`] can route and settle
    /// the matching BOLT-11 invoice during offline simulations.
    pub fn register_payable_preimage(&mut self, preimage: [u8; 32]) -> Hash32 {
        let payment_hash = Hash32(sha256(&preimage));
        if !self
            .payable_preimages
            .iter()
            .any(|(h, _)| *h == payment_hash)
        {
            self.payable_preimages.push((payment_hash, preimage));
        }
        payment_hash
    }

    /// Mints a simulated Taker BOLT-11 invoice and registers its preimage as routable on this
    /// loopback backend, returning `(bolt11, preimage, payment_hash)`.
    pub fn issue_simulated_taker_invoice(
        &mut self,
        amount_sats: u64,
        memo: &str,
        expiry_secs: u64,
        now_unix: u64,
    ) -> io::Result<(String, [u8; 32], Hash32)> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let ent = domain_hash(
            "XCR.SWAP_MAKER.LOOPBACK_TAKER.V1",
            &[&self.seed, &seq.to_le_bytes()],
        )
        .0;
        let (preimage, payment_hash) = generate_htlc_secret(&ent);
        let sig = [0x5a; 65];
        let bolt11 = Bolt11Invoice::encode_with_sig(
            &self.network_prefix,
            (amount_sats > 0).then_some(amount_sats),
            now_unix,
            &payment_hash,
            memo,
            expiry_secs,
            &sig,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.register_payable_preimage(preimage);
        Ok((bolt11, preimage, payment_hash))
    }

    /// Marks a Maker-created invoice as settled by an incoming Lightning payment.
    pub fn mark_invoice_settled(&mut self, payment_hash: &Hash32) -> bool {
        if let Some(entry) = self
            .invoices
            .iter_mut()
            .find(|e| e.payment_hash == *payment_hash)
        {
            entry.settled = true;
            true
        } else {
            false
        }
    }
}

impl LightningSwapBackend for LoopbackSelfCustodyLnBackend {
    fn create_hold_or_standard_invoice(
        &mut self,
        amount_sats: u64,
        memo: &str,
        expiry_secs: u64,
        now_unix: u64,
    ) -> io::Result<MakerLnInvoice> {
        if amount_sats == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invoice amount_sats must be > 0",
            ));
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let ent = domain_hash(
            "XCR.SWAP_MAKER.LOOPBACK_INV.V1",
            &[&self.seed, &seq.to_le_bytes()],
        )
        .0;
        let (preimage, payment_hash) = generate_htlc_secret(&ent);
        let sig = [0x42; 65];
        let bolt11 = Bolt11Invoice::encode_with_sig(
            &self.network_prefix,
            Some(amount_sats),
            now_unix,
            &payment_hash,
            memo,
            expiry_secs,
            &sig,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.invoices.push(LoopbackInvoiceEntry {
            payment_hash,
            preimage,
            settled: false,
        });
        Ok(MakerLnInvoice {
            bolt11,
            payment_hash,
            preimage: Some(preimage),
        })
    }

    fn check_invoice_settled_preimage(
        &mut self,
        payment_hash: &Hash32,
    ) -> io::Result<Option<[u8; 32]>> {
        let Some(entry) = self
            .invoices
            .iter()
            .find(|e| e.payment_hash == *payment_hash && e.settled)
        else {
            return Ok(None);
        };
        if !ct_eq_slice(&sha256(&entry.preimage), payment_hash.as_bytes()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "loopback preimage failed SHA-256 verification",
            ));
        }
        Ok(Some(entry.preimage))
    }

    fn pay_bolt11_invoice(&mut self, bolt11: &str, _max_fee_sats: u64) -> io::Result<[u8; 32]> {
        let parsed = Bolt11Invoice::parse(bolt11)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let preimage = self
            .payable_preimages
            .iter()
            .find(|(h, _)| *h == parsed.payment_hash)
            .map(|(_, pre)| *pre)
            .or_else(|| {
                self.invoices
                    .iter_mut()
                    .find(|e| e.payment_hash == parsed.payment_hash)
                    .map(|e| {
                        e.settled = true;
                        e.preimage
                    })
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "loopback Lightning backend has no registered route/preimage for BOLT-11 payment_hash",
                )
            })?;
        if !parsed.verify_preimage(&preimage) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SECURITY ALERT: loopback preimage failed SHA-256 == BOLT-11 payment_hash!",
            ));
        }
        Ok(preimage)
    }
}

/// Direction of an atomic `XCR <-> BTC (Lightning)` quote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapDirection {
    /// Taker locks `XCR` HTLC on Credits -> Maker pays Taker's BOLT-11 invoice (`sats`) and claims `XCR`.
    XcrToLn,
    /// Maker issues BOLT-11 invoice (`sats`) and locks `XCR` HTLC -> Taker pays BOLT-11 and claims `XCR`.
    LnToXcr,
}

impl SwapDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XcrToLn => "xcr_to_ln",
            Self::LnToXcr => "ln_to_xcr",
        }
    }
}

/// Deterministic Request-for-Quote (`RFQ`) terms produced by [`SwapMakerEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapQuote {
    pub direction: SwapDirection,
    pub amount_xcr: Amount,
    pub amount_sats: u64,
    pub sats_per_xcr: u64,
    pub spread_bps: u16,
    pub htlc_timelock_secs: u64,
    pub min_bolt11_expiry_secs: u64,
}

/// Completed atomic settlement record returned by [`SwapMakerEngine::settle_xcr_to_ln_htlc`].
#[derive(Clone, PartialEq, Eq)]
pub struct SwapSettlement {
    pub escrow_id: Hash32,
    pub payment_hash: Hash32,
    pub preimage: [u8; 32],
    pub paid_sats: u64,
    pub claimed_xcr: Amount,
    pub claim_response: NodeRpcResponse,
}

impl fmt::Debug for SwapSettlement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwapSettlement")
            .field("escrow_id", &self.escrow_id)
            .field("payment_hash", &self.payment_hash)
            .field("paid_sats", &self.paid_sats)
            .field("claimed_xcr", &self.claimed_xcr)
            .finish()
    }
}

/// Active on-chain `LN -> XCR` HTLC reservation tracked by [`SwapMakerEngine`] so committed
/// inventory is released cleanly on claim, refund, expiry, or explicit cancellation (`[S5-M2]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveSwapReservation {
    pub escrow_id: Hash32,
    pub payment_hash: Hash32,
    pub amount_xcr: Amount,
    pub expiry_unix: u64,
    pub created_unix: u64,
}

/// Summary returned by [`SwapMakerEngine::reconcile_active_swaps`] after inspecting tracked HTLC
/// escrows on-chain and reclaiming expired locks (`[S5-M2]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapReconcileReport {
    pub checked: usize,
    pub released_claimed: usize,
    pub released_refunded: usize,
    pub refunded_expired: usize,
    pub released_xcr: Amount,
}

/// Non-custodial `XCR <-> BTC (Lightning)` RFQ pricing, inventory risk manager, and HTLC
/// settlement engine.
#[derive(Clone, Debug)]
pub struct SwapMakerEngine {
    pub config: SwapMakerConfig,
    committed_inventory_xcr: Amount,
    active_reservations: HashMap<Hash32, ActiveSwapReservation>,
}

impl SwapMakerEngine {
    /// Creates a new `SwapMakerEngine` with zero committed inventory.
    pub fn new(config: SwapMakerConfig) -> Self {
        Self {
            config,
            committed_inventory_xcr: Amount::ZERO,
            active_reservations: HashMap::new(),
        }
    }

    /// Currently reserved `XCR` inventory across active `LN -> XCR` HTLC locks.
    #[inline]
    pub const fn committed_inventory_xcr(&self) -> Amount {
        self.committed_inventory_xcr
    }

    /// Remaining `XCR` inventory available for new swap quotes.
    #[inline]
    pub fn remaining_inventory_xcr(&self) -> Amount {
        self.config
            .max_total_inventory_xcr
            .checked_sub(self.committed_inventory_xcr)
            .unwrap_or(Amount::ZERO)
    }

    /// Number of tracked active `LN -> XCR` HTLC inventory reservations (`[S5-M2]`).
    #[inline]
    pub fn active_reservation_count(&self) -> usize {
        self.active_reservations.len()
    }

    /// Snapshot of currently tracked active HTLC reservations (`[S5-M2]`).
    pub fn active_reservations(&self) -> Vec<ActiveSwapReservation> {
        self.active_reservations.values().copied().collect()
    }

    /// Releases previously committed `XCR` inventory once an `LN -> XCR` HTLC has been claimed or
    /// refunded.
    pub fn release_inventory(&mut self, amount_xcr: Amount) {
        self.committed_inventory_xcr = Amount::from_bits(
            self.committed_inventory_xcr
                .bits()
                .saturating_sub(amount_xcr.bits()),
        );
    }

    /// Idempotently removes a tracked escrow reservation and releases its committed `XCR`
    /// inventory (used on cancellation, claim, or refund; `[S5-M2]`).
    pub fn release_escrow_inventory(&mut self, escrow_id: &Hash32) -> Option<Amount> {
        let res = self.active_reservations.remove(escrow_id)?;
        self.release_inventory(res.amount_xcr);
        Some(res.amount_xcr)
    }

    /// Reconciles every tracked active `LN -> XCR` HTLC reservation against the Credits node:
    /// - Releases inventory immediately for escrows already `CLAIMED`, `REFUNDED`, or removed.
    /// - Automatically triggers permissionless `cli_htlc_refund` for expired `OPEN` escrows
    ///   (`now_unix >= expiry_unix`) and releases their reserved inventory once refunded.
    ///
    /// Permanently fixes the `committed_inventory_xcr` saturation leak (`[S5-M2]`).
    pub fn reconcile_active_swaps(&mut self, now_unix: u64) -> io::Result<SwapReconcileReport> {
        let tracked: Vec<ActiveSwapReservation> =
            self.active_reservations.values().copied().collect();
        let mut report = SwapReconcileReport::default();
        for res in tracked {
            report.checked += 1;
            let htlc_resp = rpc_call(
                self.config.node_addr,
                &NodeRpcRequest::GetHtlcById {
                    escrow_id: res.escrow_id,
                },
                DEFAULT_RPC_TIMEOUT,
            )?;
            let NodeRpcResponse::HtlcList { escrows } = htlc_resp else {
                continue;
            };
            match escrows.first() {
                None => {
                    if let Some(amt) = self.release_escrow_inventory(&res.escrow_id) {
                        report.released_refunded += 1;
                        report.released_xcr = report.released_xcr.saturating_add(amt);
                    }
                }
                Some((_, _, _, _, _, _, status, _)) if *status == HtlcView::CLAIMED => {
                    if let Some(amt) = self.release_escrow_inventory(&res.escrow_id) {
                        report.released_claimed += 1;
                        report.released_xcr = report.released_xcr.saturating_add(amt);
                    }
                }
                Some((_, _, _, _, _, _, status, _)) if *status == HtlcView::REFUNDED => {
                    if let Some(amt) = self.release_escrow_inventory(&res.escrow_id) {
                        report.released_refunded += 1;
                        report.released_xcr = report.released_xcr.saturating_add(amt);
                    }
                }
                Some((_, _, _, _, _, expiry_unix, status, _))
                    if *status == HtlcView::OPEN
                        && now_unix >= (*expiry_unix).min(res.expiry_unix) =>
                {
                    if let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) =
                        cli_htlc_refund(&res.escrow_id.to_hex(), self.config.node_addr)
                        && let Some(amt) = self.release_escrow_inventory(&res.escrow_id)
                    {
                        report.refunded_expired += 1;
                        report.released_xcr = report.released_xcr.saturating_add(amt);
                    }
                }
                _ => {}
            }
        }
        Ok(report)
    }

    /// Quotes required `XCR` input (including `+min_spread_bps`, rounded up to the nearest bit)
    /// for Maker to pay a Taker's Lightning BOLT-11 invoice of `amount_sats`.
    pub fn quote_xcr_to_ln(&self, amount_sats: u64) -> Result<SwapQuote, &'static str> {
        self.config.validate()?;
        if amount_sats == 0 {
            return Err("amount_sats must be greater than zero");
        }
        let spread_mult = 10_000u128 + u128::from(self.config.min_spread_bps);
        let num = u128::from(amount_sats)
            .checked_mul(BITS_PER_CREDIT)
            .and_then(|v| v.checked_mul(spread_mult))
            .ok_or("quote_xcr_to_ln arithmetic overflow")?;
        let den = u128::from(self.config.sats_per_xcr) * 10_000u128;
        let xcr_bits = num.div_ceil(den);
        if xcr_bits == 0 {
            return Err("quoted XCR amount rounded to zero");
        }
        let xcr_in = Amount::from_bits(xcr_bits);
        if xcr_in > self.config.max_per_swap_xcr {
            return Err("quote exceeds max_per_swap_xcr limit");
        }
        if xcr_in > self.remaining_inventory_xcr() {
            return Err("quote exceeds remaining swap-maker XCR inventory");
        }
        Ok(SwapQuote {
            direction: SwapDirection::XcrToLn,
            amount_xcr: xcr_in,
            amount_sats,
            sats_per_xcr: self.config.sats_per_xcr,
            spread_bps: self.config.min_spread_bps,
            htlc_timelock_secs: self.config.htlc_timelock_secs,
            min_bolt11_expiry_secs: self
                .config
                .htlc_timelock_secs
                .saturating_add(MIN_SWAP_CLAIM_MARGIN_SECS),
        })
    }

    /// Quotes required Lightning `sats` input (including `+min_spread_bps`, rounded up to the
    /// nearest satoshi) for Maker to lock `amount_xcr` on-chain to Taker.
    pub fn quote_ln_to_xcr(&self, amount_xcr: Amount) -> Result<SwapQuote, &'static str> {
        self.config.validate()?;
        if amount_xcr.is_zero() {
            return Err("amount_xcr must be greater than zero");
        }
        if amount_xcr > self.config.max_per_swap_xcr {
            return Err("quote exceeds max_per_swap_xcr limit");
        }
        if amount_xcr > self.remaining_inventory_xcr() {
            return Err("quote exceeds remaining swap-maker XCR inventory");
        }
        let spread_mult = 10_000u128 + u128::from(self.config.min_spread_bps);
        let num = amount_xcr
            .bits()
            .checked_mul(u128::from(self.config.sats_per_xcr))
            .and_then(|v| v.checked_mul(spread_mult))
            .ok_or("quote_ln_to_xcr arithmetic overflow")?;
        let den = BITS_PER_CREDIT * 10_000u128;
        let sats_u128 = num.div_ceil(den);
        let sats_in = u64::try_from(sats_u128).map_err(|_| "quoted sats amount overflows u64")?;
        if sats_in == 0 {
            return Err("quoted sats amount rounded to zero");
        }
        Ok(SwapQuote {
            direction: SwapDirection::LnToXcr,
            amount_xcr,
            amount_sats: sats_in,
            sats_per_xcr: self.config.sats_per_xcr,
            spread_bps: self.config.min_spread_bps,
            htlc_timelock_secs: self.config.htlc_timelock_secs,
            min_bolt11_expiry_secs: self.config.htlc_timelock_secs.saturating_add(300),
        })
    }

    /// Verifies an incoming `XCR` HTLC locked to this Maker's `Account`, pays the Taker's matching
    /// `BOLT-11` Lightning invoice, cryptographically verifies `SHA-256(preimage) == payment_hash`,
    /// journals the secret to disk, and claims the on-chain `XCR` HTLC in 1-RTT.
    pub fn settle_xcr_to_ln_htlc(
        &mut self,
        wallet_path: &WalletFile,
        escrow_id: &Hash32,
        bolt11_str: &str,
        now_unix: u64,
        backend: &mut dyn LightningSwapBackend,
    ) -> io::Result<SwapSettlement> {
        let bolt11 = Bolt11Invoice::parse(bolt11_str)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let amount_msat = bolt11.amount_msat.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "BOLT-11 invoice must specify an explicit non-zero amount",
            )
        })?;
        if amount_msat == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BOLT-11 invoice amount must be greater than zero",
            ));
        }
        let ln_deadline = bolt11.timestamp_unix.saturating_add(bolt11.expiry_secs);
        if ln_deadline <= now_unix {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BOLT-11 invoice has already expired",
            ));
        }
        let amount_sats = amount_msat.div_ceil(1_000);
        let quote = self
            .quote_xcr_to_ln(amount_sats)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let seed = load_wallet_seed_zeroizing(wallet_path)?;
        let maker_address = xcr_sdk::account_keypair(seed.as_bytes()).address();

        let htlc_resp = rpc_call(
            self.config.node_addr,
            &NodeRpcRequest::GetHtlcById {
                escrow_id: *escrow_id,
            },
            DEFAULT_RPC_TIMEOUT,
        )?;
        let NodeRpcResponse::HtlcList { mut escrows } = htlc_resp else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected GetHtlcById reply: {htlc_resp:?}"),
            ));
        };
        let Some((
            rec_id,
            _sender,
            recipient,
            locked_amount,
            hashlock,
            expiry_unix,
            status,
            _revealed,
        )) = escrows.pop()
        else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "HTLC escrow_id not found on Credits node",
            ));
        };
        if rec_id != *escrow_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "node returned mismatched HTLC escrow_id",
            ));
        }
        if status != HtlcView::OPEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTLC is not OPEN (already claimed or refunded)",
            ));
        }
        if recipient != maker_address {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "HTLC recipient does not match this swap-maker Account",
            ));
        }
        if !ct_eq_slice(hashlock.as_bytes(), bolt11.payment_hash.as_bytes()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTLC hashlock does not match BOLT-11 payment_hash",
            ));
        }
        if locked_amount < quote.amount_xcr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "HTLC locked amount ({}) is below required quote ({})",
                    locked_amount.to_decimal_string(),
                    quote.amount_xcr.to_decimal_string()
                ),
            ));
        }
        if locked_amount > self.config.max_per_swap_xcr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTLC locked amount exceeds swap-maker max_per_swap_xcr cap",
            ));
        }
        if expiry_unix < now_unix.saturating_add(MIN_SWAP_CLAIM_MARGIN_SECS) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe HTLC timelock: fewer than 120s remaining to claim on-chain XCR",
            ));
        }

        // Cap Lightning routing fee to the quoted spread budget (at least 1 sat for tiny swaps).
        let max_fee_sats = ((u128::from(amount_sats)
            * u128::from(self.config.min_spread_bps.max(10)))
            / 10_000u128)
            .max(1) as u64;
        let preimage = backend.pay_bolt11_invoice(bolt11_str, max_fee_sats)?;
        if !bolt11.verify_preimage(&preimage) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SECURITY ALERT: Lightning backend returned preimage failing SHA-256 == BOLT-11 payment_hash",
            ));
        }

        if let Some(dir) = wallet_path.path().parent()
            && !dir.as_os_str().is_empty()
        {
            persist_swap_secret(
                dir,
                &StoredSwapSecret {
                    hashlock: bolt11.payment_hash,
                    preimage,
                    created_unix: now_unix,
                    label: format!("swap_maker_claim:{}", escrow_id.to_hex()),
                },
            );
        }

        let claim_response = cli_htlc_claim(
            &escrow_id.to_hex(),
            &hex_encode(&preimage),
            self.config.node_addr,
        )?;
        match &claim_response {
            NodeRpcResponse::ContractReceipt { accepted: true, .. } => {}
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            } => {
                return Err(io::Error::other(format!(
                    "on-chain HTLC claim rejected after LN payment (preimage saved to journal): {message}"
                )));
            }
            NodeRpcResponse::Error(e) => {
                return Err(io::Error::other(format!(
                    "on-chain HTLC claim error (preimage saved to journal): {e}"
                )));
            }
            other => {
                return Err(io::Error::other(format!(
                    "unexpected ClaimHtlc reply: {other:?}"
                )));
            }
        }

        Ok(SwapSettlement {
            escrow_id: *escrow_id,
            payment_hash: bolt11.payment_hash,
            preimage,
            paid_sats: amount_sats,
            claimed_xcr: locked_amount,
            claim_response,
        })
    }

    /// Quotes `sats_due` for `amount_xcr`, reserves `amount_xcr` against `committed_inventory_xcr`,
    /// creates a BOLT-11 invoice (`expiry_secs = htlc_timelock_secs + 300`), verifies the
    /// `>= 120s` asymmetric timelock margin, and locks `amount_xcr` on-chain to `taker_recipient`
    /// under `invoice.payment_hash` with `xcr_expiry = now_unix + htlc_timelock_secs`.
    #[allow(clippy::too_many_arguments)]
    pub fn initiate_ln_to_xcr_swap(
        &mut self,
        wallet_path: &WalletFile,
        taker_recipient: &str,
        amount_xcr: Amount,
        now_unix: u64,
        salt: [u8; 16],
        backend: &mut dyn LightningSwapBackend,
    ) -> io::Result<(SwapQuote, MakerLnInvoice, NodeRpcResponse)> {
        let quote = self
            .quote_ln_to_xcr(amount_xcr)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let invoice_expiry_secs = self
            .config
            .htlc_timelock_secs
            .checked_add(300)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timelock overflow"))?;
        let memo = format!("Credits Atomic Swap {} XCR", amount_xcr.to_decimal_string());
        let invoice = backend.create_hold_or_standard_invoice(
            quote.amount_sats,
            &memo,
            invoice_expiry_secs,
            now_unix,
        )?;

        let parsed = Bolt11Invoice::parse(&invoice.bolt11)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if parsed.payment_hash != invoice.payment_hash {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Lightning backend returned BOLT-11 invoice mismatching MakerLnInvoice.payment_hash",
            ));
        }
        let ln_deadline = parsed.timestamp_unix.saturating_add(parsed.expiry_secs);
        let xcr_expiry = now_unix
            .checked_add(self.config.htlc_timelock_secs)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "HTLC expiry overflow"))?;
        if ln_deadline < xcr_expiry.saturating_add(MIN_SWAP_CLAIM_MARGIN_SECS) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe asymmetric timelock: BOLT-11 expiry must exceed XCR HTLC expiry by >= 120s",
            ));
        }
        if let Some(pre) = &invoice.preimage {
            if !parsed.verify_preimage(pre) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SECURITY ALERT: MakerLnInvoice preimage does not match payment_hash",
                ));
            }
            if let Some(dir) = wallet_path.path().parent()
                && !dir.as_os_str().is_empty()
            {
                persist_swap_secret(
                    dir,
                    &StoredSwapSecret {
                        hashlock: invoice.payment_hash,
                        preimage: *pre,
                        created_unix: now_unix,
                        label: format!("ln_to_xcr:{}", amount_xcr.to_decimal_string()),
                    },
                );
            }
        }

        let new_committed = self
            .committed_inventory_xcr
            .checked_add(amount_xcr)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "inventory overflow"))?;
        if new_committed > self.config.max_total_inventory_xcr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "quote exceeds remaining swap-maker XCR inventory",
            ));
        }
        self.committed_inventory_xcr = new_committed;

        let lock_res = cli_htlc_lock(
            wallet_path,
            taker_recipient,
            amount_xcr,
            &invoice.payment_hash.to_hex(),
            xcr_expiry,
            salt,
            self.config.node_addr,
        );
        match lock_res {
            Ok(
                resp @ NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id,
                    ..
                },
            ) => {
                self.active_reservations.insert(
                    contract_id,
                    ActiveSwapReservation {
                        escrow_id: contract_id,
                        payment_hash: invoice.payment_hash,
                        amount_xcr,
                        expiry_unix: xcr_expiry,
                        created_unix: now_unix,
                    },
                );
                Ok((quote, invoice, resp))
            }
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            }) => {
                self.release_inventory(amount_xcr);
                Err(io::Error::other(format!("HTLC lock rejected: {message}")))
            }
            Ok(NodeRpcResponse::Error(e)) => {
                self.release_inventory(amount_xcr);
                Err(io::Error::other(e))
            }
            Ok(other) => {
                self.release_inventory(amount_xcr);
                Err(io::Error::other(format!(
                    "unexpected LockHtlc reply: {other:?}"
                )))
            }
            Err(e) => {
                self.release_inventory(amount_xcr);
                Err(e)
            }
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

enum ParsedHttpReq {
    Ok {
        method: String,
        target: String,
        body: String,
    },
    PayloadTooLarge,
    BadRequest(&'static str),
}

fn apply_remaining_read_timeout(stream: &TcpStream, deadline: Instant) -> io::Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP request read deadline exceeded",
        ));
    }
    stream.set_read_timeout(Some(remaining))
}

fn read_bounded_http_request(
    stream: &mut TcpStream,
    deadline: Instant,
) -> io::Result<ParsedHttpReq> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_SWAP_HTTP_HEADER_BYTES {
            return Ok(ParsedHttpReq::PayloadTooLarge);
        }
        apply_remaining_read_timeout(stream, deadline)?;
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(ParsedHttpReq::BadRequest("truncated HTTP request headers"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head_str = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => return Ok(ParsedHttpReq::BadRequest("non-UTF-8 HTTP headers")),
    };
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Ok(ParsedHttpReq::BadRequest("missing HTTP request line"));
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method_raw), Some(target_raw), Some(_version)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return Ok(ParsedHttpReq::BadRequest("malformed HTTP request line"));
    };
    let method = method_raw.to_owned();
    let target = target_raw.to_owned();

    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("transfer-encoding") {
                return Ok(ParsedHttpReq::BadRequest(
                    "Transfer-Encoding not supported; send Content-Length <= 8192",
                ));
            }
            if name.trim().eq_ignore_ascii_case("content-length") {
                if content_len.is_some() {
                    return Ok(ParsedHttpReq::BadRequest("duplicate Content-Length header"));
                }
                let trimmed = val.trim();
                if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    return Ok(ParsedHttpReq::BadRequest("invalid Content-Length"));
                }
                let Ok(parsed_len) = trimmed.parse::<usize>() else {
                    return Ok(ParsedHttpReq::BadRequest("invalid Content-Length"));
                };
                if parsed_len > MAX_SWAP_HTTP_BODY_BYTES {
                    // Drain up to 64 KiB into a stack scratch buffer (zero heap growth) so
                    // Winsock closes with a clean TCP FIN instead of RST after sending HTTP 413.
                    let body_start = header_end + 4;
                    let already_have = buf.len().saturating_sub(body_start);
                    let to_drain = parsed_len.saturating_sub(already_have).min(64 * 1024);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
                    let mut drained = 0usize;
                    while drained < to_drain {
                        let step = (to_drain - drained).min(chunk.len());
                        match stream.read(&mut chunk[..step]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => drained += n,
                        }
                    }
                    return Ok(ParsedHttpReq::PayloadTooLarge);
                }
                content_len = Some(parsed_len);
            }
        }
    }

    let content_len = content_len.unwrap_or(0);
    let body_start = header_end + 4;
    let already_have = buf.len().saturating_sub(body_start);
    if already_have > MAX_SWAP_HTTP_BODY_BYTES {
        return Ok(ParsedHttpReq::PayloadTooLarge);
    }
    while buf.len() - body_start < content_len {
        let remaining = content_len - (buf.len() - body_start);
        let to_read = remaining.min(chunk.len());
        apply_remaining_read_timeout(stream, deadline)?;
        let n = stream.read(&mut chunk[..to_read])?;
        if n == 0 {
            return Ok(ParsedHttpReq::BadRequest("truncated HTTP request body"));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body_slice = &buf[body_start..body_start + content_len];
    let Ok(body_str) = std::str::from_utf8(body_slice) else {
        return Ok(ParsedHttpReq::BadRequest("HTTP body must be valid UTF-8"));
    };

    Ok(ParsedHttpReq::Ok {
        method,
        target,
        body: body_str.to_owned(),
    })
}

fn write_json_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    json_body: &str,
) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == key {
            return Some(url_decode(v));
        }
    }
    None
}

fn format_quote_json(q: &SwapQuote, remaining_inventory: Amount) -> String {
    format!(
        "{{\"ok\":true,\"direction\":\"{}\",\"amount_xcr_bits\":{},\"amount_xcr\":\"{}\",\"amount_sats\":{},\"sats_per_xcr\":{},\"spread_bps\":{},\"htlc_timelock_secs\":{},\"min_bolt11_expiry_secs\":{},\"remaining_inventory_xcr_bits\":{}}}",
        q.direction.as_str(),
        q.amount_xcr.bits(),
        q.amount_xcr.to_decimal_string(),
        q.amount_sats,
        q.sats_per_xcr,
        q.spread_bps,
        q.htlc_timelock_secs,
        q.min_bolt11_expiry_secs,
        remaining_inventory.bits(),
    )
}

fn dispatch_swap_http_request(
    method: &str,
    target: &str,
    body: &str,
    wallet_path: &WalletFile,
    engine: &mut SwapMakerEngine,
    backend: &mut dyn LightningSwapBackend,
) -> (u16, &'static str, String) {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };

    match (method, path) {
        ("GET", "/quote") => {
            let dir = query_param(query, "dir").unwrap_or_default();
            let quote_res = match dir.as_str() {
                "xcr_to_ln" => match query_param(query, "sats").and_then(|v| v.parse::<u64>().ok())
                {
                    Some(sats) => engine.quote_xcr_to_ln(sats),
                    None => Err("missing or invalid `sats` query parameter"),
                },
                "ln_to_xcr" => {
                    let amt_opt = query_param(query, "xcr_bits")
                        .and_then(|v| v.parse::<u128>().ok())
                        .map(Amount::from_bits)
                        .or_else(|| query_param(query, "xcr").and_then(|v| parse_decimal_xcr(&v)));
                    match amt_opt {
                        Some(amt) => engine.quote_ln_to_xcr(amt),
                        None => Err("missing or invalid `xcr_bits` query parameter"),
                    }
                }
                _ => Err("`dir` must be `xcr_to_ln` or `ln_to_xcr`"),
            };
            match quote_res {
                Ok(q) => (
                    200,
                    "OK",
                    format_quote_json(&q, engine.remaining_inventory_xcr()),
                ),
                Err(msg) => (
                    400,
                    "Bad Request",
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(msg)),
                ),
            }
        }
        ("POST", "/settle-xcr-to-ln") => {
            let Some(escrow_hex) = json_string_field(body, "escrow_id") else {
                return (
                    400,
                    "Bad Request",
                    String::from("{\"ok\":false,\"error\":\"missing escrow_id string field\"}"),
                );
            };
            let Some(escrow_bytes) = decode_hex32_cli(&escrow_hex) else {
                return (
                    400,
                    "Bad Request",
                    String::from(
                        "{\"ok\":false,\"error\":\"escrow_id must be 64 hexadecimal characters\"}",
                    ),
                );
            };
            let Some(bolt11) = json_string_field(body, "bolt11") else {
                return (
                    400,
                    "Bad Request",
                    String::from("{\"ok\":false,\"error\":\"missing bolt11 string field\"}"),
                );
            };
            let escrow_id = Hash32::from_bytes(escrow_bytes);
            match engine.settle_xcr_to_ln_htlc(
                wallet_path,
                &escrow_id,
                &bolt11,
                current_unix_secs(),
                backend,
            ) {
                Ok(settled) => {
                    let json = format!(
                        "{{\"ok\":true,\"escrow_id\":\"{}\",\"payment_hash\":\"{}\",\"preimage\":\"{}\",\"paid_sats\":{},\"claimed_xcr_bits\":{},\"claimed_xcr\":\"{}\"}}",
                        settled.escrow_id.to_hex(),
                        settled.payment_hash.to_hex(),
                        hex_encode(&settled.preimage),
                        settled.paid_sats,
                        settled.claimed_xcr.bits(),
                        settled.claimed_xcr.to_decimal_string(),
                    );
                    (200, "OK", json)
                }
                Err(e) => {
                    let msg = e.to_string();
                    (
                        400,
                        "Bad Request",
                        format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&msg)),
                    )
                }
            }
        }
        _ => (
            404,
            "Not Found",
            String::from("{\"ok\":false,\"error\":\"route not found\"}"),
        ),
    }
}

struct SwapHttpWork {
    method: String,
    target: String,
    body: String,
    reply_tx: mpsc::SyncSender<(u16, &'static str, String)>,
}

struct WorkerSlotGuard<'a>(&'a AtomicUsize);

impl Drop for WorkerSlotGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_worker_slot(active: &AtomicUsize) -> Option<WorkerSlotGuard<'_>> {
    loop {
        let cur = active.load(Ordering::Acquire);
        if cur >= MAX_SWAP_HTTP_WORKERS {
            return None;
        }
        if active
            .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some(WorkerSlotGuard(active));
        }
    }
}

struct SwapHttpRateLimiter {
    entries: HashMap<IpAddr, (Instant, u32)>,
}

impl SwapHttpRateLimiter {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.entries.len() >= SWAP_HTTP_RATE_LIMIT_MAX_IPS {
            self.entries.retain(|_, (start, _)| {
                now.saturating_duration_since(*start) < SWAP_HTTP_RATE_LIMIT_WINDOW
            });
            if self.entries.len() >= SWAP_HTTP_RATE_LIMIT_MAX_IPS {
                let oldest = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (start, _))| *start)
                    .map(|(k, _)| *k);
                if let Some(k) = oldest {
                    self.entries.remove(&k);
                }
            }
        }
        let entry = self.entries.entry(ip).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= SWAP_HTTP_RATE_LIMIT_WINDOW {
            *entry = (now, 1);
            true
        } else if entry.1 < SWAP_HTTP_RATE_LIMIT_MAX_REQS_PER_IP {
            entry.1 += 1;
            true
        } else {
            false
        }
    }
}

fn handle_swap_http_worker(mut stream: TcpStream, work_tx: mpsc::Sender<SwapHttpWork>) {
    let deadline = Instant::now() + SWAP_HTTP_IO_TIMEOUT;
    if stream
        .set_write_timeout(Some(SWAP_HTTP_IO_TIMEOUT))
        .is_err()
    {
        return;
    }
    let parsed = match read_bounded_http_request(&mut stream, deadline) {
        Ok(p) => p,
        Err(_) => return,
    };
    match parsed {
        ParsedHttpReq::Ok {
            method,
            target,
            body,
        } => {
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            if work_tx
                .send(SwapHttpWork {
                    method,
                    target,
                    body,
                    reply_tx,
                })
                .is_err()
            {
                return;
            }
            if let Ok((status, reason, json)) = reply_rx.recv() {
                let _ = write_json_http_response(&mut stream, status, reason, &json);
            }
        }
        ParsedHttpReq::PayloadTooLarge => {
            let _ = write_json_http_response(
                &mut stream,
                413,
                "Payload Too Large",
                "{\"ok\":false,\"error\":\"request exceeded 8 KiB limit\"}",
            );
        }
        ParsedHttpReq::BadRequest(msg) => {
            let err_json = format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(msg));
            let _ = write_json_http_response(&mut stream, 400, "Bad Request", &err_json);
        }
    }
}

/// Serves swap-maker HTTP/1.1 JSON requests on an already-bound [`TcpListener`] until
/// `max_requests` have been handled (or indefinitely when `None`), returning the number of
/// processed connections.
///
/// Incoming TCP connections are read concurrently across a bounded worker pool (up to
/// [`MAX_SWAP_HTTP_WORKERS`] = `16` threads) with strict per-connection read/write deadlines and
/// per-IP rate limiting so a single slow TCP client can never stall quotes or settlements (`M4`).
pub fn serve_swap_maker_http_listener(
    listener: &TcpListener,
    wallet_path: &WalletFile,
    engine: &mut SwapMakerEngine,
    backend: &mut dyn LightningSwapBackend,
    max_requests: Option<usize>,
) -> io::Result<usize> {
    serve_swap_maker_http_listener_until(
        listener,
        wallet_path,
        engine,
        backend,
        max_requests,
        Arc::new(AtomicBool::new(false)),
    )
}

/// Gracefully interruptible variant of [`serve_swap_maker_http_listener`] (`[S5-M2]`):
/// polls `listener` in non-blocking mode so setting `shutdown` stops the server cleanly within
/// `~25ms` while periodically reconciling expired/claimed `LN -> XCR` HTLC inventory reservations.
pub fn serve_swap_maker_http_listener_until(
    listener: &TcpListener,
    wallet_path: &WalletFile,
    engine: &mut SwapMakerEngine,
    backend: &mut dyn LightningSwapBackend,
    max_requests: Option<usize>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<usize> {
    engine
        .config
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if max_requests == Some(0) || shutdown.load(Ordering::Acquire) {
        return Ok(0);
    }

    listener.set_nonblocking(true)?;
    let active_workers = AtomicUsize::new(0);
    let active_ref = &active_workers;
    let (work_tx, work_rx) = mpsc::channel::<SwapHttpWork>();
    let shutdown_accept = Arc::clone(&shutdown);

    let accept_res: io::Result<usize> = std::thread::scope(|scope| {
        let accept_handle = scope.spawn(move || -> io::Result<usize> {
            let mut limiter = SwapHttpRateLimiter::new();
            let mut handled = 0usize;
            while !shutdown_accept.load(Ordering::Acquire) {
                let mut stream = match listener.accept() {
                    Ok((s, _)) => {
                        let _ = s.set_nonblocking(false);
                        s
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(25));
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                handled += 1;
                let peer_ip = stream
                    .peer_addr()
                    .map(|sa| sa.ip())
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                if !limiter.allow(peer_ip, Instant::now()) {
                    let _ = stream.set_write_timeout(Some(SWAP_HTTP_REJECT_WRITE_TIMEOUT));
                    let _ = write_json_http_response(
                        &mut stream,
                        429,
                        "Too Many Requests",
                        "{\"ok\":false,\"error\":\"rate limit exceeded\"}",
                    );
                } else if let Some(slot) = try_acquire_worker_slot(active_ref) {
                    let tx = work_tx.clone();
                    scope.spawn(move || {
                        let _slot = slot;
                        handle_swap_http_worker(stream, tx);
                    });
                } else {
                    let _ = stream.set_write_timeout(Some(SWAP_HTTP_REJECT_WRITE_TIMEOUT));
                    let _ = write_json_http_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "{\"ok\":false,\"error\":\"swap responder busy; retry shortly\"}",
                    );
                }
                if max_requests.is_some_and(|limit| handled >= limit) {
                    break;
                }
            }
            drop(work_tx);
            Ok(handled)
        });

        let mut last_reconcile = Instant::now();
        loop {
            match work_rx.recv_timeout(Duration::from_millis(50)) {
                Ok(work) => {
                    if engine.active_reservation_count() > 0
                        && last_reconcile.elapsed() >= Duration::from_secs(1)
                    {
                        let _ = engine.reconcile_active_swaps(current_unix_secs());
                        last_reconcile = Instant::now();
                    }
                    let reply = dispatch_swap_http_request(
                        &work.method,
                        &work.target,
                        &work.body,
                        wallet_path,
                        engine,
                        backend,
                    );
                    let _ = work.reply_tx.send(reply);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if engine.active_reservation_count() > 0
                        && last_reconcile.elapsed() >= Duration::from_secs(1)
                    {
                        let _ = engine.reconcile_active_swaps(current_unix_secs());
                        last_reconcile = Instant::now();
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        accept_handle
            .join()
            .unwrap_or_else(|e| std::panic::resume_unwind(e))
    });
    let _ = listener.set_nonblocking(false);

    accept_res
}

/// Binds `bind_addr` and runs the gracefully interruptible HTTP/1.1 JSON swap-maker responder
/// until `shutdown` is set or `max_requests` is reached (`[S5-M2]`).
pub fn run_swap_maker_http_with_shutdown(
    bind_addr: SocketAddr,
    wallet_path: &WalletFile,
    engine: &mut SwapMakerEngine,
    backend: &mut dyn LightningSwapBackend,
    max_requests: Option<usize>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<SocketAddr> {
    engine
        .config
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let listener = TcpListener::bind(bind_addr)?;
    let local_addr = listener.local_addr()?;
    serve_swap_maker_http_listener_until(
        &listener,
        wallet_path,
        engine,
        backend,
        max_requests,
        shutdown,
    )?;
    Ok(local_addr)
}

/// Binds `bind_addr` and runs the lightweight HTTP/1.1 JSON swap-maker responder supporting
/// `GET /quote?dir=xcr_to_ln&sats=...`, `GET /quote?dir=ln_to_xcr&xcr_bits=...`, and
/// `POST /settle-xcr-to-ln` (`escrow_id`, `bolt11`) with a strict `8 KiB` body cap and read/write
/// timeouts. Returns the bound [`SocketAddr`].
pub fn run_swap_maker_http_once_or_loop(
    bind_addr: SocketAddr,
    wallet_path: &WalletFile,
    engine: &mut SwapMakerEngine,
    backend: &mut dyn LightningSwapBackend,
    max_requests: Option<usize>,
) -> io::Result<SocketAddr> {
    engine
        .config
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let listener = TcpListener::bind(bind_addr)?;
    let local_addr = listener.local_addr()?;
    serve_swap_maker_http_listener(&listener, wallet_path, engine, backend, max_requests)?;
    Ok(local_addr)
}

/// Alias for [`run_swap_maker_http_once_or_loop`].
pub fn run_swap_maker_responder(
    bind_addr: SocketAddr,
    wallet_path: &WalletFile,
    engine: &mut SwapMakerEngine,
    backend: &mut dyn LightningSwapBackend,
    max_requests: Option<usize>,
) -> io::Result<SocketAddr> {
    run_swap_maker_http_once_or_loop(bind_addr, wallet_path, engine, backend, max_requests)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_file::{load_wallet_seed, save_wallet_seed};
    use std::fs;
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_sdk::http_client::http_request;

    fn base64_encode_32(bytes: &[u8; 32]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(44);
        let mut i = 0;
        while i + 3 <= 32 {
            let n =
                ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push(TABLE[(n & 0x3f) as usize] as char);
            i += 3;
        }
        // Remaining 2 bytes (bytes[30], bytes[31]):
        let n = ((bytes[30] as u32) << 16) | ((bytes[31] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
        out
    }

    #[test]
    fn quote_spread_math_and_inventory_caps_are_enforced() {
        let cfg = SwapMakerConfig {
            max_per_swap_xcr: Amount::from_credits(250).unwrap(),
            max_total_inventory_xcr: Amount::from_credits(400).unwrap(),
            min_spread_bps: 50, // 0.50%
            sats_per_xcr: 1_000,
            htlc_timelock_secs: 900,
            node_addr: "127.0.0.1:9400".parse().unwrap(),
        };
        let mut engine = SwapMakerEngine::new(cfg);

        // 100,000 sats @ 1,000 sats/XCR = 100 XCR mid; +50 bps => 100.5 XCR
        let q1 = engine.quote_xcr_to_ln(100_000).unwrap();
        assert_eq!(q1.direction, SwapDirection::XcrToLn);
        assert_eq!(
            q1.amount_xcr,
            Amount::from_bits(100 * BITS_PER_CREDIT + BITS_PER_CREDIT / 2)
        );
        assert_eq!(q1.amount_sats, 100_000);
        assert_eq!(q1.min_bolt11_expiry_secs, 1_020);

        // 100.000000 XCR @ 1,000 sats/XCR = 100,000 sats mid; +50 bps => 100,500 sats
        let q2 = engine
            .quote_ln_to_xcr(Amount::from_credits(100).unwrap())
            .unwrap();
        assert_eq!(q2.direction, SwapDirection::LnToXcr);
        assert_eq!(q2.amount_sats, 100_500);

        // Per-swap cap (250 XCR) rejects 260,000 sats (261.3 XCR) and 251 XCR:
        assert_eq!(
            engine.quote_xcr_to_ln(260_000),
            Err("quote exceeds max_per_swap_xcr limit")
        );
        assert_eq!(
            engine.quote_ln_to_xcr(Amount::from_credits(251).unwrap()),
            Err("quote exceeds max_per_swap_xcr limit")
        );

        // Reserve 220 XCR of 400 XCR inventory -> remaining = 180 XCR -> 200 XCR quote is rejected:
        engine.committed_inventory_xcr = Amount::from_credits(220).unwrap();
        assert_eq!(
            engine.remaining_inventory_xcr(),
            Amount::from_credits(180).unwrap()
        );
        assert_eq!(
            engine.quote_ln_to_xcr(Amount::from_credits(200).unwrap()),
            Err("quote exceeds remaining swap-maker XCR inventory")
        );
        assert_eq!(
            engine.quote_xcr_to_ln(190_000),
            Err("quote exceeds remaining swap-maker XCR inventory")
        );
        assert!(
            engine
                .quote_ln_to_xcr(Amount::from_credits(180).unwrap())
                .is_ok()
        );

        // Spread above 2500 bps is rejected:
        let mut bad_cfg = engine.config.clone();
        bad_cfg.min_spread_bps = 2_501;
        assert!(
            SwapMakerEngine::new(bad_cfg)
                .quote_xcr_to_ln(1_000)
                .is_err()
        );
    }

    #[test]
    fn unsafe_htlc_timelock_is_rejected_before_paying_lightning_invoice() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_swap_timelock_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("maker.wallet"));
        let seed = xcr_sdk::new_master_seed();
        save_wallet_seed(&wallet, &seed).unwrap();
        let maker_net_seed = load_wallet_seed(&wallet).unwrap();
        let maker_addr = xcr_sdk::account_keypair(&maker_net_seed).address();

        let now_unix = 1_800_000_000u64;
        let mut ln_backend = LoopbackSelfCustodyLnBackend::new([0x31; 32]);
        let (bolt11, _preimage, payment_hash) = ln_backend
            .issue_simulated_taker_invoice(50_000, "swap 50k sats", 1_800, now_unix)
            .unwrap();

        let escrow_id = Hash32([0xaa; 32]);
        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7715_0001,
            Duration::from_secs(3),
        )
        .unwrap();
        let node_addr = ep.local_addr();

        // HTLC expires in only 90 seconds (< 120s minimum margin!):
        let server = std::thread::spawn(move || {
            let (src, pkt) = ep.recv_packet().unwrap();
            let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
            let resp = match req {
                NodeRpcRequest::GetHtlcById { escrow_id: id } => {
                    assert_eq!(id, escrow_id);
                    NodeRpcResponse::HtlcList {
                        escrows: vec![(
                            escrow_id,
                            xcr_primitives::Address::from_bytes([0x12; 32]),
                            maker_addr,
                            Amount::from_credits(51).unwrap(),
                            payment_hash,
                            now_unix + 90, // UNSAFE: < now_unix + 120
                            HtlcView::OPEN,
                            None,
                        )],
                    }
                }
                other => panic!("unexpected RPC request: {other:?}"),
            };
            ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                .unwrap();
        });

        let mut engine = SwapMakerEngine::new(SwapMakerConfig {
            node_addr,
            sats_per_xcr: 1_000,
            min_spread_bps: 50,
            ..SwapMakerConfig::default()
        });
        let err = engine
            .settle_xcr_to_ln_htlc(&wallet, &escrow_id, &bolt11, now_unix, &mut ln_backend)
            .unwrap_err();
        assert!(
            err.to_string().contains("120s"),
            "expected unsafe timelock rejection, got: {err}"
        );

        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lnd_rest_backend_rejects_forged_preimage_and_settles_valid_atomic_swap() {
        let now_unix = 1_800_050_000u64;
        let (real_preimage, payment_hash) = generate_htlc_secret(&[0x88; 32]);
        let bolt11 = Bolt11Invoice::encode_with_sig(
            "lnbc",
            Some(25_000),
            now_unix,
            &payment_hash,
            "25k sats swap",
            1_800,
            &[0x55; 65],
        )
        .unwrap();

        // 1. Compromised LND REST proxy returning a wrong 32-byte Base64 payment_preimage:
        let bad_lnd_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let bad_lnd_addr = bad_lnd_listener.local_addr().unwrap();
        let bad_lnd_thread = std::thread::spawn(move || {
            let (mut stream, _) = bad_lnd_listener.accept().unwrap();
            let mut req_buf = [0u8; 2048];
            let n = stream.read(&mut req_buf).unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req_text.contains("POST /v1/channels/transactions"));
            assert!(req_text.contains("Grpc-Metadata-macaroon: deadbeef0102"));
            let wrong_b64 = base64_encode_32(&[0xfe; 32]);
            let body = format!("{{\"payment_error\":\"\",\"payment_preimage\":\"{wrong_b64}\"}}");
            write_json_http_response(&mut stream, 200, "OK", &body).unwrap();
        });

        let mut bad_lnd = LndRestBackend::new(
            bad_lnd_addr.to_string(),
            "deadbeef0102",
            Duration::from_secs(3),
        )
        .unwrap();
        let pre_err = bad_lnd.pay_bolt11_invoice(&bolt11, 25).unwrap_err();
        assert_eq!(pre_err.kind(), io::ErrorKind::InvalidData);
        assert!(pre_err.to_string().contains("SECURITY ALERT"));
        bad_lnd_thread.join().unwrap();

        // 2. Honest LND REST server + mock Credits UDP node -> end-to-end settle_xcr_to_ln_htlc:
        let dir = std::env::temp_dir().join(format!(
            "xcr_swap_settle_ok_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("maker.wallet"));
        save_wallet_seed(&wallet, &xcr_sdk::new_master_seed()).unwrap();
        let maker_addr = xcr_sdk::account_keypair(&load_wallet_seed(&wallet).unwrap()).address();

        let good_lnd_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let good_lnd_addr = good_lnd_listener.local_addr().unwrap();
        let good_b64 = base64_encode_32(&real_preimage);
        let good_lnd_thread = std::thread::spawn(move || {
            let (mut stream, _) = good_lnd_listener.accept().unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf).unwrap();
            let body = format!("{{\"payment_error\":\"\",\"payment_preimage\":\"{good_b64}\"}}");
            write_json_http_response(&mut stream, 200, "OK", &body).unwrap();
        });

        let escrow_id = Hash32([0x7c; 32]);
        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7715_0002,
            Duration::from_secs(3),
        )
        .unwrap();
        let node_addr = ep.local_addr();
        let node_thread = std::thread::spawn(move || {
            for step in 0..2 {
                let (src, pkt) = ep.recv_packet().unwrap();
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                let resp = match (step, req) {
                    (0, NodeRpcRequest::GetHtlcById { escrow_id: id }) => {
                        assert_eq!(id, escrow_id);
                        NodeRpcResponse::HtlcList {
                            escrows: vec![(
                                escrow_id,
                                xcr_primitives::Address::from_bytes([0x33; 32]),
                                maker_addr,
                                Amount::from_bits(25 * BITS_PER_CREDIT + BITS_PER_CREDIT / 8), // 25.125 XCR == 25k sats @ 1000 + 50 bps
                                payment_hash,
                                now_unix + 600, // >= now_unix + 120
                                HtlcView::OPEN,
                                None,
                            )],
                        }
                    }
                    (
                        1,
                        NodeRpcRequest::ClaimHtlc {
                            escrow_id: id,
                            preimage,
                        },
                    ) => {
                        assert_eq!(id, escrow_id);
                        assert_eq!(preimage, real_preimage);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: escrow_id,
                            amount: Amount::from_bits(25 * BITS_PER_CREDIT + BITS_PER_CREDIT / 8),
                            new_state_root: Hash32([0x91; 32]),
                            message: String::from("claimed HTLC"),
                        }
                    }
                    other => panic!("unexpected RPC step/request: {other:?}"),
                };
                ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .unwrap();
            }
        });

        let mut good_lnd = LndRestBackend::new(
            good_lnd_addr.to_string(),
            "cafebabe",
            Duration::from_secs(3),
        )
        .unwrap();
        let mut engine = SwapMakerEngine::new(SwapMakerConfig {
            node_addr,
            sats_per_xcr: 1_000,
            min_spread_bps: 50,
            ..SwapMakerConfig::default()
        });
        let settlement = engine
            .settle_xcr_to_ln_htlc(&wallet, &escrow_id, &bolt11, now_unix, &mut good_lnd)
            .unwrap();
        assert_eq!(settlement.preimage, real_preimage);
        assert_eq!(settlement.paid_sats, 25_000);
        assert_eq!(
            settlement.claimed_xcr,
            Amount::from_bits(25 * BITS_PER_CREDIT + BITS_PER_CREDIT / 8)
        );

        good_lnd_thread.join().unwrap();
        node_thread.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_rfq_quote_endpoints_and_8kib_body_cap() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_swap_http_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("maker.wallet"));
        save_wallet_seed(&wallet, &xcr_sdk::new_master_seed()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let wallet_bg = wallet.clone();

        let server = std::thread::spawn(move || {
            let mut engine = SwapMakerEngine::new(SwapMakerConfig {
                max_per_swap_xcr: Amount::from_credits(250).unwrap(),
                max_total_inventory_xcr: Amount::from_credits(2_000).unwrap(),
                min_spread_bps: 50,
                sats_per_xcr: 1_000,
                htlc_timelock_secs: 900,
                node_addr: "127.0.0.1:9400".parse().unwrap(),
            });
            let mut backend = LoopbackSelfCustodyLnBackend::new([0x77; 32]);
            serve_swap_maker_http_listener(
                &listener,
                &wallet_bg,
                &mut engine,
                &mut backend,
                Some(3),
            )
            .unwrap()
        });

        // 1. GET /quote?dir=xcr_to_ln&sats=100000 -> 100.500000000000 XCR
        let (st1, body1) = http_request(
            "GET",
            &format!("http://{addr}/quote?dir=xcr_to_ln&sats=100000"),
            None,
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(st1, 200);
        assert_eq!(json_bool_field(&body1, "ok"), Some(true));
        assert_eq!(
            json_string_field(&body1, "amount_xcr").as_deref(),
            Some("100.500000000000")
        );

        // 2. GET /quote?dir=ln_to_xcr&xcr_bits=50*BITS_PER_CREDIT -> 50,250 sats
        let fifty_xcr_bits = 50 * BITS_PER_CREDIT;
        let (st2, body2) = http_request(
            "GET",
            &format!("http://{addr}/quote?dir=ln_to_xcr&xcr_bits={fifty_xcr_bits}"),
            None,
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(st2, 200);
        assert!(body2.contains("\"amount_sats\":50250"), "{body2}");

        // 3. POST /settle-xcr-to-ln exceeding 8 KiB body cap -> 413 Payload Too Large
        let oversized = "x".repeat(MAX_SWAP_HTTP_BODY_BYTES + 128);
        let (st3, body3) = http_request(
            "POST",
            &format!("http://{addr}/settle-xcr-to-ln"),
            Some(&oversized),
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(st3, 413);
        assert_eq!(json_bool_field(&body3, "ok"), Some(false));

        assert_eq!(server.join().unwrap(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn initiate_ln_to_xcr_reserves_inventory_and_rejects_short_invoice_expiry() {
        struct ShortExpiryLnBackend;
        impl LightningSwapBackend for ShortExpiryLnBackend {
            fn create_hold_or_standard_invoice(
                &mut self,
                amount_sats: u64,
                memo: &str,
                _expiry_secs: u64,
                now_unix: u64,
            ) -> io::Result<MakerLnInvoice> {
                let (_pre, hashlock) = generate_htlc_secret(&[0x44; 32]);
                // Returns a BOLT-11 invoice expiring in only 950s (< 900s + 120s = 1020s required!):
                let bolt11 = Bolt11Invoice::encode_with_sig(
                    "lnbc",
                    Some(amount_sats),
                    now_unix,
                    &hashlock,
                    memo,
                    950,
                    &[0x11; 65],
                )
                .unwrap();
                Ok(MakerLnInvoice {
                    bolt11,
                    payment_hash: hashlock,
                    preimage: None,
                })
            }
            fn check_invoice_settled_preimage(
                &mut self,
                _payment_hash: &Hash32,
            ) -> io::Result<Option<[u8; 32]>> {
                Ok(None)
            }
            fn pay_bolt11_invoice(
                &mut self,
                _bolt11: &str,
                _max_fee_sats: u64,
            ) -> io::Result<[u8; 32]> {
                Err(io::Error::other("unused"))
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "xcr_swap_init_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("maker.wallet"));
        save_wallet_seed(&wallet, &xcr_sdk::new_master_seed()).unwrap();
        let taker_addr = xcr_primitives::Address::from_bytes([0x59; 32]);
        let taker_payable = xcr_crypto::format_payable_address(&taker_addr);

        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7715_0003,
            Duration::from_secs(3),
        )
        .unwrap();
        let node_addr = ep.local_addr();

        let mut engine = SwapMakerEngine::new(SwapMakerConfig {
            node_addr,
            sats_per_xcr: 1_000,
            min_spread_bps: 50,
            htlc_timelock_secs: 900,
            max_per_swap_xcr: Amount::from_credits(250).unwrap(),
            max_total_inventory_xcr: Amount::from_credits(300).unwrap(),
        });

        // 1. Short BOLT-11 expiry (< htlc_timelock_secs + 120s) is rejected BEFORE any RPC call:
        let err = engine
            .initiate_ln_to_xcr_swap(
                &wallet,
                &taker_payable,
                Amount::from_credits(100).unwrap(),
                1_800_100_000,
                [0x12; 16],
                &mut ShortExpiryLnBackend,
            )
            .unwrap_err();
        assert!(err.to_string().contains("120s"), "{err}");
        assert_eq!(engine.committed_inventory_xcr(), Amount::ZERO);

        // 2. Valid LoopbackSelfCustodyLnBackend locks XCR HTLC and reserves 100 XCR inventory:
        let node_thread = std::thread::spawn(move || {
            let (src, pkt) = ep.recv_packet().unwrap();
            let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
            let resp = match req {
                NodeRpcRequest::LockHtlc {
                    escrow_id,
                    recipient,
                    amount,
                    expiry_unix,
                    ..
                } => {
                    assert_eq!(recipient, taker_addr);
                    assert_eq!(amount, Amount::from_credits(100).unwrap());
                    assert_eq!(expiry_unix, 1_800_100_900);
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: escrow_id,
                        amount,
                        new_state_root: Hash32([0x45; 32]),
                        message: String::from("locked"),
                    }
                }
                other => panic!("unexpected RPC: {other:?}"),
            };
            ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                .unwrap();
        });

        let mut loopback = LoopbackSelfCustodyLnBackend::new([0x92; 32]);
        let (quote, inv, _resp) = engine
            .initiate_ln_to_xcr_swap(
                &wallet,
                &taker_payable,
                Amount::from_credits(100).unwrap(),
                1_800_100_000,
                [0x12; 16],
                &mut loopback,
            )
            .unwrap();
        assert_eq!(quote.amount_sats, 100_500);
        assert_eq!(
            engine.committed_inventory_xcr(),
            Amount::from_credits(100).unwrap()
        );
        assert_eq!(
            engine.remaining_inventory_xcr(),
            Amount::from_credits(200).unwrap()
        );
        let parsed_inv = Bolt11Invoice::parse(&inv.bolt11).unwrap();
        assert_eq!(parsed_inv.expiry_secs, 1_200); // 900 + 300 >= 900 + 120

        node_thread.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn swap_http_hardening_rejects_duplicate_content_length_parses_flag_params_and_is_non_blocking()
    {
        // 1. query_param skips valueless flags instead of aborting early (M4):
        assert_eq!(
            query_param("debug&dir=xcr_to_ln&sats=100000", "dir").as_deref(),
            Some("xcr_to_ln")
        );
        assert_eq!(
            query_param("flag1&flag2&sats=42000", "sats").as_deref(),
            Some("42000")
        );

        // 2. LndRestBackend rejects non-loopback cleartext HTTP endpoints (H10):
        let remote_err = LndRestBackend::new(
            "http://lnd.example:8080",
            "deadbeef",
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(remote_err.kind(), io::ErrorKind::PermissionDenied);

        let dir = std::env::temp_dir().join(format!(
            "xcr_swap_m4_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("maker.wallet"));
        save_wallet_seed(&wallet, &xcr_sdk::new_master_seed()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let wallet_bg = wallet.clone();

        let server = std::thread::spawn(move || {
            let mut engine = SwapMakerEngine::new(SwapMakerConfig {
                max_per_swap_xcr: Amount::from_credits(250).unwrap(),
                max_total_inventory_xcr: Amount::from_credits(2_000).unwrap(),
                min_spread_bps: 50,
                sats_per_xcr: 1_000,
                htlc_timelock_secs: 900,
                node_addr: "127.0.0.1:9400".parse().unwrap(),
            });
            let mut backend = LoopbackSelfCustodyLnBackend::new([0x78; 32]);
            serve_swap_maker_http_listener(
                &listener,
                &wallet_bg,
                &mut engine,
                &mut backend,
                Some(3),
            )
            .unwrap()
        });

        // 3. Duplicate Content-Length header MUST be rejected with 400 Bad Request (M4):
        let mut dup_stream = TcpStream::connect(addr).unwrap();
        dup_stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        dup_stream
            .write_all(
                b"POST /settle-xcr-to-ln HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            )
            .unwrap();
        let mut dup_resp = String::new();
        dup_stream.read_to_string(&mut dup_resp).unwrap();
        assert!(
            dup_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 Bad Request for duplicate Content-Length, got: {dup_resp}"
        );
        assert!(
            dup_resp.contains("duplicate Content-Length"),
            "unexpected duplicate Content-Length response: {dup_resp}"
        );

        // 4. Slow TCP client holding a socket open MUST NOT block a concurrent GET /quote (M4):
        let slow_client = TcpStream::connect(addr).unwrap();
        let started = Instant::now();
        let (st, body) = http_request(
            "GET",
            &format!("http://{addr}/quote?verbose&dir=xcr_to_ln&sats=100000"),
            None,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert_eq!(json_bool_field(&body, "ok"), Some(true));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "slow TCP client blocked concurrent /quote request ({:?})",
            started.elapsed()
        );
        drop(slow_client);

        assert_eq!(server.join().unwrap(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn swap_maker_reconciles_inventory_gracefully_stops_http_and_supports_year_2106_cltv() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_swap_maker_m2_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("maker.wallet"));
        let seed = [0x81; 32];
        save_wallet_seed(&wallet, &seed).unwrap();
        let taker_addr = xcr_sdk::account_keypair(&[0x82; 32]).address();
        let taker_str = xcr_crypto::format_payable_address(&taker_addr);

        let escrow_1 = Hash32::from_bytes([0xe1; 32]);
        let escrow_2 = Hash32::from_bytes([0xe2; 32]);
        let lock_count = Arc::new(AtomicUsize::new(0));
        let refunded_e2 = Arc::new(AtomicBool::new(false));
        let stop_node = Arc::new(AtomicBool::new(false));
        let mut ep = DatagramEndpoint::bind_loopback(0xc602, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let lc = Arc::clone(&lock_count);
        let re2 = Arc::clone(&refunded_e2);
        let sn = Arc::clone(&stop_node);
        let node_srv = std::thread::spawn(move || {
            while !sn.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::LockHtlc { amount, .. } => {
                        let idx = lc.fetch_add(1, Ordering::Relaxed);
                        let id = if idx == 0 { escrow_1 } else { escrow_2 };
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: id,
                            amount,
                            new_state_root: Hash32::ZERO,
                            message: "locked".into(),
                        }
                    }
                    NodeRpcRequest::GetHtlcById { escrow_id } => {
                        let status = if escrow_id == escrow_1 {
                            HtlcView::CLAIMED
                        } else if re2.load(Ordering::Relaxed) {
                            HtlcView::REFUNDED
                        } else {
                            HtlcView::OPEN
                        };
                        NodeRpcResponse::HtlcList {
                            escrows: vec![(
                                escrow_id,
                                taker_addr,
                                taker_addr,
                                Amount::from_credits(100).unwrap(),
                                Hash32::from_bytes([0x55; 32]),
                                1_800_000_900,
                                status,
                                None,
                            )],
                        }
                    }
                    NodeRpcRequest::RefundHtlc { escrow_id, .. } => {
                        assert_eq!(escrow_id, escrow_2);
                        re2.store(true, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: escrow_id,
                            amount: Amount::from_credits(100).unwrap(),
                            new_state_root: Hash32::ZERO,
                            message: "refunded".into(),
                        }
                    }
                    other => panic!("unexpected swap-maker RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let mut engine = SwapMakerEngine::new(SwapMakerConfig {
            max_per_swap_xcr: Amount::from_credits(200).unwrap(),
            max_total_inventory_xcr: Amount::from_credits(250).unwrap(),
            min_spread_bps: 50,
            sats_per_xcr: 1_000,
            htlc_timelock_secs: 900,
            node_addr,
        });
        let mut backend = LoopbackSelfCustodyLnBackend::new([0x99; 32]);
        let now = 1_800_000_000u64;

        // Lock 2 swaps of 100 XCR each -> 200 XCR committed (only 50 XCR remaining!).
        let _ = engine
            .initiate_ln_to_xcr_swap(
                &wallet,
                &taker_str,
                Amount::from_credits(100).unwrap(),
                now,
                [1; 16],
                &mut backend,
            )
            .unwrap();
        let _ = engine
            .initiate_ln_to_xcr_swap(
                &wallet,
                &taker_str,
                Amount::from_credits(100).unwrap(),
                now,
                [2; 16],
                &mut backend,
            )
            .unwrap();
        assert_eq!(
            engine.committed_inventory_xcr(),
            Amount::from_credits(200).unwrap()
        );
        assert_eq!(engine.active_reservation_count(), 2);

        // Reconcile past expiry: escrow_1 (CLAIMED) + escrow_2 (expired -> auto-refunded) BOTH
        // release their reserved inventory -> committed returns to 0!
        let rep = engine.reconcile_active_swaps(now + 1_000).unwrap();
        assert_eq!(rep.released_claimed, 1);
        assert_eq!(rep.refunded_expired, 1);
        assert_eq!(rep.released_xcr, Amount::from_credits(200).unwrap());
        assert_eq!(engine.committed_inventory_xcr(), Amount::ZERO);
        assert_eq!(engine.active_reservation_count(), 0);
        stop_node.store(true, Ordering::Relaxed);
        node_srv.join().unwrap();

        // 2. Gracefully interruptible HTTP server stops promptly on `shutdown.store(true)`!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let wallet_bg = wallet.clone();
        let server = std::thread::spawn(move || {
            let mut eng = SwapMakerEngine::new(SwapMakerConfig::default());
            let mut ln = LoopbackSelfCustodyLnBackend::new([0x33; 32]);
            serve_swap_maker_http_listener_until(
                &listener,
                &wallet_bg,
                &mut eng,
                &mut ln,
                None,
                shutdown_bg,
            )
            .unwrap()
        });
        std::thread::sleep(Duration::from_millis(60));
        let stop_started = Instant::now();
        shutdown.store(true, Ordering::Release);
        let handled = server.join().unwrap();
        assert_eq!(handled, 0);
        assert!(
            stop_started.elapsed() < Duration::from_secs(2),
            "HTTP swap maker took too long to stop gracefully"
        );

        // 3. Year-2106+ BTC P2WSH CLTV (`5_000_000_000u64 > u32::MAX`) + ntime unwrap!
        let hl_hex = hex_encode(&[0xaa; 32]);
        let mut claim33 = [0x11; 33];
        claim33[0] = 0x02;
        let mut refund33 = [0x22; 33];
        refund33[0] = 0x03;
        let (script_hex, addr_bc1) = cli_build_btc_p2wsh_swap_address_u64(
            true,
            &hl_hex,
            &hex_encode(&claim33),
            &hex_encode(&refund33),
            5_000_000_000u64,
        )
        .expect("Year-2128 BIP-65 5-byte CLTV P2WSH must succeed");
        assert!(addr_bc1.starts_with("bc1q"));
        assert!(!script_hex.is_empty());
        assert_eq!(
            btc_cltv_locktime_to_unix_u64((5_000_000_000u64 & 0xffff_ffff) as u32, 5_000_000_100),
            5_000_000_000u64
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
