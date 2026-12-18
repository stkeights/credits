// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits

//! Headless merchant/agent wallet state, two-slot keystore lock/unlock, stealth payment sweeping,
//! and metered stream income recording.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{fs, io};

use xcr_consensus::NetworkProfile;
use xcr_crypto::{
    StealthMetaAddress, StealthOutput, ct_eq_slice, domain_hash, open_stealth_memo, zeroize_bytes,
};
use xcr_http_kit::{UnlockRateLimiter, json_escape, percent_decode, query_param};
use xcr_http402::{
    Http402Gate, PaidProxyConfig, ScopedAgentAccount, ScopedAgentPolicy, StreamChallenge,
    StreamHub, StreamOpenRequest, StreamResource, VoucherError, now_unix as stream_now_unix,
};
use xcr_merchant_pos::outbox::WebhookOutbox;
use xcr_merchant_pos::{
    CLAIM_FEE_KIND, CheckoutIndex, CheckoutIntent, Invoices, PaymentEvent, ReceiptDesk,
    checkout_answer, reference_of,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, StealthOutputRecordV2, rpc_call};
use xcr_primitives::{Address, Amount, DEFAULT_ACCOUNT_DAILY_LIMIT, EpochId, Hash32};
use xcr_sdk::{
    EncryptedActivityLog, KeystoreError, PLAIN_WALLET_MAGIC, UnlockedSeed, ZeroizingSeed,
    is_encrypted_wallet_bytes, is_paired_wallet_bytes, open_and_pair, open_any_wallet,
    parse_decimal_xcr, reseal_slot, seal_paired_wallet,
};
use xcr_wallet::duress_pin::{read_wallet_file, unlock_and_pair, write_wallet_file};
use xcr_wallet::open_wallet_file;

pub const LIVE_RPC_TIMEOUT: Duration = Duration::from_secs(8);
pub const STEALTH_SWEEP_DEBOUNCE: Duration = Duration::from_millis(1_000);
pub const STEALTH_SWEEP_RETRY: Duration = Duration::from_secs(15);

/// Headless merchant POS, HTTP 402, metered stream, and MCP agent state.
pub struct HeadlessGateway {
    pub wallet_path: PathBuf,
    pub unlocked_seed: Option<UnlockedSeed>,
    pub encrypted_on_disk: bool,
    pub account_addr: Option<Address>,
    pub stealth_meta: Option<StealthMetaAddress>,
    pub published_short_code: Option<String>,
    pub last_publish_attempt: Option<Instant>,
    pub node_addr: SocketAddr,
    pub network_label: String,
    pub network: NetworkProfile,
    pub scanned_non_mine: HashSet<Address>,
    pub last_stealth_sweep: Option<Instant>,
    pub last_sweep_failed: bool,
    pub webhook: Option<WebhookOutbox>,
    pub webhook_secret: String,
    pub unlock_limiter: UnlockRateLimiter,
    pub invoices: Invoices,
    pub index: CheckoutIndex,
    pub sweep_wanted: bool,
    pub http402_prices: Vec<(String, Amount)>,
    pub http402_gate: Option<Http402Gate>,
    pub agent_account: ScopedAgentAccount,
    pub stream_resources: Vec<StreamResource>,
    pub stream_hub: Option<Arc<StreamHub>>,
    pub paid_proxy: Option<PaidProxyConfig>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn body_string_param(body: &str, key: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        xcr_sdk::http_client::json_string_field(trimmed, key)
    } else {
        query_param(trimmed, key).map(percent_decode)
    }
}

pub fn request_host(raw_http: &str) -> Option<String> {
    let head = raw_http.split("\r\n\r\n").next()?;
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        let v = v.trim();
        (k.trim().eq_ignore_ascii_case("host")
            && !v.is_empty()
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b)))
        .then(|| v.to_owned())
    })
}

/// Parses `?amount=<decimal XCR>` or `?chips=<u64>` from a query string, falling back to
/// `default_chips` only when neither parameter is present. Returns `None` on malformed input or
/// arithmetic overflow so callers fail closed with `400 Bad Request` instead of silently charging
/// `Amount::ZERO`.
pub fn parse_amount_or_chips(query: &str, default_chips: u64) -> Option<Amount> {
    if let Some(amt_str) = query_param(query, "amount") {
        let dec = percent_decode(amt_str);
        return parse_decimal_xcr(&dec);
    }
    if let Some(chips_str) = query_param(query, "chips") {
        let chips = chips_str.parse::<u64>().ok()?;
        return Amount::from_chips(chips);
    }
    Amount::from_chips(default_chips)
}

fn open_wallet_on_disk(
    path: &Path,
    raw: &[u8],
    password: Option<&str>,
) -> io::Result<ZeroizingSeed> {
    match password {
        Some(pw) if is_encrypted_wallet_bytes(raw) => unlock_and_pair(path, pw).map(|o| o.seed),
        _ => open_wallet_file(path).map(|o| o.seed),
    }
}

fn write_plain_seed_file(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&PLAIN_WALLET_MAGIC);
    out.extend_from_slice(seed);
    let written = write_wallet_file(path, &out);
    zeroize_bytes(&mut out);
    written
}

fn seal_wallet(seed: &[u8; 32], passphrase: &str) -> io::Result<Vec<u8>> {
    seal_paired_wallet(seed, passphrase)
        .map(|file| file.to_vec())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

impl Drop for HeadlessGateway {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.webhook_secret).into_bytes();
        zeroize_bytes(&mut bytes);
    }
}

impl HeadlessGateway {
    /// Scrubs all unlocked signing material, active payment gates, stream hubs, public receive
    /// addresses, and background receipt worker seed from RAM so every signing / 402 / MCP
    /// endpoint fails closed (`503 Service Unavailable`) until explicitly unlocked again.
    pub fn lock(&mut self, receipt_desk: &mut ReceiptDesk) {
        self.unlocked_seed = None;
        self.agent_account.clear_seed();
        self.account_addr = None;
        self.stealth_meta = None;
        self.published_short_code = None;
        self.http402_gate = None;
        self.stream_hub = None;
        receipt_desk.set_seed(None);
    }

    /// Registers all configured `--402-price` and `--proxy-upstream` / `--proxy-route` minimum
    /// prices into the active `http402_gate` so neither `/api/402/challenge` nor MCP
    /// `xcr_issue_402_challenge` can mint underpriced challenges for protected routes.
    pub fn sync_http402_gate_prices(&mut self) {
        let Some(gate) = self.http402_gate.as_mut() else {
            return;
        };
        if let Some(ref proxy) = self.paid_proxy
            && let Ok(mount) = proxy.normalized_mount_prefix()
        {
            gate.set_resource_price(mount.clone(), proxy.default_price);
            for (route, price) in &proxy.route_prices {
                let Ok((clean_route, _)) = xcr_http402::split_and_validate_target(route) else {
                    continue;
                };
                let norm_route = if clean_route == "/" {
                    clean_route
                } else {
                    clean_route.trim_end_matches('/').to_owned()
                };
                let has_mount = mount == "/"
                    || norm_route == mount
                    || (norm_route.starts_with(&mount)
                        && norm_route.as_bytes().get(mount.len()) == Some(&b'/'));
                let full_route = if has_mount {
                    norm_route
                } else if norm_route == "/" {
                    mount.clone()
                } else {
                    format!("{mount}{norm_route}")
                };
                gate.set_resource_price(full_route, *price);
            }
        }
        for (res, amt) in &self.http402_prices {
            gate.set_resource_price(res.clone(), *amt);
        }
    }

    pub fn open(
        wallet_path: &Path,
        initial_password: Option<&str>,
        node_addr: SocketAddr,
        network_label: String,
        network: NetworkProfile,
    ) -> io::Result<Self> {
        if wallet_path.exists() {
            let raw = read_wallet_file(wallet_path)?;
            let encrypted_on_disk = is_encrypted_wallet_bytes(&raw);
            let password = initial_password.filter(|p| !p.is_empty());
            match open_wallet_on_disk(wallet_path, &raw, password) {
                Ok(seed) => Self::from_unlocked(
                    wallet_path.to_path_buf(),
                    seed,
                    encrypted_on_disk,
                    node_addr,
                    network_label,
                    network,
                ),
                Err(_) if encrypted_on_disk && password.is_none() => Ok(Self {
                    wallet_path: wallet_path.to_path_buf(),
                    unlocked_seed: None,
                    encrypted_on_disk: true,
                    account_addr: None,
                    stealth_meta: None,
                    published_short_code: None,
                    last_publish_attempt: None,
                    node_addr,
                    network_label,
                    network,
                    scanned_non_mine: HashSet::new(),
                    last_stealth_sweep: None,
                    last_sweep_failed: false,
                    webhook: None,
                    webhook_secret: String::new(),
                    unlock_limiter: UnlockRateLimiter::default(),
                    invoices: Invoices::open(
                        xcr_wallet::sidecar_path_for_network(wallet_path, network, "invoices"),
                        now_unix(),
                    ),
                    index: CheckoutIndex::default(),
                    sweep_wanted: false,
                    http402_prices: Vec::new(),
                    http402_gate: None,
                    agent_account: ScopedAgentAccount::new(
                        None,
                        ScopedAgentPolicy::default(),
                        network,
                        node_addr,
                    ),
                    stream_resources: Vec::new(),
                    stream_hub: None,
                    paid_proxy: None,
                }),
                Err(e) => Err(e),
            }
        } else {
            if let Some(parent) = wallet_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let seed = xcr_sdk::new_master_seed();
            let encrypted_on_disk = if let Some(pw) = initial_password.filter(|p| !p.is_empty()) {
                write_wallet_file(wallet_path, &seal_wallet(&seed, pw)?)?;
                true
            } else {
                write_plain_seed_file(wallet_path, &seed)?;
                false
            };
            Self::from_unlocked(
                wallet_path.to_path_buf(),
                ZeroizingSeed::new(seed),
                encrypted_on_disk,
                node_addr,
                network_label,
                network,
            )
        }
    }

    pub fn from_unlocked(
        wallet_path: PathBuf,
        seed: ZeroizingSeed,
        encrypted_on_disk: bool,
        node_addr: SocketAddr,
        network_label: String,
        network: NetworkProfile,
    ) -> io::Result<Self> {
        if !xcr_sdk::is_current_seed(seed.as_bytes()) {
            if network == NetworkProfile::Mainnet {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to run on Mainnet with wallet {}: seed was made by an earlier pre-2026-11-29 build and can be guessed. Move funds with `xcr-cli move-wallet`.",
                        wallet_path.display()
                    ),
                ));
            }
            println!(
                "Warning: {} was made by an earlier build and its key can be guessed. Move its money with `xcr-cli move-wallet` before mainnet.",
                wallet_path.display()
            );
        }
        let seed = UnlockedSeed::new(seed, network);
        let sb = seed.as_bytes();
        let account_kp = xcr_sdk::account_keypair(sb);
        let account_addr = account_kp.address();

        // Only request the 20 XCR test faucet grant on Testnet/Devnet, never on Mainnet (L-4).
        if network != NetworkProfile::Mainnet
            && let Ok(NodeRpcResponse::AccountInfo { found: false, .. }) = rpc_call(
                node_addr,
                &NodeRpcRequest::GetAccount {
                    address: account_addr,
                },
                LIVE_RPC_TIMEOUT,
            )
        {
            let grant_from_miner = Amount::from_credits(20).unwrap();
            let daily_limit = DEFAULT_ACCOUNT_DAILY_LIMIT;
            let (address, public_key, signature) = xcr_sdk::sign_account_registration(
                &seed.chain_domain(),
                sb,
                daily_limit,
                grant_from_miner,
            );
            let _ = rpc_call(
                node_addr,
                &NodeRpcRequest::RegisterAccount {
                    address,
                    public_key,
                    grant_from_miner,
                    daily_limit,
                    signature,
                },
                LIVE_RPC_TIMEOUT,
            );
        }

        let stealth_meta = xcr_sdk::stealth_keypair(sb).meta_address();
        let http402_gate = Http402Gate::new(stealth_meta.to_uri(), network.chain_id());
        let index = CheckoutIndex::build(
            &xcr_wallet::sidecar_path_for_network(&wallet_path, network, "history"),
            &crate::merchant::receipts_path(&wallet_path),
            sb,
        );
        let derived_agent_seed = domain_hash("XCR.GW.SCOPED_AGENT_SEED.V1", &[sb]).0;
        let agent_account = ScopedAgentAccount::new(
            Some(ZeroizingSeed::new(derived_agent_seed)),
            ScopedAgentPolicy::default(),
            network,
            node_addr,
        )
        .with_state_file(xcr_wallet::sidecar_path_for_network(
            &wallet_path,
            network,
            "agent-policy",
        ));

        let invoices = Invoices::open(
            xcr_wallet::sidecar_path_for_network(&wallet_path, network, "invoices"),
            now_unix(),
        );

        Ok(Self {
            wallet_path,
            unlocked_seed: Some(seed),
            encrypted_on_disk,
            account_addr: Some(account_addr),
            stealth_meta: Some(stealth_meta),
            published_short_code: None,
            last_publish_attempt: None,
            node_addr,
            network_label,
            network,
            scanned_non_mine: HashSet::new(),
            last_stealth_sweep: None,
            last_sweep_failed: false,
            webhook: None,
            webhook_secret: String::new(),
            unlock_limiter: UnlockRateLimiter::default(),
            invoices,
            index,
            sweep_wanted: false,
            http402_prices: Vec::new(),
            http402_gate: Some(http402_gate),
            agent_account,
            stream_resources: Vec::new(),
            stream_hub: None,
            paid_proxy: None,
        })
    }

    pub fn sidecar_path(&self, ext: &str) -> PathBuf {
        xcr_wallet::sidecar_path_for_network(&self.wallet_path, self.network, ext)
    }

    pub fn receive_code(&mut self) -> Option<String> {
        let meta = self.stealth_meta.clone()?;
        if let Some(code) = &self.published_short_code
            && *code == meta.short_code()
        {
            return Some(code.clone());
        }
        if self
            .last_publish_attempt
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(15))
        {
            self.last_publish_attempt = Some(Instant::now());
            if let Ok(NodeRpcResponse::StealthAddressPublished { id }) = rpc_call(
                self.node_addr,
                &NodeRpcRequest::PublishStealthAddress {
                    meta_bytes: meta.to_bytes(),
                },
                Duration::from_millis(1_500),
            ) && id == meta.id()
            {
                let code = meta.short_code();
                self.published_short_code = Some(code.clone());
                return Some(code);
            }
        }
        Some(meta.to_uri())
    }

    pub fn state_json(&self) -> String {
        let locked = self.unlocked_seed.is_none();
        let (epoch, supply, burned, root) =
            match rpc_call(self.node_addr, &NodeRpcRequest::GetStatus, LIVE_RPC_TIMEOUT) {
                Ok(NodeRpcResponse::Status {
                    epoch,
                    circulating_supply,
                    total_burned,
                    state_root,
                    ..
                }) => (epoch, circulating_supply, total_burned, state_root),
                _ => (EpochId(0), Amount::ZERO, Amount::ZERO, Hash32::ZERO),
            };
        let (balance, nonce, daily_limit) = match (locked, self.account_addr) {
            (false, Some(address)) => match rpc_call(
                self.node_addr,
                &NodeRpcRequest::GetAccount { address },
                LIVE_RPC_TIMEOUT,
            ) {
                Ok(NodeRpcResponse::AccountInfo {
                    found: true,
                    balance,
                    nonce,
                    daily_limit,
                }) => (balance, nonce, daily_limit),
                _ => (Amount::ZERO, 0, Amount::from_credits(250).unwrap()),
            },
            _ => (Amount::ZERO, 0, Amount::ZERO),
        };
        format!(
            r#"{{"locked":{},"encrypted_on_disk":{},"epoch":{},"phase":"{}","circulating_supply":"{}","total_burned":"{}","state_root":"{}","pocket_address":"{}","stealth_uri":"{}","pocket_balance":"{}","pocket_daily_spent":"{}","pocket_daily_limit":"{}","pocket_nonce":{}}}"#,
            locked,
            self.encrypted_on_disk,
            epoch.0,
            json_escape(&self.network_label),
            supply.format_symbolic(),
            burned.format_symbolic(),
            root,
            match self.account_addr {
                Some(addr) if !locked => addr.to_string(),
                _ => String::from("locked"),
            },
            match &self.stealth_meta {
                Some(meta) if !locked => meta.to_uri(),
                _ => String::from("unlock-wallet-to-view"),
            },
            balance.format_symbolic(),
            Amount::ZERO.format_symbolic(),
            daily_limit.format_symbolic(),
            nonce,
        )
    }

    pub fn open_invoice(
        &mut self,
        surface: xcr_http_kit::Surface,
        query: &str,
    ) -> Result<(String, Amount), (&'static str, String)> {
        let error_json = |why: &str| format!(r#"{{"error":"{}"}}"#, json_escape(why));
        let now = now_unix();
        let named = query_param(query, "invoice")
            .map(percent_decode)
            .unwrap_or_default();
        if let Some(intent) = CheckoutIntent::from_query(query) {
            intent
                .verify(&self.webhook_secret, now)
                .map_err(|e| ("403 Forbidden", error_json(e)))?;
            self.invoices
                .register(
                    &intent.invoice,
                    intent.amount_bits,
                    Some(intent.expires_unix),
                    now,
                )
                .map_err(|e| ("409 Conflict", error_json(e)))?;
            return Ok((intent.invoice, Amount::from_bits(intent.amount_bits)));
        }
        let Some(amount) = parse_amount_or_chips(query, 100) else {
            return Err((
                "400 Bad Request",
                error_json("invalid or out-of-range amount / chips parameter"),
            ));
        };
        if named.is_empty() {
            return Ok((named, amount));
        }
        if named.len() > 128 {
            return Err((
                "400 Bad Request",
                error_json("an invoice is at most 128 characters"),
            ));
        }
        match surface {
            xcr_http_kit::Surface::Public => Err((
                "403 Forbidden",
                error_json(
                    "an invoice on the public checkout needs a checkout intent signed by the shop's server (invoice, amount_bits, expires, sig)",
                ),
            )),
            xcr_http_kit::Surface::Wallet => {
                if amount.bits() > 0 {
                    self.invoices
                        .register(&named, amount.bits(), None, now)
                        .map_err(|e| ("409 Conflict", error_json(e)))?;
                }
                Ok((named, amount))
            }
        }
    }

    pub fn checkout_status_json(&mut self, inv: &str, query: &str) -> String {
        if inv.len() < 4 || inv.len() > 128 {
            return r#"{"paid":false}"#.to_owned();
        }
        let now = now_unix();
        if self.invoices.expected(inv).is_none()
            && let Some(intent) = CheckoutIntent::from_query(query)
            && intent.invoice == inv
            && intent.verify(&self.webhook_secret, now).is_ok()
        {
            let _ = self
                .invoices
                .register(inv, intent.amount_bits, Some(intent.expires_unix), now);
        }
        self.sweep_wanted = true;
        let mut status = checkout_answer(
            inv,
            self.invoices.expected(inv),
            self.index.paid_towards(inv),
        );
        if let Some(r) = self.index.receipt_for(inv) {
            status.pop();
            status.push_str(&format!(
                r#","receipt":true,"receipt_id":"{}","refundable":{}}}"#,
                r.id_hex, r.refundable
            ));
        }
        status
    }

    pub fn sync_receipts(&mut self, desk: &mut ReceiptDesk) {
        desk.set_seed(self.unlocked_seed.as_ref().map(|s| s.as_bytes()));
        for row in desk.take_accepted() {
            self.index.record_receipt(&row);
        }
    }

    pub fn reload_receipt_index(&mut self) {
        if let Some(seed) = self.unlocked_seed.as_ref() {
            self.index.reload_receipts(
                &crate::merchant::receipts_path(&self.wallet_path),
                seed.as_bytes(),
            );
        }
    }

    pub fn record_income(
        &mut self,
        seed: &[u8; 32],
        kind: &str,
        amount: Amount,
        from: String,
        memo: &str,
    ) {
        EncryptedActivityLog::append_and_persist(
            &self.sidecar_path("history"),
            seed,
            kind,
            amount,
            from,
            memo,
        );
        self.index.record_payment(kind, memo, amount.bits());
    }

    pub fn notify_webhook(&self, amount: Amount, from: String, memo: String, checkout: bool) {
        let Some(outbox) = self.webhook.as_ref() else {
            return;
        };
        let (invoice, expected_bits) = match self.invoices.named_by(&memo) {
            Some((inv, bits)) if checkout => (Some(inv.to_owned()), Some(bits)),
            _ if checkout => (reference_of(&memo), None),
            _ => (None, None),
        };
        let received_bits = invoice
            .as_deref()
            .map_or(amount.bits(), |inv| self.index.paid_towards(inv));
        outbox.enqueue(&PaymentEvent {
            invoice,
            expected_bits,
            received_bits,
            amount,
            from,
            memo,
        });
    }

    pub fn sweep_gateway_stealth_outputs(&mut self, force: bool) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"scanned":0,"claimed":0,"amount":"∀ 0.000000 XCR","memos":[]}"#.to_owned();
        };
        let wait = if self.last_sweep_failed {
            STEALTH_SWEEP_RETRY
        } else {
            STEALTH_SWEEP_DEBOUNCE
        };
        if !force && self.last_stealth_sweep.is_some_and(|t| t.elapsed() < wait) {
            return r#"{"scanned":0,"claimed":0,"amount":"∀ 0.000000 XCR","memos":[]}"#.to_owned();
        }
        self.last_stealth_sweep = Some(Instant::now());

        let master_seed = *seed_guard.as_bytes();
        let chain = seed_guard.chain_domain();
        let account_kp = xcr_sdk::account_keypair(&master_seed);
        let stealth_kp = xcr_sdk::stealth_keypair(&master_seed);

        let outputs: Vec<StealthOutputRecordV2> = match xcr_p2p::fetch_all_stealth_outputs(
            self.node_addr,
            Duration::from_millis(2_500),
        ) {
            Ok(outputs) => outputs,
            Err(_) => match rpc_call(
                self.node_addr,
                &NodeRpcRequest::GetStealthOutputs,
                LIVE_RPC_TIMEOUT,
            ) {
                Ok(NodeRpcResponse::StealthOutputs { outputs }) => outputs
                    .into_iter()
                    .map(|(a, amt, eph, vt, ct)| (a, amt, eph, vt, Vec::new(), ct))
                    .collect(),
                _ => {
                    self.last_sweep_failed = true;
                    self.last_stealth_sweep = Some(Instant::now());
                    return r#"{"scanned":0,"claimed":0,"amount":"∀ 0.000000 XCR","memos":[]}"#
                        .to_owned();
                }
            },
        };
        self.last_sweep_failed = false;
        if self.scanned_non_mine.len() > 100_000 {
            self.scanned_non_mine.clear();
        }

        let scanned = outputs.len();
        let mut claimed_count = 0usize;
        let mut claimed_sum = Amount::ZERO;
        let mut memos_json = Vec::new();
        let (fresh, memos): (Vec<StealthOutput>, Vec<(Amount, Vec<u8>)>) = outputs
            .into_iter()
            .filter(|o| !self.scanned_non_mine.contains(&o.0))
            .map(
                |(one_time_address, paid, ephemeral_pub, view_tag, enc_memo, kem_ciphertext)| {
                    (
                        StealthOutput {
                            ephemeral_pub,
                            kem_ciphertext,
                            view_tag,
                            one_time_address,
                        },
                        (paid, enc_memo),
                    )
                },
            )
            .unzip();
        let opened = stealth_kp.scan_and_open_many_with_memo_key(&fresh);
        for ((cand, (paid, enc_memo)), opened_keys) in fresh.iter().zip(memos).zip(opened) {
            let one_time_address = cand.one_time_address;
            if let Some((stealth_tweak, memo_key)) = opened_keys {
                let dec_memo = open_stealth_memo(&memo_key, &enc_memo);
                let account_addr = self.account_addr.unwrap_or_else(|| account_kp.address());
                let sig64 = stealth_kp.sign_claim(&chain, &one_time_address, &account_addr);
                if let Ok(NodeRpcResponse::StealthClaimReceipt {
                    accepted: true,
                    claimed_amount,
                    ..
                }) = rpc_call(
                    self.node_addr,
                    &NodeRpcRequest::ClaimStealthUtxo {
                        one_time_address,
                        claimant_account: account_addr,
                        claimant_pubkey: account_kp.public_key(),
                        spend_pub: stealth_kp.meta_address().spend_pub,
                        stealth_tweak,
                        claim_signature: sig64,
                    },
                    LIVE_RPC_TIMEOUT,
                ) {
                    claimed_count += 1;
                    claimed_sum = claimed_sum.saturating_add(claimed_amount);
                    self.record_income(
                        &master_seed,
                        "received",
                        claimed_amount,
                        one_time_address.short_hex(),
                        dec_memo.as_deref().unwrap_or(""),
                    );
                    let claim_fee = paid.checked_sub(claimed_amount).unwrap_or(Amount::ZERO);
                    if !claim_fee.is_zero() {
                        self.record_income(
                            &master_seed,
                            CLAIM_FEE_KIND,
                            claim_fee,
                            one_time_address.short_hex(),
                            dec_memo.as_deref().unwrap_or(""),
                        );
                    }
                    self.notify_webhook(
                        claimed_amount,
                        one_time_address.short_hex(),
                        dec_memo.clone().unwrap_or_default(),
                        true,
                    );
                    if let Some(m) = dec_memo {
                        memos_json.push(format!("\"{}\"", json_escape(&m)));
                    }
                }
            } else {
                self.scanned_non_mine.insert(one_time_address);
            }
        }
        format!(
            r#"{{"scanned":{},"claimed":{},"amount":"{}","memos":[{}]}}"#,
            scanned,
            claimed_count,
            claimed_sum.format_symbolic(),
            memos_json.join(",")
        )
    }

    pub fn stream_hub(&mut self) -> Option<Arc<StreamHub>> {
        if self.stream_hub.is_none()
            && self.unlocked_seed.is_some()
            && let Some(account_addr) = self.account_addr
        {
            let store = self.sidecar_path("stream-vouchers");
            if self.stream_resources.is_empty() && !store.is_dir() {
                return None;
            }
            let hub = StreamHub::new(
                self.stream_resources.clone(),
                account_addr,
                self.network.chain_domain(),
                self.node_addr,
                Some(store),
            );
            hub.spawn_housekeeping();
            self.stream_hub = Some(hub);
        }
        if self.stream_resources.is_empty()
            && !self.sidecar_path("stream-vouchers").is_dir()
            && self
                .stream_hub
                .as_ref()
                .is_some_and(|h| h.pending_settlements() == 0 && h.channels_awaiting_expiry() == 0)
        {
            return None;
        }
        self.stream_hub.clone()
    }

    /// Returns (or initializes on demand) the gateway's [`StreamHub`] for verifying
    /// `X-Credits-Stream-Voucher` headers on paid reverse-proxy routes, even when no `--stream`
    /// resources were configured.
    pub fn proxy_stream_hub(&mut self) -> Option<Arc<StreamHub>> {
        if self.stream_hub.is_none()
            && self.unlocked_seed.is_some()
            && let Some(account_addr) = self.account_addr
        {
            let store = self.sidecar_path("stream-vouchers");
            let hub = StreamHub::new(
                self.stream_resources.clone(),
                account_addr,
                self.network.chain_domain(),
                self.node_addr,
                Some(store),
            );
            hub.spawn_housekeeping();
            self.stream_hub = Some(hub);
        }
        self.stream_hub.clone()
    }

    pub fn record_stream_income(&mut self) {
        let Some(seed) = self.unlocked_seed.as_ref().map(|s| *s.as_bytes()) else {
            return;
        };
        let hub = if self.stream_hub.is_some() {
            self.stream_hub.clone()
        } else {
            self.stream_hub()
        };
        let Some(hub) = hub else {
            return;
        };
        let mut income = Vec::new();
        if let Err(e) = hub.drain_income(|paid| {
            let from = format!("channel {}", &paid.channel_id.to_hex()[..12]);
            let memo = format!("stream {}", paid.resource);
            income.push((paid.amount, from, memo));
        }) {
            eprintln!("stream income persistence remove failed: {e}");
        }
        for (amount, from, memo) in income {
            self.record_income(&seed, "received", amount, from.clone(), &memo);
            self.notify_webhook(amount, from, memo, false);
        }
    }

    pub fn stream_challenge(&mut self, resource: &str) -> Option<StreamChallenge> {
        self.stream_hub()?
            .issue_challenge(resource, stream_now_unix())
    }

    pub fn handle_stream_open(&mut self, body: &str) -> (&'static str, String) {
        const NO_STREAMS: (&str, &str) = (
            "404 Not Found",
            r#"{"ok":false,"error":"this gateway sells no streams (start it with --stream), or its wallet is locked"}"#,
        );
        let refusal = |status: &'static str, why: &str| {
            (
                status,
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(why)),
            )
        };
        let Some(hub) = self.stream_hub() else {
            return (NO_STREAMS.0, NO_STREAMS.1.to_owned());
        };
        let Some(req) = StreamOpenRequest::from_json(body) else {
            return refusal("400 Bad Request", "malformed stream open request");
        };
        match hub.open_session(&req, stream_now_unix()) {
            Ok(id) => ("200 OK", hub.session_opened_json(&id)),
            Err(why) if why.contains("try again later") => refusal("503 Service Unavailable", &why),
            Err(why) => refusal("402 Payment Required", &why),
        }
    }

    pub fn handle_stream_voucher(&mut self, session: &str, body: &str) -> (&'static str, String) {
        const NO_STREAMS: (&str, &str) = (
            "404 Not Found",
            r#"{"ok":false,"error":"this gateway sells no streams (start it with --stream), or its wallet is locked"}"#,
        );
        let refusal = |status: &'static str, why: &str| {
            (
                status,
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(why)),
            )
        };
        let Some(hub) = self.stream_hub() else {
            return (NO_STREAMS.0, NO_STREAMS.1.to_owned());
        };
        match hub.accept_voucher(session, body.trim(), stream_now_unix()) {
            Ok(paid) => ("200 OK", format!(r#"{{"ok":true,"paid_bits":{paid}}}"#)),
            Err(VoucherError::UnknownSession) => {
                refusal("404 Not Found", VoucherError::UnknownSession.as_str())
            }
            Err(VoucherError::Malformed) => {
                refusal("400 Bad Request", VoucherError::Malformed.as_str())
            }
            Err(VoucherError::Storage) => {
                refusal("503 Service Unavailable", VoucherError::Storage.as_str())
            }
            Err(e) => refusal("402 Payment Required", e.as_str()),
        }
    }

    pub fn handle_stream_close(&mut self, session: &str) -> (&'static str, String) {
        match self.stream_hub() {
            Some(hub) => ("200 OK", hub.request_close(session)),
            None => (
                "404 Not Found",
                r#"{"ok":false,"error":"this gateway sells no streams (start it with --stream), or its wallet is locked"}"#.to_owned(),
            ),
        }
    }

    pub fn handle_stream_status(&mut self, session: &str) -> (&'static str, String) {
        match self.stream_hub() {
            Some(hub) => ("200 OK", hub.status_json(session)),
            None => (
                "404 Not Found",
                r#"{"ok":false,"error":"this gateway sells no streams (start it with --stream), or its wallet is locked"}"#.to_owned(),
            ),
        }
    }

    pub fn handle_unlock_or_encrypt(
        &mut self,
        peer_ip: IpAddr,
        password: &str,
        current_password: Option<&str>,
    ) -> (&'static str, String) {
        let now = Instant::now();
        if !self.unlock_limiter.check_allowed(peer_ip, now) {
            return (
                "429 Too Many Requests",
                r#"{"ok":false,"error":"too many failed unlock attempts — wait 30 seconds"}"#
                    .to_owned(),
            );
        }
        if password.is_empty() {
            return (
                "400 Bad Request",
                r#"{"ok":false,"error":"enter a non-empty passphrase"}"#.to_owned(),
            );
        }
        if let Some(ref current_seed) = self.unlocked_seed {
            let raw = match read_wallet_file(&self.wallet_path) {
                Ok(raw) => raw,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return (
                        "404 Not Found",
                        r#"{"ok":false,"error":"wallet file missing"}"#.to_owned(),
                    );
                }
                Err(e) => {
                    return (
                        "500 Internal Server Error",
                        format!(
                            r#"{{"ok":false,"error":"{}"}}"#,
                            json_escape(&e.to_string())
                        ),
                    );
                }
            };
            if self.encrypted_on_disk || is_encrypted_wallet_bytes(&raw) {
                let Some(cur_pw) = current_password.filter(|p| !p.is_empty()) else {
                    return (
                        "409 Conflict",
                        r#"{"ok":false,"error":"wallet is already encrypted and unlocked — supply current_password to rotate passphrase","password_required":true}"#
                            .to_owned(),
                    );
                };
                let paired_raw = if is_paired_wallet_bytes(&raw) {
                    raw
                } else {
                    match open_and_pair(&raw, cur_pw) {
                        Ok((_, Some(file))) => file.to_vec(),
                        Ok((_, None)) => raw,
                        Err(ref err @ KeystoreError::NewerFormat(_)) => {
                            return (
                                "500 Internal Server Error",
                                format!(
                                    r#"{{"ok":false,"error":"{}"}}"#,
                                    json_escape(&err.to_string())
                                ),
                            );
                        }
                        Err(_) => {
                            self.unlock_limiter.record_failure(peer_ip, now);
                            return (
                                "403 Forbidden",
                                r#"{"ok":false,"error":"incorrect current wallet passphrase","password_required":true}"#
                                    .to_owned(),
                            );
                        }
                    }
                };
                let opened = match open_any_wallet(&paired_raw, Some(cur_pw)) {
                    Ok(o) => o,
                    Err(ref err @ KeystoreError::NewerFormat(_)) => {
                        return (
                            "500 Internal Server Error",
                            format!(
                                r#"{{"ok":false,"error":"{}"}}"#,
                                json_escape(&err.to_string())
                            ),
                        );
                    }
                    Err(_) => {
                        self.unlock_limiter.record_failure(peer_ip, now);
                        return (
                            "403 Forbidden",
                            r#"{"ok":false,"error":"incorrect current wallet passphrase","password_required":true}"#
                                .to_owned(),
                        );
                    }
                };
                if !ct_eq_slice(opened.seed.as_bytes(), current_seed.master()) {
                    self.unlock_limiter.record_failure(peer_ip, now);
                    return (
                        "403 Forbidden",
                        r#"{"ok":false,"error":"current passphrase does not match the unlocked wallet","password_required":true}"#
                            .to_owned(),
                    );
                }
                self.unlock_limiter.record_success(peer_ip);
                let resealed = match opened.slot {
                    Some(slot) if is_paired_wallet_bytes(&paired_raw) => reseal_slot(
                        &paired_raw,
                        slot,
                        opened.seed.as_bytes(),
                        password,
                        opened.role,
                    )
                    .map(|f| f.to_vec())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string())),
                    _ => seal_wallet(current_seed.master(), password),
                };
                return match resealed {
                    Ok(sealed) => {
                        if let Err(e) = write_wallet_file(&self.wallet_path, &sealed) {
                            return (
                                "500 Internal Server Error",
                                format!(
                                    r#"{{"ok":false,"error":"{}"}}"#,
                                    json_escape(&e.to_string())
                                ),
                            );
                        }
                        self.encrypted_on_disk = true;
                        (
                            "200 OK",
                            r#"{"ok":true,"message":"✓ Wallet passphrase updated"}"#.to_owned(),
                        )
                    }
                    Err(e) => (
                        "400 Bad Request",
                        format!(
                            r#"{{"ok":false,"error":"{}"}}"#,
                            json_escape(&e.to_string())
                        ),
                    ),
                };
            }
            if raw.len() != 40
                || !raw.starts_with(&PLAIN_WALLET_MAGIC)
                || !ct_eq_slice(&raw[8..40], current_seed.master())
            {
                return (
                    "409 Conflict",
                    r#"{"ok":false,"error":"refusing to overwrite non-plaintext wallet file without current passphrase"}"#
                        .to_owned(),
                );
            }
            match seal_wallet(current_seed.master(), password) {
                Ok(sealed) => {
                    if let Err(e) = write_wallet_file(&self.wallet_path, &sealed) {
                        return (
                            "500 Internal Server Error",
                            format!(
                                r#"{{"ok":false,"error":"{}"}}"#,
                                json_escape(&e.to_string())
                            ),
                        );
                    }
                    self.encrypted_on_disk = true;
                    (
                        "200 OK",
                        r#"{"ok":true,"message":"✓ Wallet encrypted at rest with the memory-hard two-slot keystore"}"#
                            .to_owned(),
                    )
                }
                Err(e) => (
                    "400 Bad Request",
                    format!(
                        r#"{{"ok":false,"error":"{}"}}"#,
                        json_escape(&e.to_string())
                    ),
                ),
            }
        } else {
            let raw = match read_wallet_file(&self.wallet_path) {
                Ok(raw) => raw,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return (
                        "404 Not Found",
                        r#"{"ok":false,"error":"wallet file missing"}"#.to_owned(),
                    );
                }
                Err(e) => {
                    return (
                        "500 Internal Server Error",
                        format!(
                            r#"{{"ok":false,"error":"{}"}}"#,
                            json_escape(&e.to_string())
                        ),
                    );
                }
            };
            match open_wallet_on_disk(&self.wallet_path, &raw, Some(password)) {
                Ok(seed) => {
                    match Self::from_unlocked(
                        self.wallet_path.clone(),
                        seed,
                        is_encrypted_wallet_bytes(&raw),
                        self.node_addr,
                        self.network_label.clone(),
                        self.network,
                    ) {
                        Ok(mut reloaded) => {
                            self.unlock_limiter.record_success(peer_ip);
                            reloaded.webhook = self.webhook.clone();
                            reloaded.webhook_secret = self.webhook_secret.clone();
                            reloaded.invoices = std::mem::take(&mut self.invoices);
                            reloaded.unlock_limiter = std::mem::take(&mut self.unlock_limiter);
                            reloaded.stream_resources = std::mem::take(&mut self.stream_resources);
                            reloaded.http402_prices = std::mem::take(&mut self.http402_prices);
                            reloaded.paid_proxy = self.paid_proxy.take();
                            reloaded.sync_http402_gate_prices();
                            reloaded.stream_hub = self.stream_hub.take();
                            *self = reloaded;
                            (
                                "200 OK",
                                r#"{"ok":true,"message":"✓ Wallet unlocked"}"#.to_owned(),
                            )
                        }
                        Err(e) => (
                            "403 Forbidden",
                            format!(
                                r#"{{"ok":false,"error":"{}"}}"#,
                                json_escape(&e.to_string())
                            ),
                        ),
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    self.unlock_limiter.record_failure(peer_ip, now);
                    (
                        "403 Forbidden",
                        format!(
                            r#"{{"ok":false,"error":"{}"}}"#,
                            json_escape(&e.to_string())
                        ),
                    )
                }
                Err(e) => (
                    "500 Internal Server Error",
                    format!(
                        r#"{{"ok":false,"error":"{}"}}"#,
                        json_escape(&e.to_string())
                    ),
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr-gw-headless-session-{tag}-{}-{}",
            std::process::id(),
            &Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn locked_encrypted_wallet_exposes_no_dummy_burn_or_stealth_addresses() {
        let dir = scratch_dir("gw01");
        let path = dir.join("merchant.wallet");
        let node: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let gw1 = HeadlessGateway::open(
            &path,
            Some("merchant-pass-99"),
            node,
            "devnet".into(),
            NetworkProfile::LocalDevnet,
        )
        .unwrap();
        let real_account = gw1.account_addr.expect("unlocked has account");
        let real_stealth = gw1.stealth_meta.clone().expect("unlocked has stealth");
        drop(gw1);

        let mut locked = HeadlessGateway::open(
            &path,
            None,
            node,
            "devnet".into(),
            NetworkProfile::LocalDevnet,
        )
        .unwrap();
        assert!(locked.unlocked_seed.is_none());
        assert!(locked.account_addr.is_none());
        assert!(locked.stealth_meta.is_none());
        assert!(locked.http402_gate.is_none());
        assert!(locked.receive_code().is_none());

        let (st, body) = locked.handle_unlock_or_encrypt(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "merchant-pass-99",
            None,
        );
        assert_eq!(st, "200 OK", "{body}");
        assert_eq!(locked.account_addr, Some(real_account));
        assert_eq!(locked.stealth_meta, Some(real_stealth));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlock_endpoint_refuses_overwriting_encrypted_wallet_without_current_passphrase_and_preserves_duress()
     {
        let dir = scratch_dir("gw02");
        let path = dir.join("owner.wallet");
        let node: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let mut gw = HeadlessGateway::open(
            &path,
            None,
            node,
            "devnet".into(),
            NetworkProfile::LocalDevnet,
        )
        .unwrap();
        assert!(!gw.encrypted_on_disk);
        let (st, body) = gw.handle_unlock_or_encrypt(peer, "real-pass-1", None);
        assert_eq!(st, "200 OK", "{body}");
        assert!(gw.encrypted_on_disk);

        let decoy_seed =
            xcr_wallet::duress_pin::set_duress_pin(&path, "real-pass-1", "9999", None).unwrap();
        let before = fs::read(&path).unwrap();

        let (st, body) = gw.handle_unlock_or_encrypt(peer, "attacker-pass", None);
        assert_eq!(st, "409 Conflict", "{body}");
        assert_eq!(fs::read(&path).unwrap(), before);

        let (st, body) = gw.handle_unlock_or_encrypt(peer, "attacker-pass", Some("wrong-pass"));
        assert_eq!(st, "403 Forbidden", "{body}");
        assert_eq!(fs::read(&path).unwrap(), before);

        let (st, body) = gw.handle_unlock_or_encrypt(peer, "attacker-pass", Some("9999"));
        assert_eq!(st, "403 Forbidden", "{body}");
        assert_eq!(fs::read(&path).unwrap(), before);

        let (st, body) = gw.handle_unlock_or_encrypt(peer, "real-pass-2", Some("real-pass-1"));
        assert_eq!(st, "200 OK", "{body}");
        let rotated = fs::read(&path).unwrap();
        assert!(open_any_wallet(&rotated, Some("real-pass-1")).is_err());
        let real_opened = open_any_wallet(&rotated, Some("real-pass-2")).unwrap();
        assert_eq!(
            real_opened.seed.as_bytes(),
            gw.unlocked_seed.as_ref().unwrap().master()
        );
        let decoy_opened = open_any_wallet(&rotated, Some("9999")).unwrap();
        assert_eq!(decoy_opened.seed.as_bytes(), &decoy_seed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_amount_or_chips_rejects_overflow_instead_of_returning_zero() {
        assert_eq!(
            parse_amount_or_chips("", 10),
            Some(Amount::from_chips(10).unwrap())
        );
        assert_eq!(
            parse_amount_or_chips("chips=25", 10),
            Some(Amount::from_chips(25).unwrap())
        );
        assert_eq!(
            parse_amount_or_chips("chips=18446744073709551615", 10),
            None
        );
        assert_eq!(parse_amount_or_chips("chips=99999999999999999", 10), None);
        assert_eq!(parse_amount_or_chips("chips=notanumber", 10), None);
        assert_eq!(parse_amount_or_chips("amount=notanumber", 10), None);
    }
}
