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

//! Opening the wallet file and building the gateway around it: plain seeds and passphrase-sealed
//! wallet files (older formats are moved to the current two-slot file when they open), and the
//! lock, unlock and encrypt requests from the wallet page.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Instant;
use std::{fs, io};

use xcr_consensus::NetworkProfile;
use xcr_crypto::{ct_eq_slice, domain_hash};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Amount, DEFAULT_ACCOUNT_DAILY_LIMIT, Hash32, VaultState};
use xcr_sdk::{
    KeystoreError, PLAIN_WALLET_MAGIC, UnlockedSeed, ZeroizingSeed, is_encrypted_wallet_bytes,
    is_paired_wallet_bytes, open_and_pair, open_any_wallet, reseal_slot, seal_paired_wallet,
};
use xcr_wallet::duress_pin::{read_wallet_file, unlock_and_pair};
use xcr_wallet::open_wallet_file;

use super::{LIVE_RPC_TIMEOUT, LiveWalletGateway};
use crate::ui::WALLET_AND_POS_HTML;
use crate::{generate_csrf_token, json_escape};
use xcr_http_kit::UnlockRateLimiter;
use xcr_merchant_pos::{CheckoutIndex, Invoices, ReceiptDesk};

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolves the active `(account_address, active_keypair)` for `wallet_path` on `network`,
/// honoring any persisted `<wallet>.accountbinding` sidecar after post-quantum key rotation
/// (`C-30`) so rotated wallets show their real account address and sign with their rotated key.
pub(super) fn active_account_for_wallet_network(
    wallet_path: &Path,
    network: NetworkProfile,
    net_seed: &[u8; 32],
) -> (xcr_primitives::Address, xcr_crypto::Keypair) {
    if xcr_wallet::cli_network() == network {
        let (addr, kp, _) =
            xcr_wallet::key_change::active_account_for_wallet(Some(wallet_path), net_seed);
        return (addr, kp);
    }
    let binding_path = xcr_wallet::sidecar_path_for_network(wallet_path, network, "accountbinding");
    if let Ok(raw) = xcr_sdk::owner_only::read_owner_only_file(&binding_path)
        && let Some(rec) = xcr_crypto::custody_codecs::sidecars::decode_account_binding(&raw)
        && let Some(kp) = xcr_sdk::account_keypair_for_scheme(net_seed, rec.active_scheme)
    {
        return (rec.account_address, kp);
    }
    let (addr, kp, _) = xcr_wallet::key_change::resolve_active_account_for_seed(net_seed);
    (addr, kp)
}

impl LiveWalletGateway {
    /// Returns the active `(account_address, active_keypair)` for the currently unlocked wallet,
    /// honoring any persisted `<wallet>.accountbinding` key rotation (`C-30`).
    pub(super) fn active_account(&self) -> Option<(xcr_primitives::Address, xcr_crypto::Keypair)> {
        let seed = self.unlocked_seed.as_ref()?;
        Some(active_account_for_wallet_network(
            &self.wallet_path,
            self.network,
            seed.as_bytes(),
        ))
    }

    /// Scrubs all in-RAM signing keys, derived gates, stream hubs, pending micropass prompts,
    /// and cached receive material, and notifies the receipt worker so locked state fails closed.
    pub(super) fn lock(&mut self, receipt_desk: &mut ReceiptDesk) {
        self.unlocked_seed = None;
        self.agent_account.clear_seed();
        self.http402_gate = None;
        self.stream_hub = None;
        self.micropass.clear_pending();
        self.account_addr = None;
        self.stealth_meta = None;
        self.published_short_code = None;
        self.last_publish_attempt = None;
        receipt_desk.set_seed(None);
    }

    pub(super) fn open(
        wallet_path: &Path,
        initial_password: Option<&str>,
        node_addr: SocketAddr,
        network_label: String,
        network: NetworkProfile,
    ) -> io::Result<Self> {
        let csrf_token = generate_csrf_token();
        let rendered_wallet_html = WALLET_AND_POS_HTML.replace("__XCR_CSRF_TOKEN__", &csrf_token);
        if wallet_path.exists() {
            // A file a newer version of Credits wrote is refused and left as it is.
            let raw = read_wallet_file(wallet_path)?;
            let encrypted_on_disk = is_encrypted_wallet_bytes(&raw);
            let password = initial_password.filter(|p| !p.is_empty());
            match open_wallet_on_disk(wallet_path, &raw, password, network) {
                Ok(seed) => Self::from_unlocked(
                    wallet_path.to_path_buf(),
                    seed,
                    encrypted_on_disk,
                    node_addr,
                    network_label,
                    network,
                    csrf_token,
                    rendered_wallet_html,
                ),
                Err(_) if encrypted_on_disk && password.is_none() => {
                    let invoices = Invoices::open(
                        xcr_wallet::sidecar_path_for_network(wallet_path, network, "invoices"),
                        now_unix_secs(),
                    );
                    Ok(Self {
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
                        vault: VaultState::new(Amount::ZERO, 86_400_000, 2, Hash32::ZERO),
                        csrf_token,
                        rendered_wallet_html,
                        scanned_non_mine: HashSet::new(),
                        last_stealth_sweep: None,
                        last_sweep_failed: false,
                        webhook: None,
                        webhook_secret: String::new(),
                        unlock_limiter: UnlockRateLimiter::default(),
                        invoices,
                        index: CheckoutIndex::default(),
                        sweep_wanted: false,
                        http402_prices: Vec::new(),
                        http402_gate: None,
                        agent_account: crate::agent_pay::ScopedAgentAccount::new(
                            None,
                            crate::agent_pay::ScopedAgentPolicy::default(),
                            network,
                            node_addr,
                        ),
                        stream_resources: Vec::new(),
                        stream_hub: None,
                        micropass: super::micropass::MicropassSession::new(),
                    })
                }
                Err(e) => Err(e),
            }
        } else {
            if let Some(parent) = wallet_path.parent()
                && !parent.as_os_str().is_empty()
            {
                xcr_sdk::owner_only::ensure_owner_only_dir(parent)?;
            }
            let mut seed = xcr_sdk::new_master_seed();
            let encrypted_on_disk = if let Some(pw) = initial_password.filter(|p| !p.is_empty()) {
                let sealed = seal_wallet(&seed, pw)?;
                write_wallet_file(wallet_path, &sealed)?;
                true
            } else {
                write_plain_seed_file(wallet_path, &seed)?;
                false
            };
            let zseed = ZeroizingSeed::new(seed);
            xcr_crypto::zeroize_bytes(&mut seed);
            Self::from_unlocked(
                wallet_path.to_path_buf(),
                zseed,
                encrypted_on_disk,
                node_addr,
                network_label,
                network,
                csrf_token,
                rendered_wallet_html,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_unlocked(
        wallet_path: PathBuf,
        seed: ZeroizingSeed,
        encrypted_on_disk: bool,
        node_addr: SocketAddr,
        network_label: String,
        network: NetworkProfile,
        csrf_token: String,
        rendered_wallet_html: String,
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
        let (account_addr, _account_kp) =
            active_account_for_wallet_network(&wallet_path, network, sb);

        if network != NetworkProfile::Mainnet
            && let Ok(NodeRpcResponse::AccountInfo { found: false, .. }) = rpc_call(
                node_addr,
                &NodeRpcRequest::GetAccount {
                    address: account_addr,
                },
                LIVE_RPC_TIMEOUT,
            )
        {
            // Practice-network auto-faucet: signed by the Account's own key for this network,
            // never attempted on Mainnet.
            let grant_from_miner = Amount::from_bits(20 * xcr_primitives::BITS_PER_CREDIT);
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
        let vault = VaultState::new(
            Amount::ZERO,
            86_400_000,
            2,
            domain_hash("XCR.GW.LIVE_VAULT.V1", &[sb]),
        );

        let http402_gate =
            crate::agent_pay::Http402Gate::new(stealth_meta.to_uri(), network.chain_id());
        // The one time the checkout reads the history and the receipt book (`checkout_index`).
        let index = CheckoutIndex::build(
            &xcr_wallet::sidecar_path_for_network(&wallet_path, network, "history"),
            &crate::merchant::receipts_path(&wallet_path),
            sb,
        );
        let mut derived_agent_seed = domain_hash("XCR.GW.SCOPED_AGENT_SEED.V1", &[sb]).0;
        // The owner's policy for the agent and what it spent today outlive a restart.
        let agent_account = crate::agent_pay::ScopedAgentAccount::new(
            Some(ZeroizingSeed::new(derived_agent_seed)),
            crate::agent_pay::ScopedAgentPolicy::default(),
            network,
            node_addr,
        )
        .with_state_file(xcr_wallet::sidecar_path_for_network(
            &wallet_path,
            network,
            "agent-policy",
        ));
        xcr_crypto::zeroize_bytes(&mut derived_agent_seed);
        let invoices = Invoices::open(
            xcr_wallet::sidecar_path_for_network(&wallet_path, network, "invoices"),
            now_unix_secs(),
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
            vault,
            csrf_token,
            rendered_wallet_html,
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
            micropass: super::micropass::MicropassSession::new(),
        })
    }

    pub(super) fn handle_unlock_or_encrypt(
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
            // Initial encryption of an unencrypted `XCRSEED1` wallet file on disk.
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
            match open_wallet_on_disk(&self.wallet_path, &raw, Some(password), self.network) {
                Ok(seed) => {
                    match Self::from_unlocked(
                        self.wallet_path.clone(),
                        seed,
                        is_encrypted_wallet_bytes(&raw),
                        self.node_addr,
                        self.network_label.clone(),
                        self.network,
                        self.csrf_token.clone(),
                        self.rendered_wallet_html.clone(),
                    ) {
                        Ok(mut reloaded) => {
                            self.unlock_limiter.record_success(peer_ip);
                            reloaded.webhook = self.webhook.clone();
                            reloaded.webhook_secret = self.webhook_secret.clone();
                            // The shop's open invoices outlive a lock and unlock.
                            reloaded.invoices = std::mem::take(&mut self.invoices);
                            reloaded.unlock_limiter = std::mem::take(&mut self.unlock_limiter);
                            reloaded.stream_resources = std::mem::take(&mut self.stream_resources);
                            reloaded.http402_prices = std::mem::take(&mut self.http402_prices);
                            if let Some(gate) = reloaded.http402_gate.as_mut() {
                                for (res, amt) in &reloaded.http402_prices {
                                    gate.set_resource_price(res.clone(), *amt);
                                }
                            }
                            reloaded.stream_hub = self.stream_hub.take();
                            // The micropass window may be open across an unlock: keep its token.
                            std::mem::swap(&mut reloaded.micropass, &mut self.micropass);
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
                // Not a wrong passphrase (a file a newer version wrote, or one that can't be
                // rewritten): no failed attempt is counted.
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

/// Opens the wallet file at `path`, whose bytes `raw` were just read, the way `xcr-cli` and the
/// apps do. An encrypted file opens with `password` ([`unlock_and_pair`]): an older format
/// (such as a one-slot `XCRENC03` file earlier gateways wrote) is written again as the current
/// two-slot file once it has opened, and the old file is kept beside it as `<name>.v<old>.bak`
/// (owner-only) until the next open in the current format. A plain `XCRSEED1` file opens only when
/// `password` is `None`; supplying a passphrase for a plaintext `XCRSEED1` file fails closed with
/// [`io::ErrorKind::PermissionDenied`] (never silently dropping `password`). A wrong passphrase is
/// [`io::ErrorKind::PermissionDenied`]; a file a newer version wrote is refused and left as it is.
pub(super) fn open_wallet_on_disk(
    path: &Path,
    raw: &[u8],
    password: Option<&str>,
    network: NetworkProfile,
) -> io::Result<ZeroizingSeed> {
    let opened = match password {
        Some(pw) => {
            if raw.starts_with(&PLAIN_WALLET_MAGIC) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "wallet file is unencrypted plaintext (XCRSEED1); refusing to accept passphrase",
                ));
            }
            // Always invoke `unlock_and_pair` when a passphrase was provided so a TOCTOU swap to
            // plaintext `XCRSEED1` on disk also fails closed instead of falling back to
            // `open_wallet_file`.
            unlock_and_pair(path, pw)?
        }
        None => open_wallet_file(path)?,
    };
    if !opened.role.is_decoy() {
        let mut net_seed = xcr_sdk::network_seed(opened.seed.as_bytes(), network);
        xcr_wallet::register_active_account_wallet_for_network(
            &net_seed,
            path.to_path_buf(),
            network,
        );
        xcr_crypto::zeroize_bytes(&mut net_seed);
    }
    Ok(opened.seed)
}

pub(super) fn write_plain_seed_file(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&PLAIN_WALLET_MAGIC);
    out.extend_from_slice(seed);
    let written = write_wallet_file(path, &out);
    xcr_crypto::zeroize_bytes(&mut out);
    written
}

/// Seals `seed` under `passphrase` as the two-slot wallet file `xcr-cli` and the apps write
/// (`xcr_sdk::seal_paired_wallet`: the newest format the pinned xcr-core writes).
pub(super) fn seal_wallet(seed: &[u8; 32], passphrase: &str) -> io::Result<Vec<u8>> {
    seal_paired_wallet(seed, passphrase)
        .map(|file| file.to_vec())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

/// Writes a wallet file so that a crash never leaves half of one and no other user can read
/// it, on Unix or Windows: an owner-only temporary file, `fsync`, then a rename over `path`
/// and a sync of its folder. A wallet file a newer version of Credits wrote is never replaced
/// (`xcr_wallet::duress_pin::write_wallet_file`, the same write `xcr-cli` and the apps use).
pub(super) fn write_wallet_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    xcr_wallet::duress_pin::write_wallet_file(path, bytes)
}

/// Before a recovery replaces the wallet file at `path` with a different wallet, copies the
/// file that is there to `<path>.replaced-<unix time>.bak` (owner-only), so a wallet whose
/// recovery words were never written down is not lost by recovering another one over it.
/// Returns the backup's path, if one was made.
pub(super) fn back_up_replaced_wallet(path: &Path) -> io::Result<Option<std::path::PathBuf>> {
    let Ok(old) = fs::read(path) else {
        return Ok(None);
    };
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".replaced-{secs}.bak"));
    let backup = std::path::PathBuf::from(name);
    if backup.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists", backup.display()),
        ));
    }
    write_wallet_file(&backup, &old)?;
    Ok(Some(backup))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr-gw-session-{tag}-{}-{}",
            std::process::id(),
            &Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        xcr_sdk::owner_only::ensure_owner_only_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn open_wallet_on_disk_rejects_plaintext_xcrseed1_when_passphrase_supplied() {
        let dir = scratch_dir("id03");
        let path = dir.join("plain.wallet");
        let seed = xcr_sdk::new_master_seed();
        write_plain_seed_file(&path, &seed).unwrap();
        let raw = fs::read(&path).unwrap();
        assert!(raw.starts_with(&PLAIN_WALLET_MAGIC));

        // Legitimate open with no passphrase still works on a plaintext wallet.
        let opened = open_wallet_on_disk(&path, &raw, None, NetworkProfile::LocalDevnet).unwrap();
        assert_eq!(opened.as_bytes(), &seed);

        // Supplying ANY passphrase against a plaintext XCRSEED1 file MUST fail closed.
        let err = match open_wallet_on_disk(
            &path,
            &raw,
            Some("any-wrong-passphrase"),
            NetworkProfile::LocalDevnet,
        ) {
            Ok(_) => panic!("plaintext XCRSEED1 must reject supplied passphrase"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Even if the caller passes stale encrypted bytes while disk holds plaintext XCRSEED1
        // (TOCTOU swap), `open_wallet_on_disk` must still fail closed via `unlock_and_pair`.
        let fake_enc_prefix = b"XCRENC06\x00\x00\x00\x00";
        let err_toctou = match open_wallet_on_disk(
            &path,
            fake_enc_prefix,
            Some("pass"),
            NetworkProfile::LocalDevnet,
        ) {
            Ok(_) => panic!("TOCTOU swap to plaintext XCRSEED1 must fail closed"),
            Err(e) => e,
        };
        assert_eq!(err_toctou.kind(), io::ErrorKind::PermissionDenied);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_encrypted_wallet_exposes_no_dummy_burn_or_stealth_addresses() {
        let dir = scratch_dir("gw01");
        let path = dir.join("merchant.wallet");
        let node: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let gw1 = LiveWalletGateway::open(
            &path,
            Some("merchant-pass-99"),
            node,
            "devnet".into(),
            NetworkProfile::LocalDevnet,
        )
        .unwrap();
        let real_account = gw1.account_addr.expect("unlocked has pocket");
        let real_stealth = gw1.stealth_meta.clone().expect("unlocked has stealth");
        drop(gw1);

        let mut locked = LiveWalletGateway::open(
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

        // Plaintext wallet can be encrypted once, then refuses unauthenticated overwrite.
        let mut gw = LiveWalletGateway::open(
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

        // Pair a duress decoy slot on disk.
        let decoy_seed =
            xcr_wallet::duress_pin::set_duress_pin(&path, "real-pass-1", "99998888", None).unwrap();
        let before = fs::read(&path).unwrap();

        // Calling unlock while already unlocked without current_password MUST NOT overwrite!
        let (st, body) = gw.handle_unlock_or_encrypt(peer, "attacker-pass", None);
        assert_eq!(st, "409 Conflict", "{body}");
        assert_eq!(fs::read(&path).unwrap(), before);

        // Wrong current_password MUST fail and count towards rate limiter without touching disk.
        let (st, body) = gw.handle_unlock_or_encrypt(peer, "attacker-pass", Some("wrong-pass"));
        assert_eq!(st, "403 Forbidden", "{body}");
        assert_eq!(fs::read(&path).unwrap(), before);

        // Supplying the duress PIN as current_password while the real wallet is unlocked MUST fail.
        let (st, body) = gw.handle_unlock_or_encrypt(peer, "attacker-pass", Some("99998888"));
        assert_eq!(st, "403 Forbidden", "{body}");
        assert_eq!(fs::read(&path).unwrap(), before);

        // Correct current_password rotates ONLY the real slot and preserves the duress slot!
        let (st, body) = gw.handle_unlock_or_encrypt(peer, "real-pass-2", Some("real-pass-1"));
        assert_eq!(st, "200 OK", "{body}");
        let rotated = fs::read(&path).unwrap();
        assert!(open_any_wallet(&rotated, Some("real-pass-1")).is_err());
        let real_opened = open_any_wallet(&rotated, Some("real-pass-2")).unwrap();
        assert_eq!(
            real_opened.seed.as_bytes(),
            gw.unlocked_seed.as_ref().unwrap().master()
        );
        let decoy_opened = open_any_wallet(&rotated, Some("99998888")).unwrap();
        assert_eq!(decoy_opened.seed.as_bytes(), &decoy_seed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotated_account_binding_is_honored_on_open_and_signing() {
        let dir = scratch_dir("c30-rotated");
        let path = dir.join("rotated.wallet");
        let node: SocketAddr = "127.0.0.1:1".parse().unwrap();

        let gw0 = LiveWalletGateway::open(
            &path,
            None,
            node,
            "devnet".into(),
            NetworkProfile::LocalDevnet,
        )
        .unwrap();
        let genesis_addr = gw0.account_addr.expect("unlocked genesis address");
        drop(gw0);

        let preserved_account = xcr_primitives::Address::from_bytes([0x7du8; 32]);
        assert_ne!(preserved_account, genesis_addr);
        let binding = xcr_crypto::custody_codecs::sidecars::AccountBindingRecord {
            account_address: preserved_account,
            active_scheme: xcr_crypto::SignatureScheme::HybridMlDsa87,
            generation: 2,
        };
        let encoded = xcr_crypto::custody_codecs::sidecars::encode_account_binding(&binding)
            .expect("encode rotated binding");
        let binding_path = xcr_wallet::sidecar_path_for_network(
            &path,
            NetworkProfile::LocalDevnet,
            "accountbinding",
        );
        xcr_sdk::owner_only::write_owner_only_file(&binding_path, &encoded).unwrap();

        let gw1 = LiveWalletGateway::open(
            &path,
            None,
            node,
            "devnet".into(),
            NetworkProfile::LocalDevnet,
        )
        .unwrap();
        assert_eq!(gw1.account_addr, Some(preserved_account));
        let (active_addr, active_kp) = gw1.active_account().expect("active account");
        assert_eq!(active_addr, preserved_account);
        assert_eq!(
            active_kp.public_key().scheme,
            xcr_crypto::SignatureScheme::HybridMlDsa87
        );
        let state = gw1.state_json();
        assert!(
            state.contains(&preserved_account.to_string()),
            "state_json must display rotated account address: {state}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
